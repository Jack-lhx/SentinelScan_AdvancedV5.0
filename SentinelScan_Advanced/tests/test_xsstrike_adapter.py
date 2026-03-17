import unittest
from urllib.parse import quote

from src.core.data_models import ScanTargetConfig
from src.core.xsstrike_adapter import (
    CHECK_PREFIX,
    CHECK_SUFFIX,
    HTTPResponseData,
    XSStrikeAdapter,
)


class XSStrikeAdapterTests(unittest.TestCase):
    def test_extract_context_snippet_includes_surrounding_text(self):
        adapter = XSStrikeAdapter()
        payload = f"{CHECK_PREFIX}<svg/onload=alert(1)>{CHECK_SUFFIX}"
        text = ("A" * 250) + payload + ("B" * 250)
        start = text.index(CHECK_PREFIX)
        end = start + len(payload)

        snippet = adapter._extract_context_snippet(text, start, end)

        self.assertIn(payload, snippet)
        self.assertTrue(snippet.startswith("A" * 200))
        self.assertTrue(snippet.endswith("B" * 200))

    def test_extract_context_snippet_handles_edges(self):
        adapter = XSStrikeAdapter()
        text = f"{CHECK_PREFIX}payload{CHECK_SUFFIX}" + ("tail" * 10)
        snippet = adapter._extract_context_snippet(
            text,
            0,
            len(CHECK_PREFIX) + 7 + len(CHECK_SUFFIX),
        )
        self.assertEqual(snippet, text)

    def test_normalize_config_parses_get_query(self):
        adapter = XSStrikeAdapter()
        config = ScanTargetConfig(url="https://example.test/?q=abc&id=2")
        normalized = adapter._normalize_config(config)
        self.assertEqual(normalized.params, {"q": ["abc"], "id": ["2"]})

    def test_normalize_config_preserves_duplicate_get_params(self):
        adapter = XSStrikeAdapter()
        config = ScanTargetConfig(url="https://example.test/?q=abc&q=def&id=2")
        normalized = adapter._normalize_config(config)
        self.assertEqual(normalized.params["q"], ["abc", "def"])

    def test_check_payload_collects_offsets_from_exact_match(self):
        adapter = XSStrikeAdapter()
        injected_payload = "<svg/onload=alert(1)>"
        reflected = f"before {CHECK_PREFIX}{injected_payload}{CHECK_SUFFIX} after"

        def fake_request(config, param_name, value, stop_requested):
            return HTTPResponseData(
                final_url=config.url,
                status_code=200,
                headers={},
                text=reflected,
            )

        adapter._send_request_with_param = fake_request
        config = ScanTargetConfig(
            url="https://example.test/?q=1",
            method="GET",
            params={"q": ["1"]},
        )

        result = adapter._check_payload(
            config=config,
            param_name="q",
            payload=injected_payload,
            stop_requested=lambda: False,
        )

        self.assertEqual(result.best_efficiency, 100)
        self.assertEqual(len(result.evidence_offsets), 1)
        self.assertIn(injected_payload, result.vulnerable_context_snippet)

    def test_json_param_injection_updates_json_body(self):
        adapter = XSStrikeAdapter()
        observed = {}

        def fake_send_request(config, params_override, stop_requested):
            observed["json_body"] = dict(config.json_body or {})
            observed["params"] = dict(params_override)
            return HTTPResponseData(
                final_url=config.url,
                status_code=200,
                headers={},
                text="ok",
            )

        adapter._send_request = fake_send_request
        config = ScanTargetConfig(
            url="https://example.test/api",
            method="JSON",
            json_body={"name": "alice", "q": "safe"},
        )

        adapter._send_request_with_param(
            config=config,
            param_name="q",
            value="probe",
            stop_requested=lambda: False,
        )

        self.assertEqual(observed["json_body"]["q"], "probe")

    def test_get_json_paths_returns_nested_leaf_paths(self):
        adapter = XSStrikeAdapter()

        paths = adapter._get_json_paths(
            {
                "profile": {
                    "name": "alice",
                    "roles": [{"name": "admin"}, {"name": "auditor"}],
                },
                "active": True,
            }
        )

        self.assertEqual(
            paths,
            [
                "profile.name",
                "profile.roles[0].name",
                "profile.roles[1].name",
                "active",
            ],
        )

    def test_json_param_injection_updates_nested_json_body(self):
        adapter = XSStrikeAdapter()
        observed = {}

        def fake_send_request(config, params_override, stop_requested):
            observed["json_body"] = config.json_body
            return HTTPResponseData(
                final_url=config.url,
                status_code=200,
                headers={},
                text="ok",
            )

        adapter._send_request = fake_send_request
        config = ScanTargetConfig(
            url="https://example.test/api",
            method="JSON",
            json_body={"profile": {"roles": [{"name": "analyst"}]}},
        )

        adapter._send_request_with_param(
            config=config,
            param_name="profile.roles[0].name",
            value="probe",
            stop_requested=lambda: False,
        )

        self.assertEqual(observed["json_body"]["profile"]["roles"][0]["name"], "probe")

    def test_apply_encoding_uses_quote_for_url_encoding(self):
        adapter = XSStrikeAdapter()
        payload = "</script><svg/onload=alert(1)>"

        self.assertEqual(adapter._apply_encoding(payload, "url"), quote(payload))


if __name__ == "__main__":
    unittest.main()
