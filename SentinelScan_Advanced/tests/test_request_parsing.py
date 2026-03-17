import unittest

from src.core.request_parsing import (
    parse_cookie_text,
    parse_form_body,
    parse_headers_text,
    parse_json_body,
    parse_query_params,
)


class RequestParsingTests(unittest.TestCase):
    def test_parse_query_params(self):
        parsed = parse_query_params("https://example.test/search?q=xss&id=1")
        self.assertEqual(parsed, {"q": ["xss"], "id": ["1"]})

    def test_parse_query_params_preserves_duplicate_keys(self):
        parsed = parse_query_params("https://example.test/search?q=one&q=two&empty=")
        self.assertEqual(parsed["q"], ["one", "two"])
        self.assertEqual(parsed["empty"], [""])

    def test_parse_form_body(self):
        parsed = parse_form_body("name=alice&token=abc123")
        self.assertEqual(parsed["name"], ["alice"])
        self.assertEqual(parsed["token"], ["abc123"])

    def test_parse_form_body_preserves_duplicate_keys(self):
        parsed = parse_form_body("tag=a&tag=b&blank=")
        self.assertEqual(parsed["tag"], ["a", "b"])
        self.assertEqual(parsed["blank"], [""])

    def test_parse_json_body_requires_object(self):
        with self.assertRaises(ValueError):
            parse_json_body('["not", "an", "object"]')

    def test_parse_headers_text(self):
        parsed = parse_headers_text("Authorization: Bearer token\nX-Test: 1")
        self.assertEqual(parsed["Authorization"], "Bearer token")
        self.assertEqual(parsed["X-Test"], "1")

    def test_parse_cookie_text_accepts_cookie_header(self):
        parsed = parse_cookie_text("Cookie: sessionid=abc; csrftoken=xyz")
        self.assertEqual(parsed["sessionid"], "abc")
        self.assertEqual(parsed["csrftoken"], "xyz")


if __name__ == "__main__":
    unittest.main()
