import unittest

from src.ai.engines.dual_engine import AIService
from src.config.app_settings import AIEngineSettings


def make_stream_chunk(text: str):
    delta = type("Delta", (), {"content": text})()
    choice = type("Choice", (), {"delta": delta})()
    return type("Chunk", (), {"choices": [choice]})()


class FakeStreamingClient:
    def __init__(self, chunks: list[str]):
        self._chunks = chunks
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        if kwargs.get("stream"):
            for chunk in self._chunks:
                yield make_stream_chunk(chunk)
            return
        return type("Response", (), {"choices": [], "output_text": ""})()


class FailingStreamingClient:
    def __init__(self):
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        raise RuntimeError("boom")


class AIServiceTests(unittest.TestCase):
    def build_service(self) -> AIService:
        return AIService(
            settings=AIEngineSettings(
                base_url="https://example.test/v1",
                api_key="test-key",
                model="gpt-4o",
            )
        )

    def test_generate_mutated_pocs_extracts_markdown_wrapped_json_array(self):
        service = self.build_service()
        service._build_client = lambda: object()
        service._complete_chat_text = lambda client, system_prompt, user_prompt: (
            "```json\n"
            '["<svg/onload=1>", "&lt;img src=x onerror=1&gt;", "a", "b", "c"]\n'
            "```"
        )

        payloads = service.generate_mutated_pocs({"param": "q"})

        self.assertEqual(
            payloads,
            ["<svg/onload=1>", "&lt;img src=x onerror=1&gt;", "a", "b", "c"],
        )

    def test_generate_mutated_pocs_limits_to_five_unique_strings(self):
        service = self.build_service()
        service._build_client = lambda: object()
        service._complete_chat_text = lambda client, system_prompt, user_prompt: (
            '["one", "two", "two", "three", "four", "five", "six"]'
        )

        payloads = service.generate_mutated_pocs({"param": "q"})

        self.assertEqual(payloads, ["one", "two", "three", "four", "five"])

    def test_stream_chat_response_persists_multi_turn_history(self):
        service = self.build_service()
        service._build_client = lambda: FakeStreamingClient(["Hello", " world"])
        session = service.create_session("remediation", "system prompt")

        chunks = list(
            service.stream_chat_response(
                session,
                "Initial hidden context",
                visible_user_message=False,
            )
        )

        self.assertEqual(chunks, ["Hello", " world"])
        self.assertEqual(len(session.messages), 2)
        self.assertFalse(session.messages[0].visible)
        self.assertEqual(session.messages[1].role, "assistant")
        self.assertEqual(session.messages[1].content, "Hello world")

        service._build_client = lambda: FakeStreamingClient(["Next answer"])
        list(service.stream_chat_response(session, "How do I fix this in Flask?"))

        self.assertEqual(len(session.messages), 4)
        self.assertTrue(session.messages[2].visible)
        self.assertEqual(session.messages[2].role, "user")
        self.assertEqual(session.messages[3].content, "Next answer")

    def test_stream_chat_response_rolls_back_failed_turn(self):
        service = self.build_service()
        session = service.create_session("waf", "system prompt")
        session.add_message("assistant", "Existing reply")
        service._build_client = lambda: FailingStreamingClient()

        with self.assertRaises(RuntimeError):
            list(service.stream_chat_response(session, "Try another payload"))

        self.assertEqual(len(session.messages), 1)
        self.assertEqual(session.messages[0].content, "Existing reply")


if __name__ == "__main__":
    unittest.main()
