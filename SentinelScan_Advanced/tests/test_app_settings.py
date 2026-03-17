import tempfile
import unittest
from pathlib import Path

from src.config.app_settings import AIEngineSettings, AppSettings, AppSettingsStore


class AppSettingsStoreTests(unittest.TestCase):
    def test_load_returns_defaults_when_file_missing(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = AppSettingsStore(Path(tmp_dir) / "missing.json")

            settings = store.load()

            self.assertEqual(settings.language, "en")
            self.assertEqual(settings.ai.base_url, "https://api.openai.com/v1")
            self.assertEqual(settings.ai.model, "gpt-4o")

    def test_save_and_load_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            settings_path = Path(tmp_dir) / "settings.json"
            store = AppSettingsStore(settings_path)
            saved = AppSettings(
                language="zh_cn",
                ai=AIEngineSettings(
                    base_url="https://example.test/v1",
                    api_key="secret-key",
                    model="gemini-1.5-pro",
                ),
            )

            store.save(saved)
            loaded = store.load()

            self.assertEqual(loaded.language, "zh_cn")
            self.assertEqual(loaded.ai.base_url, "https://example.test/v1")
            self.assertEqual(loaded.ai.api_key, "secret-key")
            self.assertEqual(loaded.ai.model, "gemini-1.5-pro")


if __name__ == "__main__":
    unittest.main()
