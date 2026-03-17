from __future__ import annotations

import json
from pathlib import Path


class LanguageManager:
    def __init__(self, locale_path: str = "src/i18n"):
        self.current_lang = "en"
        self.translations: dict[str, str] = {}
        base_dir = Path(__file__).resolve().parent
        self.locale_path = base_dir if locale_path == "src/i18n" else Path(locale_path)
        self.load_language("en")

    def load_language(self, lang_code: str) -> None:
        file_path = self.locale_path / f"{lang_code}.json"
        try:
            self.translations = json.loads(file_path.read_text(encoding="utf-8"))
            self.current_lang = lang_code
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[Error] Failed to load language {lang_code}: {exc}")
            if not self.translations:
                self.translations = {}

    def tr(self, key: str) -> str:
        return self.translations.get(key, key)
