from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path


DEFAULT_API_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o"


@dataclass(slots=True)
class AIEngineSettings:
    base_url: str = DEFAULT_API_URL
    api_key: str = ""
    model: str = DEFAULT_MODEL

    def normalized_base_url(self) -> str:
        return (self.base_url or DEFAULT_API_URL).strip().rstrip("/")

    def normalized_api_key(self) -> str:
        return self.api_key.strip()

    def normalized_model(self) -> str:
        return (self.model or DEFAULT_MODEL).strip()


@dataclass(slots=True)
class AppSettings:
    language: str = "en"
    ai: AIEngineSettings = field(default_factory=AIEngineSettings)


class AppSettingsStore:
    def __init__(self, path: Path | None = None):
        self.path = path or self.default_path()

    @staticmethod
    def default_path() -> Path:
        override = os.getenv("SENTINELSCAN_SETTINGS_FILE", "").strip()
        if override:
            return Path(override).expanduser()
        return Path.home() / ".sentinelscan_advanced" / "settings.json"

    def load(self) -> AppSettings:
        env_defaults = self._defaults_from_env()
        if not self.path.exists():
            return env_defaults

        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return env_defaults

        ai_payload = payload.get("ai", {})
        return AppSettings(
            language=payload.get("language", env_defaults.language),
            ai=AIEngineSettings(
                base_url=ai_payload.get("base_url", env_defaults.ai.base_url),
                api_key=ai_payload.get("api_key", env_defaults.ai.api_key),
                model=ai_payload.get("model", env_defaults.ai.model),
            ),
        )

    def save(self, settings: AppSettings) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(asdict(settings), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _defaults_from_env(self) -> AppSettings:
        return AppSettings(
            language=os.getenv("SENTINELSCAN_LANGUAGE", "en").strip() or "en",
            ai=AIEngineSettings(
                base_url=(
                    os.getenv("SENTINELSCAN_OPENAI_BASE_URL", DEFAULT_API_URL).strip()
                    or DEFAULT_API_URL
                ),
                api_key=os.getenv("OPENAI_API_KEY", "").strip(),
                model=(
                    os.getenv("SENTINELSCAN_OPENAI_MODEL", DEFAULT_MODEL).strip()
                    or DEFAULT_MODEL
                ),
            ),
        )
