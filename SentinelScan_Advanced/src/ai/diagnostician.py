from __future__ import annotations

from src.ai.engines.dual_engine import AIService
from src.config.app_settings import AIEngineSettings
from src.core.data_models import ScanFinding


class AIDiagnostician:
    """Compatibility wrapper around the real AI service."""

    def __init__(self, model: str | None = None):
        settings = AIEngineSettings()
        if model:
            settings.model = model
        self.service = AIService(settings=settings)

    def analyze_vulnerability(self, finding: ScanFinding) -> str:
        return self.service.generate_analyst_notes(finding)
