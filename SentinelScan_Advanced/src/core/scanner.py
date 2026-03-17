from __future__ import annotations

from time import monotonic
from typing import TYPE_CHECKING

from PyQt6.QtCore import QThread, pyqtSignal

from .data_models import ScanFinding, ScanSummary, ScanTargetConfig
from .xsstrike_adapter import ScanCancelled, XSStrikeAdapter

# 解决循环导入和类型提示的问题
if TYPE_CHECKING:
    from src.ai.engines.dual_engine import AIService


class ScanWorker(QThread):
    log_updated = pyqtSignal(str)
    vuln_found = pyqtSignal(object)
    scan_finished = pyqtSignal(object)
    scan_failed = pyqtSignal(str)
    scan_cancelled = pyqtSignal()

    def __init__(self, target_config: ScanTargetConfig, ai_service: 'AIService' | None = None):
        super().__init__()
        self.target_config = target_config
        self.ai_service = ai_service  # 接收从 UI 传来的 AI Service
        self._stop_requested = False
        self._findings: list[ScanFinding] = []
        self._errors: list[str] = []
        
        # 将 AI Service 注入到核心扫描器中 (关键修复点)
        self._adapter = XSStrikeAdapter(
            on_finding=self._handle_finding,
            ai_service=self.ai_service 
        )

    def run(self) -> None:
        started_at = monotonic()
        self.log_updated.emit(
            f"[*] Starting scan for {self.target_config.method} {self.target_config.url}"
        )
        try:
            self._adapter.scan(
                self.target_config,
                emit_log=self.log_updated.emit,
                stop_requested=self.stop_requested,
            )
        except ScanCancelled:
            self.log_updated.emit("[*] Scan cancelled by user.")
            self.scan_cancelled.emit()
            return
        except Exception as exc:  # pragma: no cover - GUI entry point
            self._errors.append(str(exc))
            self.scan_failed.emit(str(exc))
            return

        duration = monotonic() - started_at
        self.log_updated.emit(
            f"[*] Scan completed in {duration:.2f}s with {len(self._findings)} finding(s)."
        )
        summary = ScanSummary(
            url=self.target_config.url,
            findings_count=len(self._findings),
            cancelled=False,
            errors=list(self._errors),
        )
        self.scan_finished.emit(summary)

    def stop(self) -> None:
        self._stop_requested = True

    def stop_requested(self) -> bool:
        return self._stop_requested

    def _handle_finding(self, finding: ScanFinding) -> None:
        self._findings.append(finding)
        self.vuln_found.emit(finding)
