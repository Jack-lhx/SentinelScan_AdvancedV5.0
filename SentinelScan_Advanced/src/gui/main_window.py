from __future__ import annotations

import html
import time
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QTextDocument
from PyQt6.QtPrintSupport import QPrinter
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.ai.engines.dual_engine import AIConversationWorker, ChatSession, DualAIEngine
from src.config.app_settings import AppSettingsStore
from src.core.data_models import ScanFinding, ScanSummary, ScanTargetConfig
from src.core.request_parsing import (
    parse_cookie_text,
    parse_form_body,
    parse_headers_text,
    parse_json_body,
    parse_query_params,
)
from src.core.scanner import ScanWorker
from src.gui.ai_settings_dialog import AISettingsDialog
from src.gui.highlighters import EvidenceHighlighter
from src.gui.widgets import (
    AIChatWidget,
    AIConversationDialog,
    ChatBubbleData,
    CollapsibleSection,
    LogViewerDialog,
)
from src.i18n.manager import LanguageManager

AI_BYPASSED_BADGE = "[AI Bypassed]"


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.lang_manager = LanguageManager()
        self.settings_store = AppSettingsStore()
        self.app_settings = self.settings_store.load()
        self.lang_manager.load_language(self.app_settings.language)

        self.ai_engine = DualAIEngine(settings=self.app_settings.ai)
        self.scan_worker: ScanWorker | None = None
        self.remediation_worker: AIConversationWorker | None = None
        self.waf_worker: AIConversationWorker | None = None
        self.insight_worker = None
        self.remediation_sessions: dict[int, ChatSession] = {}
        self.waf_sessions: dict[int, ChatSession] = {}
        self.current_finding: ScanFinding | None = None
        self.waf_dialog: AIConversationDialog | None = None
        self.waf_dialog_finding_key: int | None = None
        self.log_history: list[str] = []
        self._pending_close = False

        self.setWindowTitle(self.tr("app_title"))
        self.resize(1540, 980)

        self.init_ui()
        self.apply_styles()
        self.update_ui_text()
        self.sync_language_combo()
        self.refresh_ai_labels()
        self.update_results_meta()
        self.update_scan_state("idle")
        self.clear_detail_panels()

    def tr(self, key: str) -> str:
        return self.lang_manager.tr(key)

    def tr_or(self, key: str, fallback: str) -> str:
        text = self.tr(key)
        return fallback if text == key else text

    def init_ui(self) -> None:
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(24, 24, 24, 0)
        main_layout.setSpacing(18)

        main_layout.addLayout(self.build_header_bar())
        main_layout.addWidget(self.build_scan_card())
        main_layout.addWidget(self.build_advanced_section())
        main_layout.addWidget(self.build_workspace_splitter(), 1)

        self.log_viewer = LogViewerDialog(self)
        self.init_status_bar()

    def build_header_bar(self) -> QHBoxLayout:
        brand_title = QLabel()
        brand_title.setObjectName("BrandTitle")
        self.brand_title = brand_title

        brand_subtitle = QLabel()
        brand_subtitle.setObjectName("BrandSubtitle")
        brand_subtitle.setWordWrap(True)
        self.brand_subtitle = brand_subtitle

        brand_layout = QVBoxLayout()
        brand_layout.setContentsMargins(0, 0, 0, 0)
        brand_layout.setSpacing(4)
        brand_layout.addWidget(brand_title)
        brand_layout.addWidget(brand_subtitle)

        self.ai_settings_btn = QPushButton()
        self.ai_settings_btn.clicked.connect(self.open_ai_settings_dialog)

        self.export_btn = QPushButton()
        self.export_btn.clicked.connect(self.export_report)
        self.export_btn.setEnabled(False)

        self.lang_label = QLabel()
        self.lang_combo = QComboBox()
        self.lang_combo.addItem("English", "en")
        self.lang_combo.addItem("Simplified Chinese", "zh_cn")
        self.lang_combo.currentIndexChanged.connect(self.change_language)

        header_layout = QHBoxLayout()
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(12)
        header_layout.addLayout(brand_layout, 1)
        header_layout.addWidget(self.ai_settings_btn)
        header_layout.addWidget(self.export_btn)
        header_layout.addWidget(self.lang_label)
        header_layout.addWidget(self.lang_combo)
        return header_layout

    def build_scan_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("HeroCard")

        layout = QVBoxLayout(card)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        self.hero_title = QLabel()
        self.hero_title.setObjectName("HeroTitle")

        self.hero_description = QLabel()
        self.hero_description.setObjectName("HeroDescription")
        self.hero_description.setWordWrap(True)

        self.url_input = QLineEdit()
        self.url_input.setObjectName("UrlInput")
        self.url_input.returnPressed.connect(self.start_scan)

        self.scan_btn = QPushButton()
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.clicked.connect(self.start_scan)

        self.cancel_btn = QPushButton()
        self.cancel_btn.clicked.connect(self.cancel_scan)
        self.cancel_btn.setEnabled(False)

        controls_row = QHBoxLayout()
        controls_row.setContentsMargins(0, 0, 0, 0)
        controls_row.setSpacing(12)
        controls_row.addWidget(self.url_input, 1)
        controls_row.addWidget(self.scan_btn)
        controls_row.addWidget(self.cancel_btn)

        self.scan_state_badge = QLabel()
        self.scan_state_badge.setObjectName("ScanStateBadge")
        self.scan_state_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.hero_support_text = QLabel()
        self.hero_support_text.setObjectName("HeroSupportText")
        self.hero_support_text.setWordWrap(True)

        footer_row = QHBoxLayout()
        footer_row.setContentsMargins(0, 0, 0, 0)
        footer_row.setSpacing(12)
        footer_row.addWidget(self.scan_state_badge)
        footer_row.addWidget(self.hero_support_text, 1)

        layout.addWidget(self.hero_title)
        layout.addWidget(self.hero_description)
        layout.addLayout(controls_row)
        layout.addLayout(footer_row)
        return card

    def build_advanced_section(self) -> CollapsibleSection:
        self.advanced_section = CollapsibleSection("")

        self.method_combo = QComboBox()
        self.method_combo.addItem("GET", "GET")
        self.method_combo.addItem("POST", "POST")
        self.method_combo.addItem("JSON", "JSON")

        self.body_input = QPlainTextEdit()
        self.body_input.setFixedHeight(110)

        self.headers_input = QPlainTextEdit()
        self.headers_input.setFixedHeight(110)

        self.cookies_input = QPlainTextEdit()
        self.cookies_input.setFixedHeight(90)

        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1.0, 120.0)
        self.timeout_spin.setValue(10.0)
        self.timeout_spin.setSingleStep(1.0)

        self.delay_spin = QDoubleSpinBox()
        self.delay_spin.setRange(0.0, 10.0)
        self.delay_spin.setValue(0.0)
        self.delay_spin.setSingleStep(0.1)

        self.skip_dom_checkbox = QCheckBox()
        self.follow_redirects_checkbox = QCheckBox()
        self.follow_redirects_checkbox.setChecked(True)

        self.method_field_label = QLabel()
        self.body_field_label = QLabel()
        self.headers_field_label = QLabel()
        self.cookies_field_label = QLabel()
        self.timeout_field_label = QLabel()
        self.delay_field_label = QLabel()
        self.skip_dom_field_label = QLabel()
        self.follow_redirects_field_label = QLabel()

        left_form = QFormLayout()
        left_form.setContentsMargins(0, 0, 0, 0)
        left_form.setSpacing(12)
        left_form.addRow(self.method_field_label, self.method_combo)
        left_form.addRow(self.body_field_label, self.body_input)

        right_form = QFormLayout()
        right_form.setContentsMargins(0, 0, 0, 0)
        right_form.setSpacing(12)
        right_form.addRow(self.headers_field_label, self.headers_input)
        right_form.addRow(self.cookies_field_label, self.cookies_input)

        options_form = QFormLayout()
        options_form.setContentsMargins(0, 0, 0, 0)
        options_form.setSpacing(12)
        options_form.addRow(self.timeout_field_label, self.timeout_spin)
        options_form.addRow(self.delay_field_label, self.delay_spin)
        options_form.addRow(self.skip_dom_field_label, self.skip_dom_checkbox)
        options_form.addRow(
            self.follow_redirects_field_label,
            self.follow_redirects_checkbox,
        )

        content_layout = QVBoxLayout()
        content_layout.setContentsMargins(18, 0, 18, 18)
        content_layout.setSpacing(16)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(18)
        top_row.addLayout(left_form, 1)
        top_row.addLayout(right_form, 1)

        content_layout.addLayout(top_row)
        content_layout.addLayout(options_form)

        self.advanced_section.set_content_layout(content_layout)
        return self.advanced_section

    def build_workspace_splitter(self) -> QSplitter:
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.build_results_panel())
        splitter.addWidget(self.build_analysis_panel())
        splitter.setSizes([760, 660])
        return splitter

    def build_results_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("SurfacePanel")

        layout = QVBoxLayout(panel)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)

        title_label = QLabel()
        title_label.setObjectName("SectionTitle")
        self.results_title_label = title_label

        meta_label = QLabel()
        meta_label.setObjectName("SectionMeta")
        self.results_meta_label = meta_label

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.addWidget(title_label)
        title_row.addStretch()
        title_row.addWidget(meta_label)

        subtitle = QLabel()
        subtitle.setObjectName("SectionDescription")
        subtitle.setWordWrap(True)
        self.results_subtitle = subtitle

        self.result_table = QTableWidget()
        self.result_table.setColumnCount(6)
        self.result_table.setAlternatingRowColors(True)
        self.result_table.setShowGrid(False)
        self.result_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.result_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.result_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.result_table.verticalHeader().setVisible(False)
        self.result_table.horizontalHeader().setStretchLastSection(False)
        self.result_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        for column in range(1, 6):
            self.result_table.horizontalHeader().setSectionResizeMode(
                column, QHeaderView.ResizeMode.ResizeToContents
            )
        self.result_table.itemSelectionChanged.connect(self.on_result_selected)

        layout.addLayout(title_row)
        layout.addWidget(subtitle)
        layout.addWidget(self.result_table, 1)
        return panel

    def build_analysis_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("SurfacePanel")

        layout = QVBoxLayout(panel)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)

        title_label = QLabel()
        title_label.setObjectName("SectionTitle")
        self.analysis_title_label = title_label

        self.ai_model_badge = QLabel()
        self.ai_model_badge.setObjectName("ModelBadge")
        self.ai_model_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.addWidget(title_label)
        title_row.addStretch()
        title_row.addWidget(self.ai_model_badge)

        self.selection_summary_label = QLabel()
        self.selection_summary_label.setObjectName("SectionDescription")
        self.selection_summary_label.setWordWrap(True)

        self.waf_bypass_btn = QPushButton()
        self.waf_bypass_btn.clicked.connect(self.open_waf_bypass_assistant)
        self.waf_bypass_btn.setEnabled(False)

        assistant_row = QHBoxLayout()
        assistant_row.setContentsMargins(0, 0, 0, 0)
        assistant_row.addWidget(self.waf_bypass_btn)
        assistant_row.addStretch()

        self.detail_tabs = QTabWidget()

        evidence_tab = QWidget()
        evidence_layout = QVBoxLayout(evidence_tab)
        evidence_layout.setContentsMargins(0, 0, 0, 0)
        evidence_layout.setSpacing(12)
        self.evidence_text = QPlainTextEdit()
        self.evidence_text.setReadOnly(True)
        self.evidence_highlighter = EvidenceHighlighter(self.evidence_text.document())
        evidence_layout.addWidget(self.evidence_text)

        remediation_tab = QWidget()
        remediation_layout = QVBoxLayout(remediation_tab)
        remediation_layout.setContentsMargins(0, 0, 0, 0)
        remediation_layout.setSpacing(12)

        remediation_actions = QHBoxLayout()
        remediation_actions.setContentsMargins(0, 0, 0, 0)
        self.fix_btn = QPushButton()
        self.fix_btn.clicked.connect(self.ask_ai_for_fix)
        self.fix_btn.setEnabled(False)
        self.fix_model_label = QLabel()
        self.fix_model_label.setObjectName("SectionMeta")
        remediation_actions.addWidget(self.fix_btn)
        remediation_actions.addStretch()
        remediation_actions.addWidget(self.fix_model_label)

        self.fix_chat = AIChatWidget()
        self.fix_chat.message_submitted.connect(self.submit_remediation_follow_up)

        remediation_layout.addLayout(remediation_actions)
        remediation_layout.addWidget(self.fix_chat)

        analyst_tab = QWidget()
        analyst_layout = QVBoxLayout(analyst_tab)
        analyst_layout.setContentsMargins(0, 0, 0, 0)
        analyst_layout.setSpacing(12)

        analyst_actions = QHBoxLayout()
        analyst_actions.setContentsMargins(0, 0, 0, 0)
        self.analyst_btn = QPushButton()
        self.analyst_btn.clicked.connect(self.generate_analyst_notes)
        self.analyst_btn.setEnabled(False)
        analyst_actions.addWidget(self.analyst_btn)
        analyst_actions.addStretch()

        self.analyst_text = QPlainTextEdit()
        self.analyst_text.setReadOnly(True)

        analyst_layout.addLayout(analyst_actions)
        analyst_layout.addWidget(self.analyst_text)

        self.detail_tabs.addTab(evidence_tab, "")
        self.detail_tabs.addTab(remediation_tab, "")
        self.detail_tabs.addTab(analyst_tab, "")

        layout.addLayout(title_row)
        layout.addWidget(self.selection_summary_label)
        layout.addLayout(assistant_row)
        layout.addWidget(self.detail_tabs, 1)
        return panel

    def init_status_bar(self) -> None:
        status_bar = QStatusBar()
        status_bar.setObjectName("FooterBar")
        status_bar.setSizeGripEnabled(False)
        self.setStatusBar(status_bar)

        self.footer_state_label = QLabel()
        self.footer_state_label.setObjectName("FooterStateBadge")
        self.footer_state_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.footer_log_label = QLabel()
        self.footer_log_label.setObjectName("FooterLog")
        self.footer_log_label.setTextFormat(Qt.TextFormat.PlainText)

        self.view_logs_btn = QPushButton()
        self.view_logs_btn.clicked.connect(self.show_log_viewer)

        status_bar.addWidget(self.footer_state_label)
        status_bar.addWidget(self.footer_log_label, 1)
        status_bar.addPermanentWidget(self.view_logs_btn)

    def apply_styles(self) -> None:
        qss_path = Path(__file__).resolve().parent / "styles" / "modern_saas.qss"
        try:
            self.setStyleSheet(qss_path.read_text(encoding="utf-8"))
        except OSError as exc:
            self.log_message(f"[Warning] Failed to load style: {exc}")

    def update_ui_text(self) -> None:
        self.setWindowTitle(self.tr("app_title"))
        self.brand_title.setText(self.tr("app_title"))
        self.brand_subtitle.setText(self.tr("app_subtitle"))
        self.ai_settings_btn.setText(self.tr("ai_settings_open"))
        self.export_btn.setText(self.tr("export_btn"))
        self.lang_label.setText(f"{self.tr('lang_switch')}:")

        self.hero_title.setText(self.tr("hero_title"))
        self.hero_description.setText(self.tr("hero_description"))
        self.hero_support_text.setText(self.tr("hero_support"))
        self.url_input.setPlaceholderText(self.tr("target_placeholder"))
        self.scan_btn.setText(self.tr("scan_btn"))
        self.cancel_btn.setText(self.tr("cancel_btn"))

        self.advanced_section.set_title(self.tr("advanced_toggle"))
        self.method_field_label.setText(self.tr("method_label"))
        self.body_field_label.setText(self.tr("body_tab"))
        self.headers_field_label.setText(self.tr("headers_tab"))
        self.cookies_field_label.setText(self.tr("cookies_tab"))
        self.timeout_field_label.setText(self.tr("timeout_label"))
        self.delay_field_label.setText(self.tr("delay_label"))
        self.skip_dom_field_label.setText(self.tr("skip_dom"))
        self.follow_redirects_field_label.setText(self.tr("follow_redirects"))
        self.body_input.setPlaceholderText(self.tr("body_placeholder"))
        self.headers_input.setPlaceholderText(self.tr("headers_placeholder"))
        self.cookies_input.setPlaceholderText(self.tr("cookies_placeholder"))

        self.results_title_label.setText(self.tr("results_title"))
        self.results_subtitle.setText(self.tr("results_subtitle"))
        self.analysis_title_label.setText(self.tr("analysis_title"))

        self.fix_btn.setText(self.tr("ask_fix_btn"))
        self.waf_bypass_btn.setText(
            self.tr_or("waf_assistant_btn", "AI WAF Bypass Assistant")
        )
        self.analyst_btn.setText(self.tr("analyst_btn"))
        self.detail_tabs.setTabText(0, self.tr("tab_evidence"))
        self.detail_tabs.setTabText(1, self.tr("tab_fix"))
        self.detail_tabs.setTabText(2, self.tr("tab_analyst"))
        self.fix_chat.set_labels(
            self.tr_or(
                "chat_empty_fix",
                "Start the remediation copilot to get a context-aware fix plan, then ask follow-up implementation questions here.",
            ),
            self.tr_or(
                "chat_followup_placeholder",
                "Ask a follow-up about the fix, framework, or implementation detail...",
            ),
            self.tr_or("chat_send_btn", "Send"),
        )
        if self.waf_dialog is not None:
            dialog_finding = (
                self.finding_for_key(self.waf_dialog_finding_key)
                if self.waf_dialog_finding_key is not None
                else None
            )
            dialog_subtitle = self.tr_or(
                "waf_dialog_subtitle",
                "Review the selected finding with an interactive assistant that can refine payload ideas turn by turn.",
            )
            if dialog_finding is not None:
                dialog_subtitle = self.tr_or(
                    "waf_dialog_context",
                    "Parameter: {param} | WAF: {waf}",
                ).format(
                    param=dialog_finding.param,
                    waf=dialog_finding.waf_name or self.tr_or("waf_unknown", "Unknown"),
                )
            self.waf_dialog.set_labels(
                self.tr_or("waf_dialog_title", "AI WAF Bypass Assistant"),
                dialog_subtitle,
                self.tr("close_btn"),
            )
            self.waf_dialog.chat_widget.set_labels(
                self.tr_or(
                    "chat_empty_waf",
                    "Open the WAF bypass assistant to start an interactive payload refinement session for the selected finding.",
                ),
                self.tr_or(
                    "chat_waf_placeholder",
                    "Describe the WAF response or ask for another payload strategy...",
                ),
                self.tr_or("chat_send_btn", "Send"),
            )

        self.update_table_headers()
        self.refresh_ai_labels()
        self.update_results_meta()
        self.update_selection_summary()
        self.update_scan_state(self.scan_state_badge.property("state") or "idle")

        self.log_viewer.set_labels(self.tr("logs_title"), self.tr("close_btn"))
        self.view_logs_btn.setText(self.tr("view_logs_btn"))
        if not self.log_history:
            self.footer_log_label.setText(self.tr("footer_ready"))

    def update_table_headers(self) -> None:
        self.result_table.setHorizontalHeaderLabels(
            [
                self.tr("col_url"),
                self.tr("col_method"),
                self.tr("col_param"),
                self.tr("col_type"),
                self.tr("col_confidence"),
                self.tr("col_waf"),
            ]
        )

    def sync_language_combo(self) -> None:
        index = self.lang_combo.findData(self.lang_manager.current_lang)
        if index >= 0:
            self.lang_combo.blockSignals(True)
            self.lang_combo.setCurrentIndex(index)
            self.lang_combo.blockSignals(False)

    def change_language(self, index: int) -> None:
        lang_code = self.lang_combo.itemData(index)
        if not lang_code or lang_code == self.lang_manager.current_lang:
            return
        self.lang_manager.load_language(lang_code)
        self.app_settings.language = lang_code
        self.persist_settings()
        self.update_ui_text()

    def persist_settings(self) -> None:
        try:
            self.settings_store.save(self.app_settings)
        except OSError as exc:
            QMessageBox.warning(self, self.tr("error_title"), str(exc))

    def refresh_ai_labels(self) -> None:
        model_text = f"{self.tr('model_label')}: {self.ai_engine.model_name}"
        self.fix_model_label.setText(model_text)
        self.ai_model_badge.setText(model_text)

    def update_results_meta(self) -> None:
        self.results_meta_label.setText(
            self.tr("findings_count").format(count=self.result_table.rowCount())
        )

    def update_selection_summary(self) -> None:
        if self.current_finding is None:
            self.selection_summary_label.setText(self.tr("no_selection"))
            return

        self.selection_summary_label.setText(
            self.tr("selected_summary").format(
                method=self.current_finding.method,
                param=self.current_finding.param,
                reflection_type=self.current_finding.reflection_type,
                confidence=self.current_finding.confidence,
            )
        )

    def update_scan_state(self, state: str) -> None:
        mapping = {
            "idle": self.tr("scan_state_idle"),
            "running": self.tr("scan_state_running"),
            "success": self.tr("scan_state_success"),
            "error": self.tr("scan_state_error"),
            "cancelled": self.tr("scan_state_cancelled"),
        }
        label_text = mapping.get(state, mapping["idle"])
        for widget in (self.scan_state_badge, self.footer_state_label):
            widget.setProperty("state", state)
            widget.setText(label_text)
            widget.style().unpolish(widget)
            widget.style().polish(widget)

    def clear_detail_panels(self) -> None:
        self.current_finding = None
        self.fix_btn.setEnabled(False)
        self.waf_bypass_btn.setEnabled(False)
        self.analyst_btn.setEnabled(False)
        self.update_selection_summary()
        self.evidence_text.setPlainText(self.tr("evidence_waiting"))
        self.fix_chat.clear_chat()
        self.fix_chat.set_input_enabled(False)
        self.analyst_text.setPlainText(self.tr("insight_waiting"))
        self.evidence_highlighter.set_payload("")

    def build_scan_config(self) -> ScanTargetConfig:
        url = self.url_input.text().strip()
        parts = urlsplit(url)
        if not parts.scheme or not parts.netloc:
            raise ValueError(self.tr("invalid_url"))

        method = self.method_combo.currentData()
        headers = parse_headers_text(self.headers_input.toPlainText())
        cookies = parse_cookie_text(self.cookies_input.toPlainText())
        body = self.body_input.toPlainText().strip()

        params: dict[str, str | list[str]] = {}
        json_body = None
        if method == "GET":
            params = parse_query_params(url)
        elif method == "POST":
            params = parse_form_body(body)
        elif method == "JSON":
            json_body = parse_json_body(body) if body else {}
        else:
            raise ValueError(f"Unsupported method: {method}")

        return ScanTargetConfig(
            url=url,
            method=method,
            params=params,
            body=body,
            json_body=json_body,
            headers=headers,
            cookies=cookies,
            timeout_s=self.timeout_spin.value(),
            delay_s=self.delay_spin.value(),
            skip_dom=self.skip_dom_checkbox.isChecked(),
            follow_redirects=self.follow_redirects_checkbox.isChecked(),
        )

    def set_scan_controls(self, scanning: bool) -> None:
        self.scan_btn.setEnabled(not scanning)
        self.cancel_btn.setEnabled(scanning)
        self.export_btn.setEnabled((not scanning) and self.result_table.rowCount() > 0)

    def start_scan(self) -> None:
        try:
            config = self.build_scan_config()
        except ValueError as exc:
            QMessageBox.warning(self, self.tr("error_title"), str(exc))
            return

        self.result_table.setRowCount(0)
        self.log_history.clear()
        self.log_viewer.set_text("")
        self.footer_log_label.setText(self.tr("footer_ready"))
        self.clear_detail_panels()
        self.update_results_meta()
        self.update_scan_state("running")
        self.set_scan_controls(True)

        self.scan_worker = ScanWorker(config)
        self.scan_worker.log_updated.connect(self.log_message)
        self.scan_worker.vuln_found.connect(self.add_result)
        self.scan_worker.scan_finished.connect(self.on_scan_finished)
        self.scan_worker.scan_failed.connect(self.on_scan_failed)
        self.scan_worker.scan_cancelled.connect(self.on_scan_cancelled)
        self.scan_worker.finished.connect(self.on_background_worker_finished)
        self.scan_worker.start()

    def cancel_scan(self) -> None:
        if self.scan_worker is not None:
            self.scan_worker.stop()
            self.log_message(self.tr("scan_cancel_requested"))

    def on_scan_finished(self, summary: ScanSummary) -> None:
        self.set_scan_controls(False)
        self.update_scan_state("success")
        self.log_message(
            self.tr("scan_finished_log").format(count=summary.findings_count)
        )
        if self.result_table.rowCount() == 0:
            self.selection_summary_label.setText(self.tr("no_findings"))

    def on_scan_failed(self, message: str) -> None:
        self.set_scan_controls(False)
        self.update_scan_state("error")
        self.log_message(f"[Error] {message}")
        QMessageBox.critical(self, self.tr("error_title"), message)

    def on_scan_cancelled(self) -> None:
        self.set_scan_controls(False)
        self.update_scan_state("cancelled")
        self.log_message(self.tr("scan_cancelled_log"))
        if self.result_table.rowCount() == 0:
            self.selection_summary_label.setText(self.tr("status_cancelled"))

    def add_result(self, finding: ScanFinding) -> None:
        row = self.result_table.rowCount()
        self.result_table.insertRow(row)
        confidence_value = str(finding.confidence)
        waf_value = finding.waf_name
        if finding.is_ai_bypassed:
            waf_value = f"{waf_value} {AI_BYPASSED_BADGE}".strip()
        values = [
            finding.url,
            finding.method,
            finding.param,
            finding.reflection_type,
            confidence_value,
            waf_value,
        ]
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            if column == 0:
                item.setData(Qt.ItemDataRole.UserRole, finding)
            self.result_table.setItem(row, column, item)

        self.update_results_meta()
        if row == 0:
            self.result_table.selectRow(0)
            self.on_result_selected()

    def on_result_selected(self) -> None:
        current_row = self.result_table.currentRow()
        if current_row < 0:
            self.clear_detail_panels()
            return
        first_item = self.result_table.item(current_row, 0)
        if first_item is None:
            self.clear_detail_panels()
            return

        finding = first_item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(finding, ScanFinding):
            self.clear_detail_panels()
            return

        self.current_finding = finding
        self.fix_btn.setEnabled(True)
        self.waf_bypass_btn.setEnabled(True)
        self.analyst_btn.setEnabled(True)
        self.update_selection_summary()
        self.evidence_text.setPlainText(
            finding.vulnerable_context_snippet or self.tr("evidence_waiting")
        )
        self.evidence_highlighter.set_payload(finding.payload)
        self.render_remediation_session(finding)
        self.analyst_text.setPlainText(
            finding.analyst_notes_markdown or self.tr("insight_waiting")
        )

    def finding_key(self, finding: ScanFinding | None) -> int | None:
        if finding is None:
            return None
        return id(finding)

    def session_bubbles(self, session: ChatSession | None) -> list[ChatBubbleData]:
        if session is None:
            return []
        return [
            ChatBubbleData(role=message.role, content=message.content)
            for message in session.visible_messages()
        ]

    def render_remediation_session(self, finding: ScanFinding) -> None:
        session = self.remediation_sessions.get(self.finding_key(finding))
        bubbles = self.session_bubbles(session)
        self.fix_chat.load_messages(bubbles)
        self.fix_chat.set_input_enabled(
            bool(session and session.has_visible_messages())
            and self.remediation_worker is None
        )

    def ask_ai_for_fix(self) -> None:
        if self.current_finding is None:
            return
        if self.remediation_worker is not None:
            return
        finding = self.current_finding
        finding_id = self.finding_key(finding)
        if finding_id is None:
            return

        session = self.remediation_sessions.get(finding_id)
        if session is None:
            session = self.ai_engine.create_remediation_session(finding)
            self.remediation_sessions[finding_id] = session

        if session.has_visible_messages():
            self.fix_chat.set_input_enabled(True)
            self.fix_chat.focus_input()
            return

        prompt = self.ai_engine.build_remediation_bootstrap_prompt(finding)
        self.fix_btn.setEnabled(False)
        self.fix_chat.clear_chat()
        self.start_remediation_turn(
            finding,
            session,
            prompt,
            visible_user_message=False,
        )

    def submit_remediation_follow_up(self, message: str) -> None:
        if self.current_finding is None or self.remediation_worker is not None:
            return

        finding = self.current_finding
        finding_id = self.finding_key(finding)
        if finding_id is None:
            return

        session = self.remediation_sessions.get(finding_id)
        if session is None:
            self.ask_ai_for_fix()
            return

        self.fix_chat.add_message("user", message)
        self.start_remediation_turn(
            finding,
            session,
            message,
            visible_user_message=True,
        )

    def start_remediation_turn(
        self,
        finding: ScanFinding,
        session: ChatSession,
        prompt: str,
        *,
        visible_user_message: bool,
    ) -> None:
        finding_id = self.finding_key(finding)
        if finding_id is None:
            return

        self.fix_btn.setEnabled(False)
        self.fix_chat.set_input_enabled(False)
        worker = self.ai_engine.create_conversation_worker(
            session,
            prompt,
            visible_user_message=visible_user_message,
        )
        self.remediation_worker = worker
        worker.chunk_received.connect(partial(self.on_remediation_chunk, finding_id))
        worker.response_ready.connect(
            partial(self.on_remediation_ready, finding_id, finding)
        )
        worker.error_signal.connect(partial(self.on_remediation_error, finding_id))
        worker.finished.connect(self.on_background_worker_finished)
        worker.start()

    def on_remediation_chunk(self, finding_id: int, chunk: str) -> None:
        if self.finding_key(self.current_finding) != finding_id:
            return
        self.fix_chat.append_stream_chunk(chunk)

    def on_remediation_ready(
        self,
        finding_id: int,
        finding: ScanFinding,
        response: str,
    ) -> None:
        finding.ai_remediation_markdown = response
        if self.finding_key(self.current_finding) == finding_id:
            self.fix_chat.finish_stream_message()
            self.fix_chat.set_input_enabled(True)
            self.fix_chat.focus_input()
        self.fix_btn.setEnabled(self.current_finding is not None)
        self.remediation_worker = None

    def on_remediation_error(self, finding_id: int, message: str) -> None:
        if self.finding_key(self.current_finding) == finding_id:
            self.fix_chat.finish_stream_message()
            session = self.remediation_sessions.get(finding_id)
            self.fix_chat.set_input_enabled(
                bool(session and session.has_visible_messages())
            )
            self.fix_chat.show_system_message(
                self.tr_or("chat_error_message", "AI request failed: {message}").format(
                    message=message
                )
            )
        self.fix_btn.setEnabled(self.current_finding is not None)
        self.log_message(f"[AI] {message}")
        self.remediation_worker = None

    def ensure_waf_dialog(self) -> AIConversationDialog:
        if self.waf_dialog is None:
            dialog = AIConversationDialog(self)
            dialog.chat_widget.message_submitted.connect(self.submit_waf_follow_up)
            self.waf_dialog = dialog

        self.waf_dialog.set_labels(
            self.tr_or("waf_dialog_title", "AI WAF Bypass Assistant"),
            self.tr_or(
                "waf_dialog_subtitle",
                "Review the selected finding with an interactive assistant that can refine payload ideas turn by turn.",
            ),
            self.tr("close_btn"),
        )
        self.waf_dialog.chat_widget.set_labels(
            self.tr_or(
                "chat_empty_waf",
                "Open the WAF bypass assistant to start an interactive payload refinement session for the selected finding.",
            ),
            self.tr_or(
                "chat_waf_placeholder",
                "Describe the WAF response or ask for another payload strategy...",
            ),
            self.tr_or("chat_send_btn", "Send"),
        )
        return self.waf_dialog

    def open_waf_bypass_assistant(self) -> None:
        if self.current_finding is None:
            return

        finding = self.current_finding
        finding_id = self.finding_key(finding)
        if finding_id is None:
            return

        dialog = self.ensure_waf_dialog()
        session = self.waf_sessions.get(finding_id)
        if session is None:
            session = self.ai_engine.create_waf_bypass_session(finding)
            self.waf_sessions[finding_id] = session

        self.waf_dialog_finding_key = finding_id
        dialog.set_labels(
            self.tr_or("waf_dialog_title", "AI WAF Bypass Assistant"),
            self.tr_or("waf_dialog_context", "Parameter: {param} | WAF: {waf}").format(
                param=finding.param,
                waf=finding.waf_name or self.tr_or("waf_unknown", "Unknown"),
            ),
            self.tr("close_btn"),
        )
        dialog.chat_widget.load_messages(self.session_bubbles(session))
        dialog.chat_widget.set_input_enabled(
            session.has_visible_messages() and self.waf_worker is None
        )
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

        if not session.has_visible_messages() and self.waf_worker is None:
            self.start_waf_turn(
                finding,
                session,
                self.ai_engine.build_waf_bypass_bootstrap_prompt(finding),
                visible_user_message=False,
            )
        else:
            dialog.chat_widget.focus_input()

    def submit_waf_follow_up(self, message: str) -> None:
        if self.waf_worker is not None or self.waf_dialog_finding_key is None:
            return

        finding = self.finding_for_key(self.waf_dialog_finding_key)
        if finding is None:
            return

        session = self.waf_sessions.get(self.waf_dialog_finding_key)
        if session is None or self.waf_dialog is None:
            return

        self.waf_dialog.chat_widget.add_message("user", message)
        self.start_waf_turn(
            finding,
            session,
            message,
            visible_user_message=True,
        )

    def finding_for_key(self, finding_id: int) -> ScanFinding | None:
        for finding in self.iter_findings():
            if self.finding_key(finding) == finding_id:
                return finding
        return None

    def start_waf_turn(
        self,
        finding: ScanFinding,
        session: ChatSession,
        prompt: str,
        *,
        visible_user_message: bool,
    ) -> None:
        finding_id = self.finding_key(finding)
        if finding_id is None:
            return

        self.waf_bypass_btn.setEnabled(False)
        if self.waf_dialog is not None and self.waf_dialog_finding_key == finding_id:
            self.waf_dialog.chat_widget.set_input_enabled(False)

        worker = self.ai_engine.create_conversation_worker(
            session,
            prompt,
            visible_user_message=visible_user_message,
        )
        self.waf_worker = worker
        worker.chunk_received.connect(partial(self.on_waf_chunk, finding_id))
        worker.response_ready.connect(partial(self.on_waf_ready, finding_id))
        worker.error_signal.connect(partial(self.on_waf_error, finding_id))
        worker.finished.connect(self.on_background_worker_finished)
        worker.start()

    def on_waf_chunk(self, finding_id: int, chunk: str) -> None:
        if self.waf_dialog is None or self.waf_dialog_finding_key != finding_id:
            return
        self.waf_dialog.chat_widget.append_stream_chunk(chunk)

    def on_waf_ready(self, finding_id: int, response: str) -> None:
        if self.waf_dialog is not None and self.waf_dialog_finding_key == finding_id:
            self.waf_dialog.chat_widget.finish_stream_message()
            self.waf_dialog.chat_widget.set_input_enabled(True)
            self.waf_dialog.chat_widget.focus_input()
        self.waf_bypass_btn.setEnabled(self.current_finding is not None)
        self.waf_worker = None

    def on_waf_error(self, finding_id: int, message: str) -> None:
        if self.waf_dialog is not None and self.waf_dialog_finding_key == finding_id:
            self.waf_dialog.chat_widget.finish_stream_message()
            session = self.waf_sessions.get(finding_id)
            self.waf_dialog.chat_widget.set_input_enabled(
                bool(session and session.has_visible_messages())
            )
            self.waf_dialog.chat_widget.show_system_message(
                self.tr_or("chat_error_message", "AI request failed: {message}").format(
                    message=message
                )
            )
        self.waf_bypass_btn.setEnabled(self.current_finding is not None)
        self.log_message(f"[AI] {message}")
        self.waf_worker = None

    def generate_analyst_notes(self) -> None:
        if self.current_finding is None:
            return
        self.analyst_text.clear()
        self.analyst_btn.setEnabled(False)
        self.insight_worker = self.ai_engine.create_insight_worker(self.current_finding)
        self.insight_worker.response_ready.connect(self.on_insight_ready)
        self.insight_worker.error_signal.connect(self.on_insight_error)
        self.insight_worker.finished.connect(self.on_background_worker_finished)
        self.insight_worker.start()

    def on_insight_ready(self, response: str) -> None:
        if self.insight_worker is not None:
            self.insight_worker.finding.analyst_notes_markdown = response
        self.analyst_text.setPlainText(response)
        self.analyst_btn.setEnabled(True)
        self.insight_worker = None

    def on_insight_error(self, message: str) -> None:
        self.analyst_btn.setEnabled(True)
        self.analyst_text.setPlainText(message)
        self.log_message(f"[AI] {message}")
        self.insight_worker = None

    def on_background_worker_finished(self) -> None:
        worker = self.sender()
        if worker is self.scan_worker:
            self.scan_worker = None
        elif worker is self.remediation_worker:
            self.remediation_worker = None
        elif worker is self.waf_worker:
            self.waf_worker = None
        elif worker is self.insight_worker:
            self.insight_worker = None

        if self._pending_close and not self.has_running_workers():
            self._pending_close = False
            self.close()

    def has_running_workers(self) -> bool:
        return any(
            worker is not None and worker.isRunning()
            for worker in (
                self.scan_worker,
                self.remediation_worker,
                self.waf_worker,
                self.insight_worker,
            )
        )

    def request_background_shutdown(self) -> None:
        if self.scan_worker is not None and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.scan_worker.quit()
        for worker in (self.remediation_worker, self.waf_worker, self.insight_worker):
            if worker is not None and worker.isRunning():
                worker.requestInterruption()
                worker.quit()
        if self.waf_dialog is not None:
            self.waf_dialog.hide()

    def log_message(self, message: str) -> None:
        self.log_history.append(message)
        self.footer_log_label.setText(message)
        self.log_viewer.set_text("\n".join(self.log_history))

    def open_ai_settings_dialog(self) -> None:
        dialog = AISettingsDialog(self.app_settings.ai, self.tr, self)
        if dialog.exec() != AISettingsDialog.DialogCode.Accepted:
            return

        self.app_settings.ai = dialog.current_settings()
        self.ai_engine.update_settings(self.app_settings.ai)
        self.persist_settings()
        self.refresh_ai_labels()
        self.log_message(self.tr("ai_settings_saved"))

    def show_log_viewer(self) -> None:
        self.log_viewer.set_text("\n".join(self.log_history))
        self.log_viewer.exec()

    def export_report(self) -> None:
        filename, _ = QFileDialog.getSaveFileName(
            self,
            self.tr("export_btn"),
            "",
            "Markdown Files (*.md);;PDF Files (*.pdf)",
        )
        if not filename:
            return
        try:
            if filename.endswith(".pdf"):
                self.export_pdf(filename)
            else:
                self.export_markdown(filename)
        except OSError as exc:
            QMessageBox.critical(self, self.tr("error_title"), str(exc))

    def iter_findings(self) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for row in range(self.result_table.rowCount()):
            finding = self.result_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
            if isinstance(finding, ScanFinding):
                findings.append(finding)
        return findings

    def export_markdown(self, filename: str) -> None:
        lines = [
            f"# {self.tr('app_title')}",
            "",
            f"**Target:** `{html.escape(self.url_input.text().strip())}`",
            f"**Date:** `{time.strftime('%Y-%m-%d %H:%M:%S')}`",
            "",
            "## Findings",
            "",
        ]
        findings = self.iter_findings()
        if not findings:
            lines.append("_No findings generated._")
        for index, finding in enumerate(findings, start=1):
            lines.extend(
                [
                    f"### {index}. `{html.escape(finding.param)}`",
                    f"- **URL**: `{html.escape(finding.url)}`",
                    f"- **Method**: `{finding.method}`",
                    f"- **Reflection Type**: `{finding.reflection_type}`",
                    f"- **Confidence**: `{finding.confidence}`",
                    f"- **Efficiency**: `{finding.efficiency}`",
                    f"- **WAF**: `{html.escape(finding.waf_name)}`",
                    f"- **AI Bypass**: `{'Yes' if finding.is_ai_bypassed else 'No'}`",
                    f"- **Payload**: `{html.escape(finding.payload)}`",
                    "",
                    "#### Evidence",
                    "```html",
                    html.escape(finding.vulnerable_context_snippet or ""),
                    "```",
                    "",
                ]
            )
            if finding.ai_remediation_markdown:
                lines.extend(
                    [
                        "#### AI Remediation",
                        finding.ai_remediation_markdown,
                        "",
                    ]
                )

        Path(filename).write_text("\n".join(lines), encoding="utf-8")
        QMessageBox.information(self, self.tr("success_title"), self.tr("export_success"))

    def export_pdf(self, filename: str) -> None:
        printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
        printer.setOutputFileName(filename)

        document = QTextDocument()
        html_parts = [
            f"<h1>{html.escape(self.tr('app_title'))}</h1>",
            f"<p><b>Target:</b> {html.escape(self.url_input.text().strip())}</p>",
            f"<p><b>Date:</b> {time.strftime('%Y-%m-%d %H:%M:%S')}</p>",
            "<h2>Findings</h2>",
        ]

        for finding in self.iter_findings():
            html_parts.extend(
                [
                    f"<h3>{html.escape(finding.param)}</h3>",
                    "<ul>",
                    f"<li><b>URL:</b> {html.escape(finding.url)}</li>",
                    f"<li><b>Method:</b> {html.escape(finding.method)}</li>",
                    f"<li><b>Reflection Type:</b> {html.escape(finding.reflection_type)}</li>",
                    f"<li><b>Confidence:</b> {finding.confidence}</li>",
                    f"<li><b>Efficiency:</b> {finding.efficiency}</li>",
                    f"<li><b>WAF:</b> {html.escape(finding.waf_name)}</li>",
                    f"<li><b>AI Bypass:</b> {'Yes' if finding.is_ai_bypassed else 'No'}</li>",
                    f"<li><b>Payload:</b> <code>{html.escape(finding.payload)}</code></li>",
                    "</ul>",
                    f"<pre>{html.escape(finding.vulnerable_context_snippet or '')}</pre>",
                ]
            )
            if finding.ai_remediation_markdown:
                html_parts.append(
                    f"<pre>{html.escape(finding.ai_remediation_markdown)}</pre>"
                )
            html_parts.append("<hr>")

        document.setHtml("".join(html_parts))
        document.print(printer)
        QMessageBox.information(self, self.tr("success_title"), self.tr("export_success"))

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.has_running_workers():
            if not self._pending_close:
                self._pending_close = True
                self.log_message(
                    self.tr_or(
                        "closing_workers_log",
                        "[*] Closing requested. Shutting down background workers...",
                    )
                )
                self.hide()
            self.request_background_shutdown()
            event.ignore()
            return
        super().closeEvent(event)
