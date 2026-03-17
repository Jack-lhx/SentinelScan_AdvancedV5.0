from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from src.ai.engines.dual_engine import AIConnectionTestWorker, AIService
from src.config.app_settings import AIEngineSettings, DEFAULT_API_URL, DEFAULT_MODEL
from src.gui.widgets import create_eye_icon


MODEL_SUGGESTIONS = [
    "gpt-4o",
    "gpt-4o-mini",
    "gemini-1.5-pro",
]


class AISettingsDialog(QDialog):
    def __init__(
        self,
        settings: AIEngineSettings,
        translator,
        parent=None,
    ):
        super().__init__(parent)
        self._tr = translator
        self.test_worker: AIConnectionTestWorker | None = None

        self.setModal(True)
        self.resize(520, 360)
        self._build_ui()
        self._load_settings(settings)

    def _build_ui(self) -> None:
        self.setWindowTitle(self._tr("ai_settings_title"))

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(24, 24, 24, 24)
        root_layout.setSpacing(18)

        title = QLabel(self._tr("ai_settings_title"))
        title.setObjectName("DialogTitle")

        subtitle = QLabel(self._tr("ai_settings_description"))
        subtitle.setWordWrap(True)
        subtitle.setObjectName("DialogDescription")

        form_layout = QFormLayout()
        form_layout.setContentsMargins(0, 0, 0, 0)
        form_layout.setSpacing(14)
        form_layout.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)

        self.api_url_input = QLineEdit()
        self.api_url_input.setPlaceholderText(DEFAULT_API_URL)

        self.api_key_input = QLineEdit()
        self.api_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_input.setPlaceholderText(self._tr("ai_api_key_placeholder"))

        self.password_toggle = QToolButton()
        self.password_toggle.setCheckable(True)
        self.password_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.password_toggle.setIcon(create_eye_icon("#8aa3ff"))
        self.password_toggle.setToolTip(self._tr("show_secret"))
        self.password_toggle.toggled.connect(self.toggle_api_key_visibility)

        key_row = QHBoxLayout()
        key_row.setContentsMargins(0, 0, 0, 0)
        key_row.setSpacing(8)
        key_row.addWidget(self.api_key_input, 1)
        key_row.addWidget(self.password_toggle)
        key_container = QWidget()
        key_container.setLayout(key_row)

        self.model_combo = QComboBox()
        self.model_combo.setEditable(True)
        self.model_combo.addItems(MODEL_SUGGESTIONS)
        self.model_combo.setCurrentText(DEFAULT_MODEL)

        form_layout.addRow(self._tr("ai_api_url_label"), self.api_url_input)
        form_layout.addRow(self._tr("ai_api_key_label"), key_container)
        form_layout.addRow(self._tr("ai_model_label"), self.model_combo)

        self.connection_status = QLabel(self._tr("ai_test_idle"))
        self.connection_status.setObjectName("ConnectionStatus")
        self.connection_status.setProperty("state", "idle")
        self.connection_status.setWordWrap(True)

        self.test_button = QPushButton(self._tr("ai_test_btn"))
        self.test_button.clicked.connect(self.test_connection)

        self.save_button = QPushButton(self._tr("save_btn"))
        self.save_button.setObjectName("PrimaryButton")
        self.save_button.clicked.connect(self.accept)

        cancel_button = QPushButton(self._tr("close_btn"))
        cancel_button.clicked.connect(self.reject)

        button_row = QHBoxLayout()
        button_row.setContentsMargins(0, 0, 0, 0)
        button_row.setSpacing(10)
        button_row.addWidget(self.test_button)
        button_row.addStretch()
        button_row.addWidget(cancel_button)
        button_row.addWidget(self.save_button)

        root_layout.addWidget(title)
        root_layout.addWidget(subtitle)
        root_layout.addLayout(form_layout)
        root_layout.addWidget(self.connection_status)
        root_layout.addLayout(button_row)

    def _load_settings(self, settings: AIEngineSettings) -> None:
        self.api_url_input.setText(settings.base_url)
        self.api_key_input.setText(settings.api_key)
        self.model_combo.setCurrentText(settings.model or DEFAULT_MODEL)

    def current_settings(self) -> AIEngineSettings:
        base_url = self.api_url_input.text().strip() or DEFAULT_API_URL
        api_key = self.api_key_input.text().strip()
        model = self.model_combo.currentText().strip() or DEFAULT_MODEL
        return AIEngineSettings(base_url=base_url, api_key=api_key, model=model)

    def toggle_api_key_visibility(self, visible: bool) -> None:
        self.api_key_input.setEchoMode(
            QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        )
        self.password_toggle.setIcon(create_eye_icon("#8aa3ff", crossed=visible))
        self.password_toggle.setToolTip(
            self._tr("hide_secret") if visible else self._tr("show_secret")
        )

    def test_connection(self) -> None:
        self._set_connection_state("pending", self._tr("ai_test_in_progress"))
        self.test_button.setEnabled(False)
        self.save_button.setEnabled(False)

        service = AIService(settings=self.current_settings())
        self.test_worker = AIConnectionTestWorker(service)
        self.test_worker.success_signal.connect(self.on_test_success)
        self.test_worker.error_signal.connect(self.on_test_error)
        self.test_worker.finished.connect(self.on_test_finished)
        self.test_worker.start()

    def on_test_success(self, response: str) -> None:
        message = self._tr("ai_test_success")
        if response.strip() and response.strip().lower() != "hello":
            message = f"{message} {response.strip()}"
        self._set_connection_state("success", message)

    def on_test_error(self, message: str) -> None:
        self._set_connection_state("error", f"{self._tr('ai_test_failed')} {message}")

    def on_test_finished(self) -> None:
        self.test_button.setEnabled(True)
        self.save_button.setEnabled(True)
        self.test_worker = None

    def _set_connection_state(self, state: str, message: str) -> None:
        self.connection_status.setProperty("state", state)
        self.connection_status.setText(message)
        self.connection_status.style().unpolish(self.connection_status)
        self.connection_status.style().polish(self.connection_status)

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.test_worker is not None and self.test_worker.isRunning():
            self.test_worker.wait(2000)
        super().closeEvent(event)
