from __future__ import annotations

from dataclasses import dataclass

from PyQt6.QtCore import QPointF, Qt, pyqtSignal
from PyQt6.QtGui import (
    QColor,
    QIcon,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QTextCursor,
)
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)


@dataclass(slots=True)
class ChatBubbleData:
    role: str
    content: str


def create_eye_icon(color: str, crossed: bool = False) -> QIcon:
    pixmap = QPixmap(18, 18)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor(color), 1.6))

    eye_path = QPainterPath()
    eye_path.moveTo(2.5, 9)
    eye_path.quadTo(9, 2.8, 15.5, 9)
    eye_path.quadTo(9, 15.2, 2.5, 9)
    painter.drawPath(eye_path)
    painter.setBrush(QColor(color))
    painter.drawEllipse(QPointF(9, 9), 1.9, 1.9)

    if crossed:
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawLine(3.5, 14, 14.5, 4)

    painter.end()
    return QIcon(pixmap)


class CollapsibleSection(QWidget):
    def __init__(self, title: str, parent: QWidget | None = None):
        super().__init__(parent)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        self.toggle_button = QToolButton()
        self.toggle_button.setObjectName("CollapsibleToggle")
        self.toggle_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.toggle_button.setArrowType(Qt.ArrowType.RightArrow)
        self.toggle_button.setCheckable(True)
        self.toggle_button.setChecked(False)
        self.toggle_button.setText(title)
        self.toggle_button.toggled.connect(self.set_expanded)

        self.content_widget = QWidget()
        self.content_widget.setVisible(False)

        layout.addWidget(self.toggle_button)
        layout.addWidget(self.content_widget)

    def set_content_layout(self, content_layout) -> None:
        self.content_widget.setLayout(content_layout)

    def set_title(self, title: str) -> None:
        self.toggle_button.setText(title)

    def set_expanded(self, expanded: bool) -> None:
        self.toggle_button.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )
        self.content_widget.setVisible(expanded)


class LogViewerDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.resize(860, 520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        title = QLabel()
        title.setObjectName("DialogTitle")
        self.title_label = title

        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)

        close_button = QPushButton()
        close_button.clicked.connect(self.accept)
        self.close_button = close_button

        button_row = QHBoxLayout()
        button_row.addStretch()
        button_row.addWidget(close_button)

        layout.addWidget(title)
        layout.addWidget(self.log_text, 1)
        layout.addLayout(button_row)

    def set_text(self, text: str) -> None:
        self.log_text.setPlainText(text)
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.log_text.setTextCursor(cursor)

    def set_labels(self, title: str, button_text: str) -> None:
        self.setWindowTitle(title)
        self.title_label.setText(title)
        self.close_button.setText(button_text)


class ChatBubble(QFrame):
    def __init__(self, role: str, text: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.role = role
        self.setObjectName(f"ChatBubble_{role}")
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        self.role_label = QLabel(role.title())
        self.role_label.setObjectName("ChatBubbleRole")

        self.content_label = QLabel(text)
        self.content_label.setObjectName("ChatBubbleContent")
        self.content_label.setWordWrap(True)
        self.content_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        layout.addWidget(self.role_label)
        layout.addWidget(self.content_label)

        self._apply_role_style()

    def set_text(self, text: str) -> None:
        self.content_label.setText(text)

    def append_text(self, chunk: str) -> None:
        self.content_label.setText(self.content_label.text() + chunk)

    def text(self) -> str:
        return self.content_label.text()

    def _apply_role_style(self) -> None:
        if self.role == "user":
            background = "#173b52"
            border = "#2b7da5"
            role_color = "#8fd4ff"
            text_color = "#f4fbff"
        elif self.role == "assistant":
            background = "#f7fafc"
            border = "#d6e2ea"
            role_color = "#48606f"
            text_color = "#10222d"
        else:
            background = "#fff9e8"
            border = "#eed58a"
            role_color = "#8a6a14"
            text_color = "#483409"

        self.setStyleSheet(
            f"""
            QFrame#{self.objectName()} {{
                background: {background};
                border: 1px solid {border};
                border-radius: 16px;
            }}
            QLabel#ChatBubbleRole {{
                color: {role_color};
                font-size: 11px;
                font-weight: 600;
                letter-spacing: 0.3px;
            }}
            QLabel#ChatBubbleContent {{
                color: {text_color};
                font-size: 13px;
                line-height: 1.45em;
            }}
            """
        )


class AIChatWidget(QWidget):
    message_submitted = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._message_rows: list[tuple[str, ChatBubble]] = []
        self._active_stream_bubble: ChatBubble | None = None
        self._empty_text = ""

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(14)

        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)

        self.messages_container = QWidget()
        self.messages_layout = QVBoxLayout(self.messages_container)
        self.messages_layout.setContentsMargins(6, 6, 6, 6)
        self.messages_layout.setSpacing(12)

        self.empty_label = QLabel()
        self.empty_label.setObjectName("ChatEmptyState")
        self.empty_label.setWordWrap(True)
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setStyleSheet(
            """
            QLabel#ChatEmptyState {
                color: #6f8796;
                font-size: 13px;
                padding: 26px 18px;
                border: 1px dashed #d0dbe2;
                border-radius: 18px;
                background: #fbfdfe;
            }
            """
        )
        self.messages_layout.addWidget(self.empty_label)
        self.messages_layout.addStretch(1)
        self.scroll_area.setWidget(self.messages_container)

        composer_frame = QFrame()
        composer_frame.setObjectName("ChatComposer")
        composer_frame.setStyleSheet(
            """
            QFrame#ChatComposer {
                background: #ffffff;
                border: 1px solid #d7e0e6;
                border-radius: 18px;
            }
            """
        )
        composer_layout = QHBoxLayout(composer_frame)
        composer_layout.setContentsMargins(12, 12, 12, 12)
        composer_layout.setSpacing(10)

        self.input_field = QLineEdit()
        self.input_field.returnPressed.connect(self.submit_current_message)

        self.send_button = QPushButton()
        self.send_button.setObjectName("PrimaryButton")
        self.send_button.clicked.connect(self.submit_current_message)

        composer_layout.addWidget(self.input_field, 1)
        composer_layout.addWidget(self.send_button)

        root_layout.addWidget(self.scroll_area, 1)
        root_layout.addWidget(composer_frame)

        self.set_input_enabled(False)

    def set_labels(
        self,
        empty_text: str,
        input_placeholder: str,
        send_button_text: str,
    ) -> None:
        self._empty_text = empty_text
        self.empty_label.setText(empty_text)
        self.input_field.setPlaceholderText(input_placeholder)
        self.send_button.setText(send_button_text)

    def set_input_enabled(self, enabled: bool) -> None:
        self.input_field.setEnabled(enabled)
        self.send_button.setEnabled(enabled)

    def clear_chat(self) -> None:
        self._active_stream_bubble = None
        while self._message_rows:
            _, bubble = self._message_rows.pop()
            row_layout = bubble.parentWidget().layout()
            row_widget = bubble.parentWidget()
            if row_layout is not None:
                while row_layout.count():
                    item = row_layout.takeAt(0)
                    child = item.widget()
                    if child is not None:
                        child.deleteLater()
            if row_widget is not None:
                self.messages_layout.removeWidget(row_widget)
                row_widget.deleteLater()
        self.empty_label.setVisible(True)
        self.input_field.clear()
        self.scroll_to_bottom()

    def load_messages(self, messages: list[ChatBubbleData]) -> None:
        self.clear_chat()
        for message in messages:
            self.add_message(message.role, message.content)
        self.scroll_to_bottom()

    def add_message(self, role: str, text: str) -> ChatBubble:
        self.empty_label.setVisible(False)
        row_widget = QWidget()
        row_layout = QHBoxLayout(row_widget)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(0)

        bubble = ChatBubble(role, text)
        bubble.setMaximumWidth(560)
        if role == "user":
            row_layout.addStretch(1)
            row_layout.addWidget(bubble, 0, Qt.AlignmentFlag.AlignRight)
        else:
            row_layout.addWidget(bubble, 0, Qt.AlignmentFlag.AlignLeft)
            row_layout.addStretch(1)

        stretch_index = self.messages_layout.count() - 1
        self.messages_layout.insertWidget(stretch_index, row_widget)
        self._message_rows.append((role, bubble))
        self.scroll_to_bottom()
        return bubble

    def start_stream_message(self, role: str = "assistant") -> None:
        self._active_stream_bubble = self.add_message(role, "")

    def append_stream_chunk(self, chunk: str) -> None:
        if self._active_stream_bubble is None:
            self.start_stream_message("assistant")
        self._active_stream_bubble.append_text(chunk)
        self.scroll_to_bottom()

    def finish_stream_message(self) -> None:
        self._active_stream_bubble = None
        self.scroll_to_bottom()

    def show_system_message(self, text: str) -> None:
        self.add_message("system", text)

    def focus_input(self) -> None:
        self.input_field.setFocus()

    def submit_current_message(self) -> None:
        message = self.input_field.text().strip()
        if not message:
            return
        self.input_field.clear()
        self.message_submitted.emit(message)

    def scroll_to_bottom(self) -> None:
        scroll_bar = self.scroll_area.verticalScrollBar()
        scroll_bar.setValue(scroll_bar.maximum())


class AIConversationDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.resize(920, 700)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        self.title_label = QLabel()
        self.title_label.setObjectName("DialogTitle")

        self.subtitle_label = QLabel()
        self.subtitle_label.setObjectName("DialogDescription")
        self.subtitle_label.setWordWrap(True)

        self.chat_widget = AIChatWidget()

        self.close_button = QPushButton()
        self.close_button.clicked.connect(self.accept)

        button_row = QHBoxLayout()
        button_row.setContentsMargins(0, 0, 0, 0)
        button_row.addStretch()
        button_row.addWidget(self.close_button)

        layout.addWidget(self.title_label)
        layout.addWidget(self.subtitle_label)
        layout.addWidget(self.chat_widget, 1)
        layout.addLayout(button_row)

    def set_labels(
        self,
        title: str,
        subtitle: str,
        close_button_text: str,
    ) -> None:
        self.setWindowTitle(title)
        self.title_label.setText(title)
        self.subtitle_label.setText(subtitle)
        self.close_button.setText(close_button_text)
