from __future__ import annotations

import re

from PyQt6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat


class EvidenceHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)
        self._payload = ""

        self.tag_format = QTextCharFormat()
        self.tag_format.setForeground(QColor("#7EA2FF"))

        self.attribute_format = QTextCharFormat()
        self.attribute_format.setForeground(QColor("#7ED7C1"))

        self.string_format = QTextCharFormat()
        self.string_format.setForeground(QColor("#F5C97A"))

        self.payload_format = QTextCharFormat()
        self.payload_format.setForeground(QColor("#FF8CA1"))
        self.payload_format.setFontWeight(QFont.Weight.Bold)

    def set_payload(self, payload: str) -> None:
        self._payload = payload or ""
        self.rehighlight()

    def highlightBlock(self, text: str) -> None:  # noqa: N802
        for match in re.finditer(r"</?[\w:-]+(?:\s+[^>]*)?>", text):
            self.setFormat(match.start(), match.end() - match.start(), self.tag_format)

        for match in re.finditer(r'[\w:-]+\s*=', text):
            self.setFormat(match.start(), match.end() - match.start(), self.attribute_format)

        for match in re.finditer(r'"[^"]*"|\'[^\']*\'|`[^`]*`', text):
            self.setFormat(match.start(), match.end() - match.start(), self.string_format)

        if self._payload:
            for match in re.finditer(re.escape(self._payload), text):
                self.setFormat(
                    match.start(),
                    match.end() - match.start(),
                    self.payload_format,
                )
