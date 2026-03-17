import sys
from PyQt6.QtWidgets import QApplication
from src.gui.main_window import MainWindow

def main():
    """
    Main entry point for SentinelScan Advanced.
    """
    app = QApplication(sys.argv)

    app.setApplicationName("SentinelScan Advanced")
    app.setApplicationVersion("2.0.0")

    window = MainWindow()
    window.show()

    sys.exit(app.exec())

if __name__ == "__main__":
    main()
