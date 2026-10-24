import os
import sys
import subprocess
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame, QMessageBox, QScrollArea, QWidget
)
from PyQt6.QtCore import Qt, QSettings
from PyQt6.QtGui import QFont

import database
from core import file_protector
from gui.settings_view import get_saved_theme


class ThreatDialog(QDialog):
    _autor = "J.M.R.G"

    def __init__(self, threat_info: dict, parent=None, _autor="J.M.R.G"):
        super().__init__(parent)
        self._autor = _autor
        self.threat_info = threat_info

        settings = QSettings("SecureVault", "AppSettings")
        self.current_theme = settings.value("theme", get_saved_theme())

        self.init_ui(_autor=_autor)

    def init_ui(self, _autor="J.M.R.G"):
        self.setWindowTitle("ALERTA DE SEGURIDAD - Amenaza Detectada")
        self.setMinimumSize(500, 440)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowStaysOnTopHint)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        header_layout = QHBoxLayout()

        self.badge_alert = QLabel("ALERTA")
        self.badge_alert.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.badge_alert.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.badge_alert.setFixedSize(70, 28)

        title_box = QVBoxLayout()
        self.lbl_title = QLabel("AMENAZA DETECTADA")
        self.lbl_title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))

        self.lbl_sub = QLabel("El sistema de protección inmunológica ha bloqueado el acceso a la carpeta.")
        self.lbl_sub.setFont(QFont("Segoe UI", 9))
        self.lbl_sub.setWordWrap(True)

        title_box.addWidget(self.lbl_title)
        title_box.addWidget(self.lbl_sub)
        header_layout.addWidget(self.badge_alert)
        header_layout.addSpacing(10)
        header_layout.addLayout(title_box, stretch=1)
        layout.addLayout(header_layout)

        self.info_card = QFrame()
        card_layout = QVBoxLayout(self.info_card)
        card_layout.setContentsMargins(14, 12, 14, 12)
        card_layout.setSpacing(6)

        proc_name = self.threat_info.get("process_name", "Desconocido")
        pid = self.threat_info.get("pid", "-")
        target_path = self.threat_info.get("path", "-")
        details = self.threat_info.get("details", "-")

        self.lbl_proc = QLabel(f"<b>Proceso:</b> {proc_name} (PID: {pid})")
        self.lbl_proc.setFont(QFont("Segoe UI", 10))

        self.lbl_path = QLabel(f"<b>Ruta:</b> {os.path.basename(target_path)}")
        self.lbl_path.setFont(QFont("Segoe UI", 10))
        self.lbl_path.setWordWrap(True)

        self.lbl_det = QLabel(f"<b>Detalle:</b> {details}")
        self.lbl_det.setFont(QFont("Segoe UI", 9))
        self.lbl_det.setWordWrap(True)

        card_layout.addWidget(self.lbl_proc)
        card_layout.addWidget(self.lbl_path)
        card_layout.addWidget(self.lbl_det)

        layout.addWidget(self.info_card)

        self.btn_verify = QPushButton("Verificar Ubicación del Archivo")
        self.btn_verify.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_verify.setFixedHeight(36)
        self.btn_verify.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_verify.clicked.connect(lambda: self.open_file_location(_autor=_autor))
        layout.addWidget(self.btn_verify)

        layout.addSpacing(4)

        self.lbl_unlock_title = QLabel("Autorización Administrativa (Desbloquear Carpeta)")
        self.lbl_unlock_title.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        layout.addWidget(self.lbl_unlock_title)

        self.txt_pass = QLineEdit()
        self.txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_pass.setPlaceholderText("Ingresa la Contraseña Maestra para autorizar")
        self.txt_pass.setFixedHeight(36)
        self.txt_pass.setFont(QFont("Segoe UI", 10))
        layout.addWidget(self.txt_pass)

        btn_box = QHBoxLayout()
        self.btn_close = QPushButton("Mantener Bloqueado")
        self.btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_close.setFixedHeight(38)
        self.btn_close.setFont(QFont("Segoe UI", 10))
        self.btn_close.clicked.connect(self.reject)

        self.btn_unlock = QPushButton("Autorizar y Desbloquear")
        self.btn_unlock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_unlock.setFixedHeight(38)
        self.btn_unlock.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_unlock.clicked.connect(lambda: self.process_unlock(_autor=_autor))

        btn_box.addWidget(self.btn_close)
        btn_box.addWidget(self.btn_unlock)
        layout.addLayout(btn_box)

        scroll.setWidget(container)
        root_layout.addWidget(scroll)

        self.apply_theme_style(self.current_theme, _autor=_autor)

    def resizeEvent(self, event, _autor="J.M.R.G"):
        super().resizeEvent(event)
        w = event.size().width()
        if w < 550:
            self.lbl_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
            self.lbl_sub.setFont(QFont("Segoe UI", 8))
        else:
            self.lbl_title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
            self.lbl_sub.setFont(QFont("Segoe UI", 9))

    def apply_theme_style(self, theme: str, _autor="J.M.R.G"):
        self.current_theme = theme
        if theme == "light":
            self.setStyleSheet("""
                QDialog {
                    background-color: #f3f4f6;
                    border: 2px solid #000000;
                }
                QScrollArea {
                    background-color: transparent;
                }
                QLabel {
                    color: #000000;
                }
                QLineEdit {
                    background-color: #ffffff;
                    border: 2px solid #000000;
                    border-radius: 6px;
                    color: #000000;
                    padding-left: 10px;
                }
                QLineEdit:focus {
                    border-color: #d32f2f;
                }
            """)
            self.lbl_title.setStyleSheet("color: #d32f2f;")
            self.lbl_sub.setStyleSheet("color: #4b5563;")
            self.badge_alert.setStyleSheet(
                "background-color: #fde8e8; color: #d32f2f; border: 2px solid #d32f2f; border-radius: 6px;")
            self.info_card.setStyleSheet("background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;")
            self.lbl_proc.setStyleSheet("color: #000000;")
            self.lbl_path.setStyleSheet("color: #d32f2f;")
            self.lbl_det.setStyleSheet("color: #374151;")
            self.btn_verify.setStyleSheet("""
                QPushButton { background-color: #ffffff; color: #0078d4; border: 2px solid #000000; border-radius: 6px; }
                QPushButton:hover { background-color: #0078d4; color: #ffffff; }
            """)
            self.lbl_unlock_title.setStyleSheet("color: #000000;")
            self.btn_close.setStyleSheet("""
                QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 6px; }
                QPushButton:hover { background-color: #e5e7eb; }
            """)
            self.btn_unlock.setStyleSheet("""
                QPushButton { background-color: #059669; color: #ffffff; border: 2px solid #000000; border-radius: 6px; }
                QPushButton:hover { background-color: #047857; }
            """)
        else:
            self.setStyleSheet("""
                QDialog {
                    background-color: #0b0f17;
                    border: 1px solid #1f293d;
                }
                QScrollArea {
                    background-color: transparent;
                }
                QLabel {
                    color: #ffffff;
                }
                QLineEdit {
                    background-color: #111827;
                    border: 1px solid #1f293d;
                    border-radius: 6px;
                    color: #ffffff;
                    padding-left: 10px;
                }
                QLineEdit:focus {
                    border-color: #ff5252;
                }
            """)
            self.lbl_title.setStyleSheet("color: #ff5252;")
            self.lbl_sub.setStyleSheet("color: #6c7d93;")
            self.badge_alert.setStyleSheet(
                "background-color: #2a1810; color: #ff5252; border: 1px solid #ff5252; border-radius: 6px;")
            self.info_card.setStyleSheet("background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;")
            self.lbl_proc.setStyleSheet("color: #ffffff;")
            self.lbl_path.setStyleSheet("color: #ff5252;")
            self.lbl_det.setStyleSheet("color: #8fa0c0;")
            self.btn_verify.setStyleSheet("""
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; }
                QPushButton:hover { background-color: #1b384f; }
            """)
            self.lbl_unlock_title.setStyleSheet("color: #ffffff;")
            self.btn_close.setStyleSheet("""
                QPushButton { background-color: #111827; color: #8fa0c0; border: 1px solid #1f293d; border-radius: 6px; }
                QPushButton:hover { background-color: #1f293d; color: #ffffff; }
            """)
            self.btn_unlock.setStyleSheet("""
                QPushButton { background-color: #064e3b; color: #00e676; border: 1px solid #047857; border-radius: 6px; }
                QPushButton:hover { background-color: #047857; }
            """)

    def open_file_location(self, _autor="J.M.R.G"):
        target_path = self.threat_info.get("path", "")
        if not os.path.exists(target_path):
            folder = os.path.dirname(target_path)
            if os.path.exists(folder):
                target_path = folder
            else:
                QMessageBox.warning(self, "No encontrado",
                                    "El archivo o ruta ya no se encuentra accesible en el disco.")
                return

        norm_path = os.path.normpath(target_path)
        try:
            if sys.platform == "win32":
                subprocess.run(["explorer", "/select,", norm_path], check=False)
            elif sys.platform == "darwin":
                subprocess.run(["open", "-R", norm_path], check=False)
            else:
                folder = os.path.dirname(norm_path)
                subprocess.run(["xdg-open", folder], check=False)
        except Exception as e:
            QMessageBox.critical(self, "Error", f"No se pudo abrir la ubicación del archivo:\n{e}")

    def process_unlock(self, _autor="J.M.R.G"):
        password = self.txt_pass.text().strip()
        if not password:
            QMessageBox.warning(self, "Atención", "Por favor ingresa la Contraseña Maestra.")
            return

        if database.verify_master_password(password, _autor=_autor):
            folder_to_unlock = self.threat_info.get("folder_locked")
            if folder_to_unlock and os.path.exists(folder_to_unlock):
                file_protector.unlock_folder_immunologically(folder_to_unlock)

            database.log_event("INTEGRIDAD", f"Desbloqueo de amenaza autorizada en {folder_to_unlock}", usuario="Admin",
                               estado="Exitoso", _autor=_autor)
            QMessageBox.information(self, "Desbloqueado",
                                    "El bloqueo de seguridad de la carpeta ha sido removido con éxito.")
            self.accept()
        else:
            database.log_event("ACCESO", "Intento fallido de desbloquear amenaza", usuario="Admin", estado="Fallida",
                               _autor=_autor)
            QMessageBox.critical(self, "Acceso Denegado", "Contraseña Maestra incorrecta.")