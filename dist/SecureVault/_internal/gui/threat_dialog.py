import os
import sys
import subprocess
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame, QMessageBox
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QColor

from core import auth_manager, file_protector


class ThreatDialog(QDialog):
    def __init__(self, threat_info: dict, parent=None, _autor="J.M.R.G"):
        super().__init__(parent)
        self.threat_info = threat_info
        self.init_ui()

    def init_ui(self, _autor="J.M.R.G"):
        self.setWindowTitle("⚠️ ALERTA DE SEGURIDAD - Malware Detectado")
        self.setFixedSize(480, 420)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowStaysOnTopHint)

        # Estilo de alerta tipo antivirus (fondo oscuro con acentos de peligro/rojo)
        self.setStyleSheet("""
            QDialog {
                background-color: #111827;
                border: 2px solid #ef4444;
            }
            QLabel {
                color: #ffffff;
            }
            QLineEdit {
                background-color: #0b0f17;
                border: 1px solid #1f293d;
                border-radius: 6px;
                color: #ffffff;
                padding: 8px;
                font-size: 12px;
            }
            QLineEdit:focus {
                border-color: #ef4444;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        # Encabezado de Advertencia
        header_layout = QHBoxLayout()
        lbl_icon = QLabel("🚨")
        lbl_icon.setFont(QFont("Segoe UI", 32))

        title_box = QVBoxLayout()
        lbl_title = QLabel("AMENAZA DETECTADA")
        lbl_title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
        lbl_title.setStyleSheet("color: #ef4444;")

        lbl_sub = QLabel("El sistema de protección inmunológica ha bloqueado el acceso.")
        lbl_sub.setFont(QFont("Segoe UI", 9))
        lbl_sub.setStyleSheet("color: #9ca3af;")
        lbl_sub.setWordWrap(True)

        title_box.addWidget(lbl_title)
        title_box.addWidget(lbl_sub)
        header_layout.addWidget(lbl_icon)
        header_layout.addLayout(title_box, stretch=1)
        layout.addLayout(header_layout)

        # Ficha de Detalles Técnicos
        info_card = QFrame()
        info_card.setStyleSheet(
            "background-color: #0b0f17; border: 1px solid #1f293d; border-radius: 8px; padding: 10px;")
        card_layout = QVBoxLayout(info_card)
        card_layout.setSpacing(6)

        proc_name = self.threat_info.get("process_name", "Desconocido")
        pid = self.threat_info.get("pid", "-")
        target_path = self.threat_info.get("path", "-")
        details = self.threat_info.get("details", "-")

        card_layout.addWidget(QLabel(f"<b>Proceso:</b> {proc_name} (PID: {pid})"))
        card_layout.addWidget(
            QLabel(f"<b>Ruta:</b> <code style='color:#f87171;'>{os.path.basename(target_path)}</code>"))

        lbl_det = QLabel(f"<b>Detalle:</b> {details}")
        lbl_det.setWordWrap(True)
        lbl_det.setStyleSheet("color: #d1d5db; font-size: 11px;")
        card_layout.addWidget(lbl_det)

        layout.addWidget(info_card)

        # Botón para Verificar Ubicación en el SO
        self.btn_verify = QPushButton("🔍 Verificar Ubicación del Malware")
        self.btn_verify.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_verify.setStyleSheet("""
            QPushButton {
                background-color: #1f293d;
                color: #38bdf8;
                border: 1px solid #38bdf8;
                border-radius: 6px;
                padding: 8px;
                font-weight: bold;
                font-size: 12px;
            }
            QPushButton:hover {
                background-color: #0284c7;
                color: #ffffff;
            }
        """)
        self.btn_verify.clicked.connect(self.open_file_location)
        layout.addWidget(self.btn_verify)

        layout.addSpacing(4)

        # Sección para Desbloquear con Clave Maestra
        lbl_unlock_title = QLabel("Dar Visto Bueno (Desbloquear Carpeta)")
        lbl_unlock_title.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        layout.addWidget(lbl_unlock_title)

        self.txt_pass = QLineEdit()
        self.txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_pass.setPlaceholderText("Ingresa la Contraseña Maestra para autorizar")
        layout.addWidget(self.txt_pass)

        # Botones de Acción
        btn_box = QHBoxLayout()
        self.btn_unlock = QPushButton("Autorizar y Desbloquear")
        self.btn_unlock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_unlock.setStyleSheet("""
            QPushButton {
                background-color: #059669;
                color: #ffffff;
                border-radius: 6px;
                padding: 8px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #10b981;
            }
        """)
        self.btn_unlock.clicked.connect(self.process_unlock)

        self.btn_close = QPushButton("Mantener Bloqueado")
        self.btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_close.setStyleSheet("""
            QPushButton {
                background-color: #374151;
                color: #ffffff;
                border-radius: 6px;
                padding: 8px;
            }
            QPushButton:hover {
                background-color: #4b5563;
            }
        """)
        self.btn_close.clicked.connect(self.reject)

        btn_box.addWidget(self.btn_close)
        btn_box.addWidget(self.btn_unlock)
        layout.addLayout(btn_box)

    def open_file_location(self, _autor="J.M.R.G"):
        """Abre el explorador de archivos resaltando el ejecutable/archivo malicioso."""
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
        """Valida la contraseña maestra y remueve el bloqueo inmunológico."""
        password = self.txt_pass.text().strip()
        if not password:
            QMessageBox.warning(self, "Atención", "Por favor ingresa la Contraseña Maestra.")
            return

        if auth_manager.verify_master_password(password):
            folder_to_unlock = self.threat_info.get("folder_locked")
            if folder_to_unlock and os.path.exists(folder_to_unlock):
                file_protector.unlock_folder_immunologically(folder_to_unlock)

            QMessageBox.information(self, "Desbloqueado",
                                    "El bloqueo de seguridad de la carpeta ha sido removido con éxito.")
            self.accept()
        else:
            QMessageBox.critical(self, "Acceso Denegado", "Contraseña Maestra incorrecta.")