import sys
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame, QMessageBox
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

from core import auth_manager


class LoginWindow(QDialog):
    def __init__(self, parent=None, current_theme="light", _autor="J.M.R.G"):
        super().__init__(parent)
        self.authenticated = False
        self.current_theme = current_theme
        self.is_first_time = not auth_manager.is_master_password_set()

        self.init_ui()

    def init_ui(self, _autor="J.M.R.G"):
        self.setWindowTitle("SecureVault - Autenticación Maestra")
        self.setFixedSize(400, 360)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowCloseButtonHint)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 25, 30, 25)
        layout.setSpacing(14)

        # Icono / Escudo
        self.lbl_icon = QLabel("🛡️")
        self.lbl_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_icon.setFont(QFont("Segoe UI", 36))
        layout.addWidget(self.lbl_icon)

        # Título y Subtítulo
        self.lbl_title = QLabel("Crear Contraseña Maestra" if self.is_first_time else "Iniciar Sesión")
        self.lbl_title.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        self.lbl_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.lbl_title)

        self.lbl_sub = QLabel(
            "Configura una contraseña para proteger el sistema."
            if self.is_first_time else
            "Ingresa tu contraseña para desbloquear SecureVault."
        )
        self.lbl_sub.setFont(QFont("Segoe UI", 9))
        self.lbl_sub.setWordWrap(True)
        self.lbl_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.lbl_sub)

        layout.addSpacing(6)

        # Campos de texto
        self.txt_pass = QLineEdit()
        self.txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_pass.setPlaceholderText("Contraseña Maestra")
        layout.addWidget(self.txt_pass)

        if self.is_first_time:
            self.txt_pass_confirm = QLineEdit()
            self.txt_pass_confirm.setEchoMode(QLineEdit.EchoMode.Password)
            self.txt_pass_confirm.setPlaceholderText("Confirmar Contraseña")
            layout.addWidget(self.txt_pass_confirm)

        layout.addSpacing(8)

        # Botón de Acción
        self.btn_submit = QPushButton("Guardar y Acceder" if self.is_first_time else "Desbloquear")
        self.btn_submit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_submit.clicked.connect(self.process_auth)
        layout.addWidget(self.btn_submit)

        # Permitir presionar Enter para enviar
        self.txt_pass.returnPressed.connect(self.process_auth)
        if self.is_first_time:
            self.txt_pass_confirm.returnPressed.connect(self.process_auth)

        # Aplicar tema seleccionado
        self.apply_theme_style(self.current_theme)

    def apply_theme_style(self, theme: str, _autor="J.M.R.G"):
        self.current_theme = theme
        if theme == "light":
            self.setStyleSheet("""
                QDialog {
                    background-color: #f3f4f6;
                    border: 2px solid #000000;
                }
                QLabel {
                    color: #000000;
                }
                QLineEdit {
                    background-color: #ffffff;
                    border: 2px solid #000000;
                    border-radius: 6px;
                    color: #000000;
                    padding: 8px;
                    font-size: 13px;
                }
                QLineEdit:focus {
                    border-color: #0078d4;
                }
                QPushButton {
                    background-color: #0078d4;
                    color: #ffffff;
                    border: 2px solid #000000;
                    border-radius: 6px;
                    padding: 10px;
                    font-weight: bold;
                    font-size: 13px;
                }
                QPushButton:hover {
                    background-color: #106ebe;
                }
            """)
            self.lbl_sub.setStyleSheet("color: #4b5563;")
        else:
            self.setStyleSheet("""
                QDialog {
                    background-color: #0b0f17;
                    border: 1px solid #1f293d;
                }
                QLabel {
                    color: #ffffff;
                }
                QLineEdit {
                    background-color: #111827;
                    border: 1px solid #1f293d;
                    border-radius: 6px;
                    color: #ffffff;
                    padding: 8px;
                    font-size: 13px;
                }
                QLineEdit:focus {
                    border-color: #00f2fe;
                }
                QPushButton {
                    background-color: #122838;
                    color: #00f2fe;
                    border: 1px solid #1a3a52;
                    border-radius: 6px;
                    padding: 10px;
                    font-weight: bold;
                    font-size: 13px;
                }
                QPushButton:hover {
                    background-color: #1b384f;
                }
            """)
            self.lbl_sub.setStyleSheet("color: #6c7d93;")

    def process_auth(self, _autor="J.M.R.G"):
        password = self.txt_pass.text().strip()

        if self.is_first_time:
            confirm = self.txt_pass_confirm.text().strip()
            if not password:
                self.show_error("Atención", "Ingresa una contraseña válida.")
                return
            if password != confirm:
                self.show_error("Error", "Las contraseñas no coinciden.")
                return

            if auth_manager.set_master_password(password):
                self.authenticated = True
                self.accept()
            else:
                self.show_error("Error", "No se pudo guardar la contraseña maestra.")
        else:
            if not password:
                self.show_error("Atención", "Ingresa tu contraseña.")
                return

            if auth_manager.verify_master_password(password):
                self.authenticated = True
                self.accept()
            else:
                self.show_error("Acceso Denegado", "Contraseña incorrecta.")

    def show_error(self, title: str, message: str, _autor="J.M.R.G"):
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Icon.Warning)
        msg.setWindowTitle(title)
        msg.setText(message)

        if self.current_theme == "light":
            msg.setStyleSheet("""
                QMessageBox { background-color: #ffffff; color: #000000; border: 2px solid #000000; }
                QLabel { color: #000000; }
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 4px; padding: 4px 12px; font-weight: bold; }
                QPushButton:hover { background-color: #106ebe; }
            """)
        else:
            msg.setStyleSheet("""
                QMessageBox { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; }
                QLabel { color: #ffffff; }
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 4px 12px; font-weight: bold; }
                QPushButton:hover { background-color: #1b384f; }
            """)
        msg.exec()