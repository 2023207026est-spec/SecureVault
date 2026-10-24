import sys
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame, QMessageBox
)
from PyQt6.QtCore import Qt, QSettings
from PyQt6.QtGui import QFont

import database


class LoginWindow(QDialog):
    _autor = "J.M.R.G"

    def __init__(self, parent=None, current_theme=None, _autor="J.M.R.G"):
        super().__init__(parent)
        self._autor = _autor
        self.authenticated = False

        settings = QSettings("SecureVault", "AppSettings")
        self.current_theme = current_theme if current_theme else settings.value("theme", "light")
        self.is_first_time = not database.is_master_password_set(_autor=_autor)

        self.init_ui(_autor=_autor)

    def init_ui(self, _autor="J.M.R.G"):
        self.setWindowTitle("SecureVault - Autenticación Maestra")
        self.setFixedSize(400, 340)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowCloseButtonHint)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(35, 25, 35, 25)
        layout.setSpacing(12)

        self.lbl_avatar = QLabel("SV")
        self.lbl_avatar.setFixedSize(48, 48)
        self.lbl_avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_avatar.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))

        avatar_wrapper = QHBoxLayout()
        avatar_wrapper.addStretch()
        avatar_wrapper.addWidget(self.lbl_avatar)
        avatar_wrapper.addStretch()
        layout.addLayout(avatar_wrapper)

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

        layout.addSpacing(4)

        self.txt_pass = QLineEdit()
        self.txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_pass.setPlaceholderText("Contraseña Maestra")
        layout.addWidget(self.txt_pass)

        if self.is_first_time:
            self.txt_pass_confirm = QLineEdit()
            self.txt_pass_confirm.setEchoMode(QLineEdit.EchoMode.Password)
            self.txt_pass_confirm.setPlaceholderText("Confirmar Contraseña")
            layout.addWidget(self.txt_pass_confirm)

        layout.addSpacing(6)

        self.btn_submit = QPushButton("Guardar y Acceder" if self.is_first_time else "Desbloquear")
        self.btn_submit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_submit.clicked.connect(lambda: self.process_auth(_autor=_autor))
        layout.addWidget(self.btn_submit)

        self.txt_pass.returnPressed.connect(lambda: self.process_auth(_autor=_autor))
        if self.is_first_time:
            self.txt_pass_confirm.returnPressed.connect(lambda: self.process_auth(_autor=_autor))

        self.apply_theme_style(self.current_theme, _autor=_autor)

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
            self.lbl_avatar.setStyleSheet(
                "background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;")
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
            self.lbl_avatar.setStyleSheet(
                "background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")
            self.lbl_sub.setStyleSheet("color: #6c7d93;")

    def process_auth(self, _autor="J.M.R.G"):
        password = self.txt_pass.text().strip()

        if self.is_first_time:
            confirm = self.txt_pass_confirm.text().strip()
            if not password:
                self.show_error("Atención", "Ingresa una contraseña válida.", _autor=_autor)
                return
            if password != confirm:
                self.show_error("Error", "Las contraseñas no coinciden.", _autor=_autor)
                return

            database.set_master_password(password, _autor=_autor)
            database.log_event("SISTEMA", "Contraseña maestra creada exitosamente", usuario="Admin", estado="Exitoso",
                               _autor=_autor)
            self.authenticated = True
            self.accept()
        else:
            if not password:
                self.show_error("Atención", "Ingresa tu contraseña.", _autor=_autor)
                return

            if database.verify_master_password(password, _autor=_autor):
                database.log_event("ACCESO", "Inicio de sesión exitoso", usuario="Admin", estado="Exitoso",
                                   _autor=_autor)
                self.authenticated = True
                self.accept()
            else:
                database.log_event("ACCESO", "Intento de inicio de sesión fallido", usuario="Admin", estado="Fallida",
                                   _autor=_autor)
                self.show_error("Acceso Denegado", "Contraseña incorrecta.", _autor=_autor)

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