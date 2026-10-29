import sys
from PyQt6.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame, QMessageBox
from PyQt6.QtCore import Qt, QSettings
from PyQt6.QtGui import QFont
import database

class LoginWindow(QDialog):

    def __init__(self, JMRGparent=None, JMRGcurrent_theme=None):
        super().__init__(JMRGparent)
        self.JMRGauthenticated = False
        JMRGsettings = QSettings('SecureVault', 'AppSettings')
        self.JMRGcurrent_theme = JMRGcurrent_theme if JMRGcurrent_theme else JMRGsettings.value('theme', 'light')
        self.JMRGis_first_time = not database.JMRGis_master_password_set()
        self.JMRGinit_ui()

    def JMRGinit_ui(self):
        self.setWindowTitle('SecureVault - Autenticación Maestra')
        self.setFixedSize(400, 340)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowCloseButtonHint)
        JMRGlayout = QVBoxLayout(self)
        JMRGlayout.setContentsMargins(35, 25, 35, 25)
        JMRGlayout.setSpacing(12)
        self.JMRGlbl_avatar = QLabel('SV')
        self.JMRGlbl_avatar.setFixedSize(48, 48)
        self.JMRGlbl_avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGlbl_avatar.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        JMRGavatar_wrapper = QHBoxLayout()
        JMRGavatar_wrapper.addStretch()
        JMRGavatar_wrapper.addWidget(self.JMRGlbl_avatar)
        JMRGavatar_wrapper.addStretch()
        JMRGlayout.addLayout(JMRGavatar_wrapper)
        self.JMRGlbl_title = QLabel('Crear Contraseña Maestra' if self.JMRGis_first_time else 'Iniciar Sesión')
        self.JMRGlbl_title.setFont(QFont('Segoe UI', 16, QFont.Weight.Bold))
        self.JMRGlbl_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        JMRGlayout.addWidget(self.JMRGlbl_title)
        self.JMRGlbl_sub = QLabel('Configura una contraseña para proteger el sistema.' if self.JMRGis_first_time else 'Ingresa tu contraseña para desbloquear SecureVault.')
        self.JMRGlbl_sub.setFont(QFont('Segoe UI', 9))
        self.JMRGlbl_sub.setWordWrap(True)
        self.JMRGlbl_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        JMRGlayout.addWidget(self.JMRGlbl_sub)
        JMRGlayout.addSpacing(4)
        self.JMRGtxt_pass = QLineEdit()
        self.JMRGtxt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.JMRGtxt_pass.setPlaceholderText('Contraseña Maestra')
        JMRGlayout.addWidget(self.JMRGtxt_pass)
        if self.JMRGis_first_time:
            self.JMRGtxt_pass_confirm = QLineEdit()
            self.JMRGtxt_pass_confirm.setEchoMode(QLineEdit.EchoMode.Password)
            self.JMRGtxt_pass_confirm.setPlaceholderText('Confirmar Contraseña')
            JMRGlayout.addWidget(self.JMRGtxt_pass_confirm)
        JMRGlayout.addSpacing(6)
        self.JMRGbtn_submit = QPushButton('Guardar y Acceder' if self.JMRGis_first_time else 'Desbloquear')
        self.JMRGbtn_submit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_submit.clicked.connect(lambda: self.JMRGprocess_auth())
        JMRGlayout.addWidget(self.JMRGbtn_submit)
        self.JMRGtxt_pass.returnPressed.connect(lambda: self.JMRGprocess_auth())
        if self.JMRGis_first_time:
            self.JMRGtxt_pass_confirm.returnPressed.connect(lambda: self.JMRGprocess_auth())
        self.JMRGapply_theme_style(self.JMRGcurrent_theme)

    def JMRGapply_theme_style(self, JMRGtheme: str):
        self.JMRGcurrent_theme = JMRGtheme
        if JMRGtheme == 'light':
            self.setStyleSheet('\n                QDialog {\n                    background-color: #f3f4f6;\n                    border: 2px solid #000000;\n                }\n                QLabel {\n                    color: #000000;\n                }\n                QLineEdit {\n                    background-color: #ffffff;\n                    border: 2px solid #000000;\n                    border-radius: 6px;\n                    color: #000000;\n                    padding: 8px;\n                    font-size: 13px;\n                }\n                QLineEdit:focus {\n                    border-color: #0078d4;\n                }\n                QPushButton {\n                    background-color: #0078d4;\n                    color: #ffffff;\n                    border: 2px solid #000000;\n                    border-radius: 6px;\n                    padding: 10px;\n                    font-weight: bold;\n                    font-size: 13px;\n                }\n                QPushButton:hover {\n                    background-color: #106ebe;\n                }\n            ')
            self.JMRGlbl_avatar.setStyleSheet('background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            self.JMRGlbl_sub.setStyleSheet('color: #4b5563;')
        else:
            self.setStyleSheet('\n                QDialog {\n                    background-color: #0b0f17;\n                    border: 1px solid #1f293d;\n                }\n                QLabel {\n                    color: #ffffff;\n                }\n                QLineEdit {\n                    background-color: #111827;\n                    border: 1px solid #1f293d;\n                    border-radius: 6px;\n                    color: #ffffff;\n                    padding: 8px;\n                    font-size: 13px;\n                }\n                QLineEdit:focus {\n                    border-color: #00f2fe;\n                }\n                QPushButton {\n                    background-color: #122838;\n                    color: #00f2fe;\n                    border: 1px solid #1a3a52;\n                    border-radius: 6px;\n                    padding: 10px;\n                    font-weight: bold;\n                    font-size: 13px;\n                }\n                QPushButton:hover {\n                    background-color: #1b384f;\n                }\n            ')
            self.JMRGlbl_avatar.setStyleSheet('background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            self.JMRGlbl_sub.setStyleSheet('color: #6c7d93;')

    def JMRGprocess_auth(self):
        JMRGpassword = self.JMRGtxt_pass.text().strip()
        if self.JMRGis_first_time:
            JMRGconfirm = self.JMRGtxt_pass_confirm.text().strip()
            if not JMRGpassword:
                self.JMRGshow_error('Atención', 'Ingresa una contraseña válida.')
                return
            if JMRGpassword != JMRGconfirm:
                self.JMRGshow_error('Error', 'Las contraseñas no coinciden.')
                return
            database.JMRGset_master_password(JMRGpassword)
            database.JMRGlog_event('SISTEMA', 'Contraseña maestra creada exitosamente', JMRGusuario='Admin', JMRGestado='Exitoso')
            self.JMRGauthenticated = True
            self.accept()
        else:
            if not JMRGpassword:
                self.JMRGshow_error('Atención', 'Ingresa tu contraseña.')
                return
            if database.JMRGverify_master_password(JMRGpassword):
                database.JMRGlog_event('ACCESO', 'Inicio de sesión exitoso', JMRGusuario='Admin', JMRGestado='Exitoso')
                self.JMRGauthenticated = True
                self.accept()
            else:
                database.JMRGlog_event('ACCESO', 'Intento de inicio de sesión fallido', JMRGusuario='Admin', JMRGestado='Fallida')
                self.JMRGshow_error('Acceso Denegado', 'Contraseña incorrecta.')

    def JMRGshow_error(self, JMRGtitle: str, JMRGmessage: str):
        JMRGmsg = QMessageBox(self)
        JMRGmsg.setIcon(QMessageBox.Icon.Warning)
        JMRGmsg.setWindowTitle(JMRGtitle)
        JMRGmsg.setText(JMRGmessage)
        if self.JMRGcurrent_theme == 'light':
            JMRGmsg.setStyleSheet('\n                QMessageBox { background-color: #ffffff; color: #000000; border: 2px solid #000000; }\n                QLabel { color: #000000; }\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 4px; padding: 4px 12px; font-weight: bold; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
        else:
            JMRGmsg.setStyleSheet('\n                QMessageBox { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; }\n                QLabel { color: #ffffff; }\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 4px 12px; font-weight: bold; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
        JMRGmsg.exec()
