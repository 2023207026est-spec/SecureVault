import os
import sys
import subprocess
from PyQt6.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame, QMessageBox, QScrollArea, QWidget
from PyQt6.QtCore import Qt, QSettings
from PyQt6.QtGui import QFont
import database
from core import file_protector
from gui.settings_view import JMRGget_saved_theme

class ThreatDialog(QDialog):

    def __init__(self, JMRGthreat_info: dict, JMRGparent=None):
        super().__init__(JMRGparent)
        self.JMRGthreat_info = JMRGthreat_info
        JMRGsettings = QSettings('SecureVault', 'AppSettings')
        self.JMRGcurrent_theme = JMRGsettings.value('theme', JMRGget_saved_theme())
        self.JMRGinit_ui()

    def JMRGinit_ui(self):
        JMRGhas_locked_folder = bool(self.JMRGthreat_info.get('folder_locked'))
        JMRGis_suspicious_activity = self.JMRGthreat_info.get('type') != 'PROCESO_SOSPECHOSO'
        JMRGtitle = 'ACTIVIDAD SOSPECHOSA' if JMRGis_suspicious_activity else 'PROCESO SOSPECHOSO'
        self.setWindowTitle(f'ALERTA DE SEGURIDAD - {JMRGtitle.title()}')
        self.setMinimumSize(500, 440)
        self.setWindowFlags(Qt.WindowType.Window | Qt.WindowType.WindowStaysOnTopHint)
        JMRGroot_layout = QVBoxLayout(self)
        JMRGroot_layout.setContentsMargins(0, 0, 0, 0)
        JMRGscroll = QScrollArea(self)
        JMRGscroll.setWidgetResizable(True)
        JMRGscroll.setFrameShape(QFrame.Shape.NoFrame)
        JMRGcontainer = QWidget()
        JMRGlayout = QVBoxLayout(JMRGcontainer)
        JMRGlayout.setContentsMargins(24, 20, 24, 20)
        JMRGlayout.setSpacing(12)
        JMRGheader_layout = QHBoxLayout()
        self.JMRGbadge_alert = QLabel('ALERTA')
        self.JMRGbadge_alert.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbadge_alert.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGbadge_alert.setFixedSize(70, 28)
        JMRGtitle_box = QVBoxLayout()
        self.JMRGlbl_title = QLabel(JMRGtitle)
        self.JMRGlbl_title.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
        JMRGsubtitle = (
            'Se detectó actividad sospechosa en una carpeta monitoreada. '
            'Revisa la ruta y los detalles antes de actuar.'
            if JMRGis_suspicious_activity
            else 'Se detectó un proceso o comando potencialmente peligroso.'
        )
        self.JMRGlbl_sub = QLabel(JMRGsubtitle)
        self.JMRGlbl_sub.setFont(QFont('Segoe UI', 9))
        self.JMRGlbl_sub.setWordWrap(True)
        JMRGtitle_box.addWidget(self.JMRGlbl_title)
        JMRGtitle_box.addWidget(self.JMRGlbl_sub)
        JMRGheader_layout.addWidget(self.JMRGbadge_alert)
        JMRGheader_layout.addSpacing(10)
        JMRGheader_layout.addLayout(JMRGtitle_box, stretch=1)
        JMRGlayout.addLayout(JMRGheader_layout)
        self.JMRGinfo_card = QFrame()
        JMRGcard_layout = QVBoxLayout(self.JMRGinfo_card)
        JMRGcard_layout.setContentsMargins(14, 12, 14, 12)
        JMRGcard_layout.setSpacing(6)
        JMRGproc_name = self.JMRGthreat_info.get('process_name', 'Desconocido')
        JMRGpid = self.JMRGthreat_info.get('pid', '-')
        JMRGtarget_path = self.JMRGthreat_info.get('path', '-')
        JMRGdetails = self.JMRGthreat_info.get('details', '-')
        self.JMRGlbl_proc = QLabel(f'Proceso: {JMRGproc_name} (PID: {JMRGpid})')
        self.JMRGlbl_proc.setFont(QFont('Segoe UI', 10))
        self.JMRGlbl_path = QLabel(f'Ruta completa: {JMRGtarget_path}')
        self.JMRGlbl_path.setFont(QFont('Segoe UI', 10))
        self.JMRGlbl_path.setWordWrap(True)
        self.JMRGlbl_path.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.JMRGlbl_det = QLabel(f'Detalle: {JMRGdetails}')
        self.JMRGlbl_det.setFont(QFont('Segoe UI', 9))
        self.JMRGlbl_det.setWordWrap(True)
        self.JMRGlbl_det.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        JMRGcard_layout.addWidget(self.JMRGlbl_proc)
        JMRGcard_layout.addWidget(self.JMRGlbl_path)
        JMRGcard_layout.addWidget(self.JMRGlbl_det)
        JMRGlayout.addWidget(self.JMRGinfo_card)
        self.JMRGbtn_verify = QPushButton('Abrir ubicación de la amenaza')
        self.JMRGbtn_verify.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_verify.setFixedHeight(36)
        self.JMRGbtn_verify.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_verify.clicked.connect(lambda: self.JMRGopen_file_location())
        JMRGlayout.addWidget(self.JMRGbtn_verify)
        JMRGlayout.addSpacing(4)
        self.JMRGlbl_unlock_title = QLabel('Autorización Administrativa (Desbloquear Carpeta)')
        self.JMRGlbl_unlock_title.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        JMRGlayout.addWidget(self.JMRGlbl_unlock_title)
        self.JMRGtxt_pass = QLineEdit()
        self.JMRGtxt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.JMRGtxt_pass.setPlaceholderText('Ingresa la Contraseña Maestra para autorizar')
        self.JMRGtxt_pass.setFixedHeight(36)
        self.JMRGtxt_pass.setFont(QFont('Segoe UI', 10))
        JMRGlayout.addWidget(self.JMRGtxt_pass)
        JMRGbtn_box = QHBoxLayout()
        self.JMRGbtn_close = QPushButton('Mantener Bloqueado')
        self.JMRGbtn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_close.setFixedHeight(38)
        self.JMRGbtn_close.setFont(QFont('Segoe UI', 10))
        self.JMRGbtn_close.clicked.connect(self.reject)
        self.JMRGbtn_unlock = QPushButton('Autorizar y Desbloquear')
        self.JMRGbtn_unlock.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_unlock.setFixedHeight(38)
        self.JMRGbtn_unlock.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_unlock.clicked.connect(lambda: self.JMRGprocess_unlock())
        if not JMRGhas_locked_folder:
            self.JMRGbtn_close.setText('Cerrar')
            self.JMRGlbl_unlock_title.hide()
            self.JMRGtxt_pass.hide()
            self.JMRGbtn_close.hide()
            self.JMRGbtn_unlock.hide()
        JMRGbtn_box.addWidget(self.JMRGbtn_close)
        JMRGbtn_box.addWidget(self.JMRGbtn_unlock)
        JMRGlayout.addLayout(JMRGbtn_box)
        JMRGscroll.setWidget(JMRGcontainer)
        JMRGroot_layout.addWidget(JMRGscroll)
        self.JMRGapply_theme_style(self.JMRGcurrent_theme)

    def resizeEvent(self, JMRGevent):
        super().resizeEvent(JMRGevent)
        JMRGw = JMRGevent.size().width()
        if JMRGw < 550:
            self.JMRGlbl_title.setFont(QFont('Segoe UI', 13, QFont.Weight.Bold))
            self.JMRGlbl_sub.setFont(QFont('Segoe UI', 8))
        else:
            self.JMRGlbl_title.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
            self.JMRGlbl_sub.setFont(QFont('Segoe UI', 9))

    def JMRGapply_theme_style(self, JMRGtheme: str):
        self.JMRGcurrent_theme = JMRGtheme
        if JMRGtheme == 'light':
            self.setStyleSheet('\n                QDialog {\n                    background-color: #f3f4f6;\n                    border: 2px solid #000000;\n                }\n                QScrollArea {\n                    background-color: transparent;\n                }\n                QLabel {\n                    color: #000000;\n                }\n                QLineEdit {\n                    background-color: #ffffff;\n                    border: 2px solid #000000;\n                    border-radius: 6px;\n                    color: #000000;\n                    padding-left: 10px;\n                }\n                QLineEdit:focus {\n                    border-color: #d32f2f;\n                }\n            ')
            self.JMRGlbl_title.setStyleSheet('color: #d32f2f;')
            self.JMRGlbl_sub.setStyleSheet('color: #4b5563;')
            self.JMRGbadge_alert.setStyleSheet('background-color: #fde8e8; color: #d32f2f; border: 2px solid #d32f2f; border-radius: 6px;')
            self.JMRGinfo_card.setStyleSheet('background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            self.JMRGlbl_proc.setStyleSheet('color: #000000;')
            self.JMRGlbl_path.setStyleSheet('color: #d32f2f;')
            self.JMRGlbl_det.setStyleSheet('color: #374151;')
            self.JMRGbtn_verify.setStyleSheet('\n                QPushButton { background-color: #ffffff; color: #0078d4; border: 2px solid #000000; border-radius: 6px; }\n                QPushButton:hover { background-color: #0078d4; color: #ffffff; }\n            ')
            self.JMRGlbl_unlock_title.setStyleSheet('color: #000000;')
            self.JMRGbtn_close.setStyleSheet('\n                QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 6px; }\n                QPushButton:hover { background-color: #e5e7eb; }\n            ')
            self.JMRGbtn_unlock.setStyleSheet('\n                QPushButton { background-color: #059669; color: #ffffff; border: 2px solid #000000; border-radius: 6px; }\n                QPushButton:hover { background-color: #047857; }\n            ')
        else:
            self.setStyleSheet('\n                QDialog {\n                    background-color: #0b0f17;\n                    border: 1px solid #1f293d;\n                }\n                QScrollArea {\n                    background-color: transparent;\n                }\n                QLabel {\n                    color: #ffffff;\n                }\n                QLineEdit {\n                    background-color: #111827;\n                    border: 1px solid #1f293d;\n                    border-radius: 6px;\n                    color: #ffffff;\n                    padding-left: 10px;\n                }\n                QLineEdit:focus {\n                    border-color: #ff5252;\n                }\n            ')
            self.JMRGlbl_title.setStyleSheet('color: #ff5252;')
            self.JMRGlbl_sub.setStyleSheet('color: #6c7d93;')
            self.JMRGbadge_alert.setStyleSheet('background-color: #2a1810; color: #ff5252; border: 1px solid #ff5252; border-radius: 6px;')
            self.JMRGinfo_card.setStyleSheet('background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;')
            self.JMRGlbl_proc.setStyleSheet('color: #ffffff;')
            self.JMRGlbl_path.setStyleSheet('color: #ff5252;')
            self.JMRGlbl_det.setStyleSheet('color: #8fa0c0;')
            self.JMRGbtn_verify.setStyleSheet('\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
            self.JMRGlbl_unlock_title.setStyleSheet('color: #ffffff;')
            self.JMRGbtn_close.setStyleSheet('\n                QPushButton { background-color: #111827; color: #8fa0c0; border: 1px solid #1f293d; border-radius: 6px; }\n                QPushButton:hover { background-color: #1f293d; color: #ffffff; }\n            ')
            self.JMRGbtn_unlock.setStyleSheet('\n                QPushButton { background-color: #064e3b; color: #00e676; border: 1px solid #047857; border-radius: 6px; }\n                QPushButton:hover { background-color: #047857; }\n            ')

    def JMRGopen_file_location(self):
        JMRGtarget_path = self.JMRGthreat_info.get('path', '')
        if not os.path.exists(JMRGtarget_path):
            JMRGfolder = os.path.dirname(JMRGtarget_path)
            if os.path.exists(JMRGfolder):
                JMRGtarget_path = JMRGfolder
            else:
                QMessageBox.warning(self, 'No encontrado', 'El archivo o ruta ya no se encuentra accesible en el disco.')
                return
        JMRGnorm_path = os.path.normpath(JMRGtarget_path)
        try:
            if sys.platform == 'win32':
                subprocess.run(['explorer', '/select,', JMRGnorm_path], check=False)
            elif sys.platform == 'darwin':
                subprocess.run(['open', '-R', JMRGnorm_path], check=False)
            else:
                JMRGfolder = os.path.dirname(JMRGnorm_path)
                subprocess.run(['xdg-open', JMRGfolder], check=False)
        except Exception as JMRGe:
            QMessageBox.critical(self, 'Error', f'No se pudo abrir la ubicación del archivo:\n{JMRGe}')

    def JMRGprocess_unlock(self):
        JMRGpassword = self.JMRGtxt_pass.text().strip()
        if not JMRGpassword:
            QMessageBox.warning(self, 'Atención', 'Por favor ingresa la Contraseña Maestra.')
            return
        if database.JMRGverify_master_password(JMRGpassword):
            JMRGfolder_to_unlock = self.JMRGthreat_info.get('folder_locked')
            if JMRGfolder_to_unlock and os.path.exists(JMRGfolder_to_unlock):
                file_protector.unlock_folder_immunologically(JMRGfolder_to_unlock)
            database.JMRGlog_event('INTEGRIDAD', f'Desbloqueo de amenaza autorizada en {JMRGfolder_to_unlock}', JMRGusuario='Admin', JMRGestado='Exitoso')
            QMessageBox.information(self, 'Desbloqueado', 'El bloqueo de seguridad de la carpeta ha sido removido con éxito.')
            self.accept()
        else:
            database.JMRGlog_event('ACCESO', 'Intento fallido de desbloquear amenaza', JMRGusuario='Admin', JMRGestado='Fallida')
            QMessageBox.critical(self, 'Acceso Denegado', 'Contraseña Maestra incorrecta.')
