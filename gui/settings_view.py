import os
import shutil
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QLineEdit, QPushButton, QMessageBox, QScrollArea, QComboBox, QInputDialog
from PyQt6.QtCore import Qt, pyqtSignal, QUrl, QSettings
from PyQt6.QtGui import QFont, QDesktopServices
import database
import vault_manager

def JMRGget_saved_theme():
    JMRGsettings = QSettings('SecureVault', 'AppSettings')
    return JMRGsettings.value('theme', 'light')

def JMRGget_evidence_dir():
    JMRGbase_dir = os.path.expanduser('~/.local/share')
    JMRGevidence_dir = os.path.join(JMRGbase_dir, 'SecurityPC', 'evidence')
    os.makedirs(JMRGevidence_dir, exist_ok=True)
    return JMRGevidence_dir

class SettingsView(QWidget):
    JMRGtheme_changed = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.JMRGinit_ui()
        self.JMRGload_saved_theme()

    def JMRGinit_ui(self):
        JMRGroot_layout = QVBoxLayout(self)
        JMRGroot_layout.setContentsMargins(0, 0, 0, 0)
        JMRGscroll = QScrollArea(self)
        JMRGscroll.setWidgetResizable(True)
        JMRGscroll.setStyleSheet('\n            QScrollArea { border: none; background: transparent; }\n            QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }\n            QScrollBar::handle:vertical { background: #1e2638; border-radius: 4px; }\n            QScrollBar::handle:vertical:hover { background: #00f2fe; }\n        ')
        JMRGcontainer = QWidget()
        JMRGcontainer.setStyleSheet('background: transparent;')
        JMRGmain_layout = QVBoxLayout(JMRGcontainer)
        JMRGmain_layout.setContentsMargins(25, 20, 25, 20)
        JMRGmain_layout.setSpacing(20)
        JMRGheader_layout = QHBoxLayout()
        JMRGheader_text = QVBoxLayout()
        self.JMRGtitle = QLabel('Configuración del Sistema')
        self.JMRGtitle.setFont(QFont('Segoe UI', 22, QFont.Weight.Bold))
        self.JMRGsubtitle = QLabel('Administra credenciales maestras, apariencia visual, mantenimiento y parámetros.')
        self.JMRGsubtitle.setFont(QFont('Segoe UI', 12))
        JMRGheader_text.addWidget(self.JMRGtitle)
        JMRGheader_text.addWidget(self.JMRGsubtitle)
        self.JMRGavatar = QLabel('AD')
        self.JMRGavatar.setFixedSize(42, 42)
        self.JMRGavatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGavatar.setFont(QFont('Segoe UI', 11, QFont.Weight.Bold))
        JMRGheader_layout.addLayout(JMRGheader_text)
        JMRGheader_layout.addStretch()
        JMRGheader_layout.addWidget(self.JMRGavatar)
        JMRGmain_layout.addLayout(JMRGheader_layout)
        self.JMRGcard_theme = QFrame()
        JMRGlayout_theme = QVBoxLayout(self.JMRGcard_theme)
        JMRGlayout_theme.setContentsMargins(20, 20, 20, 20)
        JMRGlayout_theme.setSpacing(12)
        self.JMRGlbl_theme_title = QLabel('Apariencia y Tema Visual')
        self.JMRGlbl_theme_title.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
        self.JMRGlbl_theme_sub = QLabel('Personaliza la interfaz gráfica. Elige entre el tema claro predeterminado estilo Microsoft u oscuro.')
        self.JMRGlbl_theme_sub.setFont(QFont('Segoe UI', 11))
        JMRGrow_theme_select = QHBoxLayout()
        self.JMRGlbl_select_text = QLabel('Tema del Sistema:')
        self.JMRGlbl_select_text.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGcombo_theme = QComboBox()
        self.JMRGcombo_theme.setFont(QFont('Segoe UI', 12))
        self.JMRGcombo_theme.setFixedHeight(38)
        self.JMRGcombo_theme.addItem('Blanco Predeterminado', 'light')
        self.JMRGcombo_theme.addItem('Oscuro Dinámico', 'dark')
        self.JMRGcombo_theme.currentIndexChanged.connect(lambda: self.JMRGon_theme_changed())
        JMRGrow_theme_select.addWidget(self.JMRGlbl_select_text)
        JMRGrow_theme_select.addWidget(self.JMRGcombo_theme, stretch=1)
        JMRGlayout_theme.addWidget(self.JMRGlbl_theme_title)
        JMRGlayout_theme.addWidget(self.JMRGlbl_theme_sub)
        JMRGlayout_theme.addLayout(JMRGrow_theme_select)
        self.JMRGcard_pwd = QFrame()
        JMRGlayout_pwd = QVBoxLayout(self.JMRGcard_pwd)
        JMRGlayout_pwd.setContentsMargins(20, 20, 20, 20)
        JMRGlayout_pwd.setSpacing(12)
        self.JMRGlbl_pwd_title = QLabel('Contraseña Maestra de Administración')
        self.JMRGlbl_pwd_title.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
        self.JMRGlbl_pwd_sub = QLabel('Establece o actualiza la clave necesaria para proteger acciones administrativas en el sistema.')
        self.JMRGlbl_pwd_sub.setFont(QFont('Segoe UI', 11))
        JMRGlayout_pwd.addWidget(self.JMRGlbl_pwd_title)
        JMRGlayout_pwd.addWidget(self.JMRGlbl_pwd_sub)
        self.JMRGtxt_new_pass = QLineEdit()
        self.JMRGtxt_new_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.JMRGtxt_new_pass.setPlaceholderText('Nueva contraseña maestra...')
        self.JMRGtxt_new_pass.setFixedHeight(38)
        self.JMRGtxt_new_pass.setFont(QFont('Segoe UI', 12))
        self.JMRGtxt_confirm_pass = QLineEdit()
        self.JMRGtxt_confirm_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.JMRGtxt_confirm_pass.setPlaceholderText('Confirmar nueva contraseña...')
        self.JMRGtxt_confirm_pass.setFixedHeight(38)
        self.JMRGtxt_confirm_pass.setFont(QFont('Segoe UI', 12))
        self.JMRGbtn_save_pass = QPushButton('Guardar / Actualizar Contraseña Maestra')
        self.JMRGbtn_save_pass.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_save_pass.setFixedHeight(40)
        self.JMRGbtn_save_pass.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGbtn_save_pass.clicked.connect(lambda: self.JMRGupdate_master_password())
        JMRGlayout_pwd.addWidget(self.JMRGtxt_new_pass)
        JMRGlayout_pwd.addWidget(self.JMRGtxt_confirm_pass)
        JMRGlayout_pwd.addWidget(self.JMRGbtn_save_pass)
        self.JMRGcard_clean = QFrame()
        JMRGlayout_clean = QVBoxLayout(self.JMRGcard_clean)
        JMRGlayout_clean.setContentsMargins(20, 20, 20, 20)
        JMRGlayout_clean.setSpacing(14)
        self.JMRGlbl_clean_title = QLabel('Mantenimiento de Almacenamiento y Registros')
        self.JMRGlbl_clean_title.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
        self.JMRGlbl_clean_desc = QLabel('Acciones de limpieza interna para recuperar espacio en disco o gestionar evidencias y registros.')
        self.JMRGlbl_clean_desc.setFont(QFont('Segoe UI', 11))
        JMRGlayout_clean.addWidget(self.JMRGlbl_clean_title)
        JMRGlayout_clean.addWidget(self.JMRGlbl_clean_desc)
        JMRGrow_evidence = QHBoxLayout()
        JMRGev_info_layout = QVBoxLayout()
        self.JMRGlbl_ev_text = QLabel('Evidencias Fotográficas de Seguridad')
        self.JMRGlbl_ev_text.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGlbl_ev_sub = QLabel('Accede al directorio privado con las capturas web realizadas durante las alertas de intrusión o modificación.')
        self.JMRGlbl_ev_sub.setFont(QFont('Segoe UI', 10))
        JMRGev_info_layout.addWidget(self.JMRGlbl_ev_text)
        JMRGev_info_layout.addWidget(self.JMRGlbl_ev_sub)
        self.JMRGbtn_view_evidence = QPushButton('Ver Evidencias')
        self.JMRGbtn_view_evidence.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_view_evidence.setFixedHeight(36)
        self.JMRGbtn_view_evidence.setFont(QFont('Segoe UI', 11, QFont.Weight.Bold))
        self.JMRGbtn_view_evidence.clicked.connect(lambda: self.JMRGopen_evidence_folder_protected())
        JMRGrow_evidence.addLayout(JMRGev_info_layout)
        JMRGrow_evidence.addStretch()
        JMRGrow_evidence.addWidget(self.JMRGbtn_view_evidence)
        JMRGrow_vault = QHBoxLayout()
        JMRGv_info_layout = QVBoxLayout()
        self.JMRGlbl_v_text = QLabel('Vaciar Bóveda de Respaldo Oculta')
        self.JMRGlbl_v_text.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGlbl_v_sub = QLabel('Elimina las copias de seguridad acumuladas en el directorio local (.vault_protection_backup).')
        self.JMRGlbl_v_sub.setFont(QFont('Segoe UI', 10))
        JMRGv_info_layout.addWidget(self.JMRGlbl_v_text)
        JMRGv_info_layout.addWidget(self.JMRGlbl_v_sub)
        self.JMRGbtn_clear_vault = QPushButton('Vaciar Bóveda')
        self.JMRGbtn_clear_vault.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_clear_vault.setFixedHeight(36)
        self.JMRGbtn_clear_vault.setFont(QFont('Segoe UI', 11, QFont.Weight.Bold))
        self.JMRGbtn_clear_vault.clicked.connect(lambda: self.JMRGclear_vault_backup())
        JMRGrow_vault.addLayout(JMRGv_info_layout)
        JMRGrow_vault.addStretch()
        JMRGrow_vault.addWidget(self.JMRGbtn_clear_vault)
        JMRGrow_audit = QHBoxLayout()
        JMRGa_info_layout = QVBoxLayout()
        self.JMRGlbl_a_text = QLabel('Reiniciar Registro de Auditoría')
        self.JMRGlbl_a_text.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGlbl_a_sub = QLabel('Limpia la base de datos de eventos registrados (event_logs) y restablece el conteo de ID.')
        self.JMRGlbl_a_sub.setFont(QFont('Segoe UI', 10))
        JMRGa_info_layout.addWidget(self.JMRGlbl_a_text)
        JMRGa_info_layout.addWidget(self.JMRGlbl_a_sub)
        self.JMRGbtn_clear_audit = QPushButton('Limpiar Historial')
        self.JMRGbtn_clear_audit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_clear_audit.setFixedHeight(36)
        self.JMRGbtn_clear_audit.setFont(QFont('Segoe UI', 11, QFont.Weight.Bold))
        self.JMRGbtn_clear_audit.clicked.connect(lambda: self.JMRGclear_audit_history())
        JMRGrow_audit.addLayout(JMRGa_info_layout)
        JMRGrow_audit.addStretch()
        JMRGrow_audit.addWidget(self.JMRGbtn_clear_audit)
        JMRGlayout_clean.addLayout(JMRGrow_evidence)
        JMRGlayout_clean.addLayout(JMRGrow_vault)
        JMRGlayout_clean.addLayout(JMRGrow_audit)
        JMRGmain_layout.addWidget(self.JMRGcard_theme)
        JMRGmain_layout.addWidget(self.JMRGcard_pwd)
        JMRGmain_layout.addWidget(self.JMRGcard_clean)
        JMRGscroll.setWidget(JMRGcontainer)
        JMRGroot_layout.addWidget(JMRGscroll)

    def JMRGload_saved_theme(self):
        JMRGsaved_theme = JMRGget_saved_theme()
        JMRGindex = self.JMRGcombo_theme.findData(JMRGsaved_theme)
        if JMRGindex != -1:
            self.JMRGcombo_theme.blockSignals(True)
            self.JMRGcombo_theme.setCurrentIndex(JMRGindex)
            self.JMRGcombo_theme.blockSignals(False)
        self.JMRGapply_theme_style(JMRGsaved_theme)

    def JMRGon_theme_changed(self):
        JMRGtheme_key = self.JMRGcombo_theme.currentData()
        JMRGsettings = QSettings('SecureVault', 'AppSettings')
        JMRGsettings.setValue('theme', JMRGtheme_key)
        self.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGtheme_changed.emit(JMRGtheme_key)

    def JMRGapply_theme_style(self, JMRGtheme: str):
        if JMRGtheme == 'light':
            self.JMRGtitle.setStyleSheet('color: #000000;')
            self.JMRGsubtitle.setStyleSheet('color: #333333;')
            self.JMRGavatar.setStyleSheet('background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            JMRGcard_style = 'background-color: #ffffff; border: 2px solid #000000; border-radius: 10px;'
            JMRGtitle_style = 'color: #000000; border: none;'
            JMRGsub_style = 'color: #444444; border: none;'
            JMRGinput_style = 'QLineEdit { background: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 12px; font-size: 13px; }'
            JMRGbtn_save = '\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; }\n                QPushButton:hover { background-color: #106ebe; }\n            '
            JMRGbtn_primary = '\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 6px 16px; }\n                QPushButton:hover { background-color: #106ebe; }\n            '
            JMRGbtn_danger = '\n                QPushButton { background-color: #fde8e8; color: #d32f2f; border: 2px solid #000000; border-radius: 6px; padding: 6px 16px; }\n                QPushButton:hover { background-color: #fca5a5; }\n            '
            JMRGcombo_style = '\n                QComboBox { background: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }\n                QComboBox::drop-down { border: none; }\n                QComboBox QAbstractItemView { background-color: #ffffff; color: #000000; border: 2px solid #000000; selection-background-color: #0078d4; selection-color: white; }\n            '
            self.JMRGlbl_select_text.setStyleSheet('color: #000000;')
        else:
            self.JMRGtitle.setStyleSheet('color: #ffffff;')
            self.JMRGsubtitle.setStyleSheet('color: #6c7d93;')
            self.JMRGavatar.setStyleSheet('background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            JMRGcard_style = 'background-color: #111827; border: 1px solid #1f293d; border-radius: 12px;'
            JMRGtitle_style = 'color: #ffffff; border: none;'
            JMRGsub_style = 'color: #6c7d93; border: none;'
            JMRGinput_style = 'QLineEdit { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 12px; font-size: 13px; }'
            JMRGbtn_save = '\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; }\n                QPushButton:hover { background-color: #1b384f; }\n            '
            JMRGbtn_primary = '\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 6px 16px; }\n                QPushButton:hover { background-color: #1b384f; }\n            '
            JMRGbtn_danger = '\n                QPushButton { background-color: #2a1810; color: #ff5252; border: 1px solid #522713; border-radius: 6px; padding: 6px 16px; }\n                QPushButton:hover { background-color: #3d1f15; }\n            '
            JMRGcombo_style = '\n                QComboBox { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #00f2fe; padding-left: 10px; }\n                QComboBox::drop-down { border: none; }\n                QComboBox QAbstractItemView { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; selection-background-color: #122838; selection-color: #00f2fe; }\n            '
            self.JMRGlbl_select_text.setStyleSheet('color: #00f2fe;')
        for JMRGcard in [self.JMRGcard_theme, self.JMRGcard_pwd, self.JMRGcard_clean]:
            JMRGcard.setStyleSheet(JMRGcard_style)
        for JMRGlbl in [self.JMRGlbl_theme_title, self.JMRGlbl_pwd_title, self.JMRGlbl_clean_title, self.JMRGlbl_ev_text, self.JMRGlbl_v_text, self.JMRGlbl_a_text]:
            JMRGlbl.setStyleSheet(JMRGtitle_style)
        for JMRGlbl in [self.JMRGlbl_theme_sub, self.JMRGlbl_pwd_sub, self.JMRGlbl_clean_desc, self.JMRGlbl_ev_sub, self.JMRGlbl_v_sub, self.JMRGlbl_a_sub]:
            JMRGlbl.setStyleSheet(JMRGsub_style)
        for JMRGtxt in [self.JMRGtxt_new_pass, self.JMRGtxt_confirm_pass]:
            JMRGtxt.setStyleSheet(JMRGinput_style)
        self.JMRGcombo_theme.setStyleSheet(JMRGcombo_style)
        self.JMRGbtn_save_pass.setStyleSheet(JMRGbtn_save)
        self.JMRGbtn_view_evidence.setStyleSheet(JMRGbtn_primary)
        self.JMRGbtn_clear_vault.setStyleSheet(JMRGbtn_danger)
        self.JMRGbtn_clear_audit.setStyleSheet(JMRGbtn_danger)

    def JMRGupdate_master_password(self):
        JMRGnew_p = self.JMRGtxt_new_pass.text().strip()
        JMRGconf_p = self.JMRGtxt_confirm_pass.text().strip()
        if not JMRGnew_p:
            QMessageBox.warning(self, 'Atención', 'Por favor ingresa una nueva contraseña válida.')
            return
        if JMRGnew_p != JMRGconf_p:
            QMessageBox.warning(self, 'Atención', 'La contraseña nueva y su confirmación no coinciden.')
            return
        database.JMRGset_master_password(JMRGnew_p)
        self.JMRGtxt_new_pass.clear()
        self.JMRGtxt_confirm_pass.clear()
        database.JMRGlog_event('SISTEMA', 'Contraseña maestra actualizada correctamente', JMRGusuario='Admin', JMRGestado='Exitoso')
        QMessageBox.information(self, 'Operación Exitosa', 'La Contraseña Maestra se ha guardado correctamente.')

    def JMRGopen_evidence_folder_protected(self):
        if not self.JMRG_verify_admin_auth('Seguridad: Acceso a Evidencias'):
            return
        JMRGevidence_dir = JMRGget_evidence_dir()
        JMRGfiles = [JMRGf for JMRGf in os.listdir(JMRGevidence_dir) if os.path.isfile(os.path.join(JMRGevidence_dir, JMRGf))]
        QDesktopServices.openUrl(QUrl.fromLocalFile(JMRGevidence_dir))
        if not JMRGfiles:
            QMessageBox.information(self, 'Directorio Abierto', 'Se ha abierto la carpeta de evidencias. Actualmente no hay capturas registradas.')

    def JMRGclear_vault_backup(self):
        if not self.JMRG_verify_admin_auth('Seguridad: Vaciar Bóveda'):
            return
        try:
            JMRGvault_dir = getattr(vault_manager, 'JMRGVAULT_BACKUP_DIR', '.vault_protection_backup')
            if os.path.exists(JMRGvault_dir):
                with os.scandir(JMRGvault_dir) as JMRGentries:
                    for JMRGentry in JMRGentries:
                        if JMRGentry.is_file():
                            try:
                                os.remove(JMRGentry.path)
                            except Exception:
                                pass
            database.JMRGlog_event('SISTEMA', 'Bóveda de respaldo vaciada por el administrador', JMRGusuario='Admin', JMRGestado='Exitoso')
            QMessageBox.information(self, 'Bóveda Limpia', 'Se han eliminado correctamente todas las copias de seguridad de la Bóveda.')
        except Exception as JMRGe:
            QMessageBox.critical(self, 'Error de Limpieza', f'Ocurrió un problema al intentar vaciar la Bóveda:\n{JMRGe}')

    def JMRGclear_audit_history(self):
        if not self.JMRG_verify_admin_auth('Seguridad: Limpiar Historial'):
            return
        database.JMRGclear_all_history()
        database.JMRGlog_event('SISTEMA', 'Historial de auditoría reiniciado', JMRGusuario='Admin', JMRGestado='Exitoso')
        QMessageBox.information(self, 'Historial Limpio', 'El historial de eventos de la base de datos se ha reiniciado por completo.')

    def JMRG_verify_admin_auth(self, JMRGtitle: str):
        if not database.JMRGis_master_password_set():
            QMessageBox.warning(self, 'Atención', 'Debes crear una Contraseña Maestra en la sección superior antes de realizar esta acción.')
            return False
        JMRGpassword, JMRGok = QInputDialog.getText(self, JMRGtitle, 'Ingresa la contraseña maestra para confirmar:', QLineEdit.EchoMode.Password)
        if not JMRGok or not JMRGpassword.strip():
            return False
        if not database.JMRGverify_master_password(JMRGpassword.strip()):
            QMessageBox.critical(self, 'Autenticación Requerida', 'La contraseña maestra ingresada es incorrecta.')
            return False
        return True
