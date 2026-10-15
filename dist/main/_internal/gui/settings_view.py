import os
import shutil
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QLineEdit, QPushButton, QMessageBox, QScrollArea
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

import database
import vault_manager


class SettingsView(QWidget):
    def __init__(self):
        super().__init__()
        self.init_ui()

    def init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea { border: none; background: transparent; }
            QScrollBar:vertical { background: #0b0f17; width: 8px; border-radius: 4px; }
            QScrollBar::handle:vertical { background: #1e2638; border-radius: 4px; }
            QScrollBar::handle:vertical:hover { background: #00f2fe; }
        """)

        container = QWidget()
        container.setStyleSheet("background: transparent;")
        main_layout = QVBoxLayout(container)
        main_layout.setContentsMargins(25, 20, 25, 20)
        main_layout.setSpacing(20)

        header_layout = QHBoxLayout()
        header_text = QVBoxLayout()

        title = QLabel("Configuración del Sistema")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title.setStyleSheet("color: #ffffff; background: transparent;")

        subtitle = QLabel("Administra credenciales maestras, mantenimiento de almacenamiento y parámetros del sistema.")
        subtitle.setStyleSheet("color: #6c7d93; font-size: 12px; background: transparent;")

        header_text.addWidget(title)
        header_text.addWidget(subtitle)

        avatar = QLabel("AD")
        avatar.setFixedSize(38, 38)
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        avatar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        avatar.setStyleSheet("background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

        header_layout.addLayout(header_text)
        header_layout.addStretch()
        header_layout.addWidget(avatar)

        main_layout.addLayout(header_layout)
#Apartado de contraseña maestra
        card_pwd = QFrame()
        card_pwd.setStyleSheet("background-color: #111827; border: 1px solid #1f293d; border-radius: 12px;")
        layout_pwd = QVBoxLayout(card_pwd)
        layout_pwd.setContentsMargins(20, 20, 20, 20)
        layout_pwd.setSpacing(12)

        lbl_pwd_title = QLabel("Contraseña Maestra de Administración")
        lbl_pwd_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        lbl_pwd_title.setStyleSheet("color: #ffffff; border: none;")

        lbl_pwd_sub = QLabel("Esta clave es necesaria para autorizar acciones administrativas y cambios sensibles en el sistema.")
        lbl_pwd_sub.setStyleSheet("color: #6c7d93; font-size: 11px; border: none;")

        layout_pwd.addWidget(lbl_pwd_title)
        layout_pwd.addWidget(lbl_pwd_sub)

        self.txt_curr_pass = QLineEdit()
        self.txt_curr_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_curr_pass.setPlaceholderText("Contraseña actual...")
        self.txt_curr_pass.setFixedHeight(36)
        self.txt_curr_pass.setStyleSheet("QLineEdit { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #fff; padding-left: 10px; }")

        self.txt_new_pass = QLineEdit()
        self.txt_new_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_new_pass.setPlaceholderText("Nueva contraseña maestra...")
        self.txt_new_pass.setFixedHeight(36)
        self.txt_new_pass.setStyleSheet("QLineEdit { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #fff; padding-left: 10px; }")

        self.txt_confirm_pass = QLineEdit()
        self.txt_confirm_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_confirm_pass.setPlaceholderText("Confirmar nueva contraseña...")
        self.txt_confirm_pass.setFixedHeight(36)
        self.txt_confirm_pass.setStyleSheet("QLineEdit { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #fff; padding-left: 10px; }")

        btn_save_pass = QPushButton("Guardar / Actualizar Contraseña Maestra")
        btn_save_pass.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_save_pass.setFixedHeight(36)
        btn_save_pass.setStyleSheet("""
            QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; font-weight: bold; }
            QPushButton:hover { background-color: #1b384f; }
        """)
        btn_save_pass.clicked.connect(self.update_master_password)

        layout_pwd.addWidget(self.txt_curr_pass)
        layout_pwd.addWidget(self.txt_new_pass)
        layout_pwd.addWidget(self.txt_confirm_pass)
        layout_pwd.addWidget(btn_save_pass)

        main_layout.addWidget(card_pwd)

#BLOQUE INFERIOR: MANTENIMIENTO Y LIMPIEZA
        card_clean = QFrame()
        card_clean.setStyleSheet("background-color: #111827; border: 1px solid #1f293d; border-radius: 12px;")
        layout_clean = QVBoxLayout(card_clean)
        layout_clean.setContentsMargins(20, 20, 20, 20)
        layout_clean.setSpacing(14)

        lbl_clean_title = QLabel("Mantenimiento de Almacenamiento y Registros")
        lbl_clean_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        lbl_clean_title.setStyleSheet("color: #ffffff; border: none;")

        lbl_clean_desc = QLabel("Acciones de limpieza interna para recuperar espacio en disco o reiniciar el historial de la aplicación.")
        lbl_clean_desc.setStyleSheet("color: #6c7d93; font-size: 11px; border: none;")

        layout_clean.addWidget(lbl_clean_title)
        layout_clean.addWidget(lbl_clean_desc)

        #  Vaciar Bóveda
        row_vault = QHBoxLayout()
        v_info_layout = QVBoxLayout()
        lbl_v_text = QLabel("Vaciar Bóveda de Respaldo Oculta")
        lbl_v_text.setStyleSheet("color: #c9d1d9; font-size: 12px; font-weight: bold; border: none;")
        lbl_v_sub = QLabel("Elimina las copias de seguridad acumuladas en el directorio local (.vault_protection_backup).")
        lbl_v_sub.setStyleSheet("color: #5c6b89; font-size: 10px; border: none;")
        v_info_layout.addWidget(lbl_v_text)
        v_info_layout.addWidget(lbl_v_sub)

        btn_clear_vault = QPushButton("Vaciar Bóveda")
        btn_clear_vault.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clear_vault.setStyleSheet("""
            QPushButton { background-color: #2a1810; color: #ff5252; border: 1px solid #522713; border-radius: 6px; padding: 6px 14px; font-weight: bold; font-size: 11px; }
            QPushButton:hover { background-color: #3d1f15; }
        """)
        btn_clear_vault.clicked.connect(self.clear_vault_backup)

        row_vault.addLayout(v_info_layout)
        row_vault.addStretch()
        row_vault.addWidget(btn_clear_vault)

        # Limpiar Historial de Auditoría
        row_audit = QHBoxLayout()
        a_info_layout = QVBoxLayout()
        lbl_a_text = QLabel("Reiniciar Registro de Auditoría")
        lbl_a_text.setStyleSheet("color: #c9d1d9; font-size: 12px; font-weight: bold; border: none;")
        lbl_a_sub = QLabel("Limpia la base de datos de eventos registrados (event_logs) y restablece el conteo de ID.")
        lbl_a_sub.setStyleSheet("color: #5c6b89; font-size: 10px; border: none;")
        a_info_layout.addWidget(lbl_a_text)
        a_info_layout.addWidget(lbl_a_sub)

        btn_clear_audit = QPushButton("Limpiar Historial")
        btn_clear_audit.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clear_audit.setStyleSheet("""
            QPushButton { background-color: #2a1810; color: #ff5252; border: 1px solid #522713; border-radius: 6px; padding: 6px 14px; font-weight: bold; font-size: 11px; }
            QPushButton:hover { background-color: #3d1f15; }
        """)
        btn_clear_audit.clicked.connect(self.clear_audit_history)

        row_audit.addLayout(a_info_layout)
        row_audit.addStretch()
        row_audit.addWidget(btn_clear_audit)

        layout_clean.addLayout(row_vault)
        layout_clean.addLayout(row_audit)

        main_layout.addWidget(card_clean)

        scroll.setWidget(container)
        root_layout.addWidget(scroll)

    def update_master_password(self):
        curr = self.txt_curr_pass.text().strip()
        new_p = self.txt_new_pass.text().strip()
        conf_p = self.txt_confirm_pass.text().strip()

        if database.is_master_password_set():
            if not database.verify_master_password(curr):
                QMessageBox.critical(self, "Acceso Denegado", "La contraseña actual ingresada es incorrecta.")
                return

        if not new_p:
            QMessageBox.warning(self, "Atención", "Por favor ingresa una nueva contraseña válida.")
            return

        if new_p != conf_p:
            QMessageBox.warning(self, "Atención", "La contraseña nueva y su confirmación no coinciden.")
            return

        database.set_master_password(new_p)
        self.txt_curr_pass.clear()
        self.txt_new_pass.clear()
        self.txt_confirm_pass.clear()

        database.log_event("SISTEMA", "Contraseña maestra actualizada correctamente", usuario="Admin", estado="Exitoso")
        QMessageBox.information(self, "Operación Exitosa", "La Contraseña Maestra se ha guardado correctamente.")

    def clear_vault_backup(self):
        if not self._verify_admin_auth():
            return

        try:
            vault_dir = vault_manager.VAULT_BACKUP_DIR
            if os.path.exists(vault_dir):
                for f in os.listdir(vault_dir):
                    f_path = os.path.join(vault_dir, f)
                    if os.path.isfile(f_path):
                        os.remove(f_path)
            database.log_event("SISTEMA", "Bóveda de respaldo vaciada por el administrador", usuario="Admin", estado="Exitoso")
            QMessageBox.information(self, "Bóveda Limpia", "Se han eliminado correctamente todas las copias de seguridad de la Bóveda.")
        except Exception as e:
            QMessageBox.critical(self, "Error de Limpieza", f"Ocurrió un problema al intentar vaciar la Bóveda:\n{e}")

    def clear_audit_history(self):
        if not self._verify_admin_auth():
            return

        database.clear_all_history()
        database.log_event("SISTEMA", "Historial de auditoría reiniciado", usuario="Admin", estado="Exitoso")
        QMessageBox.information(self, "Historial Limpio", "El historial de eventos de la base de datos se ha reiniciado por completo.")

    def _verify_admin_auth(self):
        if not database.is_master_password_set():
            QMessageBox.warning(self, "Atención", "Debes crear una Contraseña Maestra en la sección superior antes de continuar.")
            return False

        curr_pwd = self.txt_curr_pass.text().strip()
        if not curr_pwd or not database.verify_master_password(curr_pwd):
            QMessageBox.critical(self, "Autenticación Requerida", "Para realizar esta acción debes ingresar la Contraseña Maestra actual en el formulario superior.")
            return False

        return True