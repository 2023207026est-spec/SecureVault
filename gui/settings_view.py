import os
import shutil
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QLineEdit, QPushButton, QMessageBox, QScrollArea, QComboBox, QInputDialog
)
from PyQt6.QtCore import Qt, pyqtSignal, QUrl, QSettings
from PyQt6.QtGui import QFont, QDesktopServices

import database
import vault_manager


def get_saved_theme():
    """Función auxiliar global para leer el tema persistente desde Login o MainWindow."""
    settings = QSettings("SecureVault", "AppSettings")
    return settings.value("theme", "light")


class SettingsView(QWidget):
    theme_changed = pyqtSignal(str)

    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self.init_ui(_autor=_autor)
        self.load_saved_theme(_autor=_autor)

    def init_ui(self, _autor="J.M.R.G"):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea { border: none; background: transparent; }
            QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }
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

        self.title = QLabel("Configuración del Sistema")
        self.title.setFont(QFont("Segoe UI", 22, QFont.Weight.Bold))

        self.subtitle = QLabel("Administra credenciales maestras, apariencia visual, mantenimiento y parámetros.")
        self.subtitle.setFont(QFont("Segoe UI", 12))

        header_text.addWidget(self.title)
        header_text.addWidget(self.subtitle)

        self.avatar = QLabel("AD")
        self.avatar.setFixedSize(42, 42)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.avatar.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))

        header_layout.addLayout(header_text)
        header_layout.addStretch()
        header_layout.addWidget(self.avatar)

        main_layout.addLayout(header_layout)

        self.card_theme = QFrame()
        layout_theme = QVBoxLayout(self.card_theme)
        layout_theme.setContentsMargins(20, 20, 20, 20)
        layout_theme.setSpacing(12)

        self.lbl_theme_title = QLabel("Apariencia y Tema Visual")
        self.lbl_theme_title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))

        self.lbl_theme_sub = QLabel(
            "Personaliza la interfaz gráfica. Elige entre el tema claro predeterminado estilo Microsoft u oscuro.")
        self.lbl_theme_sub.setFont(QFont("Segoe UI", 11))

        row_theme_select = QHBoxLayout()
        self.lbl_select_text = QLabel("Tema del Sistema:")
        self.lbl_select_text.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))

        self.combo_theme = QComboBox()
        self.combo_theme.setFont(QFont("Segoe UI", 12))
        self.combo_theme.setFixedHeight(38)
        self.combo_theme.addItem("Blanco Predeterminado", "light")
        self.combo_theme.addItem("Oscuro Dinámico", "dark")
        self.combo_theme.currentIndexChanged.connect(lambda: self.on_theme_changed(_autor=_autor))

        row_theme_select.addWidget(self.lbl_select_text)
        row_theme_select.addWidget(self.combo_theme, stretch=1)

        layout_theme.addWidget(self.lbl_theme_title)
        layout_theme.addWidget(self.lbl_theme_sub)
        layout_theme.addLayout(row_theme_select)

        self.card_pwd = QFrame()
        layout_pwd = QVBoxLayout(self.card_pwd)
        layout_pwd.setContentsMargins(20, 20, 20, 20)
        layout_pwd.setSpacing(12)

        self.lbl_pwd_title = QLabel("Contraseña Maestra de Administración")
        self.lbl_pwd_title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))

        self.lbl_pwd_sub = QLabel(
            "Establece o actualiza la clave necesaria para proteger acciones administrativas en el sistema.")
        self.lbl_pwd_sub.setFont(QFont("Segoe UI", 11))

        layout_pwd.addWidget(self.lbl_pwd_title)
        layout_pwd.addWidget(self.lbl_pwd_sub)

        self.txt_new_pass = QLineEdit()
        self.txt_new_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_new_pass.setPlaceholderText("Nueva contraseña maestra...")
        self.txt_new_pass.setFixedHeight(38)
        self.txt_new_pass.setFont(QFont("Segoe UI", 12))

        self.txt_confirm_pass = QLineEdit()
        self.txt_confirm_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_confirm_pass.setPlaceholderText("Confirmar nueva contraseña...")
        self.txt_confirm_pass.setFixedHeight(38)
        self.txt_confirm_pass.setFont(QFont("Segoe UI", 12))

        self.btn_save_pass = QPushButton("Guardar / Actualizar Contraseña Maestra")
        self.btn_save_pass.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_save_pass.setFixedHeight(40)
        self.btn_save_pass.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        self.btn_save_pass.clicked.connect(lambda: self.update_master_password(_autor=_autor))

        layout_pwd.addWidget(self.txt_new_pass)
        layout_pwd.addWidget(self.txt_confirm_pass)
        layout_pwd.addWidget(self.btn_save_pass)

        self.card_clean = QFrame()
        layout_clean = QVBoxLayout(self.card_clean)
        layout_clean.setContentsMargins(20, 20, 20, 20)
        layout_clean.setSpacing(14)

        self.lbl_clean_title = QLabel("Mantenimiento de Almacenamiento y Registros")
        self.lbl_clean_title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))

        self.lbl_clean_desc = QLabel(
            "Acciones de limpieza interna para recuperar espacio en disco o gestionar evidencias y registros.")
        self.lbl_clean_desc.setFont(QFont("Segoe UI", 11))

        layout_clean.addWidget(self.lbl_clean_title)
        layout_clean.addWidget(self.lbl_clean_desc)

        row_evidence = QHBoxLayout()
        ev_info_layout = QVBoxLayout()
        self.lbl_ev_text = QLabel("Evidencias Fotográficas de Seguridad")
        self.lbl_ev_text.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        self.lbl_ev_sub = QLabel(
            "Accede al directorio privado con las capturas web realizadas durante las alertas de intrusión o modificación.")
        self.lbl_ev_sub.setFont(QFont("Segoe UI", 10))
        ev_info_layout.addWidget(self.lbl_ev_text)
        ev_info_layout.addWidget(self.lbl_ev_sub)

        self.btn_view_evidence = QPushButton("Ver Evidencias")
        self.btn_view_evidence.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_view_evidence.setFixedHeight(36)
        self.btn_view_evidence.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.btn_view_evidence.clicked.connect(lambda: self.open_evidence_folder_protected(_autor=_autor))

        row_evidence.addLayout(ev_info_layout)
        row_evidence.addStretch()
        row_evidence.addWidget(self.btn_view_evidence)

        row_vault = QHBoxLayout()
        v_info_layout = QVBoxLayout()
        self.lbl_v_text = QLabel("Vaciar Bóveda de Respaldo Oculta")
        self.lbl_v_text.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        self.lbl_v_sub = QLabel(
            "Elimina las copias de seguridad acumuladas en el directorio local (.vault_protection_backup).")
        self.lbl_v_sub.setFont(QFont("Segoe UI", 10))
        v_info_layout.addWidget(self.lbl_v_text)
        v_info_layout.addWidget(self.lbl_v_sub)

        self.btn_clear_vault = QPushButton("Vaciar Bóveda")
        self.btn_clear_vault.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_vault.setFixedHeight(36)
        self.btn_clear_vault.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.btn_clear_vault.clicked.connect(lambda: self.clear_vault_backup(_autor=_autor))

        row_vault.addLayout(v_info_layout)
        row_vault.addStretch()
        row_vault.addWidget(self.btn_clear_vault)

        row_audit = QHBoxLayout()
        a_info_layout = QVBoxLayout()
        self.lbl_a_text = QLabel("Reiniciar Registro de Auditoría")
        self.lbl_a_text.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        self.lbl_a_sub = QLabel(
            "Limpia la base de datos de eventos registrados (event_logs) y restablece el conteo de ID.")
        self.lbl_a_sub.setFont(QFont("Segoe UI", 10))
        a_info_layout.addWidget(self.lbl_a_text)
        a_info_layout.addWidget(self.lbl_a_sub)

        self.btn_clear_audit = QPushButton("Limpiar Historial")
        self.btn_clear_audit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_audit.setFixedHeight(36)
        self.btn_clear_audit.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.btn_clear_audit.clicked.connect(lambda: self.clear_audit_history(_autor=_autor))

        row_audit.addLayout(a_info_layout)
        row_audit.addStretch()
        row_audit.addWidget(self.btn_clear_audit)

        layout_clean.addLayout(row_evidence)
        layout_clean.addLayout(row_vault)
        layout_clean.addLayout(row_audit)

        main_layout.addWidget(self.card_theme)
        main_layout.addWidget(self.card_pwd)
        main_layout.addWidget(self.card_clean)

        scroll.setWidget(container)
        root_layout.addWidget(scroll)

    def load_saved_theme(self, _autor="J.M.R.G"):
        saved_theme = get_saved_theme()
        index = self.combo_theme.findData(saved_theme)
        if index != -1:
            self.combo_theme.blockSignals(True)
            self.combo_theme.setCurrentIndex(index)
            self.combo_theme.blockSignals(False)

        self.apply_theme_style(saved_theme, _autor=_autor)

    def on_theme_changed(self, _autor="J.M.R.G"):
        theme_key = self.combo_theme.currentData()

        # Guardar en almacenamiento persistente del sistema
        settings = QSettings("SecureVault", "AppSettings")
        settings.setValue("theme", theme_key)

        self.apply_theme_style(theme_key, _autor=_autor)
        self.theme_changed.emit(theme_key)

    def apply_theme_style(self, theme: str, _autor="J.M.R.G"):
        if theme == "light":
            self.title.setStyleSheet("color: #000000;")
            self.subtitle.setStyleSheet("color: #333333;")
            self.avatar.setStyleSheet(
                "background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;")

            card_style = "background-color: #ffffff; border: 2px solid #000000; border-radius: 10px;"
            title_style = "color: #000000; border: none;"
            sub_style = "color: #444444; border: none;"
            input_style = "QLineEdit { background: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 12px; font-size: 13px; }"

            btn_save = """
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; }
                QPushButton:hover { background-color: #106ebe; }
            """
            btn_primary = """
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 6px 16px; }
                QPushButton:hover { background-color: #106ebe; }
            """
            btn_danger = """
                QPushButton { background-color: #fde8e8; color: #d32f2f; border: 2px solid #000000; border-radius: 6px; padding: 6px 16px; }
                QPushButton:hover { background-color: #fca5a5; }
            """
            combo_style = """
                QComboBox { background: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }
                QComboBox::drop-down { border: none; }
                QComboBox QAbstractItemView { background-color: #ffffff; color: #000000; border: 2px solid #000000; selection-background-color: #0078d4; selection-color: white; }
            """

            self.lbl_select_text.setStyleSheet("color: #000000;")

        else:
            self.title.setStyleSheet("color: #ffffff;")
            self.subtitle.setStyleSheet("color: #6c7d93;")
            self.avatar.setStyleSheet(
                "background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

            card_style = "background-color: #111827; border: 1px solid #1f293d; border-radius: 12px;"
            title_style = "color: #ffffff; border: none;"
            sub_style = "color: #6c7d93; border: none;"
            input_style = "QLineEdit { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 12px; font-size: 13px; }"

            btn_save = """
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; }
                QPushButton:hover { background-color: #1b384f; }
            """
            btn_primary = """
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 6px 16px; }
                QPushButton:hover { background-color: #1b384f; }
            """
            btn_danger = """
                QPushButton { background-color: #2a1810; color: #ff5252; border: 1px solid #522713; border-radius: 6px; padding: 6px 16px; }
                QPushButton:hover { background-color: #3d1f15; }
            """
            combo_style = """
                QComboBox { background: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #00f2fe; padding-left: 10px; }
                QComboBox::drop-down { border: none; }
                QComboBox QAbstractItemView { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; selection-background-color: #122838; selection-color: #00f2fe; }
            """

            self.lbl_select_text.setStyleSheet("color: #00f2fe;")

        for card in [self.card_theme, self.card_pwd, self.card_clean]:
            card.setStyleSheet(card_style)

        for lbl in [self.lbl_theme_title, self.lbl_pwd_title, self.lbl_clean_title, self.lbl_ev_text, self.lbl_v_text,
                    self.lbl_a_text]:
            lbl.setStyleSheet(title_style)

        for lbl in [self.lbl_theme_sub, self.lbl_pwd_sub, self.lbl_clean_desc, self.lbl_ev_sub, self.lbl_v_sub,
                    self.lbl_a_sub]:
            lbl.setStyleSheet(sub_style)

        for txt in [self.txt_new_pass, self.txt_confirm_pass]:
            txt.setStyleSheet(input_style)

        self.combo_theme.setStyleSheet(combo_style)
        self.btn_save_pass.setStyleSheet(btn_save)
        self.btn_view_evidence.setStyleSheet(btn_primary)
        self.btn_clear_vault.setStyleSheet(btn_danger)
        self.btn_clear_audit.setStyleSheet(btn_danger)

    def update_master_password(self, _autor="J.M.R.G"):
        new_p = self.txt_new_pass.text().strip()
        conf_p = self.txt_confirm_pass.text().strip()

        if not new_p:
            QMessageBox.warning(self, "Atención", "Por favor ingresa una nueva contraseña válida.")
            return

        if new_p != conf_p:
            QMessageBox.warning(self, "Atención", "La contraseña nueva y su confirmación no coinciden.")
            return

        database.set_master_password(new_p)
        self.txt_new_pass.clear()
        self.txt_confirm_pass.clear()

        database.log_event("SISTEMA", "Contraseña maestra actualizada correctamente", usuario="Admin", estado="Exitoso")
        QMessageBox.information(self, "Operación Exitosa", "La Contraseña Maestra se ha guardado correctamente.")

    def open_evidence_folder_protected(self, _autor="J.M.R.G"):
        if not self._verify_admin_auth("Seguridad: Acceso a Evidencias", _autor=_autor):
            return

        evidence_dir = os.path.abspath("evidence")
        if not os.path.exists(evidence_dir):
            os.makedirs(evidence_dir, exist_ok=True)

        files = [f for f in os.listdir(evidence_dir) if os.path.isfile(os.path.join(evidence_dir, f))]

        QDesktopServices.openUrl(QUrl.fromLocalFile(evidence_dir))

        if not files:
            QMessageBox.information(
                self,
                "Directorio Abierto",
                "Se ha abierto la carpeta de evidencias. Actualmente no hay capturas registradas."
            )

    def clear_vault_backup(self, _autor="J.M.R.G"):
        if not self._verify_admin_auth("Seguridad: Vaciar Bóveda", _autor=_autor):
            return

        try:
            vault_dir = getattr(vault_manager, "VAULT_BACKUP_DIR", ".vault_protection_backup")
            if os.path.exists(vault_dir):
                with os.scandir(vault_dir) as entries:
                    for entry in entries:
                        if entry.is_file():
                            try:
                                os.remove(entry.path)
                            except Exception:
                                pass
            database.log_event("SISTEMA", "Bóveda de respaldo vaciada por el administrador", usuario="Admin",
                               estado="Exitoso")
            QMessageBox.information(self, "Bóveda Limpia",
                                    "Se han eliminado correctamente todas las copias de seguridad de la Bóveda.")
        except Exception as e:
            QMessageBox.critical(self, "Error de Limpieza", f"Ocurrió un problema al intentar vaciar la Bóveda:\n{e}")

    def clear_audit_history(self, _autor="J.M.R.G"):
        if not self._verify_admin_auth("Seguridad: Limpiar Historial", _autor=_autor):
            return

        database.clear_all_history()
        database.log_event("SISTEMA", "Historial de auditoría reiniciado", usuario="Admin", estado="Exitoso")
        QMessageBox.information(self, "Historial Limpio",
                                "El historial de eventos de la base de datos se ha reiniciado por completo.")

    def _verify_admin_auth(self, title: str, _autor="J.M.R.G"):
        if not database.is_master_password_set():
            QMessageBox.warning(self, "Atención",
                                "Debes crear una Contraseña Maestra en la sección superior antes de realizar esta acción.")
            return False

        password, ok = QInputDialog.getText(
            self,
            title,
            "Ingresa la contraseña maestra para confirmar:",
            QLineEdit.EchoMode.Password
        )

        if not ok or not password.strip():
            return False

        if not database.verify_master_password(password.strip()):
            QMessageBox.critical(self, "Autenticación Requerida", "La contraseña maestra ingresada es incorrecta.")
            return False

        return True