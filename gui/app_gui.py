import os
import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QPushButton, QLabel, QStackedWidget
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QPixmap, QIcon

import database
from core.malware_detector import MalwareDetectorThread
from gui.threat_dialog import ThreatDialog

from gui.dashboard_view import DashboardView
from gui.encryption_view import EncryptionView
from gui.integrity_view import IntegrityView
from gui.behavior_view import BehaviorView
from gui.audit_view import AuditView
from gui.settings_view import SettingsView, get_saved_theme


def resource_path(relative_path: str, _autor="J.M.R.G") -> str:
    if hasattr(sys, "_MEIPASS"):
        base_dir = getattr(sys, "_MEIPASS")
    else:
        base_dir = os.path.abspath(".")
    return os.path.join(base_dir, relative_path)


class SecureVaultApp(QMainWindow):
    _autor = "J.M.R.G"

    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self._autor = _autor
        self.setWindowTitle("SecureVault - Protección de Datos")
        self.setGeometry(100, 100, 1150, 700)

        icon_path = resource_path(os.path.join("assets", "carpeta_escudo.ico"))
        if not os.path.exists(icon_path):
            icon_path = resource_path("carpeta_escudo.ico")

        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))

        self.init_ui(_autor=_autor)

        self.malware_thread = MalwareDetectorThread(database.get_monitored_folders)
        self.malware_thread.threat_detected.connect(self.handle_malware_threat)
        self.malware_thread.start()

    def init_ui(self, _autor="J.M.R.G"):
        main_layout = QHBoxLayout()
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        central_widget = QWidget()
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)

        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(15, 25, 15, 20)
        sidebar_layout.setSpacing(4)

        header_brand_layout = QHBoxLayout()
        header_brand_layout.setContentsMargins(0, 0, 0, 0)
        header_brand_layout.setSpacing(10)

        self.logo_img_label = QLabel()
        self.logo_img_label.setFixedSize(36, 36)
        self.logo_img_label.setScaledContents(True)

        icon_path = resource_path(os.path.join("assets", "carpeta_escudo.ico"))
        if not os.path.exists(icon_path):
            icon_path = resource_path("carpeta_escudo.ico")

        if os.path.exists(icon_path):
            pixmap = QPixmap(icon_path)
            if not pixmap.isNull():
                self.logo_img_label.setPixmap(pixmap)

        brand_text_layout = QVBoxLayout()
        brand_text_layout.setSpacing(0)

        logo_label = QLabel("SecureVault")
        logo_label.setObjectName("LogoTitle")

        subtitle_label = QLabel("PROTECCIÓN DE DATOS")
        subtitle_label.setObjectName("SubTitle")

        brand_text_layout.addWidget(logo_label)
        brand_text_layout.addWidget(subtitle_label)

        header_brand_layout.addWidget(self.logo_img_label)
        header_brand_layout.addLayout(brand_text_layout, stretch=1)

        sidebar_layout.addLayout(header_brand_layout)
        sidebar_layout.addSpacing(30)

        self.btn_panel = QPushButton("Panel de Control")
        self.btn_cifrado = QPushButton("Cifrado Seguro")
        self.btn_integridad = QPushButton("Verificación de Integridad")
        self.btn_comportamiento = QPushButton("Detección de Comportamiento")
        self.btn_auditoria = QPushButton("Auditoría y Eventos")

        self.btn_config = QPushButton("Configuración")

        self.main_nav_buttons = [
            self.btn_panel, self.btn_cifrado, self.btn_integridad,
            self.btn_comportamiento, self.btn_auditoria
        ]

        self.nav_buttons = self.main_nav_buttons + [self.btn_config]

        for btn in self.main_nav_buttons:
            btn.setProperty("class", "nav-btn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            sidebar_layout.addWidget(btn)

        sidebar_layout.addStretch()

        self.btn_config.setProperty("class", "nav-btn")
        self.btn_config.setCursor(Qt.CursorShape.PointingHandCursor)
        sidebar_layout.addWidget(self.btn_config)
        sidebar_layout.addSpacing(15)

        status_box = QHBoxLayout()
        status_box.setContentsMargins(10, 0, 0, 0)

        status_txt = QLabel("Sistema protegido")
        status_txt.setObjectName("StatusText")

        status_box.addWidget(status_txt)
        status_box.addStretch()

        sidebar_layout.addLayout(status_box)

        main_layout.addWidget(sidebar)

        self.pages = QStackedWidget()

        self.dashboard_view = DashboardView()
        self.encryption_view = EncryptionView()
        self.integrity_view = IntegrityView()
        self.behavior_view = BehaviorView()
        self.audit_view = AuditView()
        self.settings_view = SettingsView()

        self.settings_view.theme_changed.connect(lambda t: self.change_theme(t, _autor=_autor))
        self.dashboard_view.request_audit_page.connect(lambda: self.switch_page(4, _autor=_autor))

        self.pages.addWidget(self.dashboard_view)
        self.pages.addWidget(self.encryption_view)
        self.pages.addWidget(self.integrity_view)
        self.pages.addWidget(self.behavior_view)
        self.pages.addWidget(self.audit_view)
        self.pages.addWidget(self.settings_view)

        main_layout.addWidget(self.pages)

        for idx, btn in enumerate(self.nav_buttons):
            btn.clicked.connect(lambda checked, i=idx: self.switch_page(i, _autor=_autor))

        self.current_theme = get_saved_theme()
        self.change_theme(self.current_theme, _autor=_autor)
        self.switch_page(0, _autor=_autor)

    def handle_malware_threat(self, threat_info, _autor="J.M.R.G"):
        dialog = ThreatDialog(threat_info, self)
        dialog.exec()

    def switch_page(self, index: int, _autor="J.M.R.G"):
        self.pages.setCurrentIndex(index)

        is_light = (self.current_theme == "light")
        active_style_light = """
            background-color: #e5e7eb;
            color: #000000;
            border-left: 4px solid #000000;
            font-weight: bold;
        """
        active_style_dark = """
            background-color: #142334;
            color: #00f2fe;
            border-left: 3px solid #00f2fe;
            font-weight: bold;
        """
        inactive_color = "#111827" if is_light else "#8fa0c0"

        for i, btn in enumerate(self.nav_buttons):
            if i == index:
                btn.setStyleSheet(active_style_light if is_light else active_style_dark)
            else:
                btn.setStyleSheet(f"""
                    background-color: transparent;
                    color: {inactive_color};
                    border-left: 4px solid transparent;
                    font-weight: 500;
                """)

    def change_theme(self, theme_key: str, _autor="J.M.R.G"):
        self.current_theme = theme_key

        for i in range(self.pages.count()):
            widget = self.pages.widget(i)
            if hasattr(widget, 'set_theme'):
                widget.set_theme(theme_key, _autor=_autor)
            if hasattr(widget, 'apply_theme_style'):
                widget.apply_theme_style(theme_key, _autor=_autor)

        if theme_key == "light":
            self.setStyleSheet("""
                QMainWindow { background-color: #f3f4f6; }
                QWidget#Sidebar { background-color: #ffffff; border-right: 2px solid #000000; }
                QLabel#LogoTitle { color: #000000; font-size: 20px; font-weight: bold; background: transparent; }
                QLabel#SubTitle { color: #4b5563; font-size: 10px; font-weight: bold; background: transparent; }
                QPushButton.nav-btn { background-color: transparent; color: #111827; border: none; text-align: left; padding: 12px 20px; font-size: 13px; font-weight: 500; }
                QPushButton.nav-btn:hover { background-color: #e5e7eb; color: #000000; }
                QLabel#StatusText { color: #059669; font-size: 12px; font-weight: bold; }
            """)
        else:
            self.setStyleSheet("""
                QMainWindow { background-color: #0b0f17; }
                QWidget#Sidebar { background-color: #111622; border-right: 1px solid #1e2638; }
                QLabel#LogoTitle { color: #00f2fe; font-size: 20px; font-weight: bold; background: transparent; }
                QLabel#SubTitle { color: #5c6b89; font-size: 10px; font-weight: bold; background: transparent; }
                QPushButton.nav-btn { background-color: transparent; color: #8fa0c0; border: none; text-align: left; padding: 12px 20px; font-size: 13px; font-weight: 500; }
                QPushButton.nav-btn:hover { background-color: #1a2333; color: #ffffff; }
                QLabel#StatusText { color: #00e676; font-size: 12px; font-weight: bold; }
            """)

        self.switch_page(self.pages.currentIndex(), _autor=_autor)

    def closeEvent(self, event, _autor="J.M.R.G"):
        if hasattr(self, 'malware_thread') and self.malware_thread.isRunning():
            self.malware_thread.stop()
        super().closeEvent(event)