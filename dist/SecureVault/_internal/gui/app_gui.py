import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QPushButton, QLabel, QStackedWidget
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

import database
from core.malware_detector import MalwareDetectorThread
from gui.threat_dialog import ThreatDialog

from gui.dashboard_view import DashboardView
from gui.encryption_view import EncryptionView
from gui.integrity_view import IntegrityView
from gui.behavior_view import BehaviorView
from gui.audit_view import AuditView
from gui.settings_view import SettingsView


class SecureVaultApp(QMainWindow):
    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self.setWindowTitle("SecureVault - Protección de Datos")
        self.setGeometry(100, 100, 1150, 700)

        self.init_ui()

        # Inicializar el Detector de Malware en Tiempo Real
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

        # Panel lateral de navegación
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)

        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(15, 25, 15, 20)
        sidebar_layout.setSpacing(4)

        logo_label = QLabel("SecureVault")
        logo_label.setObjectName("LogoTitle")

        subtitle_label = QLabel("PROTECCIÓN DE DATOS")
        subtitle_label.setObjectName("SubTitle")

        sidebar_layout.addWidget(logo_label)
        sidebar_layout.addWidget(subtitle_label)
        sidebar_layout.addSpacing(30)

        # Botones de navegación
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

        # Indicador inferior de estado
        status_box = QHBoxLayout()
        status_box.setContentsMargins(10, 0, 0, 0)

        status_txt = QLabel("Sistema protegido")
        status_txt.setObjectName("StatusText")

        status_box.addWidget(status_txt)
        status_box.addStretch()

        sidebar_layout.addLayout(status_box)

        main_layout.addWidget(sidebar)

        # Contenedor de páginas
        self.pages = QStackedWidget()

        self.dashboard_view = DashboardView()
        self.encryption_view = EncryptionView()
        self.integrity_view = IntegrityView()
        self.behavior_view = BehaviorView()
        self.audit_view = AuditView()
        self.settings_view = SettingsView()

        self.settings_view.theme_changed.connect(self.change_theme)
        self.dashboard_view.request_audit_page.connect(lambda: self.switch_page(4))

        self.pages.addWidget(self.dashboard_view)
        self.pages.addWidget(self.encryption_view)
        self.pages.addWidget(self.integrity_view)
        self.pages.addWidget(self.behavior_view)
        self.pages.addWidget(self.audit_view)
        self.pages.addWidget(self.settings_view)

        main_layout.addWidget(self.pages)

        for idx, btn in enumerate(self.nav_buttons):
            btn.clicked.connect(lambda checked, i=idx: self.switch_page(i))

        self.current_theme = "light"
        self.change_theme("light")
        self.switch_page(0)

    def handle_malware_threat(self, threat_info, _autor="J.M.R.G"):
        """Muestra la ventana emergente de alerta cuando el escaner detecta malware."""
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

        # 1. Notificar y actualizar cada vista individual usando iteración directa
        for i in range(self.pages.count()):
            widget = self.pages.widget(i)
            if hasattr(widget, 'set_theme'):
                widget.set_theme(theme_key)

        # 2. Estilos globales del marco de la ventana y el Sidebar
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

        self.switch_page(self.pages.currentIndex())

    def closeEvent(self, event, _autor="J.M.R.G"):
        """Detiene de forma segura el hilo del detector de malware al cerrar la aplicación."""
        if hasattr(self, 'malware_thread') and self.malware_thread.isRunning():
            self.malware_thread.stop()
        super().closeEvent(event)