import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QPushButton, QLabel, QStackedWidget
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

# Importación de todas las vistas reales del proyecto
from gui.dashboard_view import DashboardView
from gui.encryption_view import EncryptionView
from gui.integrity_view import IntegrityView
from gui.behavior_view import BehaviorView
from gui.audit_view import AuditView
from gui.settings_view import SettingsView


class SecureVaultApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecureVault - Protección de Datos")
        self.setGeometry(100, 100, 1150, 700)

        self.setStyleSheet("""
            QMainWindow {
                background-color: #0b0f17;
            }
            QWidget#Sidebar {
                background-color: #111622;
                border-right: 1px solid #1e2638;
            }
            QLabel#LogoTitle {
                color: #00f2fe;
                font-size: 20px;
                font-weight: bold;
                letter-spacing: 1px;
            }
            QLabel#SubTitle {
                color: #5c6b89;
                font-size: 10px;
                font-weight: bold;
                letter-spacing: 1px;
            }
            QPushButton.nav-btn {
                background-color: transparent;
                color: #8fa0c0;
                border: none;
                border-left: 3px solid transparent;
                text-align: left;
                padding: 12px 20px;
                font-size: 13px;
                font-weight: 500;
                border-radius: 0px;
            }
            QPushButton.nav-btn:hover {
                background-color: #1a2333;
                color: #ffffff;
            }
            QLabel#StatusDot {
                color: #00e676;
                font-size: 10px;
            }
            QLabel#StatusText {
                color: #00e676;
                font-size: 12px;
                font-weight: 600;
            }
        """)

        self.init_ui()

    # Contenedor Principal
    def init_ui(self):
        main_layout = QHBoxLayout()
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        central_widget = QWidget()
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

        # 1. PANEL LATERAL DE NAVEGACIÓN (SIDEBAR)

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

        # Botones del Menú Principal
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

        # Agregar los 5 botones principales arriba
        for btn in self.main_nav_buttons:
            btn.setProperty("class", "nav-btn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            sidebar_layout.addWidget(btn)

        sidebar_layout.addStretch()

        # Botón Configuración
        self.btn_config.setProperty("class", "nav-btn")
        self.btn_config.setCursor(Qt.CursorShape.PointingHandCursor)
        sidebar_layout.addWidget(self.btn_config)
        sidebar_layout.addSpacing(15)

        # Indicador inferior de Estado
        status_box = QHBoxLayout()
        status_box.setContentsMargins(10, 0, 0, 0)

        status_dot = QLabel("■")
        status_dot.setObjectName("StatusDot")

        status_txt = QLabel("Sistema protegido")
        status_txt.setObjectName("StatusText")

        status_box.addWidget(status_dot)
        status_box.addWidget(status_txt)
        status_box.addStretch()

        sidebar_layout.addLayout(status_box)

        main_layout.addWidget(sidebar)

        # 2. CONTENEDOR MULTI-PÁGINA

        self.pages = QStackedWidget()

        # Instanciación de las 6 vistas del proyecto
        self.dashboard_view = DashboardView()
        self.encryption_view = EncryptionView()
        self.integrity_view = IntegrityView()
        self.behavior_view = BehaviorView()
        self.audit_view = AuditView()
        self.settings_view = SettingsView()

        # Conexión de la señal "ver todo"
        self.dashboard_view.request_audit_page.connect(lambda: self.switch_page(4))

        # Registro de vistas en la pila de páginas
        self.pages.addWidget(self.dashboard_view)
        self.pages.addWidget(self.encryption_view)
        self.pages.addWidget(self.integrity_view)
        self.pages.addWidget(self.behavior_view)
        self.pages.addWidget(self.audit_view)
        self.pages.addWidget(self.settings_view)

        main_layout.addWidget(self.pages)

        # Eventos de Clic para cambiar de pestaña manualmente
        for idx, btn in enumerate(self.nav_buttons):
            btn.clicked.connect(lambda checked, i=idx: self.switch_page(i))

        # Activar la primera pestaña por defecto
        self.switch_page(0)
    """Cambia de vista y actualiza los estilos visuales de los botones."""
    def switch_page(self, index):

        self.pages.setCurrentIndex(index)

        for i, btn in enumerate(self.nav_buttons):
            if i == index:
                btn.setStyleSheet("""
                    background-color: #142334;
                    color: #00f2fe;
                    border-left: 3px solid #00f2fe;
                    font-weight: bold;
                """)
            else:
                btn.setStyleSheet("""
                    background-color: transparent;
                    color: #8fa0c0;
                    border-left: 3px solid transparent;
                    font-weight: 500;
                """)