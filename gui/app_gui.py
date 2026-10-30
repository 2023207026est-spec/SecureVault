import os
import sys
from PyQt6.QtWidgets import QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QPushButton, QLabel, QStackedWidget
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
from gui.settings_view import SettingsView, JMRGget_saved_theme


def JMRGresource_path(JMRGrelative_path: str) -> str:
    if hasattr(sys, '_MEIPASS'):
        JMRGbase_dir = getattr(sys, '_MEIPASS')
    else:
        JMRGbase_dir = os.path.abspath('.')
    return os.path.join(JMRGbase_dir, JMRGrelative_path)


class SecureVaultApp(QMainWindow):

    def __init__(self):
        super().__init__()
        self.setWindowTitle('SecureVault - Protección de Datos')
        self.setGeometry(100, 100, 1150, 700)
        JMRGicon_path = JMRGresource_path(os.path.join('assets', 'carpeta_escudo.ico'))
        if not os.path.exists(JMRGicon_path):
            JMRGicon_path = JMRGresource_path('carpeta_escudo.ico')
        if os.path.exists(JMRGicon_path):
            self.setWindowIcon(QIcon(JMRGicon_path))

        self.JMRGpage_classes = [
            DashboardView,
            EncryptionView,
            IntegrityView,
            BehaviorView,
            AuditView,
            SettingsView
        ]
        self.JMRGpage_instances = {}

        self.JMRGinit_ui()
        self.JMRGmalware_thread = MalwareDetectorThread(database.JMRGget_monitored_folders)
        self.JMRGmalware_thread.JMRGthreat_detected.connect(self.JMRGhandle_malware_threat)
        self.JMRGmalware_thread.start()

    def JMRGinit_ui(self):
        JMRGmain_layout = QHBoxLayout()
        JMRGmain_layout.setContentsMargins(0, 0, 0, 0)
        JMRGmain_layout.setSpacing(0)
        JMRGcentral_widget = QWidget()
        JMRGcentral_widget.setLayout(JMRGmain_layout)
        self.setCentralWidget(JMRGcentral_widget)

        JMRGsidebar = QWidget()
        JMRGsidebar.setObjectName('Sidebar')
        JMRGsidebar.setFixedWidth(240)
        JMRGsidebar_layout = QVBoxLayout(JMRGsidebar)
        JMRGsidebar_layout.setContentsMargins(15, 25, 15, 20)
        JMRGsidebar_layout.setSpacing(4)

        JMRGheader_brand_layout = QHBoxLayout()
        JMRGheader_brand_layout.setContentsMargins(0, 0, 0, 0)
        JMRGheader_brand_layout.setSpacing(10)

        self.JMRGlogo_img_label = QLabel()
        self.JMRGlogo_img_label.setFixedSize(36, 36)
        self.JMRGlogo_img_label.setScaledContents(True)
        JMRGicon_path = JMRGresource_path(os.path.join('assets', 'carpeta_escudo.ico'))
        if not os.path.exists(JMRGicon_path):
            JMRGicon_path = JMRGresource_path('carpeta_escudo.ico')
        if os.path.exists(JMRGicon_path):
            JMRGpixmap = QPixmap(JMRGicon_path)
            if not JMRGpixmap.isNull():
                self.JMRGlogo_img_label.setPixmap(JMRGpixmap)

        JMRGbrand_text_layout = QVBoxLayout()
        JMRGbrand_text_layout.setSpacing(0)
        JMRGlogo_label = QLabel('SecureVault')
        JMRGlogo_label.setObjectName('LogoTitle')
        JMRGsubtitle_label = QLabel('PROTECCIÓN DE DATOS')
        JMRGsubtitle_label.setObjectName('SubTitle')
        JMRGbrand_text_layout.addWidget(JMRGlogo_label)
        JMRGbrand_text_layout.addWidget(JMRGsubtitle_label)
        JMRGheader_brand_layout.addWidget(self.JMRGlogo_img_label)
        JMRGheader_brand_layout.addLayout(JMRGbrand_text_layout, stretch=1)
        JMRGsidebar_layout.addLayout(JMRGheader_brand_layout)
        JMRGsidebar_layout.addSpacing(30)

        self.JMRGbtn_panel = QPushButton('Panel de Control')
        self.JMRGbtn_cifrado = QPushButton('Cifrado Seguro')
        self.JMRGbtn_integridad = QPushButton('Verificación de Integridad')
        self.JMRGbtn_comportamiento = QPushButton('Detección de Comportamiento')
        self.JMRGbtn_auditoria = QPushButton('Auditoría y Eventos')
        self.JMRGbtn_config = QPushButton('Configuración')

        self.JMRGmain_nav_buttons = [self.JMRGbtn_panel, self.JMRGbtn_cifrado, self.JMRGbtn_integridad,
                                     self.JMRGbtn_comportamiento, self.JMRGbtn_auditoria]
        self.JMRGnav_buttons = self.JMRGmain_nav_buttons + [self.JMRGbtn_config]

        for JMRGbtn in self.JMRGmain_nav_buttons:
            JMRGbtn.setProperty('class', 'nav-btn')
            JMRGbtn.setCursor(Qt.CursorShape.PointingHandCursor)
            JMRGsidebar_layout.addWidget(JMRGbtn)

        JMRGsidebar_layout.addStretch()
        self.JMRGbtn_config.setProperty('class', 'nav-btn')
        self.JMRGbtn_config.setCursor(Qt.CursorShape.PointingHandCursor)
        sidebar_layout_config = JMRGsidebar_layout
        sidebar_layout_config.addWidget(self.JMRGbtn_config)
        sidebar_layout_config.addSpacing(15)

        JMRGstatus_box = QHBoxLayout()
        JMRGstatus_box.setContentsMargins(10, 0, 0, 0)
        JMRGstatus_txt = QLabel('Sistema protegido')
        JMRGstatus_txt.setObjectName('StatusText')
        JMRGstatus_box.addWidget(JMRGstatus_txt)
        JMRGstatus_box.addStretch()
        JMRGsidebar_layout.addLayout(JMRGstatus_box)
        JMRGmain_layout.addWidget(JMRGsidebar)

        self.JMRGpages = QStackedWidget()
        for _ in range(6):
            self.JMRGpages.addWidget(QWidget())

        JMRGmain_layout.addWidget(self.JMRGpages)

        for JMRGidx, JMRGbtn in enumerate(self.JMRGnav_buttons):
            JMRGbtn.clicked.connect(lambda JMRGchecked, JMRGi=JMRGidx: self.JMRGswitch_page(JMRGi))

        self.JMRGcurrent_theme = JMRGget_saved_theme()
        self.JMRGapply_app_stylesheet(self.JMRGcurrent_theme)
        self.JMRGswitch_page(0)

    def JMRGget_or_create_page(self, JMRGindex: int):
        if JMRGindex in self.JMRGpage_instances:
            return self.JMRGpage_instances[JMRGindex]

        JMRGcls = self.JMRGpage_classes[JMRGindex]
        JMRGinstance = JMRGcls()

        if JMRGindex == 0:
            if hasattr(JMRGinstance, 'JMRGrequest_audit_page'):
                JMRGinstance.JMRGrequest_audit_page.connect(lambda: self.JMRGswitch_page(4))
        elif JMRGindex == 5:
            if hasattr(JMRGinstance, 'JMRGtheme_changed'):
                JMRGinstance.JMRGtheme_changed.connect(lambda JMRGt: self.JMRGchange_theme(JMRGt))

        if hasattr(JMRGinstance, 'JMRGset_theme'):
            JMRGinstance.JMRGset_theme(self.JMRGcurrent_theme)
        if hasattr(JMRGinstance, 'JMRGapply_theme_style'):
            JMRGinstance.JMRGapply_theme_style(self.JMRGcurrent_theme)

        self.JMRGpage_instances[JMRGindex] = JMRGinstance
        JMRGold_widget = self.JMRGpages.widget(JMRGindex)
        self.JMRGpages.removeWidget(JMRGold_widget)
        JMRGold_widget.deleteLater()
        self.JMRGpages.insertWidget(JMRGindex, JMRGinstance)

        return JMRGinstance

    def JMRGhandle_malware_threat(self, JMRGthreat_info):
        JMRGdialog = ThreatDialog(JMRGthreat_info, self)
        JMRGdialog.exec()

    def JMRGswitch_page(self, JMRGindex: int):
        self.JMRGget_or_create_page(JMRGindex)
        self.JMRGpages.setCurrentIndex(JMRGindex)
        JMRGis_light = self.JMRGcurrent_theme == 'light'
        JMRGactive_style_light = '\n            background-color: #e5e7eb;\n            color: #000000;\n            border-left: 4px solid #000000;\n            font-weight: bold;\n        '
        JMRGactive_style_dark = '\n            background-color: #142334;\n            color: #00f2fe;\n            border-left: 3px solid #00f2fe;\n            font-weight: bold;\n        '
        JMRGinactive_color = '#111827' if JMRGis_light else '#8fa0c0'
        for JMRGi, JMRGbtn in enumerate(self.JMRGnav_buttons):
            if JMRGi == JMRGindex:
                JMRGbtn.setStyleSheet(JMRGactive_style_light if JMRGis_light else JMRGactive_style_dark)
            else:
                JMRGbtn.setStyleSheet(
                    f'\n                    background-color: transparent;\n                    color: {JMRGinactive_color};\n                    border-left: 4px solid transparent;\n                    font-weight: 500;\n                ')

    def JMRGapply_app_stylesheet(self, JMRGtheme_key: str):
        if JMRGtheme_key == 'light':
            self.setStyleSheet(
                '\n                QMainWindow { background-color: #f3f4f6; }\n                QWidget#Sidebar { background-color: #ffffff; border-right: 2px solid #000000; }\n                QLabel#LogoTitle { color: #000000; font-size: 20px; font-weight: bold; background: transparent; }\n                QLabel#SubTitle { color: #4b5563; font-size: 10px; font-weight: bold; background: transparent; }\n                QPushButton.nav-btn { background-color: transparent; color: #111827; border: none; text-align: left; padding: 12px 20px; font-size: 13px; font-weight: 500; }\n                QPushButton.nav-btn:hover { background-color: #e5e7eb; color: #000000; }\n                QLabel#StatusText { color: #059669; font-size: 12px; font-weight: bold; }\n            ')
        else:
            self.setStyleSheet(
                '\n                QMainWindow { background-color: #0b0f17; }\n                QWidget#Sidebar { background-color: #111622; border-right: 1px solid #1e2638; }\n                QLabel#LogoTitle { color: #00f2fe; font-size: 20px; font-weight: bold; background: transparent; }\n                QLabel#SubTitle { color: #5c6b89; font-size: 10px; font-weight: bold; background: transparent; }\n                QPushButton.nav-btn { background-color: transparent; color: #8fa0c0; border: none; text-align: left; padding: 12px 20px; font-size: 13px; font-weight: 500; }\n                QPushButton.nav-btn:hover { background-color: #1a2333; color: #ffffff; }\n                QLabel#StatusText { color: #00e676; font-size: 12px; font-weight: bold; }\n            ')

    def JMRGchange_theme(self, JMRGtheme_key: str):
        self.JMRGcurrent_theme = JMRGtheme_key
        for JMRGidx, JMRGwidget in self.JMRGpage_instances.items():
            if hasattr(JMRGwidget, 'JMRGset_theme'):
                JMRGwidget.JMRGset_theme(JMRGtheme_key)
            if hasattr(JMRGwidget, 'JMRGapply_theme_style'):
                JMRGwidget.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGapply_app_stylesheet(JMRGtheme_key)
        self.JMRGswitch_page(self.JMRGpages.currentIndex())

    def closeEvent(self, JMRGevent):
        if hasattr(self, 'JMRGmalware_thread') and self.JMRGmalware_thread.isRunning():
            self.JMRGmalware_thread.JMRGstop()
        super().closeEvent(JMRGevent)