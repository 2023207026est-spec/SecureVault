import sys
import os
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QTableWidget, QTableWidgetItem, QHeaderView, QPushButton, QScrollArea, QSizePolicy, QGridLayout, QAbstractItemView
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from datetime import datetime
import database
import vault_manager

class DashboardView(QWidget):
    JMRGrequest_audit_page = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.JMRGcurrent_theme = 'light'
        self.JMRGinit_ui()
        self.JMRGtimer = QTimer(self)
        self.JMRGtimer.timeout.connect(self.JMRGrefresh_real_data)
        self.JMRGtimer.start(1500)

    def JMRGinit_ui(self):
        JMRGroot_layout = QVBoxLayout(self)
        JMRGroot_layout.setContentsMargins(0, 0, 0, 0)
        JMRGroot_layout.setSpacing(0)
        self.JMRGscroll_area = QScrollArea(self)
        self.JMRGscroll_area.setWidgetResizable(True)
        self.JMRGcontainer_widget = QWidget()
        self.JMRGmain_layout = QVBoxLayout(self.JMRGcontainer_widget)
        self.JMRGmain_layout.setContentsMargins(20, 15, 20, 15)
        self.JMRGmain_layout.setSpacing(14)
        self.JMRGheader_layout = QHBoxLayout()
        JMRGheader_text = QVBoxLayout()
        JMRGtoday_str = datetime.now().strftime('%d %b %Y')
        self.JMRGtitle = QLabel('Panel de Control')
        self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
        self.JMRGsubtitle = QLabel(f'Estado general del sistema de protección · {JMRGtoday_str}')
        self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
        JMRGheader_text.addWidget(self.JMRGtitle)
        JMRGheader_text.addWidget(self.JMRGsubtitle)
        self.JMRGavatar = QLabel('AD')
        self.JMRGavatar.setFixedSize(38, 38)
        self.JMRGavatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGavatar.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGheader_layout.addLayout(JMRGheader_text)
        self.JMRGheader_layout.addStretch()
        self.JMRGheader_layout.addWidget(self.JMRGavatar)
        self.JMRGmain_layout.addLayout(self.JMRGheader_layout)
        self.JMRGalert_banner = QFrame()
        JMRGalert_layout = QHBoxLayout(self.JMRGalert_banner)
        JMRGalert_layout.setContentsMargins(15, 6, 15, 6)
        self.JMRGlbl_alert_msg = QLabel('Actividad sospechosa detectada')
        self.JMRGlbl_alert_msg.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_details = QPushButton('Ver detalles')
        self.JMRGbtn_details.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_details.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_details.clicked.connect(self.JMRGrequest_audit_page.emit)
        JMRGalert_layout.addWidget(self.JMRGlbl_alert_msg)
        JMRGalert_layout.addStretch()
        JMRGalert_layout.addWidget(self.JMRGbtn_details)
        self.JMRGmain_layout.addWidget(self.JMRGalert_banner)
        self.JMRGalert_banner.setVisible(False)
        self.JMRGcards_container = QWidget()
        self.JMRGcards_grid = QGridLayout(self.JMRGcards_container)
        self.JMRGcards_grid.setContentsMargins(0, 0, 0, 0)
        self.JMRGcards_grid.setSpacing(8)
        self.JMRGlbl_cifrados_val, self.JMRGlbl_cifrados_sub, self.JMRGcard1, self.JMRGlbl_t1 = self.JMRG_create_metric_card('Archivos Cifrados', '0', '0 hoy')
        self.JMRGlbl_alertas_val, self.JMRGlbl_alertas_sub, self.JMRGcard2, self.JMRGlbl_t2 = self.JMRG_create_metric_card('Alertas Activas', '0', '0 crítico')
        self.JMRGlbl_verif_val, self.JMRGlbl_verif_sub, self.JMRGcard3, self.JMRGlbl_t3 = self.JMRG_create_metric_card('Verificaciones (Carpeta)', '0', 'Integridad 0%')
        self.JMRGlbl_verif_gen_val, self.JMRGlbl_verif_gen_sub, self.JMRGcard5, self.JMRGlbl_t5 = self.JMRG_create_metric_card('Verificaciones Generales', '0', 'Hashes externos')
        self.JMRGlbl_eventos_val, self.JMRGlbl_eventos_sub, self.JMRGcard4, self.JMRGlbl_t4 = self.JMRG_create_metric_card('Eventos hoy', '0', 'Última: --:--')
        self.JMRGcards_grid.addWidget(self.JMRGcard1, 0, 0)
        self.JMRGcards_grid.addWidget(self.JMRGcard2, 0, 1)
        self.JMRGcards_grid.addWidget(self.JMRGcard3, 0, 2)
        self.JMRGcards_grid.addWidget(self.JMRGcard5, 0, 3)
        self.JMRGcards_grid.addWidget(self.JMRGcard4, 0, 4)
        self.JMRGcards_list = [self.JMRGcard1, self.JMRGcard2, self.JMRGcard3, self.JMRGcard5, self.JMRGcard4]
        self.JMRGmain_layout.addWidget(self.JMRGcards_container)
        self.JMRGbody_layout = QHBoxLayout()
        self.JMRGbody_layout.setSpacing(14)
        JMRGleft_box = QVBoxLayout()
        JMRGact_header = QHBoxLayout()
        self.JMRGact_title = QLabel('Actividad reciente (Hoy)')
        self.JMRGact_title.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGbtn_ver_todo = QPushButton('ver todo')
        self.JMRGbtn_ver_todo.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_ver_todo.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
        self.JMRGbtn_ver_todo.clicked.connect(self.JMRGrequest_audit_page.emit)
        JMRGact_header.addWidget(self.JMRGact_title)
        JMRGact_header.addStretch()
        JMRGact_header.addWidget(self.JMRGbtn_ver_todo)
        JMRGleft_box.addLayout(JMRGact_header)
        self.JMRGtable_card = QFrame()
        JMRGtable_card_layout = QVBoxLayout(self.JMRGtable_card)
        JMRGtable_card_layout.setContentsMargins(8, 8, 8, 8)
        self.JMRGtable = QTableWidget(0, 3)
        self.JMRGtable.setHorizontalHeaderLabels(['TIPO', 'ARCHIVO / DETALLE', 'ESTADO'])
        self.JMRGtable.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.JMRGtable.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.JMRGtable.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.JMRGtable.horizontalHeader().hide()
        self.JMRGtable.verticalHeader().setVisible(False)
        self.JMRGtable.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.JMRGtable.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.JMRGtable.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.JMRGtable.setShowGrid(False)
        JMRGtable_card_layout.addWidget(self.JMRGtable)
        JMRGleft_box.addWidget(self.JMRGtable_card)
        self.JMRGbody_layout.addLayout(JMRGleft_box, stretch=3)
        self.JMRGvault_card = QFrame()
        self.JMRGvault_card.setMinimumWidth(230)
        JMRGvault_layout = QVBoxLayout(self.JMRGvault_card)
        JMRGvault_layout.setSpacing(6)
        self.JMRGv_title = QLabel('Estado de la Bóveda')
        self.JMRGv_title.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        self.JMRGicon_lbl = QLabel('🛡️')
        self.JMRGicon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGicon_lbl.setFont(QFont('Segoe UI', 28))
        self.JMRGv_status = QLabel('Bóveda Activa')
        self.JMRGv_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGv_status.setFont(QFont('Segoe UI', 13, QFont.Weight.Bold))
        self.JMRGv_algo = QLabel('Cifrado multinivel activo')
        self.JMRGv_algo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGv_algo.setFont(QFont('Segoe UI', 9))
        JMRGvault_layout.addWidget(self.JMRGv_title)
        JMRGvault_layout.addWidget(self.JMRGicon_lbl)
        JMRGvault_layout.addWidget(self.JMRGv_status)
        JMRGvault_layout.addWidget(self.JMRGv_algo)
        JMRGvault_layout.addSpacing(6)
        self.JMRGlbl_carpetas_val = QLabel('0')
        self.JMRGlbl_archivos_val = QLabel('0')
        self.JMRGlbl_vault_backups_val = QLabel('0')
        self.JMRGlbl_aes_gcm_val = QLabel('0')
        self.JMRGlbl_chacha_val = QLabel('0')
        self.JMRGlbl_aes_cbc_val = QLabel('0')
        self.JMRGdetail_labels = []
        JMRGdetails = [('Carpetas monitoreadas', self.JMRGlbl_carpetas_val), ('Archivos protegidos', self.JMRGlbl_archivos_val), ('Respaldos en Bóveda', self.JMRGlbl_vault_backups_val), ('AES-256-GCM', self.JMRGlbl_aes_gcm_val), ('ChaCha20-Poly1305', self.JMRGlbl_chacha_val), ('AES-128-CBC', self.JMRGlbl_aes_cbc_val)]
        for JMRGlbl_str, JMRGwidget_val in JMRGdetails:
            JMRGd_row = QHBoxLayout()
            JMRGd_lbl = QLabel(JMRGlbl_str)
            JMRGd_lbl.setFont(QFont('Segoe UI', 9))
            JMRGwidget_val.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
            JMRGd_row.addWidget(JMRGd_lbl)
            JMRGd_row.addStretch()
            JMRGd_row.addWidget(JMRGwidget_val)
            self.JMRGdetail_labels.append((JMRGd_lbl, JMRGwidget_val))
            JMRGvault_layout.addLayout(JMRGd_row)
        self.JMRGbody_layout.addWidget(self.JMRGvault_card, stretch=2)
        self.JMRGmain_layout.addLayout(self.JMRGbody_layout)
        self.JMRGscroll_area.setWidget(self.JMRGcontainer_widget)
        JMRGroot_layout.addWidget(self.JMRGscroll_area)
        self.JMRGapply_theme_style('light')
        self.JMRGrefresh_real_data()

    def JMRG_create_metric_card(self, JMRGtitle_text: str, JMRGvalue_text: str, JMRGsub_text: str):
        JMRGcard = QFrame()
        JMRGcard.setFixedHeight(72)
        JMRGcard.setMinimumWidth(150)
        JMRGcard.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        JMRGlayout = QVBoxLayout(JMRGcard)
        JMRGlayout.setContentsMargins(10, 6, 10, 6)
        JMRGlayout.setSpacing(1)
        JMRGlbl_title = QLabel(JMRGtitle_text)
        JMRGlbl_title.setFont(QFont('Segoe UI', 8, QFont.Weight.Bold))
        JMRGlbl_val = QLabel(JMRGvalue_text)
        JMRGlbl_val.setFont(QFont('Segoe UI', 14, QFont.Weight.Bold))
        JMRGlbl_sub = QLabel(JMRGsub_text)
        JMRGlbl_sub.setFont(QFont('Segoe UI', 8))
        JMRGlayout.addWidget(JMRGlbl_title)
        JMRGlayout.addWidget(JMRGlbl_val)
        JMRGlayout.addWidget(JMRGlbl_sub)
        return (JMRGlbl_val, JMRGlbl_sub, JMRGcard, JMRGlbl_title)

    def resizeEvent(self, JMRGevent):
        super().resizeEvent(JMRGevent)
        JMRGw = JMRGevent.size().width()
        if JMRGw < 750:
            self.JMRGtitle.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 9))
            self.JMRGtable.setFont(QFont('Segoe UI', 9))
            self.JMRGbody_layout.setDirection(QHBoxLayout.Direction.TopToBottom)
        else:
            self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
            self.JMRGtable.setFont(QFont('Segoe UI', 11))
            self.JMRGbody_layout.setDirection(QHBoxLayout.Direction.LeftToRight)

    def JMRGset_theme(self, JMRGtheme_key: str):
        self.JMRGcurrent_theme = JMRGtheme_key
        self.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGrefresh_real_data()

    def JMRGapply_theme_style(self, JMRGtheme: str):
        if JMRGtheme == 'light':
            self.setStyleSheet('background-color: #f3f4f6;')
            self.JMRGcontainer_widget.setStyleSheet('background-color: transparent;')
            self.JMRGcards_container.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: transparent; border: none; }\n                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGact_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGv_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGicon_lbl.setStyleSheet('background: transparent; border: none; padding: 2px 0px;')
            self.JMRGv_status.setStyleSheet('color: #059669; background: transparent; border: none;')
            self.JMRGv_algo.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGbtn_ver_todo.setStyleSheet('\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 3px 8px; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
            self.JMRGbtn_details.setStyleSheet('color: #d97706; background: transparent; border: none;')
            self.JMRGavatar.setStyleSheet('background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            self.JMRGalert_banner.setStyleSheet('background-color: #fef3c7; border: 2px solid #000000; border-radius: 8px;')
            self.JMRGlbl_alert_msg.setStyleSheet('color: #d97706; background: transparent; border: none;')
            JMRGcard_style = 'background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;'
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            self.JMRGvault_card.setStyleSheet(f'QFrame {{ {JMRGcard_style} padding: 10px; }}')
            for JMRGcard in self.JMRGcards_list:
                JMRGcard.setStyleSheet(JMRGcard_style)
            for JMRGlbl_t in [self.JMRGlbl_t1, self.JMRGlbl_t2, self.JMRGlbl_t3, self.JMRGlbl_t4, self.JMRGlbl_t5]:
                JMRGlbl_t.setStyleSheet('color: #333333; background: transparent; border: none;')
            for JMRGval_lbl in [self.JMRGlbl_cifrados_val, self.JMRGlbl_alertas_val, self.JMRGlbl_verif_val, self.JMRGlbl_verif_gen_val, self.JMRGlbl_eventos_val]:
                JMRGval_lbl.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_cifrados_sub.setStyleSheet('color: #0078d4; background: transparent; border: none;')
            self.JMRGlbl_alertas_sub.setStyleSheet('color: #0078d4; background: transparent; border: none;')
            self.JMRGlbl_verif_sub.setStyleSheet('color: #059669; background: transparent; border: none;')
            self.JMRGlbl_verif_gen_sub.setStyleSheet('color: #0078d4; background: transparent; border: none;')
            self.JMRGlbl_eventos_sub.setStyleSheet('color: #d97706; background: transparent; border: none;')
            for JMRGd_lbl, JMRGw_val in self.JMRGdetail_labels:
                JMRGd_lbl.setStyleSheet('color: #4b5563; background: transparent; border: none;')
                JMRGw_val.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #000000; }\n                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 4px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #000000; }\n            ')
        else:
            self.setStyleSheet('background-color: #0b0f17;')
            self.JMRGcontainer_widget.setStyleSheet('background-color: #0b0f17;')
            self.JMRGcards_container.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: #0b0f17; border: none; }\n                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }\n                QScrollBar::handle:vertical:hover { background: #00f2fe; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGact_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGv_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGicon_lbl.setStyleSheet('background: transparent; border: none; padding: 2px 0px;')
            self.JMRGv_status.setStyleSheet('color: #00e676; background: transparent; border: none;')
            self.JMRGv_algo.setStyleSheet('color: #5c6b89; background: transparent; border: none;')
            self.JMRGbtn_ver_todo.setStyleSheet('\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 3px 8px; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
            self.JMRGbtn_details.setStyleSheet('color: #ffb300; background: transparent; border: none;')
            self.JMRGavatar.setStyleSheet('background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            self.JMRGalert_banner.setStyleSheet('background-color: #2a1810; border: 1px solid #522713; border-radius: 8px;')
            self.JMRGlbl_alert_msg.setStyleSheet('color: #ffb300; background: transparent; border: none;')
            JMRGcard_style = 'background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;'
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            self.JMRGvault_card.setStyleSheet(f'QFrame {{ {JMRGcard_style} padding: 10px; }}')
            for JMRGcard in self.JMRGcards_list:
                JMRGcard.setStyleSheet(JMRGcard_style)
            for JMRGlbl_t in [self.JMRGlbl_t1, self.JMRGlbl_t2, self.JMRGlbl_t3, self.JMRGlbl_t4, self.JMRGlbl_t5]:
                JMRGlbl_t.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            for JMRGval_lbl in [self.JMRGlbl_cifrados_val, self.JMRGlbl_alertas_val, self.JMRGlbl_verif_val, self.JMRGlbl_verif_gen_val, self.JMRGlbl_eventos_val]:
                JMRGval_lbl.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_cifrados_sub.setStyleSheet('color: #00f2fe; background: transparent; border: none;')
            self.JMRGlbl_alertas_sub.setStyleSheet('color: #3b82f6; background: transparent; border: none;')
            self.JMRGlbl_verif_sub.setStyleSheet('color: #00e676; background: transparent; border: none;')
            self.JMRGlbl_verif_gen_sub.setStyleSheet('color: #00f2fe; background: transparent; border: none;')
            self.JMRGlbl_eventos_sub.setStyleSheet('color: #ffb300; background: transparent; border: none;')
            for JMRGd_lbl, JMRGw_val in self.JMRGdetail_labels:
                JMRGd_lbl.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
                JMRGw_val.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; }\n                QTableWidget::item { border-bottom: 1px solid #182232; padding: 4px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }\n            ')

    def JMRGrefresh_real_data(self):
        try:
            JMRGtoday_date = datetime.now().strftime('%Y-%m-%d')
            JMRGcifrados, JMRGalertas, JMRGverif, JMRGporcentaje_integrity, JMRGeventos_hoy, JMRGult_hora, JMRGultimos_eventos = database.JMRGget_dashboard_stats()
            JMRGlogs = database.JMRGget_recent_logs(JMRGlimit=100) if hasattr(database, 'JMRGget_recent_logs') else []
            JMRGmonitored_paths = database.JMRGget_monitored_folders() if hasattr(database, 'JMRGget_monitored_folders') else []
            JMRGverified_files_in_logs = set()
            JMRGverif_generales = 0
            for JMRGl in JMRGlogs:
                JMRGtipo_upper = str(JMRGl[3]).upper()
                if 'INTEGRIDAD' in JMRGtipo_upper or 'HASH' in JMRGtipo_upper or 'VERIFICACI' in JMRGtipo_upper:
                    JMRGdet = str(JMRGl[4])
                    if '(' in JMRGdet:
                        JMRGfile_name = JMRGdet.split('(')[0].strip()
                    else:
                        JMRGfile_name = os.path.basename(JMRGdet)
                    if str(JMRGl[6]).lower() in ['exitoso', 'correcto']:
                        JMRGverified_files_in_logs.add(JMRGfile_name.lower())
                    JMRGverif_generales += 1
            JMRGverif_carpeta = 0
            JMRGporcent_carpeta_str = 'Integridad 0%'
            if JMRGmonitored_paths:
                JMRGmonitored_files = []
                for JMRGm_folder in JMRGmonitored_paths:
                    if os.path.exists(JMRGm_folder) and os.path.isdir(JMRGm_folder):
                        for JMRGroot, JMRG_, JMRGfiles in os.walk(JMRGm_folder):
                            for JMRGf in JMRGfiles:
                                JMRGmonitored_files.append(JMRGf.lower())
                JMRGtotal_monitored = len(JMRGmonitored_files)
                if JMRGtotal_monitored > 0:
                    JMRGverified_count = sum((1 for JMRGf in JMRGmonitored_files if JMRGf in JMRGverified_files_in_logs))
                    JMRGverif_carpeta = JMRGverified_count
                    JMRGpct = round(JMRGverified_count / JMRGtotal_monitored * 100)
                    JMRGporcent_carpeta_str = f'Integridad {JMRGpct}%'
                else:
                    JMRGverif_carpeta = 0
                    JMRGporcent_carpeta_str = 'Integridad 100%'
            self.JMRGlbl_cifrados_val.setText(f'{JMRGcifrados:,}')
            self.JMRGlbl_cifrados_sub.setText(f'+{JMRGcifrados} hoy' if JMRGcifrados > 0 else '0 hoy')
            self.JMRGlbl_alertas_val.setText(f'{JMRGalertas:,}' if JMRGalertas > 0 else '0')
            self.JMRGlbl_alertas_sub.setText(f'{JMRGalertas} crítico' if JMRGalertas > 0 else '0 crítico')
            self.JMRGlbl_verif_val.setText(f'{JMRGverif_carpeta:,}')
            self.JMRGlbl_verif_sub.setText(JMRGporcent_carpeta_str)
            self.JMRGlbl_verif_gen_val.setText(f'{JMRGverif_generales:,}')
            self.JMRGlbl_verif_gen_sub.setText(f'{JMRGverif_generales} externas' if JMRGverif_generales > 0 else 'Sin registros')
            self.JMRGlbl_eventos_val.setText(f'{JMRGeventos_hoy:,}')
            self.JMRGlbl_eventos_sub.setText(f'Última: {JMRGult_hora}')
            JMRGcarpetas_count = len(JMRGmonitored_paths)
            self.JMRGlbl_carpetas_val.setText(str(JMRGcarpetas_count))
            if JMRGcarpetas_count == 0:
                self.JMRGlbl_archivos_val.setText('0')
                self.JMRGlbl_vault_backups_val.setText('0')
                self.JMRGlbl_aes_gcm_val.setText('0')
                self.JMRGlbl_chacha_val.setText('0')
                self.JMRGlbl_aes_cbc_val.setText('0')
            else:
                JMRGcifrados_exitosos = sum((1 for JMRGl in JMRGlogs if JMRGl[3] == 'CIFRADO' and JMRGl[6] == 'Exitoso'))
                JMRGdescifrados_exitosos = sum((1 for JMRGl in JMRGlogs if JMRGl[3] in ['DECIFRADO', 'DESIFRADO'] and JMRGl[6] == 'Exitoso'))
                JMRGarchivos_protegidos = max(0, JMRGcifrados_exitosos - JMRGdescifrados_exitosos)
                self.JMRGlbl_archivos_val.setText(str(JMRGarchivos_protegidos))
                JMRGvault_dir = getattr(vault_manager, 'JMRGVAULT_BACKUP_DIR', '.vault_protection_backup')
                JMRGvault_files_count = len(os.listdir(JMRGvault_dir)) if os.path.exists(JMRGvault_dir) else 0
                self.JMRGlbl_vault_backups_val.setText(str(JMRGvault_files_count))
                if JMRGarchivos_protegidos == 0:
                    JMRGcnt_aes_gcm = 0
                    JMRGcnt_chacha = 0
                    JMRGcnt_aes_cbc = 0
                else:
                    JMRGcifrados_logs = [JMRGlog for JMRGlog in JMRGlogs if JMRGlog[3] == 'CIFRADO' and JMRGlog[6] == 'Exitoso']
                    JMRGtotal_historico_cifrados = len(JMRGcifrados_logs)
                    if JMRGtotal_historico_cifrados == 0:
                        JMRGcnt_aes_gcm = 0
                        JMRGcnt_chacha = 0
                        JMRGcnt_aes_cbc = 0
                    else:
                        JMRGhist_aes_gcm = sum((1 for JMRGl in JMRGcifrados_logs if 'AES-256-GCM' in str(JMRGl[4])))
                        JMRGhist_chacha = sum((1 for JMRGl in JMRGcifrados_logs if 'ChaCha20-Poly1305' in str(JMRGl[4])))
                        JMRGhist_aes_cbc = sum((1 for JMRGl in JMRGcifrados_logs if 'AES-128-CBC' in str(JMRGl[4])))
                        if JMRGhist_aes_gcm == 0 and JMRGhist_chacha == 0 and (JMRGhist_aes_cbc == 0):
                            JMRGhist_aes_gcm = JMRGtotal_historico_cifrados
                        JMRGratio = JMRGarchivos_protegidos / JMRGtotal_historico_cifrados
                        JMRGcnt_aes_gcm = round(JMRGhist_aes_gcm * JMRGratio)
                        JMRGcnt_chacha = round(JMRGhist_chacha * JMRGratio)
                        JMRGcnt_aes_cbc = round(JMRGhist_aes_cbc * JMRGratio)
                        JMRGdiferencia = JMRGarchivos_protegidos - (JMRGcnt_aes_gcm + JMRGcnt_chacha + JMRGcnt_aes_cbc)
                        if JMRGdiferencia != 0:
                            if JMRGcnt_aes_gcm + JMRGdiferencia >= 0:
                                JMRGcnt_aes_gcm += JMRGdiferencia
                            elif JMRGcnt_chacha + JMRGdiferencia >= 0:
                                JMRGcnt_chacha += JMRGdiferencia
                            else:
                                JMRGcnt_aes_cbc += JMRGdiferencia
                self.JMRGlbl_aes_gcm_val.setText(str(JMRGcnt_aes_gcm))
                self.JMRGlbl_chacha_val.setText(str(JMRGcnt_chacha))
                self.JMRGlbl_aes_cbc_val.setText(str(JMRGcnt_aes_cbc))
            if JMRGalertas > 0:
                self.JMRGalert_banner.setVisible(True)
                self.JMRGlbl_alert_msg.setText(f'Actividad sospechosa detectada ({JMRGalertas} alerta/s)')
            else:
                self.JMRGalert_banner.setVisible(False)
            JMRGeventos_hoy_filtrados = []
            for JMRGev in JMRGultimos_eventos:
                JMRGfecha_ev = str(JMRGev[0])
                if JMRGfecha_ev == JMRGtoday_date:
                    JMRGtipo_ev = str(JMRGev[2]).upper()
                    JMRGdetalle_ev = str(JMRGev[3]).lower()
                    if 'MONITOREO' in JMRGtipo_ev or 'ELIMINACI' in JMRGtipo_ev or 'MODIFICACI' in JMRGtipo_ev:
                        if '.enc' in JMRGdetalle_ev or 'python' in JMRGdetalle_ev or 'securevault' in JMRGdetalle_ev:
                            continue
                    JMRGeventos_hoy_filtrados.append(JMRGev)
            self.JMRGtable.setUpdatesEnabled(False)
            self.JMRGtable.setRowCount(len(JMRGeventos_hoy_filtrados))
            JMRGis_light = self.JMRGcurrent_theme == 'light'
            for JMRGrow, JMRGevent in enumerate(JMRGeventos_hoy_filtrados):
                JMRGfecha, JMRGhora, JMRGtipo, JMRGarchivo, JMRGestado = JMRGevent
                JMRGitem_tipo = QTableWidgetItem(JMRGtipo)
                JMRGitem_tipo.setToolTip(f'Acción: {JMRGtipo}')
                if JMRGtipo == 'CIFRADO':
                    JMRGitem_tipo.setForeground(QColor('#0078d4' if JMRGis_light else '#00f2fe'))
                elif JMRGtipo in ['ALERTA', 'BLOQUEADO']:
                    JMRGitem_tipo.setForeground(QColor('#d32f2f' if JMRGis_light else '#ff5252'))
                elif JMRGtipo in ['DECIFRADO', 'DESIFRADO']:
                    JMRGitem_tipo.setForeground(QColor('#c026d3' if JMRGis_light else '#ff4081'))
                else:
                    JMRGitem_tipo.setForeground(QColor('#059669' if JMRGis_light else '#00e676'))
                JMRGitem_archivo = QTableWidgetItem(JMRGarchivo)
                JMRGitem_archivo.setToolTip(f'Detalle / Ruta completa:\n{JMRGarchivo}')
                JMRGitem_archivo.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
                JMRGitem_estado = QTableWidgetItem(JMRGestado)
                JMRGitem_estado.setToolTip(f'Estado registrado: {JMRGestado}')
                if JMRGestado == 'Exitoso':
                    JMRGitem_estado.setForeground(QColor('#059669' if JMRGis_light else '#00e676'))
                elif JMRGestado == 'Advertencia':
                    JMRGitem_estado.setForeground(QColor('#d97706' if JMRGis_light else '#ffab00'))
                else:
                    JMRGitem_estado.setForeground(QColor('#d32f2f' if JMRGis_light else '#ff5252'))
                self.JMRGtable.setItem(JMRGrow, 0, JMRGitem_tipo)
                self.JMRGtable.setItem(JMRGrow, 1, JMRGitem_archivo)
                self.JMRGtable.setItem(JMRGrow, 2, JMRGitem_estado)
            self.JMRGtable.setUpdatesEnabled(True)
        except Exception as JMRGe:
            print(f'Error cargando dashboard: {JMRGe}')
