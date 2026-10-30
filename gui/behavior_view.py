import os
import time
import psutil
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QPushButton, QSlider, QCheckBox, QTableWidget, QTableWidgetItem, QHeaderView, QFileDialog, QMessageBox, QScrollArea, QSizePolicy
from PyQt6.QtCore import Qt, QTimer, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import database
import vault_manager
from core import file_protector
from core import webcam_capture

class AdvancedFileHandler(FileSystemEventHandler):

    def __init__(self, JMRGcallback_event):
        super().__init__()
        self.JMRGcallback_event = JMRGcallback_event

    def JMRGprocess_event(self, JMRGevent, JMRGevent_type):
        if JMRGevent.is_directory:
            return
        JMRGprocess_name = 'Desconocido'
        JMRGpid = '-'
        try:
            for JMRGproc in psutil.process_iter(['pid', 'name', 'open_files']):
                try:
                    JMRGopen_files = JMRGproc.info.get('open_files')
                    if JMRGopen_files:
                        for JMRGf in JMRGopen_files:
                            if JMRGf.path == JMRGevent.src_path:
                                JMRGprocess_name = JMRGproc.info['name']
                                JMRGpid = JMRGproc.info['pid']
                                break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass
        self.JMRGcallback_event({'path': JMRGevent.src_path, 'dest_path': getattr(JMRGevent, 'dest_path', None), 'type': JMRGevent_type, 'process': JMRGprocess_name, 'pid': JMRGpid, 'timestamp': time.time()})

    def on_created(self, JMRGevent):
        self.JMRGprocess_event(JMRGevent, 'Creación de archivos')

    def on_modified(self, JMRGevent):
        self.JMRGprocess_event(JMRGevent, 'Modificación de archivos')

    def on_deleted(self, JMRGevent):
        self.JMRGprocess_event(JMRGevent, 'Eliminación de archivos')

    def on_moved(self, JMRGevent):
        self.JMRGprocess_event(JMRGevent, 'Renombrado de archivos')

class WatchdogThread(QThread):
    JMRGevent_detected = pyqtSignal(dict)

    def __init__(self, JMRGactive_paths):
        super().__init__()
        self.JMRGactive_paths = JMRGactive_paths
        self.JMRGobserver = None

    def run(self):
        self.JMRGobserver = Observer()
        JMRGhandler = AdvancedFileHandler(self.JMRGhandle_event)
        for JMRGpath in self.JMRGactive_paths:
            if os.path.exists(JMRGpath):
                self.JMRGobserver.schedule(JMRGhandler, JMRGpath, recursive=True)
        self.JMRGobserver.start()
        self.JMRGobserver.join()

    def JMRGhandle_event(self, JMRGdata):
        self.JMRGevent_detected.emit(JMRGdata)

    def JMRGstop(self):
        if self.JMRGobserver and self.JMRGobserver.is_alive():
            self.JMRGobserver.stop()
            self.JMRGobserver.join()
        self.quit()

class BehaviorView(QWidget):

    def __init__(self):
        super().__init__()
        self.JMRGmonitored_folders = []
        self.JMRGmodification_timestamps = []
        self.JMRGwatchdog_thread = None
        self.JMRGcurrent_theme = 'light'
        self.JMRGinit_ui()
        self.JMRGload_folders_from_db()
        self.JMRGtimer = QTimer(self)
        self.JMRGtimer.timeout.connect(lambda: self.JMRGrefresh_real_data())
        self.JMRGtimer.start(3000)

    def JMRGinit_ui(self):
        JMRGroot_layout = QVBoxLayout(self)
        JMRGroot_layout.setContentsMargins(0, 0, 0, 0)
        JMRGroot_layout.setSpacing(0)
        self.JMRGscroll_area = QScrollArea(self)
        self.JMRGscroll_area.setWidgetResizable(True)
        self.JMRGcontainer_widget = QWidget()
        self.JMRGmain_layout = QVBoxLayout(self.JMRGcontainer_widget)
        self.JMRGmain_layout.setContentsMargins(20, 15, 20, 15)
        self.JMRGmain_layout.setSpacing(16)
        self.JMRGheader_layout = QHBoxLayout()
        JMRGheader_text = QVBoxLayout()
        self.JMRGtitle = QLabel('Detección de Comportamiento')
        self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
        self.JMRGtitle.setWordWrap(True)
        self.JMRGsubtitle = QLabel('Supervisa actividades inusuales y administra las reglas de detección.')
        self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
        self.JMRGsubtitle.setWordWrap(True)
        JMRGheader_text.addWidget(self.JMRGtitle)
        JMRGheader_text.addWidget(self.JMRGsubtitle)
        self.JMRGavatar = QLabel('AD')
        self.JMRGavatar.setFixedSize(38, 38)
        self.JMRGavatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGavatar.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGheader_layout.addLayout(JMRGheader_text, stretch=1)
        self.JMRGheader_layout.addSpacing(15)
        self.JMRGheader_layout.addWidget(self.JMRGavatar)
        self.JMRGmain_layout.addLayout(self.JMRGheader_layout)
        self.JMRGtop_body_layout = QHBoxLayout()
        self.JMRGtop_body_layout.setSpacing(16)
        self.JMRGfolders_box = QVBoxLayout()
        JMRGfolders_header = QHBoxLayout()
        self.JMRGf_title = QLabel('Carpetas Monitoreadas')
        self.JMRGf_title.setFont(QFont('Segoe UI', 13, QFont.Weight.Bold))
        self.JMRGbtn_add_folder = QPushButton('+ Agregar Carpeta')
        self.JMRGbtn_add_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_add_folder.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_add_folder.clicked.connect(lambda: self.JMRGadd_folder())
        JMRGfolders_header.addWidget(self.JMRGf_title)
        JMRGfolders_header.addStretch()
        JMRGfolders_header.addWidget(self.JMRGbtn_add_folder)
        self.JMRGfolders_box.addLayout(JMRGfolders_header)
        self.JMRGfolders_container = QVBoxLayout()
        self.JMRGfolders_container.setSpacing(8)
        self.JMRGfolders_box.addLayout(self.JMRGfolders_container)
        self.JMRGfolders_box.addStretch()
        self.JMRGtop_body_layout.addLayout(self.JMRGfolders_box, stretch=3)
        self.JMRGthreshold_card = QFrame()
        self.JMRGthreshold_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        JMRGt_layout = QVBoxLayout(self.JMRGthreshold_card)
        JMRGt_layout.setSpacing(8)
        self.JMRGt_title = QLabel('Umbrales de Alerta')
        self.JMRGt_title.setFont(QFont('Segoe UI', 12, QFont.Weight.Bold))
        JMRGt_layout.addWidget(self.JMRGt_title)
        JMRGmod_row = QHBoxLayout()
        self.JMRGlbl_mod_t = QLabel('Modificaciones / min')
        self.JMRGlbl_mod_t.setFont(QFont('Segoe UI', 10))
        self.JMRGlbl_slider_val = QLabel('30')
        self.JMRGlbl_slider_val.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        JMRGmod_row.addWidget(self.JMRGlbl_mod_t)
        JMRGmod_row.addStretch()
        JMRGmod_row.addWidget(self.JMRGlbl_slider_val)
        JMRGt_layout.addLayout(JMRGmod_row)
        self.JMRGslider = QSlider(Qt.Orientation.Horizontal)
        self.JMRGslider.setMinimum(5)
        self.JMRGslider.setMaximum(100)
        self.JMRGslider.setValue(30)
        self.JMRGslider.valueChanged.connect(lambda JMRGv: self.JMRGlbl_slider_val.setText(str(JMRGv)))
        JMRGt_layout.addWidget(self.JMRGslider)
        JMRGslider_limits = QHBoxLayout()
        self.JMRGlbl_min = QLabel('5')
        self.JMRGlbl_max = QLabel('100')
        JMRGslider_limits.addWidget(self.JMRGlbl_min)
        JMRGslider_limits.addStretch()
        JMRGslider_limits.addWidget(self.JMRGlbl_max)
        JMRGt_layout.addLayout(JMRGslider_limits)
        JMRGblock_row = QHBoxLayout()
        JMRGblock_text = QVBoxLayout()
        self.JMRGlbl_b_title = QLabel('Bloqueo automático')
        self.JMRGlbl_b_title.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGlbl_b_sub = QLabel('Bloquear bóveda al superar umbral')
        self.JMRGlbl_b_sub.setFont(QFont('Segoe UI', 9))
        JMRGblock_text.addWidget(self.JMRGlbl_b_title)
        JMRGblock_text.addWidget(self.JMRGlbl_b_sub)
        self.JMRGchk_auto_block = QCheckBox()
        self.JMRGchk_auto_block.setCursor(Qt.CursorShape.PointingHandCursor)
        JMRGblock_row.addLayout(JMRGblock_text)
        JMRGblock_row.addStretch()
        JMRGblock_row.addWidget(self.JMRGchk_auto_block)
        JMRGt_layout.addLayout(JMRGblock_row)
        self.JMRGlbl_ev_title = QLabel('EVENTOS MONITOREADOS')
        self.JMRGlbl_ev_title.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
        JMRGt_layout.addWidget(self.JMRGlbl_ev_title)
        self.JMRGevents_labels = []
        JMRGevents_list = ['Creación de archivos', 'Modificación de archivos', 'Eliminación de archivos', 'Renombrado de archivos']
        for JMRGev in JMRGevents_list:
            JMRGlbl_item = QLabel(f'• {JMRGev}')
            JMRGlbl_item.setFont(QFont('Segoe UI', 10))
            JMRGt_layout.addWidget(JMRGlbl_item)
            self.JMRGevents_labels.append(JMRGlbl_item)
        self.JMRGtop_body_layout.addWidget(self.JMRGthreshold_card, stretch=2)
        self.JMRGmain_layout.addLayout(self.JMRGtop_body_layout)
        JMRGact_header = QHBoxLayout()
        self.JMRGact_title = QLabel('Actividad Sospechosa Detectada')
        self.JMRGact_title.setFont(QFont('Segoe UI', 13, QFont.Weight.Bold))
        self.JMRGlbl_alerts_count = QLabel('hoy _ 0 Alertas')
        self.JMRGlbl_alerts_count.setFont(QFont('Segoe UI', 10))
        JMRGact_header.addWidget(self.JMRGact_title)
        JMRGact_header.addStretch()
        JMRGact_header.addWidget(self.JMRGlbl_alerts_count)
        self.JMRGmain_layout.addLayout(JMRGact_header)
        self.JMRGtable_card = QFrame()
        self.JMRGtable_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        JMRGtable_card_layout = QVBoxLayout(self.JMRGtable_card)
        JMRGtable_card_layout.setContentsMargins(10, 10, 10, 10)
        self.JMRGtable = QTableWidget(0, 5)
        self.JMRGtable.setHorizontalHeaderLabels(['HORA', 'ARCHIVO', 'TIPO DE MONITOREO', 'NIVEL', 'ACCIÓN'])
        JMRGheader = self.JMRGtable.horizontalHeader()
        JMRGheader.setFixedHeight(34)
        JMRGheader.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        JMRGheader.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.JMRGtable.setColumnWidth(0, 85)
        self.JMRGtable.setColumnWidth(1, 160)
        self.JMRGtable.setColumnWidth(3, 80)
        self.JMRGtable.setColumnWidth(4, 150)
        self.JMRGtable.verticalHeader().setVisible(False)
        self.JMRGtable.verticalHeader().setDefaultSectionSize(40)
        self.JMRGtable.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.JMRGtable.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.JMRGtable.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.JMRGtable.setShowGrid(False)
        JMRGtable_card_layout.addWidget(self.JMRGtable)
        self.JMRGmain_layout.addWidget(self.JMRGtable_card, stretch=1)
        self.JMRGscroll_area.setWidget(self.JMRGcontainer_widget)
        JMRGroot_layout.addWidget(self.JMRGscroll_area)
        self.JMRGapply_theme_style('light')
        self.JMRGrefresh_real_data()

    def JMRGshow_themed_message(self, JMRGicon, JMRGtitle, JMRGtext, JMRGbuttons=QMessageBox.StandardButton.Ok):
        JMRGmsg = QMessageBox(self)
        JMRGmsg.setIcon(JMRGicon)
        JMRGmsg.setWindowTitle(JMRGtitle)
        JMRGmsg.setText(JMRGtext)
        JMRGmsg.setStandardButtons(JMRGbuttons)
        if self.JMRGcurrent_theme == 'light':
            JMRGmsg.setStyleSheet('\n                QMessageBox { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; }\n                QLabel { color: #000000; font-size: 11px; }\n                QPushButton { background-color: #0078d4; color: #ffffff; border: none; border-radius: 4px; padding: 6px 16px; font-weight: bold; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
        else:
            JMRGmsg.setStyleSheet('\n                QMessageBox { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; }\n                QLabel { color: #ffffff; font-size: 11px; }\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 6px 16px; font-weight: bold; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
        return JMRGmsg.exec()

    def JMRGshow_themed_question(self, JMRGtitle, JMRGtext):
        JMRGmsg = QMessageBox(self)
        JMRGmsg.setIcon(QMessageBox.Icon.Question)
        JMRGmsg.setWindowTitle(JMRGtitle)
        JMRGmsg.setText(JMRGtext)
        JMRGmsg.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if self.JMRGcurrent_theme == 'light':
            JMRGmsg.setStyleSheet('\n                QMessageBox { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; }\n                QLabel { color: #000000; font-size: 11px; }\n                QPushButton { background-color: #0078d4; color: #ffffff; border: none; border-radius: 4px; padding: 6px 16px; font-weight: bold; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
        else:
            JMRGmsg.setStyleSheet('\n                QMessageBox { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; }\n                QLabel { color: #ffffff; font-size: 11px; }\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 6px 16px; font-weight: bold; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
        return JMRGmsg.exec()

    def resizeEvent(self, JMRGevent):
        super().resizeEvent(JMRGevent)
        JMRGw = JMRGevent.size().width()
        if JMRGw < 750:
            self.JMRGtitle.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 9))
            self.JMRGtable.setFont(QFont('Segoe UI', 9))
            self.JMRGtop_body_layout.setDirection(QHBoxLayout.Direction.TopToBottom)
        else:
            self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
            self.JMRGtable.setFont(QFont('Segoe UI', 11))
            self.JMRGtop_body_layout.setDirection(QHBoxLayout.Direction.LeftToRight)

    def JMRGset_theme(self, JMRGtheme_key):
        self.JMRGcurrent_theme = JMRGtheme_key
        self.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGrender_folders()
        self.JMRGrefresh_real_data()

    def JMRGapply_theme_style(self, JMRGtheme):
        JMRGtooltip_style = '\n            QToolTip { background-color: #111827; color: #ffffff; border: 1px solid #374151; border-radius: 4px; padding: 6px 10px; font-size: 11px; }\n        ' if JMRGtheme != 'light' else '\n            QToolTip { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; border-radius: 4px; padding: 6px 10px; font-size: 11px; }\n        '
        if JMRGtheme == 'light':
            self.setStyleSheet(f'background-color: #f3f4f6; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: transparent; border: none; }\n                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGf_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGact_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_alerts_count.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGbtn_add_folder.setStyleSheet('\n                QPushButton { background-color: #0078d4; color: #ffffff; border: none; border-radius: 6px; padding: 4px 12px; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
            self.JMRGavatar.setStyleSheet('background-color: #0078d4; color: #ffffff; border: none; border-radius: 8px;')
            JMRGcard_style = 'background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px;'
            self.JMRGthreshold_card.setStyleSheet(f'QFrame {{ {JMRGcard_style} padding: 12px; }}')
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            self.JMRGt_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_mod_t.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGlbl_slider_val.setStyleSheet('color: #0078d4; background: transparent; border: none;')
            self.JMRGlbl_min.setStyleSheet('color: #6b7280; background: transparent; border: none;')
            self.JMRGlbl_max.setStyleSheet('color: #6b7280; background: transparent; border: none;')
            self.JMRGlbl_b_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_b_sub.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGlbl_ev_title.setStyleSheet('color: #000000; background: transparent; margin-top: 4px; border: none;')
            for JMRGev_lbl in self.JMRGevents_labels:
                JMRGev_lbl.setStyleSheet('color: #059669; background: transparent; border: none;')
            self.JMRGslider.setStyleSheet('\n                QSlider::groove:horizontal { height: 4px; background: #e5e7eb; border-radius: 2px; }\n                QSlider::sub-page:horizontal { background: #0078d4; border-radius: 2px; }\n                QSlider::handle:horizontal { background: #0078d4; width: 14px; height: 14px; margin: -5px 0; border-radius: 7px; }\n            ')
            self.JMRGchk_auto_block.setStyleSheet('\n                QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #cbd5e1; border-radius: 4px; background-color: #ffffff; }\n                QCheckBox::indicator:checked { background-color: #0078d4; border: 1px solid #0078d4; image: url(none); }\n            ')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }\n                QHeaderView::section { background-color: #ffffff; color: #000000; font-weight: bold; border: none; border-bottom: 1px solid #e2e8f0; padding-left: 4px; }\n                QTableWidget::item { border-bottom: 1px solid #f1f5f9; padding: 4px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #000000; }\n            ')
        else:
            self.setStyleSheet(f'background-color: #0b0f17; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: #0b0f17;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: #0b0f17; border: none; }\n                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }\n                QScrollBar::handle:vertical:hover { background: #00f2fe; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGf_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGact_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_alerts_count.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGbtn_add_folder.setStyleSheet('\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 12px; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
            self.JMRGavatar.setStyleSheet('background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            JMRGcard_style = 'background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;'
            self.JMRGthreshold_card.setStyleSheet(f'QFrame {{ {JMRGcard_style} padding: 12px; }}')
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            self.JMRGt_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_mod_t.setStyleSheet('color: #8fa0c0; background: transparent; border: none;')
            self.JMRGlbl_slider_val.setStyleSheet('color: #00f2fe; background: transparent; border: none;')
            self.JMRGlbl_min.setStyleSheet('color: #5c6b89; background: transparent; border: none;')
            self.JMRGlbl_max.setStyleSheet('color: #5c6b89; background: transparent; border: none;')
            self.JMRGlbl_b_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_b_sub.setStyleSheet('color: #5c6b89; background: transparent; border: none;')
            self.JMRGlbl_ev_title.setStyleSheet('color: #5c6b89; background: transparent; margin-top: 4px; border: none;')
            for JMRGev_lbl in self.JMRGevents_labels:
                JMRGev_lbl.setStyleSheet('color: #00e6a8; background: transparent; border: none;')
            self.JMRGslider.setStyleSheet('\n                QSlider::groove:horizontal { height: 4px; background: #1f293d; border-radius: 2px; }\n                QSlider::sub-page:horizontal { background: #00f2fe; border-radius: 2px; }\n                QSlider::handle:horizontal { background: #00f2fe; width: 14px; height: 14px; margin: -5px 0; border-radius: 7px; }\n            ')
            self.JMRGchk_auto_block.setStyleSheet('\n                QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #1f293d; border-radius: 4px; background-color: #0b111e; }\n                QCheckBox::indicator:checked { background-color: #00f2fe; border: 1px solid #00f2fe; image: url(none); }\n            ')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }\n                QHeaderView::section { background-color: #111827; color: #5c6b89; font-weight: bold; border: none; border-bottom: 1px solid #1f293d; padding-left: 4px; }\n                QTableWidget::item { border-bottom: 1px solid #182232; padding: 4px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }\n            ')

    def JMRGload_folders_from_db(self):
        JMRGsaved_paths = database.JMRGget_monitored_folders()
        self.JMRGmonitored_folders = []
        for JMRGpath in JMRGsaved_paths:
            self.JMRGmonitored_folders.append({'path': JMRGpath, 'status': 'Activo', 'warning': False})
        self.JMRGrender_folders()
        self.JMRGupdate_watcher_paths()

    def JMRGadd_folder(self):
        JMRGfolder = QFileDialog.getExistingDirectory(self, 'Seleccionar Carpeta para Monitorear')
        if JMRGfolder:
            JMRGsuccess = database.JMRGadd_monitored_folder(JMRGfolder)
            if JMRGsuccess:
                self.JMRGload_folders_from_db()
            else:
                self.JMRGshow_themed_message(QMessageBox.Icon.Information, 'Atención', 'La carpeta ya está registrada en la lista.')

    def JMRGremove_folder(self, JMRGfolder_path):
        JMRGreply = self.JMRGshow_themed_question('Remover Monitoreo', f'¿Deseas remover de la lista la carpeta:\n<b>{JMRGfolder_path}</b>?\n\n(Se restablecerán los permisos de acceso en el explorador).')
        if JMRGreply == QMessageBox.StandardButton.Yes:
            try:
                JMRGunlock_fn = getattr(file_protector, 'JMRGunlock_folder_immunologically', getattr(file_protector, 'unlock_folder_immunologically', None))
                if JMRGunlock_fn:
                    JMRGunlock_fn(JMRGfolder_path)
            except Exception as JMRGe:
                print(f'Error removiendo protección inmunológica: {JMRGe}')
            database.JMRGremove_monitored_folder(JMRGfolder_path)
            self.JMRGload_folders_from_db()

    def JMRGrender_folders(self):
        while self.JMRGfolders_container.count():
            JMRGitem = self.JMRGfolders_container.takeAt(0)
            if JMRGitem.widget():
                JMRGitem.widget().deleteLater()
        JMRGis_light = self.JMRGcurrent_theme == 'light'
        if not self.JMRGmonitored_folders:
            JMRGempty_lbl = QLabel("No hay carpetas en monitoreo. Haz clic en '+ Agregar Carpeta'.")
            JMRGempty_lbl.setStyleSheet('color: #4b5563;' if JMRGis_light else 'color: #5c6b89;' + ' font-size: 11px; background: transparent; padding: 10px 0;')
            self.JMRGfolders_container.addWidget(JMRGempty_lbl)
            return
        for JMRGidx, JMRGitem in enumerate(self.JMRGmonitored_folders):
            JMRGrow_frame = QFrame()
            JMRGrow_frame.setMinimumHeight(38)
            if JMRGis_light:
                JMRGrow_frame.setStyleSheet('QFrame { background-color: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; }')
            else:
                JMRGrow_frame.setStyleSheet('QFrame { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; }')
            JMRGr_layout = QHBoxLayout(JMRGrow_frame)
            JMRGr_layout.setContentsMargins(10, 4, 10, 4)
            JMRGlbl_path = QLabel(JMRGitem['path'])
            JMRGlbl_path.setWordWrap(True)
            if JMRGis_light:
                JMRGpath_color = '#d97706' if JMRGitem['warning'] else '#000000'
            else:
                JMRGpath_color = '#ffb300' if JMRGitem['warning'] else '#ffffff'
            JMRGlbl_path.setStyleSheet(f'color: {JMRGpath_color}; font-size: 11px; background: transparent; border: none;')
            JMRGr_layout.addWidget(JMRGlbl_path, stretch=1)
            JMRGbtn_del = QPushButton('Eliminar')
            JMRGbtn_del.setCursor(Qt.CursorShape.PointingHandCursor)
            JMRGbtn_del.setStyleSheet(f"\n                QPushButton {{ background-color: transparent; color: {('#d32f2f' if JMRGis_light else '#ff5252')}; border: none; font-size: 11px; }}\n                QPushButton:hover {{ text-decoration: underline; }}\n            ")
            JMRGbtn_del.clicked.connect(lambda JMRG_, JMRGp=JMRGitem['path']: self.JMRGremove_folder(JMRGp))
            JMRGbtn_status = QPushButton(JMRGitem['status'])
            JMRGbtn_status.setFixedWidth(70)
            JMRGbtn_status.setFixedHeight(24)
            JMRGbtn_status.setCursor(Qt.CursorShape.PointingHandCursor)
            if JMRGitem['status'] == 'Activo':
                JMRGbtn_status.setStyleSheet(f"\n                    QPushButton {{ background-color: {('#0078d4' if JMRGis_light else '#122232')}; color: #ffffff; border: none; border-radius: 4px; font-size: 10px; font-weight: bold; }}\n                ")
            else:
                JMRGbtn_status.setStyleSheet(f"\n                    QPushButton {{ background-color: {('#e5e7eb' if JMRGis_light else '#151d2a')}; color: {('#374151' if JMRGis_light else '#5c6b89')}; border: none; border-radius: 4px; font-size: 10px; }}\n                ")
            JMRGbtn_status.clicked.connect(lambda JMRG_, JMRGi=JMRGidx: self.JMRGtoggle_folder_status(JMRGi))
            JMRGr_layout.addWidget(JMRGbtn_status)
            JMRGr_layout.addWidget(JMRGbtn_del)
            self.JMRGfolders_container.addWidget(JMRGrow_frame)

    def JMRGtoggle_folder_status(self, JMRGindex):
        JMRGcurr = self.JMRGmonitored_folders[JMRGindex]['status']
        self.JMRGmonitored_folders[JMRGindex]['status'] = 'Pausado' if JMRGcurr == 'Activo' else 'Activo'
        self.JMRGrender_folders()
        self.JMRGupdate_watcher_paths()

    def JMRGupdate_watcher_paths(self):
        if self.JMRGwatchdog_thread:
            self.JMRGwatchdog_thread.JMRGstop()
        JMRGactive_paths = [JMRGf['path'] for JMRGf in self.JMRGmonitored_folders if JMRGf['status'] == 'Activo' and os.path.exists(JMRGf['path'])]
        if JMRGactive_paths:
            self.JMRGwatchdog_thread = WatchdogThread(JMRGactive_paths)
            self.JMRGwatchdog_thread.JMRGevent_detected.connect(lambda JMRGdata: self.JMRGprocess_watchdog_event(JMRGdata))
            self.JMRGwatchdog_thread.start()

    def JMRGprocess_watchdog_event(self, JMRGdata):
        JMRGnow = time.time()
        JMRGfilepath = JMRGdata['path']
        JMRGevent_type = JMRGdata['type']
        if JMRGevent_type in ['Creación de archivos', 'Modificación de archivos']:
            if os.path.exists(JMRGfilepath):
                JMRGvault_save_fn = getattr(vault_manager, 'JMRGsave_to_vault_backup', getattr(vault_manager, 'save_to_vault_backup', None))
                if JMRGvault_save_fn:
                    JMRGvault_save_fn(JMRGfilepath)
        self.JMRGmodification_timestamps.append(JMRGnow)
        self.JMRGmodification_timestamps = [JMRGt for JMRGt in self.JMRGmodification_timestamps if JMRGnow - JMRGt <= 60]
        JMRGthreshold = self.JMRGslider.value()
        JMRGcount_last_minute = len(self.JMRGmodification_timestamps)
        JMRGprocess = JMRGdata['process']
        JMRGpid = JMRGdata['pid']
        JMRGext = os.path.splitext(JMRGfilepath)[1].lower()
        JMRGsuspicious_extensions = ['.locked', '.crypto', '.ransom', '.crypted']
        JMRGis_suspicious_ext = JMRGext in JMRGsuspicious_extensions
        for JMRGf in self.JMRGmonitored_folders:
            if JMRGf['path'] in JMRGfilepath:
                JMRGf['warning'] = True
        self.JMRGrender_folders()
        if JMRGcount_last_minute >= JMRGthreshold or JMRGis_suspicious_ext or 'Eliminación' in JMRGevent_type:
            JMRGlevel = 'ALERTA'
            if JMRGis_suspicious_ext:
                JMRGevent_title = 'RANSOMWARE DETECTADO'
            elif 'Eliminación' in JMRGevent_type:
                JMRGevent_title = 'ELIMINACION DE ARCHIVO'
            else:
                JMRGevent_title = 'ALERTA UMBRAL SUPERADO'
            try:
                JMRGwebcam_fn = getattr(webcam_capture, 'JMRGcapture_snapshot_async', getattr(webcam_capture, 'capture_snapshot_async', None))
                if JMRGwebcam_fn:
                    JMRGwebcam_fn()
            except Exception as JMRGe:
                print(f'Error activando captura de webcam: {JMRGe}')
            if self.JMRGchk_auto_block.isChecked():
                JMRGevent_title = 'BLOQUEO AUTOMÁTICO BÓVEDA'
                JMRGvault_lock_fn = getattr(vault_manager, 'JMRGlock_vault', getattr(vault_manager, 'lock_vault', None))
                if JMRGvault_lock_fn:
                    JMRGvault_lock_fn()
        else:
            JMRGlevel = 'Advertencia'
            JMRGevent_title = f'MONITOREO: {JMRGevent_type.upper()}'
        JMRGdetalle = f'{JMRGfilepath} | Proc: {JMRGprocess} (PID: {JMRGpid})'
        if JMRGdata.get('dest_path'):
            JMRGdetalle += f" -> {JMRGdata['dest_path']}"
        try:
            try:
                JMRGusuario_actual = os.getlogin()
            except Exception:
                JMRGusuario_actual = 'Sistema'
            database.JMRGlog_event(JMRGtipo=JMRGevent_title, JMRGdetalle_archivo=JMRGdetalle, JMRGusuario=JMRGusuario_actual, JMRGestado=JMRGlevel)
        except Exception as JMRGe:
            print(f'Error registrando evento en la BD: {JMRGe}')
        self.JMRGrefresh_real_data()

    def JMRGrefresh_real_data(self):
        try:
            JMRGlogs = database.JMRGget_recent_logs(JMRGlimit=50) if hasattr(database, 'JMRGget_recent_logs') else database.JMRGget_all_logs()
            JMRGalerts = [JMRGl for JMRGl in JMRGlogs if ('MONITOREO' in JMRGl[3] or 'ALERTA' in JMRGl[3] or 'BLOQUEO' in JMRGl[3] or ('RANSOMWARE' in JMRGl[3]) or ('ELIMINACION' in JMRGl[3]) or (JMRGl[6] in ['Advertencia', 'ALERTA', 'Bloqueado', 'Error'])) and JMRGl[3] not in ['DECIFRADO', 'DESIFRADO']]
            self.JMRGlbl_alerts_count.setText(f'hoy _ {len(JMRGalerts)} Alertas')
            self.JMRGtable.setRowCount(len(JMRGalerts))
            JMRGis_light = self.JMRGcurrent_theme == 'light'
            for JMRGrow, JMRGlog in enumerate(reversed(JMRGalerts)):
                JMRGhora = JMRGlog[2]
                JMRGtipo = JMRGlog[3]
                JMRGarchivo_detalle = JMRGlog[4]
                JMRGestado = JMRGlog[6]
                JMRGfile_path_clean = JMRGarchivo_detalle.split(' | ')[0]
                JMRGfile_name = os.path.basename(JMRGfile_path_clean)
                JMRGitem_hora = QTableWidgetItem(f'{JMRGhora}')
                JMRGitem_hora.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
                JMRGitem_hora.setToolTip(f'Hora de detección: {JMRGhora}')
                JMRGitem_archivo = QTableWidgetItem(f'{JMRGfile_name}')
                JMRGitem_archivo.setForeground(QColor('#0078d4' if JMRGis_light else '#00f2fe'))
                JMRGitem_archivo.setToolTip(f'Archivo: {JMRGfile_name}\nRuta original:\n{JMRGfile_path_clean}')
                JMRGitem_tipo = QTableWidgetItem(f'{JMRGtipo}')
                JMRGitem_tipo.setForeground(QColor('#4b5563' if JMRGis_light else '#8fa0c0'))
                JMRGitem_tipo.setToolTip(f'Evento: {JMRGtipo}')
                JMRGlevel_text = 'Alta' if JMRGestado in ['ALERTA', 'Bloqueado', 'Error'] or 'ELIMINACION' in JMRGtipo or 'RANSOMWARE' in JMRGtipo else 'Media'
                JMRGlevel_lbl = QLabel(JMRGlevel_text)
                JMRGlevel_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                if JMRGis_light:
                    JMRGlevel_color = '#d32f2f' if JMRGlevel_text == 'Alta' else '#d97706'
                    JMRGbg_color = '#fee2e2' if JMRGlevel_text == 'Alta' else '#fef3c7'
                else:
                    JMRGlevel_color = '#ff5252' if JMRGlevel_text == 'Alta' else '#ffb300'
                    JMRGbg_color = '#38181a' if JMRGlevel_text == 'Alta' else '#382d18'
                JMRGlevel_lbl.setStyleSheet(f'\n                    QLabel {{\n                        color: {JMRGlevel_color}; background-color: {JMRGbg_color};\n                        border-radius: 6px; font-size: 10px; font-weight: bold; padding: 2px 6px;\n                    }}\n                ')
                JMRGaction_widget = QWidget()
                JMRGaction_widget.setStyleSheet('background: transparent; border: none;')
                JMRGaction_layout = QHBoxLayout(JMRGaction_widget)
                JMRGaction_layout.setContentsMargins(2, 0, 2, 0)
                JMRGaction_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
                if ('ELIMINACION' in JMRGtipo or 'RANSOMWARE' in JMRGtipo or JMRGlevel_text == 'Alta') and JMRGtipo not in ['DECIFRADO', 'DESIFRADO']:
                    JMRGbtn_restore = QPushButton('Restaurar Bóveda')
                    JMRGbtn_restore.setCursor(Qt.CursorShape.PointingHandCursor)
                    JMRGbtn_restore.setFixedWidth(125)
                    JMRGbtn_restore.setFixedHeight(26)
                    JMRGbtn_restore.setStyleSheet(f"\n                        QPushButton {{\n                            background-color: {('#0078d4' if JMRGis_light else '#122838')};\n                            color: {('#ffffff' if JMRGis_light else '#00f2fe')};\n                            border: none;\n                            border-radius: 4px; font-size: 10px; font-weight: bold;\n                        }}\n                        QPushButton:hover {{ background-color: {('#106ebe' if JMRGis_light else '#1b384f')}; }}\n                    ")
                    JMRGbtn_restore.clicked.connect(lambda JMRG_, JMRGf=JMRGfile_name: self.JMRGrestore_from_vault(JMRGf))
                    JMRGaction_layout.addWidget(JMRGbtn_restore)
                else:
                    JMRGlbl_prot = QLabel('Protegido')
                    JMRGlbl_prot.setAlignment(Qt.AlignmentFlag.AlignCenter)
                    JMRGlbl_prot.setStyleSheet(f"color: {('#9ca3af' if JMRGis_light else '#3b495e')}; background: transparent; font-size: 10px;")
                    JMRGaction_layout.addWidget(JMRGlbl_prot)
                self.JMRGtable.setItem(JMRGrow, 0, JMRGitem_hora)
                self.JMRGtable.setItem(JMRGrow, 1, JMRGitem_archivo)
                self.JMRGtable.setItem(JMRGrow, 2, JMRGitem_tipo)
                self.JMRGtable.setCellWidget(JMRGrow, 3, JMRGlevel_lbl)
                self.JMRGtable.setCellWidget(JMRGrow, 4, JMRGaction_widget)
        except Exception as JMRGe:
            print(f'Error cargando eventos de comportamiento: {JMRGe}')

    def JMRGrestore_from_vault(self, JMRGfile_name):
        self.JMRGtimer.stop()
        try:
            JMRGreply = self.JMRGshow_themed_question('Restauración de Seguridad', f"¿Deseas restaurar la versión original de '<b>{JMRGfile_name}</b>' desde la Bóveda de Respaldo?")
            if JMRGreply == QMessageBox.StandardButton.Yes:
                JMRGrestore_fn = getattr(vault_manager, 'JMRGrestore_file', getattr(vault_manager, 'restore_file', None))
                JMRGsuccess = JMRGrestore_fn(JMRGfile_name) if JMRGrestore_fn else False
                if JMRGsuccess:
                    database.JMRGlog_event('INTEGRIDAD', f'{JMRGfile_name} (Restaurado desde Bóveda)', JMRGusuario='Admin', JMRGestado='Exitoso')
                    self.JMRGshow_themed_message(QMessageBox.Icon.Information, 'Restauración Completada', f"El archivo '{JMRGfile_name}' ha sido restaurado con éxito en su carpeta original.")
                else:
                    self.JMRGshow_themed_message(QMessageBox.Icon.Warning, 'Atención', f"No se encontró un respaldo disponible en la Bóveda para '{JMRGfile_name}'.")
        except Exception as JMRGe:
            print(f'Error durante la restauración desde behavior_view: {JMRGe}')
            self.JMRGshow_themed_message(QMessageBox.Icon.Critical, 'Error Inesperado', f'Ocurrió un problema al procesar la restauración:\n{JMRGe}')
        finally:
            self.JMRGrefresh_real_data()
            self.JMRGtimer.start(1500)