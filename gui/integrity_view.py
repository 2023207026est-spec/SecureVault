import os
import sys
import subprocess
import hashlib
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView, QPushButton, QMessageBox, QScrollArea, QSizePolicy, QGridLayout
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor
import database
import vault_manager

class IntegrityView(QWidget):

    def __init__(self):
        super().__init__()
        self.JMRGcurrent_theme = 'light'
        self.JMRGall_records = []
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
        self.JMRGmain_layout.setSpacing(16)
        self.JMRGheader_layout = QHBoxLayout()
        JMRGheader_text = QVBoxLayout()
        self.JMRGtitle = QLabel('Verificación de Integridad')
        self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
        self.JMRGsubtitle = QLabel('Comprueba que los archivos no hayan sido modificados sin autorización.')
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
        self.JMRGcards_container = QWidget()
        self.JMRGcards_grid = QGridLayout(self.JMRGcards_container)
        self.JMRGcards_grid.setContentsMargins(0, 0, 0, 0)
        self.JMRGcards_grid.setSpacing(10)
        self.JMRGlbl_integros_val, self.JMRGcard1, self.JMRGlbl_t1 = self.JMRG_create_metric_card('0', 'Íntegros')
        self.JMRGlbl_mod_val, self.JMRGcard2, self.JMRGlbl_t2 = self.JMRG_create_metric_card('0', 'Modificados / Alerta')
        self.JMRGlbl_sin_verif_val, self.JMRGcard3, self.JMRGlbl_t3 = self.JMRG_create_metric_card('0', 'Sin Verificar')
        self.JMRGcards_list = [self.JMRGcard1, self.JMRGcard2, self.JMRGcard3]
        self.JMRGrearrange_cards(self.width())
        self.JMRGmain_layout.addWidget(self.JMRGcards_container)
        self.JMRGtable_title = QLabel('Historial de Integridad de Archivos Comprobados')
        self.JMRGtable_title.setFont(QFont('Segoe UI', 13, QFont.Weight.Bold))
        self.JMRGmain_layout.addWidget(self.JMRGtable_title)
        self.JMRGtxt_search = QLineEdit()
        self.JMRGtxt_search.setPlaceholderText('Buscar por nombre de archivo, ubicación o usuario...')
        self.JMRGtxt_search.setFixedHeight(36)
        self.JMRGtxt_search.setFont(QFont('Segoe UI', 11))
        self.JMRGtxt_search.textChanged.connect(self.JMRGfilter_data)
        self.JMRGmain_layout.addWidget(self.JMRGtxt_search)
        self.JMRGtable_card = QFrame()
        JMRGtable_card_layout = QVBoxLayout(self.JMRGtable_card)
        JMRGtable_card_layout.setContentsMargins(10, 10, 10, 10)
        self.JMRGtable = QTableWidget(0, 6)
        self.JMRGtable.setHorizontalHeaderLabels(['ARCHIVO', 'UBICACIÓN', 'HORA', 'HASH SHA-256', 'ESTADO', 'ACCIÓN'])
        JMRGheader = self.JMRGtable.horizontalHeader()
        JMRGheader.setFixedHeight(34)
        JMRGheader.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        JMRGheader.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.JMRGtable.verticalHeader().setVisible(False)
        self.JMRGtable.verticalHeader().setDefaultSectionSize(42)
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

    def JMRG_create_metric_card(self, JMRGval_str: str, JMRGsub_str: str):
        JMRGcard = QFrame()
        JMRGcard.setFixedHeight(85)
        JMRGcard.setMinimumWidth(150)
        JMRGcard.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        JMRGlayout = QVBoxLayout(JMRGcard)
        JMRGlayout.setContentsMargins(12, 8, 12, 8)
        JMRGlayout.setSpacing(2)
        JMRGval_lbl = QLabel(JMRGval_str)
        JMRGval_lbl.setFont(QFont('Segoe UI', 16, QFont.Weight.Bold))
        JMRGsub_lbl = QLabel(JMRGsub_str)
        JMRGsub_lbl.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        JMRGlayout.addWidget(JMRGval_lbl)
        JMRGlayout.addWidget(JMRGsub_lbl)
        return (JMRGval_lbl, JMRGcard, JMRGsub_lbl)

    def JMRGrearrange_cards(self, JMRGwidth: int):
        for JMRGi in reversed(range(self.JMRGcards_grid.count())):
            JMRGwidget = self.JMRGcards_grid.itemAt(JMRGi).widget()
            if JMRGwidget:
                JMRGwidget.setParent(None)
        JMRGcols = 3
        if JMRGwidth < 600:
            JMRGcols = 1
        elif JMRGwidth < 800:
            JMRGcols = 2
        for JMRGindex, JMRGcard in enumerate(self.JMRGcards_list):
            JMRGrow = JMRGindex // JMRGcols
            JMRGcol = JMRGindex % JMRGcols
            self.JMRGcards_grid.addWidget(JMRGcard, JMRGrow, JMRGcol)

    def resizeEvent(self, JMRGevent):
        super().resizeEvent(JMRGevent)
        JMRGw = JMRGevent.size().width()
        self.JMRGrearrange_cards(JMRGw)
        if JMRGw < 750:
            self.JMRGtitle.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 9))
            self.JMRGtable.setFont(QFont('Segoe UI', 9))
            self.JMRGtxt_search.setFont(QFont('Segoe UI', 10))
        else:
            self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
            self.JMRGtable.setFont(QFont('Segoe UI', 11))
            self.JMRGtxt_search.setFont(QFont('Segoe UI', 11))

    def JMRGset_theme(self, JMRGtheme_key: str):
        self.JMRGcurrent_theme = JMRGtheme_key
        self.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGrefresh_real_data()

    def JMRGapply_theme_style(self, JMRGtheme: str):
        JMRGtooltip_style = '\n            QToolTip {\n                background-color: #111827;\n                color: #ffffff;\n                border: 1px solid #374151;\n                border-radius: 4px;\n                padding: 6px 10px;\n                font-size: 11px;\n            }\n        ' if JMRGtheme != 'light' else '\n            QToolTip {\n                background-color: #ffffff;\n                color: #000000;\n                border: 1px solid #000000;\n                border-radius: 4px;\n                padding: 6px 10px;\n                font-size: 11px;\n            }\n        '
        if JMRGtheme == 'light':
            self.setStyleSheet(f'background-color: #f3f4f6; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: transparent;')
            self.JMRGcards_container.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: transparent; border: none; }\n                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGtable_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGavatar.setStyleSheet('background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            JMRGcard_style = 'background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;'
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            for JMRGcard in self.JMRGcards_list:
                JMRGcard.setStyleSheet(JMRGcard_style)
            self.JMRGlbl_t1.setStyleSheet('color: #059669; background: transparent; border: none;')
            self.JMRGlbl_t2.setStyleSheet('color: #d32f2f; background: transparent; border: none;')
            self.JMRGlbl_t3.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGlbl_integros_val.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_mod_val.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_sin_verif_val.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGtxt_search.setStyleSheet('\n                QLineEdit { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }\n                QLineEdit:focus { border-color: #0078d4; }\n            ')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }\n                QHeaderView::section { background-color: #ffffff; color: #000000; font-weight: bold; border: none; border-bottom: 2px solid #000000; padding-left: 5px; }\n                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 2px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #000000; }\n            ')
        else:
            self.setStyleSheet(f'background-color: #0b0f17; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: #0b0f17;')
            self.JMRGcards_container.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: #0b0f17; border: none; }\n                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }\n                QScrollBar::handle:vertical:hover { background: #00f2fe; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGtable_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGavatar.setStyleSheet('background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            JMRGcard_style = 'background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;'
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            for JMRGcard in self.JMRGcards_list:
                JMRGcard.setStyleSheet(JMRGcard_style)
            self.JMRGlbl_t1.setStyleSheet('color: #00e676; background: transparent; border: none;')
            self.JMRGlbl_t2.setStyleSheet('color: #ff5252; background: transparent; border: none;')
            self.JMRGlbl_t3.setStyleSheet('color: #8fa0c0; background: transparent; border: none;')
            self.JMRGlbl_integros_val.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_mod_val.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_sin_verif_val.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGtxt_search.setStyleSheet('\n                QLineEdit { background-color: #111827; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }\n                QLineEdit:focus { border-color: #00f2fe; }\n            ')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }\n                QHeaderView::section { background-color: #111827; color: #5c6b89; font-weight: bold; border: none; border-bottom: 1px solid #1f293d; padding-left: 5px; }\n                QTableWidget::item { border-bottom: 1px solid #182232; padding: 2px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }\n            ')

    def JMRG_calculate_file_hash(self, JMRGfile_path: str) -> str:
        try:
            JMRGsha256 = hashlib.sha256()
            with open(JMRGfile_path, 'rb') as JMRGf:
                for JMRGchunk in iter(lambda: JMRGf.read(65536), b''):
                    JMRGsha256.update(JMRGchunk)
            return JMRGsha256.hexdigest().upper()
        except Exception:
            return ''

    def JMRGrefresh_real_data(self):
        try:
            JMRGmonitored_folders = database.JMRGget_monitored_folders() if hasattr(database, 'JMRGget_monitored_folders') else []
            if not JMRGmonitored_folders:
                self.JMRGlbl_integros_val.setText('0')
                self.JMRGlbl_mod_val.setText('0')
                self.JMRGlbl_sin_verif_val.setText('0')
                self.JMRGall_records = []
                self.JMRGfilter_data(self.JMRGtxt_search.text())
                return
            JMRGlogs = database.JMRGget_recent_logs(JMRGlimit=300) if hasattr(database, 'JMRGget_recent_logs') else database.JMRGget_all_logs()
            JMRGlatest_hash_map = {}
            for JMRGlog in JMRGlogs:
                JMRG_, JMRGfecha, JMRGhora, JMRGtipo, JMRGdetalle_archivo, JMRGusuario, JMRGestado = JMRGlog
                if 'INTEGRIDAD' in JMRGtipo.upper() or 'HASH' in JMRGtipo.upper() or 'VERIFICACI' in JMRGtipo.upper():
                    if '(SHA256:' in JMRGdetalle_archivo:
                        JMRGparts = JMRGdetalle_archivo.split('(SHA256:')
                        JMRGfn = JMRGparts[0].strip()
                        JMRGraw_h = JMRGparts[1].replace(')', '').strip().upper()
                    else:
                        JMRGfn = JMRGdetalle_archivo.strip()
                        JMRGraw_h = ''
                    JMRGfn_lower = os.path.basename(JMRGfn).lower()
                    if JMRGfn_lower not in JMRGlatest_hash_map:
                        JMRGlatest_hash_map[JMRGfn_lower] = (JMRGraw_h, JMRGhora, JMRGusuario if JMRGusuario else 'Sistema')
            JMRGintegros_count = 0
            JMRGmodificados_count = 0
            JMRGsin_verificar_count = 0
            self.JMRGall_records = []
            for JMRGfolder in JMRGmonitored_folders:
                if os.path.exists(JMRGfolder) and os.path.isdir(JMRGfolder):
                    try:
                        for JMRGroot, JMRG_, JMRGfiles in os.walk(JMRGfolder):
                            for JMRGfile in JMRGfiles:
                                JMRGfull_path = os.path.join(JMRGroot, JMRGfile)
                                JMRGfn_lower = JMRGfile.lower()
                                if JMRGfn_lower in JMRGlatest_hash_map:
                                    JMRGraw_hash, JMRGhora_reg, JMRGusuario_reg = JMRGlatest_hash_map[JMRGfn_lower]
                                    JMRGhash_actual = self.JMRG_calculate_file_hash(JMRGfull_path)
                                    if JMRGraw_hash and JMRGhash_actual and (JMRGhash_actual[:8] != JMRGraw_hash[:8]):
                                        JMRGestado_str = 'Modificado'
                                        JMRGmodificados_count += 1
                                    else:
                                        JMRGestado_str = 'Correcto'
                                        JMRGintegros_count += 1
                                    JMRGhash_display = f'SHA256: {JMRGraw_hash}' if JMRGraw_hash else 'SHA-256 Verificado'
                                    self.JMRGall_records.append((JMRGfile, JMRGfull_path, JMRGhora_reg, JMRGhash_display, JMRGestado_str, JMRGusuario_reg))
                                else:
                                    JMRGsin_verificar_count += 1
                    except Exception:
                        pass
            self.JMRGlbl_integros_val.setText(str(JMRGintegros_count))
            self.JMRGlbl_mod_val.setText(str(JMRGmodificados_count))
            self.JMRGlbl_sin_verif_val.setText(str(JMRGsin_verificar_count))
            self.JMRGfilter_data(self.JMRGtxt_search.text())
        except Exception as JMRGe:
            print(f'Error actualizando vista de integridad: {JMRGe}')

    def JMRGfilter_data(self, JMRGsearch_text):
        JMRGsearch_text = JMRGsearch_text.lower().strip() if isinstance(JMRGsearch_text, str) else ''
        if not JMRGsearch_text:
            self.JMRGrender_table(self.JMRGall_records)
            return
        JMRGfiltered = [JMRGrec for JMRGrec in self.JMRGall_records if JMRGsearch_text in JMRGrec[0].lower() or JMRGsearch_text in JMRGrec[1].lower() or JMRGsearch_text in JMRGrec[5].lower()]
        self.JMRGrender_table(JMRGfiltered)

    def JMRGrender_table(self, JMRGrecords):
        self.JMRGtable.setRowCount(len(JMRGrecords))
        JMRGis_light = self.JMRGcurrent_theme == 'light'
        for JMRGrow, JMRGrec in enumerate(JMRGrecords):
            JMRGarchivo, JMRGfull_path, JMRGhora, JMRGhash_val, JMRGestado, JMRGusuario = JMRGrec
            JMRGfolder_path = os.path.dirname(JMRGfull_path)
            JMRGitem_archivo = QTableWidgetItem(JMRGarchivo)
            JMRGitem_archivo.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
            JMRGitem_archivo.setToolTip(f'Archivo: {JMRGarchivo}')
            JMRGitem_ubicacion = QTableWidgetItem(JMRGfolder_path)
            JMRGitem_ubicacion.setForeground(QColor('#4b5563' if JMRGis_light else '#8fa0c0'))
            JMRGitem_ubicacion.setToolTip(f'Ubicación en disco:\n{JMRGfull_path}')
            JMRGitem_hora = QTableWidgetItem(JMRGhora)
            JMRGitem_hora.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
            JMRGitem_hora.setToolTip(f'Hora de registro: {JMRGhora}')
            JMRGitem_hash = QTableWidgetItem(JMRGhash_val)
            JMRGitem_hash.setForeground(QColor('#0078d4' if JMRGis_light else '#00f2fe'))
            JMRGitem_hash.setToolTip(f'Firma criptográfica:\n{JMRGhash_val}')
            JMRGitem_estado = QTableWidgetItem(JMRGestado)
            JMRGitem_estado.setForeground(QColor('#059669' if JMRGestado == 'Correcto' else '#d32f2f') if JMRGis_light else QColor('#00e676' if JMRGestado == 'Correcto' else '#ff5252'))
            JMRGitem_estado.setToolTip(f'Estado de Integridad: {JMRGestado}')
            self.JMRGtable.setItem(JMRGrow, 0, JMRGitem_archivo)
            self.JMRGtable.setItem(JMRGrow, 1, JMRGitem_ubicacion)
            self.JMRGtable.setItem(JMRGrow, 2, JMRGitem_hora)
            self.JMRGtable.setItem(JMRGrow, 3, JMRGitem_hash)
            self.JMRGtable.setItem(JMRGrow, 4, JMRGitem_estado)
            JMRGaction_widget = QWidget()
            JMRGaction_widget.setStyleSheet('background: transparent; border: none;')
            JMRGaction_layout = QHBoxLayout(JMRGaction_widget)
            JMRGaction_layout.setContentsMargins(4, 0, 4, 0)
            JMRGaction_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
            if JMRGestado == 'Modificado':
                JMRGbtn_restore = QPushButton('Restaurar')
                JMRGbtn_restore.setCursor(Qt.CursorShape.PointingHandCursor)
                JMRGbtn_restore.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
                JMRGbtn_restore.setMinimumWidth(100)
                JMRGbtn_restore.setFixedHeight(26)
                JMRGbtn_restore.setStyleSheet(f"\n                    QPushButton {{\n                        background-color: {('#0078d4' if JMRGis_light else '#122838')};\n                        color: {('#ffffff' if JMRGis_light else '#00f2fe')};\n                        border: none;\n                        border-radius: 4px;\n                        padding: 0px 10px;\n                    }}\n                    QPushButton:hover {{ background-color: {('#106ebe' if JMRGis_light else '#1b384f')}; }}\n                ")
                JMRGbtn_restore.clicked.connect(lambda JMRGchecked, JMRGfile=JMRGarchivo: self.JMRGrestore_file_from_vault(JMRGfile))
                JMRGaction_layout.addWidget(JMRGbtn_restore)
            else:
                JMRGlbl_prot = QLabel('Protegido')
                JMRGlbl_prot.setAlignment(Qt.AlignmentFlag.AlignCenter)
                JMRGlbl_prot.setFont(QFont('Segoe UI', 9))
                JMRGlbl_prot.setStyleSheet(f"color: {('#9ca3af' if JMRGis_light else '#3b495e')}; background: transparent; border: none;")
                JMRGaction_layout.addWidget(JMRGlbl_prot)
            self.JMRGtable.setCellWidget(JMRGrow, 5, JMRGaction_widget)

    def JMRGrestore_file_from_vault(self, JMRGfile_name):
        JMRGreply = QMessageBox.question(self, 'Restaurar desde Bóveda', f"¿Deseas restaurar la versión original intacta de '<b>{JMRGfile_name}</b>' desde la Bóveda?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if JMRGreply == QMessageBox.StandardButton.Yes:
            JMRGsuccess = vault_manager.JMRGrestore_file(JMRGfile_name)
            if JMRGsuccess:
                database.JMRGlog_event('INTEGRIDAD', f'{JMRGfile_name} (Restaurado desde Bóveda)', JMRGusuario='Admin', JMRGestado='Exitoso')
                QMessageBox.information(self, 'Restauración Exitosa', f"El archivo '{JMRGfile_name}' se ha restaurado con éxito.")
                self.JMRGrefresh_real_data()
            else:
                QMessageBox.warning(self, 'Error de Bóveda', f"No se encontró una copia de seguridad en la Bóveda para '{JMRGfile_name}'.")
