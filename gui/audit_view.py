import csv
from datetime import datetime
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView, QPushButton, QMessageBox, QFileDialog, QScrollArea, QGridLayout
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor
import database

class AuditView(QWidget):

    def __init__(self):
        super().__init__()
        self.JMRGall_logs = []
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
        self.JMRGtitle = QLabel('Auditoría y Registro de Eventos')
        self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
        self.JMRGsubtitle = QLabel('Registro centralizado de actividad, comportamientos sospechosos y acciones del sistema.')
        self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
        JMRGheader_text.addWidget(self.JMRGtitle)
        JMRGheader_text.addWidget(self.JMRGsubtitle)
        self.JMRGbtn_export = QPushButton('Exportar Reporte (CSV)')
        self.JMRGbtn_export.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_export.setFixedHeight(36)
        self.JMRGbtn_export.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_export.clicked.connect(self.JMRGexport_csv)
        self.JMRGavatar = QLabel('AD')
        self.JMRGavatar.setFixedSize(38, 38)
        self.JMRGavatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGavatar.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGheader_layout.addLayout(JMRGheader_text)
        self.JMRGheader_layout.addStretch()
        self.JMRGheader_layout.addWidget(self.JMRGbtn_export)
        self.JMRGheader_layout.addSpacing(8)
        self.JMRGheader_layout.addWidget(self.JMRGavatar)
        self.JMRGmain_layout.addLayout(self.JMRGheader_layout)
        self.JMRGcards_container = QWidget()
        self.JMRGcards_grid = QGridLayout(self.JMRGcards_container)
        self.JMRGcards_grid.setContentsMargins(0, 0, 0, 0)
        self.JMRGcards_grid.setSpacing(10)
        self.JMRGlbl_total_val, self.JMRGcard1, self.JMRGlbl_c1 = self.JMRG_create_card('Total hoy', '0')
        self.JMRGlbl_cifrados_val, self.JMRGcard2, self.JMRGlbl_c2 = self.JMRG_create_card('Cifrados / Cambios', '0')
        self.JMRGlbl_alertas_val, self.JMRGcard3, self.JMRGlbl_c3 = self.JMRG_create_card('Alertas / Amenazas', '0')
        self.JMRGlbl_integridad_val, self.JMRGcard4, self.JMRGlbl_c4 = self.JMRG_create_card('Borrados / Integridad', '0')
        self.JMRGlbl_accesos_val, self.JMRGcard5, self.JMRGlbl_c5 = self.JMRG_create_card('Accesos / Sistema', '0')
        self.JMRGcards_list = [self.JMRGcard1, self.JMRGcard2, self.JMRGcard3, self.JMRGcard4, self.JMRGcard5]
        self.JMRGrearrange_cards(self.width())
        self.JMRGmain_layout.addWidget(self.JMRGcards_container)
        self.JMRGtxt_search = QLineEdit()
        self.JMRGtxt_search.setPlaceholderText('Filtrar por ID, fecha, tipo de evento, archivo o usuario...')
        self.JMRGtxt_search.setFixedHeight(36)
        self.JMRGtxt_search.setFont(QFont('Segoe UI', 11))
        self.JMRGtxt_search.textChanged.connect(self.JMRGfilter_data)
        self.JMRGmain_layout.addWidget(self.JMRGtxt_search)
        self.JMRGtable_card = QFrame()
        JMRGtable_card_layout = QVBoxLayout(self.JMRGtable_card)
        JMRGtable_card_layout.setContentsMargins(10, 10, 10, 10)
        self.JMRGtable = QTableWidget(0, 7)
        self.JMRGtable.setHorizontalHeaderLabels(['ID', 'FECHA', 'HORA', 'TIPO / ACCIÓN DETECTADA', 'ARCHIVO / DETALLE DEL PROCESO', 'USUARIO', 'ESTADO'])
        JMRGheader = self.JMRGtable.horizontalHeader()
        JMRGheader.setFixedHeight(34)
        JMRGheader.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        JMRGheader.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        JMRGheader.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        JMRGheader.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.JMRGtable.verticalHeader().setVisible(False)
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

    def JMRG_create_card(self, JMRGlabel_str: str, JMRGval_str: str):
        JMRGcard = QFrame()
        JMRGcard.setFixedHeight(80)
        JMRGcard.setMinimumWidth(140)
        JMRGlayout = QVBoxLayout(JMRGcard)
        JMRGlayout.setContentsMargins(12, 8, 12, 8)
        JMRGlayout.setSpacing(2)
        JMRGlbl = QLabel(JMRGlabel_str)
        JMRGlbl.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        JMRGval = QLabel(JMRGval_str)
        JMRGval.setFont(QFont('Segoe UI', 16, QFont.Weight.Bold))
        JMRGlayout.addWidget(JMRGlbl)
        JMRGlayout.addWidget(JMRGval)
        return (JMRGval, JMRGcard, JMRGlbl)

    def JMRGrearrange_cards(self, JMRGwidth: int):
        for JMRGi in reversed(range(self.JMRGcards_grid.count())):
            JMRGwidget = self.JMRGcards_grid.itemAt(JMRGi).widget()
            if JMRGwidget:
                JMRGwidget.setParent(None)
        JMRGcols = 5
        if JMRGwidth < 650:
            JMRGcols = 2
        elif JMRGwidth < 900:
            JMRGcols = 3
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
            self.JMRGtxt_search.setFont(QFont('Segoe UI', 10))
            self.JMRGtable.setFont(QFont('Segoe UI', 10))
        else:
            self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
            self.JMRGtxt_search.setFont(QFont('Segoe UI', 11))
            self.JMRGtable.setFont(QFont('Segoe UI', 12))

    def JMRGset_theme(self, JMRGtheme_key: str):
        self.JMRGcurrent_theme = JMRGtheme_key
        self.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGrender_table(self.JMRGall_logs)

    def JMRGapply_theme_style(self, JMRGtheme: str):
        JMRGtooltip_style = '\n            QToolTip { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; border-radius: 4px; padding: 6px 10px; font-size: 11px; }\n        ' if JMRGtheme == 'light' else '\n            QToolTip { background-color: #111827; color: #ffffff; border: 1px solid #374151; border-radius: 4px; padding: 6px 10px; font-size: 11px; }\n        '
        if JMRGtheme == 'light':
            self.setStyleSheet(f'background-color: #f3f4f6; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: transparent;')
            self.JMRGcards_container.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: transparent; border: none; }\n                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGbtn_export.setStyleSheet('\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 12px; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
            self.JMRGavatar.setStyleSheet('background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            JMRGcard_style = 'background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;'
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            for JMRGcard in self.JMRGcards_list:
                JMRGcard.setStyleSheet(JMRGcard_style)
            self.JMRGlbl_c1.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGlbl_c2.setStyleSheet('color: #0078d4; background: transparent; border: none;')
            self.JMRGlbl_c3.setStyleSheet('color: #d32f2f; background: transparent; border: none;')
            self.JMRGlbl_c4.setStyleSheet('color: #d97706; background: transparent; border: none;')
            self.JMRGlbl_c5.setStyleSheet('color: #059669; background: transparent; border: none;')
            for JMRGval_lbl in [self.JMRGlbl_total_val, self.JMRGlbl_cifrados_val, self.JMRGlbl_alertas_val, self.JMRGlbl_integridad_val, self.JMRGlbl_accesos_val]:
                JMRGval_lbl.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGtxt_search.setStyleSheet('\n                QLineEdit { background: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }\n                QLineEdit:focus { border-color: #0078d4; }\n            ')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }\n                QHeaderView::section { background-color: #ffffff; color: #000000; font-weight: bold; border: none; border-bottom: 2px solid #000000; padding-left: 4px; }\n                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 6px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #000000; }\n            ')
        else:
            self.setStyleSheet(f'background-color: #0b0f17; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: #0b0f17;')
            self.JMRGcards_container.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet('\n                QScrollArea { background-color: #0b0f17; border: none; }\n                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }\n                QScrollBar::handle:vertical:hover { background: #00f2fe; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGbtn_export.setStyleSheet('\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 12px; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
            self.JMRGavatar.setStyleSheet('background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            JMRGcard_style = 'background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;'
            self.JMRGtable_card.setStyleSheet(JMRGcard_style)
            for JMRGcard in self.JMRGcards_list:
                JMRGcard.setStyleSheet(JMRGcard_style)
            self.JMRGlbl_c1.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGlbl_c2.setStyleSheet('color: #00f2fe; background: transparent; border: none;')
            self.JMRGlbl_c3.setStyleSheet('color: #ff5252; background: transparent; border: none;')
            self.JMRGlbl_c4.setStyleSheet('color: #ffb300; background: transparent; border: none;')
            self.JMRGlbl_c5.setStyleSheet('color: #00e676; background: transparent; border: none;')
            for JMRGval_lbl in [self.JMRGlbl_total_val, self.JMRGlbl_cifrados_val, self.JMRGlbl_alertas_val, self.JMRGlbl_integridad_val, self.JMRGlbl_accesos_val]:
                JMRGval_lbl.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGtxt_search.setStyleSheet('\n                QLineEdit { background: #111827; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }\n                QLineEdit:focus { border-color: #00f2fe; }\n            ')
            self.JMRGtable.setStyleSheet('\n                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }\n                QHeaderView::section { background-color: #111827; color: #5c6b89; font-weight: bold; border: none; border-bottom: 1px solid #1f293d; padding-left: 4px; }\n                QTableWidget::item { border-bottom: 1px solid #182232; padding: 6px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }\n            ')

    def JMRGrefresh_real_data(self):
        try:
            self.JMRGall_logs = database.JMRGget_recent_logs(JMRGlimit=100) if hasattr(database, 'JMRGget_recent_logs') else database.JMRGget_all_logs()
            JMRGtoday_str = datetime.now().strftime('%Y-%m-%d')
            JMRGcifrados_count = 0
            JMRGalertas_count = 0
            JMRGintegridad_count = 0
            JMRGaccesos_count = 0
            JMRGtoday_total = 0
            for JMRGlog in self.JMRGall_logs:
                JMRG_, JMRGfecha, JMRG_, JMRGtipo, JMRG_, JMRG_, JMRGestado = JMRGlog
                if JMRGfecha == JMRGtoday_str:
                    JMRGtoday_total += 1
                JMRGtipo_upper = str(JMRGtipo).upper()
                JMRGestado_upper = str(JMRGestado).upper()
                if 'RANSOMWARE' in JMRGtipo_upper or 'ALERTA' in JMRGtipo_upper or 'BLOQUEO' in JMRGtipo_upper or (JMRGestado_upper in ['ALERTA', 'BLOQUEADO', 'ERROR']):
                    JMRGalertas_count += 1
                elif 'ELIMINACI' in JMRGtipo_upper or 'BORRADO' in JMRGtipo_upper or 'INTEGRIDAD' in JMRGtipo_upper:
                    JMRGintegridad_count += 1
                elif 'CIFRADO' in JMRGtipo_upper or 'MODIFICACI' in JMRGtipo_upper or 'RENOMBRADO' in JMRGtipo_upper:
                    JMRGcifrados_count += 1
                elif 'LOGIN' in JMRGtipo_upper or 'ACCESO' in JMRGtipo_upper or 'CREACI' in JMRGtipo_upper or ('SISTEMA' in JMRGtipo_upper):
                    JMRGaccesos_count += 1
            self.JMRGlbl_total_val.setText(str(JMRGtoday_total))
            self.JMRGlbl_cifrados_val.setText(str(JMRGcifrados_count))
            self.JMRGlbl_alertas_val.setText(str(JMRGalertas_count))
            self.JMRGlbl_integridad_val.setText(str(JMRGintegridad_count))
            self.JMRGlbl_accesos_val.setText(str(JMRGaccesos_count))
            self.JMRGfilter_data(self.JMRGtxt_search.text())
        except Exception as JMRGe:
            print(f'Error cargando datos de auditoría: {JMRGe}')

    def JMRGfilter_data(self, JMRGsearch_text):
        JMRGsearch_text = JMRGsearch_text.lower().strip() if isinstance(JMRGsearch_text, str) else ''
        if not JMRGsearch_text:
            self.JMRGrender_table(self.JMRGall_logs)
            return
        JMRGfiltered = [JMRGlog for JMRGlog in self.JMRGall_logs if JMRGsearch_text in str(JMRGlog[0]).lower() or JMRGsearch_text in str(JMRGlog[1]).lower() or JMRGsearch_text in str(JMRGlog[3]).lower() or (JMRGsearch_text in str(JMRGlog[4]).lower()) or (JMRGsearch_text in str(JMRGlog[5]).lower()) or (JMRGsearch_text in str(JMRGlog[6]).lower())]
        self.JMRGrender_table(JMRGfiltered)

    def JMRGrender_table(self, JMRGrecords):
        self.JMRGtable.setRowCount(len(JMRGrecords))
        JMRGis_light = self.JMRGcurrent_theme == 'light'
        for JMRGrow, JMRGlog in enumerate(JMRGrecords):
            JMRGaudit_id, JMRGfecha, JMRGhora, JMRGtipo, JMRGruta, JMRGusuario, JMRGestado = JMRGlog
            JMRGitem_id = QTableWidgetItem(str(JMRGaudit_id))
            JMRGitem_id.setForeground(QColor('#0078d4' if JMRGis_light else '#00f2fe'))
            JMRGitem_id.setToolTip(f'ID Evento: {JMRGaudit_id}')
            JMRGitem_fecha = QTableWidgetItem(str(JMRGfecha))
            JMRGitem_fecha.setForeground(QColor('#4b5563' if JMRGis_light else '#6c7d93'))
            JMRGitem_fecha.setToolTip(f'Fecha: {JMRGfecha}')
            JMRGitem_hora = QTableWidgetItem(str(JMRGhora))
            JMRGitem_hora.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
            JMRGitem_hora.setToolTip(f'Hora: {JMRGhora}')
            JMRGtipo_str = str(JMRGtipo).upper()
            JMRGitem_tipo = QTableWidgetItem(JMRGtipo_str)
            JMRGitem_tipo.setToolTip(f'Acción: {JMRGtipo_str}')
            if 'RANSOMWARE' in JMRGtipo_str or 'ALERTA' in JMRGtipo_str or 'BLOQUEO' in JMRGtipo_str:
                JMRGitem_tipo.setForeground(QColor('#d32f2f' if JMRGis_light else '#ff5252'))
            elif 'ELIMINACI' in JMRGtipo_str:
                JMRGitem_tipo.setForeground(QColor('#d97706' if JMRGis_light else '#ffab00'))
            elif 'RENOMBRADO' in JMRGtipo_str:
                JMRGitem_tipo.setForeground(QColor('#c026d3' if JMRGis_light else '#ff4081'))
            elif 'MODIFICACI' in JMRGtipo_str:
                JMRGitem_tipo.setForeground(QColor('#0284c7' if JMRGis_light else '#00e5ff'))
            elif 'CREACI' in JMRGtipo_str:
                JMRGitem_tipo.setForeground(QColor('#059669' if JMRGis_light else '#00e676'))
            elif 'CIFRADO' in JMRGtipo_str:
                JMRGitem_tipo.setForeground(QColor('#0078d4' if JMRGis_light else '#00f2fe'))
            else:
                JMRGitem_tipo.setForeground(QColor('#374151' if JMRGis_light else '#8fa0c0'))
            JMRGitem_ruta = QTableWidgetItem(str(JMRGruta))
            JMRGitem_ruta.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
            JMRGitem_ruta.setToolTip(f'Detalle / Ruta:\n{JMRGruta}')
            JMRGitem_usuario = QTableWidgetItem(str(JMRGusuario) if JMRGusuario else 'Sistema')
            JMRGitem_usuario.setForeground(QColor('#4b5563' if JMRGis_light else '#8fa0c0'))
            JMRGitem_usuario.setToolTip(f"Usuario: {(JMRGusuario if JMRGusuario else 'Sistema')}")
            JMRGitem_estado = QTableWidgetItem(str(JMRGestado))
            JMRGestado_str = str(JMRGestado)
            JMRGitem_estado.setToolTip(f'Estado: {JMRGestado_str}')
            if JMRGestado_str in ['Exitoso', 'Correcto']:
                JMRGitem_estado.setForeground(QColor('#059669' if JMRGis_light else '#00e676'))
            elif JMRGestado_str in ['ALERTA', 'Bloqueado', 'Error', 'Fallida']:
                JMRGitem_estado.setForeground(QColor('#d32f2f' if JMRGis_light else '#ff5252'))
            elif JMRGestado_str in ['Advertencia', 'Modificado']:
                JMRGitem_estado.setForeground(QColor('#d97706' if JMRGis_light else '#ffab00'))
            else:
                JMRGitem_estado.setForeground(QColor('#059669' if JMRGis_light else '#00e676'))
            self.JMRGtable.setItem(JMRGrow, 0, JMRGitem_id)
            self.JMRGtable.setItem(JMRGrow, 1, JMRGitem_fecha)
            self.JMRGtable.setItem(JMRGrow, 2, JMRGitem_hora)
            self.JMRGtable.setItem(JMRGrow, 3, JMRGitem_tipo)
            self.JMRGtable.setItem(JMRGrow, 4, JMRGitem_ruta)
            self.JMRGtable.setItem(JMRGrow, 5, JMRGitem_usuario)
            self.JMRGtable.setItem(JMRGrow, 6, JMRGitem_estado)

    def JMRGexport_csv(self):
        JMRGfull_logs = database.JMRGget_all_logs()
        if not JMRGfull_logs:
            QMessageBox.warning(self, 'Atención', 'No hay registros disponibles para exportar.')
            return
        JMRGsave_path, JMRG_ = QFileDialog.getSaveFileName(self, 'Exportar Registro de Auditoría', 'reporte_auditoria_securevault.csv', 'Archivos CSV (*.csv)')
        if not JMRGsave_path:
            return
        try:
            with open(JMRGsave_path, 'w', newline='', encoding='utf-8') as JMRGf:
                JMRGwriter = csv.writer(JMRGf)
                JMRGwriter.writerow(['ID AUDITORIA', 'FECHA', 'HORA', 'EVENTO', 'DETALLE', 'USUARIO', 'ESTADO'])
                for JMRGlog in JMRGfull_logs:
                    JMRGwriter.writerow(JMRGlog)
            QMessageBox.information(self, 'Exportación Exitosa', f'El informe fue guardado correctamente en:\n{JMRGsave_path}')
        except Exception as JMRGe:
            QMessageBox.critical(self, 'Error al Exportar', f'No se pudo guardar el archivo CSV:\n{JMRGe}')
