import os
import sys
import subprocess
import base64
import hashlib
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QPushButton, QComboBox,
    QLineEdit, QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QScrollArea, QSizePolicy, QListWidget, QListWidgetItem
)
from PyQt6.QtCore import Qt, QTimer, QCoreApplication
from PyQt6.QtGui import QFont, QColor, QDragEnterEvent, QDropEvent
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import database
import vault_manager
from core import file_protector


class JMRGDropZoneFrame(QFrame):

    def __init__(self, JMRGparent_view):
        super().__init__()
        self.JMRGparent_view = JMRGparent_view
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGinit_ui()

    def JMRGinit_ui(self):
        self.setFixedHeight(100)
        JMRGlayout = QVBoxLayout(self)
        JMRGlayout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        JMRGlayout.setSpacing(4)
        self.JMRGlbl_main = QLabel('Arrastra el o los archivos aquí')
        self.JMRGlbl_main.setFont(QFont('Segoe UI', 11, QFont.Weight.Bold))
        self.JMRGlbl_sub = QLabel('o haz clic para seleccionar archivos · Todos los formatos')
        self.JMRGlbl_sub.setFont(QFont('Segoe UI', 10))
        JMRGlayout.addWidget(self.JMRGlbl_main)
        JMRGlayout.addWidget(self.JMRGlbl_sub)

    def mousePressEvent(self, JMRGevent):
        if JMRGevent.button() == Qt.MouseButton.LeftButton:
            JMRGfile_paths, JMRG_ = QFileDialog.getOpenFileNames(self, 'Seleccionar archivo(s)')
            if JMRGfile_paths:
                self.JMRGparent_view.JMRGadd_files_to_list(JMRGfile_paths)

    def dragEnterEvent(self, JMRGevent: QDragEnterEvent):
        if JMRGevent.mimeData().hasUrls():
            JMRGevent.acceptProposedAction()

    def dropEvent(self, JMRGevent: QDropEvent):
        JMRGurls = JMRGevent.mimeData().urls()
        JMRGfiles = [JMRGurl.toLocalFile() for JMRGurl in JMRGurls if os.path.isfile(JMRGurl.toLocalFile())]
        if JMRGfiles:
            self.JMRGparent_view.JMRGadd_files_to_list(JMRGfiles)


class EncryptionView(QWidget):

    def __init__(self):
        super().__init__()
        self.JMRGcurrent_mode = 'CIFRAR'
        self.JMRGselected_files = []
        self.JMRGoutput_folder = ''
        self.JMRGcurrent_theme = 'light'
        self.JMRGinit_ui()
        self.JMRGtimer = QTimer(self)
        self.JMRGtimer.timeout.connect(self.JMRGload_history)
        self.JMRGtimer.start(5000)

    def JMRGinit_ui(self):
        JMRGroot_layout = QVBoxLayout(self)
        JMRGroot_layout.setContentsMargins(0, 0, 0, 0)
        self.JMRGscroll_area = QScrollArea(self)
        self.JMRGscroll_area.setWidgetResizable(True)
        self.JMRGcontainer_widget = QWidget()
        self.JMRGmain_layout = QVBoxLayout(self.JMRGcontainer_widget)
        self.JMRGmain_layout.setContentsMargins(20, 15, 20, 15)
        self.JMRGmain_layout.setSpacing(16)
        self.JMRGheader_layout = QHBoxLayout()
        JMRGheader_text = QVBoxLayout()
        self.JMRGtitle = QLabel('Cifrado Seguro de Archivos')
        self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
        self.JMRGsubtitle = QLabel('Protege, recupera tus archivos en lote y gestiona tu salida de datos.')
        self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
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
        self.JMRGbody_layout = QHBoxLayout()
        self.JMRGbody_layout.setSpacing(16)
        self.JMRGform_card = QFrame()
        self.JMRGform_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        JMRGform_layout = QVBoxLayout(self.JMRGform_card)
        JMRGform_layout.setContentsMargins(16, 16, 16, 16)
        JMRGform_layout.setSpacing(10)
        JMRGtabs_layout = QHBoxLayout()
        JMRGtabs_layout.setSpacing(10)
        self.JMRGbtn_tab_cifrar = QPushButton('Cifrar')
        self.JMRGbtn_tab_cifrar.setFixedHeight(36)
        self.JMRGbtn_tab_cifrar.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_tab_cifrar.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_tab_decifrar = QPushButton('Descifrar')
        self.JMRGbtn_tab_decifrar.setFixedHeight(36)
        self.JMRGbtn_tab_decifrar.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_tab_decifrar.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_tab_cifrar.clicked.connect(lambda: self.JMRGswitch_mode('CIFRAR'))
        self.JMRGbtn_tab_decifrar.clicked.connect(lambda: self.JMRGswitch_mode('DECIFRAR'))
        JMRGtabs_layout.addWidget(self.JMRGbtn_tab_cifrar)
        JMRGtabs_layout.addWidget(self.JMRGbtn_tab_decifrar)
        JMRGtabs_layout.addStretch()
        JMRGform_layout.addLayout(JMRGtabs_layout)
        self.JMRGlbl_mode_sub = QLabel('Selecciona un archivo y configura la protección.')
        self.JMRGlbl_mode_sub.setFont(QFont('Segoe UI', 10))
        JMRGform_layout.addWidget(self.JMRGlbl_mode_sub)
        JMRGhash_btns_layout = QHBoxLayout()
        JMRGhash_btns_layout.setSpacing(8)
        self.JMRGbtn_check_files = QPushButton('Verificar Hash (Archivos)')
        self.JMRGbtn_check_files.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_check_files.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_check_files.clicked.connect(self.JMRGverify_file_integrity_batch)
        self.JMRGbtn_check_folder = QPushButton('Verificar Hash (Carpeta)')
        self.JMRGbtn_check_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_check_folder.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_check_folder.clicked.connect(self.JMRGverify_folder_integrity)
        JMRGhash_btns_layout.addWidget(self.JMRGbtn_check_files)
        JMRGhash_btns_layout.addWidget(self.JMRGbtn_check_folder)
        JMRGform_layout.addLayout(JMRGhash_btns_layout)
        self.JMRGdrop_zone = JMRGDropZoneFrame(self)
        JMRGform_layout.addWidget(self.JMRGdrop_zone)
        JMRGlist_header_layout = QHBoxLayout()
        self.JMRGlbl_selected_count = QLabel('Archivos seleccionados (0)')
        self.JMRGlbl_selected_count.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        self.JMRGbtn_clear_list = QPushButton('Limpiar todo')
        self.JMRGbtn_clear_list.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_clear_list.setFont(QFont('Segoe UI', 10))
        self.JMRGbtn_clear_list.clicked.connect(self.JMRGclear_selected_files)
        JMRGlist_header_layout.addWidget(self.JMRGlbl_selected_count)
        JMRGlist_header_layout.addStretch()
        JMRGlist_header_layout.addWidget(self.JMRGbtn_clear_list)
        JMRGform_layout.addLayout(JMRGlist_header_layout)
        self.JMRGfile_list_widget = QListWidget()
        self.JMRGfile_list_widget.setFixedHeight(95)
        self.JMRGfile_list_widget.setFont(QFont('Segoe UI', 10))
        JMRGform_layout.addWidget(self.JMRGfile_list_widget)
        JMRGout_folder_layout = QHBoxLayout()
        self.JMRGlbl_out_folder = QLabel('Guardar en: [Mismo directorio de origen]')
        self.JMRGlbl_out_folder.setFont(QFont('Segoe UI', 10))
        self.JMRGbtn_select_out = QPushButton('Cambiar Carpeta')
        self.JMRGbtn_select_out.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_select_out.setFont(QFont('Segoe UI', 10))
        self.JMRGbtn_select_out.clicked.connect(self.JMRGselect_output_folder)
        JMRGout_folder_layout.addWidget(self.JMRGlbl_out_folder)
        JMRGout_folder_layout.addStretch()
        JMRGout_folder_layout.addWidget(self.JMRGbtn_select_out)
        JMRGform_layout.addLayout(JMRGout_folder_layout)
        self.JMRGlbl_algo = QLabel('Algoritmo de cifrado')
        self.JMRGlbl_algo.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        JMRGform_layout.addWidget(self.JMRGlbl_algo)
        self.JMRGcombo_algo = QComboBox()
        self.JMRGcombo_algo.setFixedHeight(36)
        self.JMRGcombo_algo.addItems(['AES-256-GCM', 'ChaCha20-Poly1305', 'AES-128-CBC'])
        self.JMRGcombo_algo.setFont(QFont('Segoe UI', 11))
        JMRGform_layout.addWidget(self.JMRGcombo_algo)
        self.JMRGlbl_pass = QLabel('Contraseña de cifrado')
        self.JMRGlbl_pass.setFont(QFont('Segoe UI', 10, QFont.Weight.Bold))
        JMRGform_layout.addWidget(self.JMRGlbl_pass)
        self.JMRGtxt_pass = QLineEdit()
        self.JMRGtxt_pass.setFixedHeight(36)
        self.JMRGtxt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.JMRGtxt_pass.setPlaceholderText('••••••••••••')
        self.JMRGtxt_pass.setFont(QFont('Segoe UI', 11))
        JMRGform_layout.addWidget(self.JMRGtxt_pass)
        JMRGform_layout.addSpacing(4)
        self.JMRGbtn_action = QPushButton('Cifrar archivo(s)')
        self.JMRGbtn_action.setFixedHeight(40)
        self.JMRGbtn_action.setFont(QFont('Segoe UI', 11, QFont.Weight.Bold))
        self.JMRGbtn_action.setCursor(Qt.CursorShape.PointingHandCursor)
        self.JMRGbtn_action.clicked.connect(self.JMRGprocess_action)
        JMRGform_layout.addWidget(self.JMRGbtn_action)
        self.JMRGbody_layout.addWidget(self.JMRGform_card, stretch=3)
        JMRGright_box = QVBoxLayout()
        JMRGside_header = QHBoxLayout()
        self.JMRGlbl_side_title = QLabel('Archivos Procesados')
        self.JMRGlbl_side_title.setFont(QFont('Segoe UI', 13, QFont.Weight.Bold))
        self.JMRGlbl_side_count = QLabel('0 archivos')
        self.JMRGlbl_side_count.setFont(QFont('Segoe UI', 10))
        JMRGside_header.addWidget(self.JMRGlbl_side_title)
        JMRGside_header.addStretch()
        JMRGside_header.addWidget(self.JMRGlbl_side_count)
        JMRGright_box.addLayout(JMRGside_header)
        self.JMRGside_card = QFrame()
        self.JMRGside_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        JMRGside_card_layout = QVBoxLayout(self.JMRGside_card)
        JMRGside_card_layout.setContentsMargins(10, 10, 10, 10)
        JMRGsub_act_header = QHBoxLayout()
        self.JMRGlbl_act = QLabel('ACTIVIDAD')
        self.JMRGlbl_act.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
        JMRGsub_act_header.addWidget(self.JMRGlbl_act)
        JMRGsub_act_header.addStretch()
        JMRGside_card_layout.addLayout(JMRGsub_act_header)
        self.JMRGside_table = QTableWidget(0, 2)
        self.JMRGside_table.setHorizontalHeaderLabels(['ARCHIVO', 'ESTADO'])
        self.JMRGside_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.JMRGside_table.horizontalHeader().hide()
        self.JMRGside_table.verticalHeader().setVisible(False)
        self.JMRGside_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.JMRGside_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.JMRGside_table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.JMRGside_table.setShowGrid(False)
        JMRGside_card_layout.addWidget(self.JMRGside_table)
        self.JMRGlbl_footer = QLabel('la contraseña maestra no se almacena en ningún momento')
        self.JMRGlbl_footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.JMRGlbl_footer.setFont(QFont('Segoe UI', 9))
        JMRGside_card_layout.addWidget(self.JMRGlbl_footer)
        JMRGright_box.addWidget(self.JMRGside_card)
        self.JMRGbody_layout.addLayout(JMRGright_box, stretch=2)
        self.JMRGmain_layout.addLayout(self.JMRGbody_layout)
        self.JMRGscroll_area.setWidget(self.JMRGcontainer_widget)
        JMRGroot_layout.addWidget(self.JMRGscroll_area)
        self.JMRGapply_theme_style('light')
        self.JMRGswitch_mode('CIFRAR')
        self.JMRGload_history()

    def JMRGshow_themed_message(self, JMRGicon, JMRGtitle, JMRGtext, JMRGbuttons=QMessageBox.StandardButton.Ok):
        JMRGmsg = QMessageBox(self)
        JMRGmsg.setIcon(JMRGicon)
        JMRGmsg.setWindowTitle(JMRGtitle)
        JMRGmsg.setText(JMRGtext)
        JMRGmsg.setStandardButtons(JMRGbuttons)
        if self.JMRGcurrent_theme == 'light':
            JMRGmsg.setStyleSheet(
                '\n                QMessageBox {\n                    background-color: #ffffff;\n                    color: #000000;\n                    border: 2px solid #000000;\n                }\n                QLabel {\n                    color: #000000;\n                    font-size: 11px;\n                }\n                QPushButton {\n                    background-color: #0078d4;\n                    color: #ffffff;\n                    border: 2px solid #000000;\n                    border-radius: 4px;\n                    padding: 6px 16px;\n                    font-weight: bold;\n                }\n                QPushButton:hover {\n                    background-color: #106ebe;\n                }\n            ')
        else:
            JMRGmsg.setStyleSheet(
                '\n                QMessageBox {\n                    background-color: #111827;\n                    color: #ffffff;\n                    border: 1px solid #1f293d;\n                }\n                QLabel {\n                    color: #ffffff;\n                    font-size: 11px;\n                }\n                QPushButton {\n                    background-color: #122838;\n                    color: #00f2fe;\n                    border: 1px solid #1a3a52;\n                    border-radius: 4px;\n                    padding: 6px 16px;\n                    font-weight: bold;\n                }\n                QPushButton:hover {\n                    background-color: #1b384f;\n                }\n            ')
        return JMRGmsg.exec()

    def resizeEvent(self, JMRGevent):
        super().resizeEvent(JMRGevent)
        JMRGw = JMRGevent.size().width()
        if JMRGw < 750:
            self.JMRGtitle.setFont(QFont('Segoe UI', 15, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 9))
            self.JMRGside_table.setFont(QFont('Segoe UI', 9))
            self.JMRGbody_layout.setDirection(QHBoxLayout.Direction.TopToBottom)
        else:
            self.JMRGtitle.setFont(QFont('Segoe UI', 20, QFont.Weight.Bold))
            self.JMRGsubtitle.setFont(QFont('Segoe UI', 11))
            self.JMRGside_table.setFont(QFont('Segoe UI', 11))
            self.JMRGbody_layout.setDirection(QHBoxLayout.Direction.LeftToRight)

    def JMRGset_theme(self, JMRGtheme_key):
        self.JMRGcurrent_theme = JMRGtheme_key
        self.JMRGapply_theme_style(JMRGtheme_key)
        self.JMRGswitch_mode(self.JMRGcurrent_mode)
        self.JMRGrefresh_file_list_ui()
        self.JMRGload_history()

    def JMRGapply_theme_style(self, JMRGtheme):
        JMRGtooltip_style = '\n            QToolTip {\n                background-color: #111827;\n                color: #ffffff;\n                border: 1px solid #374151;\n                border-radius: 4px;\n                padding: 6px 10px;\n                font-size: 11px;\n            }\n        ' if JMRGtheme != 'light' else '\n            QToolTip {\n                background-color: #ffffff;\n                color: #000000;\n                border: 1px solid #000000;\n                border-radius: 4px;\n                padding: 6px 10px;\n                font-size: 11px;\n            }\n        '
        if JMRGtheme == 'light':
            self.setStyleSheet(f'background-color: #f3f4f6; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: transparent;')
            self.JMRGscroll_area.setStyleSheet(
                '\n                QScrollArea { background-color: transparent; border: none; }\n                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #333333; background: transparent; border: none;')
            self.JMRGlbl_mode_sub.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGlbl_selected_count.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_out_folder.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGlbl_algo.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_pass.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_side_title.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGlbl_side_count.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGlbl_act.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGlbl_footer.setStyleSheet('color: #6b7280; background: transparent; border: none;')
            self.JMRGavatar.setStyleSheet(
                'background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;')
            JMRGcard_style = 'background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;'
            self.JMRGform_card.setStyleSheet(JMRGcard_style)
            self.JMRGside_card.setStyleSheet(f'QFrame {{ {JMRGcard_style} padding: 10px; }}')
            self.JMRGdrop_zone.setStyleSheet(
                '\n                QFrame { background-color: #ffffff; border: 2px dashed #000000; border-radius: 8px; }\n                QFrame:hover { background-color: #f3f4f6; border-color: #0078d4; }\n            ')
            self.JMRGdrop_zone.JMRGlbl_main.setStyleSheet('color: #000000; background: transparent; border: none;')
            self.JMRGdrop_zone.JMRGlbl_sub.setStyleSheet('color: #4b5563; background: transparent; border: none;')
            self.JMRGbtn_check_files.setStyleSheet(
                '\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 8px; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
            self.JMRGbtn_check_folder.setStyleSheet(
                '\n                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 8px; }\n                QPushButton:hover { background-color: #106ebe; }\n            ')
            self.JMRGbtn_clear_list.setStyleSheet('color: #d32f2f; background: transparent; border: none;')
            self.JMRGbtn_select_out.setStyleSheet(
                '\n                QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 4px; padding: 2px 8px; }\n                QPushButton:hover { background-color: #e5e7eb; }\n            ')
            self.JMRGfile_list_widget.setStyleSheet(
                '\n                QListWidget { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; }\n                QListWidget::item { border-bottom: 1px solid #e5e7eb; }\n            ')
            self.JMRGcombo_algo.setStyleSheet(
                '\n                QComboBox { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }\n                QComboBox QAbstractItemView { background-color: #ffffff; color: #000000; selection-background-color: #0078d4; }\n            ')
            self.JMRGtxt_pass.setStyleSheet(
                '\n                QLineEdit { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }\n                QLineEdit:focus { border-color: #0078d4; }\n            ')
            self.JMRGside_table.setStyleSheet(
                '\n                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }\n                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 6px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #000000; }\n                QTableWidget::item:hover { background-color: transparent; }\n            ')
        else:
            self.setStyleSheet(f'background-color: #0b0f17; {JMRGtooltip_style}')
            self.JMRGcontainer_widget.setStyleSheet('background-color: #0b0f17;')
            self.JMRGscroll_area.setStyleSheet(
                '\n                QScrollArea { background-color: #0b0f17; border: none; }\n                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }\n                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }\n                QScrollBar::handle:vertical:hover { background: #00f2fe; }\n            ')
            self.JMRGtitle.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGsubtitle.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGlbl_mode_sub.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGlbl_selected_count.setStyleSheet('color: #8fa0c0; background: transparent; border: none;')
            self.JMRGlbl_out_folder.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGlbl_algo.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_pass.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_side_title.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGlbl_side_count.setStyleSheet('color: #6c7d93; background: transparent; border: none;')
            self.JMRGlbl_act.setStyleSheet('color: #5c6b89; background: transparent; border: none;')
            self.JMRGlbl_footer.setStyleSheet('color: #3b495e; background: transparent; border: none;')
            self.JMRGavatar.setStyleSheet(
                'background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;')
            JMRGcard_style = 'background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;'
            self.JMRGform_card.setStyleSheet(JMRGcard_style)
            self.JMRGside_card.setStyleSheet(f'QFrame {{ {JMRGcard_style} padding: 10px; }}')
            self.JMRGdrop_zone.setStyleSheet(
                '\n                QFrame { background-color: #0b111e; border: 2px dashed #1f293d; border-radius: 10px; }\n                QFrame:hover { border-color: #00f2fe; background-color: #0d1627; }\n            ')
            self.JMRGdrop_zone.JMRGlbl_main.setStyleSheet('color: #ffffff; background: transparent; border: none;')
            self.JMRGdrop_zone.JMRGlbl_sub.setStyleSheet('color: #5c6b89; background: transparent; border: none;')
            self.JMRGbtn_check_files.setStyleSheet(
                '\n                QPushButton { background-color: #122838; color: #00e6a8; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 8px; }\n                QPushButton:hover { background-color: #1a384e; }\n            ')
            self.JMRGbtn_check_folder.setStyleSheet(
                '\n                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 8px; }\n                QPushButton:hover { background-color: #1a384e; }\n            ')
            self.JMRGbtn_clear_list.setStyleSheet('color: #ff5252; background: transparent; border: none;')
            self.JMRGbtn_select_out.setStyleSheet(
                '\n                QPushButton { background-color: #142334; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 2px 8px; }\n                QPushButton:hover { background-color: #1b384f; }\n            ')
            self.JMRGfile_list_widget.setStyleSheet(
                '\n                QListWidget { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #c9d1d9; }\n                QListWidget::item { border-bottom: 1px solid #121c2d; }\n            ')
            self.JMRGcombo_algo.setStyleSheet(
                '\n                QComboBox { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }\n                QComboBox QAbstractItemView { background-color: #111827; color: #ffffff; }\n            ')
            self.JMRGtxt_pass.setStyleSheet(
                '\n                QLineEdit { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }\n                QLineEdit:focus { border-color: #00f2fe; }\n            ')
            self.JMRGside_table.setStyleSheet(
                '\n                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }\n                QTableWidget::item { border-bottom: 1px solid #182232; padding: 6px 4px; }\n                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }\n                QTableWidget::item:hover { background-color: transparent; }\n            ')

    def JMRGadd_files_to_list(self, JMRGfile_paths):
        for JMRGpath in JMRGfile_paths:
            if JMRGpath not in self.JMRGselected_files and os.path.isfile(JMRGpath):
                self.JMRGselected_files.append(JMRGpath)
        self.JMRGrefresh_file_list_ui()

    def JMRGremove_file_path(self, JMRGfile_path):
        if JMRGfile_path in self.JMRGselected_files:
            self.JMRGselected_files.remove(JMRGfile_path)
        if JMRGfile_path.endswith('.enc'):
            file_protector.JMRGunprotect_file_for_app(JMRGfile_path)
        self.JMRGrefresh_file_list_ui()

    def JMRGopen_file_in_explorer(self, JMRGfile_path):
        if not os.path.exists(JMRGfile_path):
            self.JMRGshow_themed_message(QMessageBox.Icon.Warning, 'Archivo no encontrado',
                                         'El archivo seleccionado ya no existe en el disco.')
            return
        JMRGnorm_path = os.path.normpath(JMRGfile_path)
        try:
            if sys.platform == 'win32':
                subprocess.run(['explorer', '/select,', JMRGnorm_path], check=False)
            elif sys.platform == 'darwin':
                subprocess.run(['open', '-R', JMRGnorm_path], check=False)
            else:
                JMRGfolder = os.path.dirname(JMRGnorm_path)
                subprocess.run(['xdg-open', JMRGfolder], check=False)
        except Exception as JMRGe:
            self.JMRGshow_themed_message(QMessageBox.Icon.Critical, 'Error del Sistema',
                                         f'No se pudo abrir el explorador de archivos:\n{JMRGe}')

    def JMRGclear_selected_files(self):
        self.JMRGselected_files = []
        self.JMRGrefresh_file_list_ui()

    def JMRGrefresh_file_list_ui(self):
        self.JMRGfile_list_widget.clear()
        JMRGis_light = self.JMRGcurrent_theme == 'light'
        for JMRGpath in self.JMRGselected_files:
            JMRGfile_name = os.path.basename(JMRGpath)
            JMRGitem_widget = QWidget()
            JMRGitem_layout = QHBoxLayout(JMRGitem_widget)
            JMRGitem_layout.setContentsMargins(8, 2, 8, 2)
            JMRGitem_layout.setSpacing(6)
            JMRGlbl_name = QLabel(JMRGfile_name)
            JMRGlbl_name.setFont(QFont('Segoe UI', 10))
            JMRGlbl_name.setToolTip(JMRGpath)
            JMRGlbl_name.setStyleSheet(
                f"color: {('#000000' if JMRGis_light else '#c9d1d9')}; background: transparent; border: none;")
            JMRGbtn_open = QPushButton('Ver archivo')
            JMRGbtn_open.setCursor(Qt.CursorShape.PointingHandCursor)
            JMRGbtn_open.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
            JMRGbtn_open.setStyleSheet(
                f"\n                QPushButton {{\n                    color: {('#0078d4' if JMRGis_light else '#00f2fe')};\n                    background: transparent;\n                    border: none;\n                    padding: 2px 6px;\n                }}\n                QPushButton:hover {{\n                    text-decoration: underline;\n                }}\n            ")
            JMRGbtn_open.clicked.connect(lambda JMRG_, JMRGp=JMRGpath: self.JMRGopen_file_in_explorer(JMRGp))
            JMRGbtn_delete = QPushButton('Eliminar')
            JMRGbtn_delete.setCursor(Qt.CursorShape.PointingHandCursor)
            JMRGbtn_delete.setFont(QFont('Segoe UI', 9, QFont.Weight.Bold))
            JMRGbtn_delete.setStyleSheet(
                f"\n                QPushButton {{\n                    color: {('#d32f2f' if JMRGis_light else '#ff5252')};\n                    background: transparent;\n                    border: none;\n                    padding: 2px 6px;\n                }}\n                QPushButton:hover {{\n                    text-decoration: underline;\n                }}\n            ")
            JMRGbtn_delete.clicked.connect(lambda JMRG_, JMRGp=JMRGpath: self.JMRGremove_file_path(JMRGp))
            JMRGitem_layout.addWidget(JMRGlbl_name, stretch=1)
            JMRGitem_layout.addWidget(JMRGbtn_open)
            JMRGitem_layout.addWidget(JMRGbtn_delete)
            JMRGlist_item = QListWidgetItem(self.JMRGfile_list_widget)
            JMRGlist_item.setSizeHint(JMRGitem_widget.sizeHint())
            self.JMRGfile_list_widget.addItem(JMRGlist_item)
            self.JMRGfile_list_widget.setItemWidget(JMRGlist_item, JMRGitem_widget)
        self.JMRGlbl_selected_count.setText(f'Archivos seleccionados ({len(self.JMRGselected_files)})')

    def JMRGselect_output_folder(self):
        JMRGfolder = QFileDialog.getExistingDirectory(self, 'Seleccionar carpeta de salida')
        if JMRGfolder:
            self.JMRGoutput_folder = JMRGfolder
            self.JMRGlbl_out_folder.setText(f'Guardar en: {JMRGfolder}')
        else:
            self.JMRGoutput_folder = ''
            self.JMRGlbl_out_folder.setText('Guardar en: [Mismo directorio de origen]')

    def JMRGverify_file_integrity_batch(self):
        if not self.JMRGselected_files:
            JMRGfile_paths, JMRG_ = QFileDialog.getOpenFileNames(self,
                                                                 'Seleccionar archivo(s) para verificar integridad', '',
                                                                 'Todos los archivos (*.*)')
            if not JMRGfile_paths:
                return
            JMRGfiles_to_process = JMRGfile_paths
        else:
            JMRGfiles_to_process = self.JMRGselected_files
        self.JMRGprocess_hashes_list(JMRGfiles_to_process, JMRGtitle='Verificación de Archivos')

    def JMRGverify_folder_integrity(self):
        JMRGfolder_path = QFileDialog.getExistingDirectory(self, 'Seleccionar carpeta para verificar integridad')
        if not JMRGfolder_path:
            return
        JMRGall_files = []
        for JMRGroot, JMRG_, JMRGfiles in os.walk(JMRGfolder_path):
            for JMRGfile in JMRGfiles:
                JMRGall_files.append(os.path.join(JMRGroot, JMRGfile))
        if not JMRGall_files:
            self.JMRGshow_themed_message(QMessageBox.Icon.Warning, 'Carpeta Vacía',
                                         'La carpeta seleccionada no contiene archivos.')
            return
        self.JMRGprocess_hashes_list(JMRGall_files,
                                     JMRGtitle=f'Verificación de Carpeta ({os.path.basename(JMRGfolder_path)})')

    def JMRGprocess_hashes_list(self, JMRGfile_paths, JMRGtitle):
        try:
            try:
                JMRGusuario_actual = os.getlogin()
            except Exception:
                JMRGusuario_actual = 'Admin'
            JMRGcount_ok = 0
            for JMRGpath in JMRGfile_paths:
                if not os.path.isfile(JMRGpath):
                    continue
                JMRGsha256_hash = hashlib.sha256()
                with open(JMRGpath, 'rb') as JMRGf:
                    for JMRGbyte_block in iter(lambda: JMRGf.read(65536), b''):
                        JMRGsha256_hash.update(JMRGbyte_block)
                JMRGfile_hash = JMRGsha256_hash.hexdigest()
                JMRGfile_name = os.path.basename(JMRGpath)

                database.JMRGlog_event(
                    JMRGtipo='INTEGRIDAD',
                    JMRGdetalle_archivo=f'{JMRGfile_name} (SHA256: {JMRGfile_hash[:8]}...)',
                    JMRGusuario=JMRGusuario_actual,
                    JMRGestado='Exitoso'
                )

                JMRGcount_ok += 1
                QCoreApplication.processEvents()

            self.JMRGload_history()
            self.JMRGshow_themed_message(QMessageBox.Icon.Information, JMRGtitle,
                                         f'Se procesaron <b>{JMRGcount_ok:,}</b> archivo(s) correctamente con verificación Hash SHA-256.')
        except Exception as JMRGe:
            self.JMRGshow_themed_message(QMessageBox.Icon.Critical, 'Error de Integridad',
                                         f'Error comprobando la lista de archivos:\n{JMRGe}')

    def JMRGswitch_mode(self, JMRGmode):
        self.JMRGcurrent_mode = JMRGmode
        JMRGis_light = self.JMRGcurrent_theme == 'light'
        if JMRGmode == 'CIFRAR':
            if JMRGis_light:
                self.JMRGbtn_tab_cifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_tab_decifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_action.setStyleSheet(
                    '\n                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px; }\n                    QPushButton:hover { background-color: #106ebe; }\n                ')
            else:
                self.JMRGbtn_tab_cifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_tab_decifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #121c2d; color: #6c7d93; border: 1px solid #1f293d; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_action.setStyleSheet(
                    '\n                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 8px; }\n                    QPushButton:hover { background-color: #00f2fe; }\n                ')
            self.JMRGlbl_mode_sub.setText('Selecciona uno o varios archivos y configura la protección.')
            self.JMRGlbl_algo.setVisible(True)
            self.JMRGcombo_algo.setVisible(True)
            self.JMRGlbl_pass.setText('Contraseña de cifrado')
            self.JMRGbtn_action.setText('Cifrar archivo(s)')
            self.JMRGlbl_side_title.setText('Archivos Cifrados')
        else:
            if JMRGis_light:
                self.JMRGbtn_tab_decifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_tab_cifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_action.setStyleSheet(
                    '\n                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px; }\n                    QPushButton:hover { background-color: #106ebe; }\n                ')
            else:
                self.JMRGbtn_tab_decifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_tab_cifrar.setStyleSheet(
                    '\n                    QPushButton { background-color: #121c2d; color: #6c7d93; border: 1px solid #1f293d; border-radius: 6px; padding: 0 20px; }\n                ')
                self.JMRGbtn_action.setStyleSheet(
                    '\n                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 8px; }\n                    QPushButton:hover { background-color: #00f2fe; }\n                ')
            self.JMRGlbl_mode_sub.setText('Selecciona archivos cifrados (.enc) para recuperar su contenido original.')
            self.JMRGlbl_algo.setVisible(False)
            self.JMRGcombo_algo.setVisible(False)
            self.JMRGlbl_pass.setText('Contraseña de descifrado')
            self.JMRGbtn_action.setText('Descifrar archivo(s)')
            self.JMRGlbl_side_title.setText('Archivos Descifrados')
        self.JMRGload_history()

    def JMRGderive_raw_key(self, JMRGpassword: str, JMRGsalt: bytes, JMRGlength: int = 32) -> bytes:
        JMRGkdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=JMRGlength, salt=JMRGsalt, iterations=100000)
        return JMRGkdf.derive(JMRGpassword.encode())

    def JMRGencrypt_file(self, JMRGin_path: str, JMRGout_path: str, JMRGpassword: str, JMRGalgo_name: str):
        JMRGsalt = os.urandom(16)
        JMRGkey = self.JMRGderive_raw_key(JMRGpassword, JMRGsalt)

        with open(JMRGin_path, 'rb') as JMRGfin, open(JMRGout_path, 'wb') as JMRGfout:
            if JMRGalgo_name == 'AES-256-GCM':
                JMRGnonce = os.urandom(12)
                JMRGaesgcm = AESGCM(JMRGkey)
                JMRGfout.write(b'A256' + JMRGsalt + JMRGnonce)
                JMRGdata = JMRGfin.read()
                JMRGct = JMRGaesgcm.encrypt(JMRGnonce, JMRGdata, None)
                JMRGfout.write(JMRGct)
            elif JMRGalgo_name == 'ChaCha20-Poly1305':
                JMRGnonce = os.urandom(12)
                JMRGchacha = ChaCha20Poly1305(JMRGkey)
                JMRGfout.write(b'CC20' + JMRGsalt + JMRGnonce)
                JMRGdata = JMRGfin.read()
                JMRGct = JMRGchacha.encrypt(JMRGnonce, JMRGdata, None)
                JMRGfout.write(JMRGct)
            else:
                JMRGkey128 = JMRGkey[:16]
                JMRGiv = os.urandom(16)
                JMRGcipher = Cipher(algorithms.AES(JMRGkey128), modes.CBC(JMRGiv))
                JMRGencryptor = JMRGcipher.encryptor()
                JMRGpadder = padding.PKCS7(128).padder()
                JMRGh = hmac.HMAC(JMRGkey128, hashes.SHA256())

                JMRGfout.write(b'A128' + JMRGsalt + JMRGiv + (b'\x00' * 32))

                while True:
                    JMRGchunk = JMRGfin.read(64 * 1024)
                    if not JMRGchunk:
                        break
                    JMRGpadded = JMRGpadder.update(JMRGchunk)
                    if JMRGpadded:
                        JMRGct = JMRGencryptor.update(JMRGpadded)
                        JMRGh.update(JMRGct)
                        JMRGfout.write(JMRGct)

                JMRGpadded_final = JMRGpadder.finalize()
                JMRGct_final = JMRGencryptor.update(JMRGpadded_final) + JMRGencryptor.finalize()
                if JMRGct_final:
                    JMRGh.update(JMRGct_final)
                    JMRGfout.write(JMRGct_final)

                JMRGmac = JMRGh.finalize()
                JMRGfout.seek(4 + 16 + 16)
                JMRGfout.write(JMRGmac)

    def JMRGdecrypt_file(self, JMRGin_path: str, JMRGout_path: str, JMRGpassword: str):
        with open(JMRGin_path, 'rb') as JMRGfin:
            JMRGheader = JMRGfin.read(4)
            if JMRGheader == b'A256':
                JMRGsalt = JMRGfin.read(16)
                JMRGnonce = JMRGfin.read(12)
                JMRGct = JMRGfin.read()
                JMRGkey = self.JMRGderive_raw_key(JMRGpassword, JMRGsalt)
                JMRGaesgcm = AESGCM(JMRGkey)
                JMRGdata = JMRGaesgcm.decrypt(JMRGnonce, JMRGct, None)
                with open(JMRGout_path, 'wb') as JMRGfout:
                    JMRGfout.write(JMRGdata)
            elif JMRGheader == b'CC20':
                JMRGsalt = JMRGfin.read(16)
                JMRGnonce = JMRGfin.read(12)
                JMRGct = JMRGfin.read()
                JMRGkey = self.JMRGderive_raw_key(JMRGpassword, JMRGsalt)
                JMRGchacha = ChaCha20Poly1305(JMRGkey)
                JMRGdata = JMRGchacha.decrypt(JMRGnonce, JMRGct, None)
                with open(JMRGout_path, 'wb') as JMRGfout:
                    JMRGfout.write(JMRGdata)
            elif JMRGheader == b'A128':
                JMRGsalt = JMRGfin.read(16)
                JMRGiv = JMRGfin.read(16)
                JMRGmac = JMRGfin.read(32)

                JMRGkey = self.JMRGderive_raw_key(JMRGpassword, JMRGsalt)
                JMRGkey128 = JMRGkey[:16]

                JMRGh = hmac.HMAC(JMRGkey128, hashes.SHA256())
                JMRGct_data = JMRGfin.read()
                JMRGh.update(JMRGct_data)
                JMRGh.verify(JMRGmac)

                JMRGcipher = Cipher(algorithms.AES(JMRGkey128), modes.CBC(JMRGiv))
                JMRGdecryptor = JMRGcipher.decryptor()
                JMRGunpadder = padding.PKCS7(128).unpadder()

                with open(JMRGout_path, 'wb') as JMRGfout:
                    for i in range(0, len(JMRGct_data), 64 * 1024):
                        JMRGchunk = JMRGct_data[i:i + 64 * 1024]
                        JMRGdecrypted = JMRGdecryptor.update(JMRGchunk)
                        JMRGunpadded = JMRGunpadder.update(JMRGdecrypted)
                        if JMRGunpadded:
                            JMRGfout.write(JMRGunpadded)
                    JMRGdecrypted_final = JMRGdecryptor.finalize()
                    JMRGunpadded_final = JMRGunpadder.update(JMRGdecrypted_final) + JMRGunpadder.finalize()
                    if JMRGunpadded_final:
                        JMRGfout.write(JMRGunpadded_final)
            else:
                raise ValueError('Formato o algoritmo de archivo no reconocido.')

    def JMRGprocess_action(self):
        if not self.JMRGselected_files:
            self.JMRGshow_themed_message(QMessageBox.Icon.Warning, 'Atención',
                                         'Por favor, selecciona al menos un archivo primero.')
            return
        JMRGpassword = self.JMRGtxt_pass.text().strip()
        JMRGalgo_name = self.JMRGcombo_algo.currentText()
        if not JMRGpassword:
            self.JMRGshow_themed_message(QMessageBox.Icon.Warning, 'Atención',
                                         'Por favor, ingresa la contraseña correspondiente.')
            return
        JMRGsuccess_count = 0
        JMRGerror_count = 0

        for JMRGfile_path in list(self.JMRGselected_files):
            if not os.path.exists(JMRGfile_path):
                continue
            JMRGfile_dir = os.path.dirname(JMRGfile_path)
            JMRGfile_name = os.path.basename(JMRGfile_path)
            JMRGtarget_dir = self.JMRGoutput_folder if self.JMRGoutput_folder else JMRGfile_dir
            try:
                if self.JMRGcurrent_mode == 'CIFRAR':
                    vault_manager.JMRGsave_to_vault_backup(JMRGfile_path)
                    JMRGout_path = os.path.join(JMRGtarget_dir, JMRGfile_name + '.enc')

                    self.JMRGencrypt_file(JMRGfile_path, JMRGout_path, JMRGpassword, JMRGalgo_name)

                    file_protector.JMRGprotect_encrypted_file(JMRGout_path)
                    if os.path.abspath(JMRGfile_path) != os.path.abspath(JMRGout_path):
                        try:
                            os.remove(JMRGfile_path)
                        except Exception:
                            pass
                    vault_manager.JMRGsave_to_vault_backup(JMRGout_path)

                    database.JMRGlog_event(
                        JMRGtipo='CIFRADO',
                        JMRGdetalle_archivo=f'{os.path.basename(JMRGout_path)} ({JMRGalgo_name})',
                        JMRGusuario='Admin',
                        JMRGestado='Exitoso'
                    )
                    JMRGsuccess_count += 1
                else:
                    if not JMRGfile_name.endswith('.enc'):
                        JMRGerror_count += 1
                        database.JMRGlog_event(
                            JMRGtipo='DECIFRADO',
                            JMRGdetalle_archivo=JMRGfile_name,
                            JMRGusuario='Admin',
                            JMRGestado='Error'
                        )
                        continue
                    file_protector.JMRGunprotect_file_for_app(JMRGfile_path)
                    JMRGout_name = JMRGfile_name[:-4]
                    JMRGout_path = os.path.join(JMRGtarget_dir, JMRGout_name)

                    self.JMRGdecrypt_file(JMRGfile_path, JMRGout_path, JMRGpassword)

                    if os.path.abspath(JMRGfile_path) != os.path.abspath(JMRGout_path):
                        try:
                            os.remove(JMRGfile_path)
                        except Exception:
                            pass
                    vault_manager.JMRGremove_from_vault_backup(JMRGfile_path)

                    database.JMRGlog_event(
                        JMRGtipo='DECIFRADO',
                        JMRGdetalle_archivo=os.path.basename(JMRGout_path),
                        JMRGusuario='Admin',
                        JMRGestado='Exitoso'
                    )
                    JMRGsuccess_count += 1
            except Exception as JMRGe:
                JMRGerror_count += 1
                JMRGtipo = 'CIFRADO' if self.JMRGcurrent_mode == 'CIFRAR' else 'DECIFRADO'
                database.JMRGlog_event(
                    JMRGtipo=JMRGtipo,
                    JMRGdetalle_archivo=JMRGfile_name,
                    JMRGusuario='Admin',
                    JMRGestado='Error'
                )

            QCoreApplication.processEvents()

        self.JMRGclear_selected_files()
        self.JMRGtxt_pass.clear()
        self.JMRGload_history()
        JMRGmode_str = 'cifrado(s)' if self.JMRGcurrent_mode == 'CIFRAR' else 'descifrado(s)'
        if JMRGsuccess_count > 0:
            self.JMRGshow_themed_message(QMessageBox.Icon.Information, 'Proceso Completado',
                                         f'Se han {JMRGmode_str} correctamente <b>{JMRGsuccess_count}</b> archivo(s).' + (
                                             f'<br>Errores o contraseñas incorrectas en {JMRGerror_count} archivo(s).' if JMRGerror_count > 0 else ''))
        else:
            self.JMRGshow_themed_message(QMessageBox.Icon.Critical, 'Error en el Proceso',
                                         'No se pudo completar la operación. Verifica la contraseña o la extensión de los archivos.')

    def JMRGload_history(self):
        try:
            JMRGlogs = database.JMRGget_recent_logs(JMRGlimit=25) if hasattr(database,
                                                                             'JMRGget_recent_logs') else database.JMRGget_all_logs()
            JMRGfilter_type = 'CIFRADO' if self.JMRGcurrent_mode == 'CIFRAR' else 'DECIFRADO'
            JMRGfiltered_logs = [JMRGlog for JMRGlog in JMRGlogs if
                                 JMRGlog[3] == JMRGfilter_type or JMRGlog[3] == 'INTEGRIDAD']
            self.JMRGlbl_side_count.setText(f'{len(JMRGfiltered_logs)} registros')
            self.JMRGside_table.setRowCount(len(JMRGfiltered_logs))
            JMRGis_light = self.JMRGcurrent_theme == 'light'
            for JMRGrow, JMRGevent in enumerate(reversed(JMRGfiltered_logs)):
                JMRGtipo = JMRGevent[3]
                JMRGarchivo = JMRGevent[4]
                JMRGestado_bd = JMRGevent[6]
                JMRGitem_file = QTableWidgetItem(JMRGarchivo)
                JMRGitem_file.setForeground(QColor('#111827' if JMRGis_light else '#ffffff'))
                JMRGitem_file.setToolTip(JMRGarchivo)
                if JMRGestado_bd in ['Exitoso', 'Correcto']:
                    JMRGtexto_estado = 'Cifrado Exitoso' if JMRGtipo == 'CIFRADO' else 'Descifrado Exitoso' if JMRGtipo in [
                        'DECIFRADO', 'DESIFRADO'] else 'Verificado Exitoso'
                    JMRGcolor_estado = QColor('#059669' if JMRGis_light else '#00e676')
                elif JMRGestado_bd == 'Advertencia':
                    JMRGtexto_estado = 'Advertencia'
                    JMRGcolor_estado = QColor('#d97706' if JMRGis_light else '#ffab00')
                else:
                    JMRGtexto_estado = 'Error'
                    JMRGcolor_estado = QColor('#d32f2f' if JMRGis_light else '#ff5252')
                JMRGitem_estado = QTableWidgetItem(JMRGtexto_estado)
                JMRGitem_estado.setForeground(JMRGcolor_estado)
                JMRGitem_estado.setToolTip(f'{JMRGarchivo} - {JMRGtexto_estado}')
                self.JMRGside_table.setItem(JMRGrow, 0, JMRGitem_file)
                self.JMRGside_table.setItem(JMRGrow, 1, JMRGitem_estado)
        except Exception as JMRGe:
            print(f'Error cargando historial de cifrado: {JMRGe}')