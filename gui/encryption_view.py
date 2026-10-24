import os
import sys
import subprocess
import base64
import hashlib
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QPushButton, QComboBox, QLineEdit,
    QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QScrollArea, QSizePolicy, QListWidget, QListWidgetItem
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor, QDragEnterEvent, QDropEvent

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import database
import vault_manager
from core import file_protector


class DropZoneFrame(QFrame):
    def __init__(self, parent_view, _autor="J.M.R.G"):
        super().__init__()
        self.parent_view = parent_view
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.init_ui()

    def init_ui(self, _autor="J.M.R.G"):
        self.setFixedHeight(100)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(4)

        self.lbl_main = QLabel("Arrastra el o los archivos aquí")
        self.lbl_main.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))

        self.lbl_sub = QLabel("o haz clic para seleccionar archivos · Todos los formatos")
        self.lbl_sub.setFont(QFont("Segoe UI", 10))

        layout.addWidget(self.lbl_main)
        layout.addWidget(self.lbl_sub)

    def mousePressEvent(self, event, _autor="J.M.R.G"):
        if event.button() == Qt.MouseButton.LeftButton:
            file_paths, _ = QFileDialog.getOpenFileNames(self, "Seleccionar archivo(s)")
            if file_paths:
                self.parent_view.add_files_to_list(file_paths)

    def dragEnterEvent(self, event: QDragEnterEvent, _autor="J.M.R.G"):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent, _autor="J.M.R.G"):
        urls = event.mimeData().urls()
        files = [url.toLocalFile() for url in urls if os.path.isfile(url.toLocalFile())]
        if files:
            self.parent_view.add_files_to_list(files)


class EncryptionView(QWidget):
    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self.current_mode = "CIFRAR"
        self.selected_files = []
        self.output_folder = ""
        self.current_theme = "light"

        self.init_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.load_history)
        self.timer.start(2000)

    def init_ui(self, _autor="J.M.R.G"):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)

        self.container_widget = QWidget()
        self.main_layout = QVBoxLayout(self.container_widget)
        self.main_layout.setContentsMargins(20, 15, 20, 15)
        self.main_layout.setSpacing(16)

        self.header_layout = QHBoxLayout()
        header_text = QVBoxLayout()

        self.title = QLabel("Cifrado Seguro de Archivos")
        self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))

        self.subtitle = QLabel("Protege, recupera tus archivos en lote y gestiona tu salida de datos.")
        self.subtitle.setFont(QFont("Segoe UI", 11))

        header_text.addWidget(self.title)
        header_text.addWidget(self.subtitle)

        self.avatar = QLabel("AD")
        self.avatar.setFixedSize(38, 38)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.avatar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        self.header_layout.addLayout(header_text, stretch=1)
        self.header_layout.addSpacing(15)
        self.header_layout.addWidget(self.avatar)

        self.main_layout.addLayout(self.header_layout)

        self.body_layout = QHBoxLayout()
        self.body_layout.setSpacing(16)

        self.form_card = QFrame()
        self.form_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        form_layout = QVBoxLayout(self.form_card)
        form_layout.setContentsMargins(16, 16, 16, 16)
        form_layout.setSpacing(10)

        tabs_layout = QHBoxLayout()
        tabs_layout.setSpacing(10)

        self.btn_tab_cifrar = QPushButton("Cifrar")
        self.btn_tab_cifrar.setFixedHeight(36)
        self.btn_tab_cifrar.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tab_cifrar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        self.btn_tab_decifrar = QPushButton("Descifrar")
        self.btn_tab_decifrar.setFixedHeight(36)
        self.btn_tab_decifrar.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tab_decifrar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        self.btn_tab_cifrar.clicked.connect(lambda: self.switch_mode("CIFRAR"))
        self.btn_tab_decifrar.clicked.connect(lambda: self.switch_mode("DECIFRAR"))

        tabs_layout.addWidget(self.btn_tab_cifrar)
        tabs_layout.addWidget(self.btn_tab_decifrar)
        tabs_layout.addStretch()

        form_layout.addLayout(tabs_layout)

        self.lbl_mode_sub = QLabel("Selecciona un archivo y configura la protección.")
        self.lbl_mode_sub.setFont(QFont("Segoe UI", 10))
        form_layout.addWidget(self.lbl_mode_sub)

        hash_btns_layout = QHBoxLayout()
        hash_btns_layout.setSpacing(8)

        self.btn_check_files = QPushButton("Verificar Hash (Archivos)")
        self.btn_check_files.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_check_files.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_check_files.clicked.connect(self.verify_file_integrity_batch)

        self.btn_check_folder = QPushButton("Verificar Hash (Carpeta)")
        self.btn_check_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_check_folder.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_check_folder.clicked.connect(self.verify_folder_integrity)

        hash_btns_layout.addWidget(self.btn_check_files)
        hash_btns_layout.addWidget(self.btn_check_folder)
        form_layout.addLayout(hash_btns_layout)

        self.drop_zone = DropZoneFrame(self)
        form_layout.addWidget(self.drop_zone)

        list_header_layout = QHBoxLayout()
        self.lbl_selected_count = QLabel("Archivos seleccionados (0)")
        self.lbl_selected_count.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        self.btn_clear_list = QPushButton("Limpiar todo")
        self.btn_clear_list.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear_list.setFont(QFont("Segoe UI", 10))
        self.btn_clear_list.clicked.connect(self.clear_selected_files)

        list_header_layout.addWidget(self.lbl_selected_count)
        list_header_layout.addStretch()
        list_header_layout.addWidget(self.btn_clear_list)
        form_layout.addLayout(list_header_layout)

        self.file_list_widget = QListWidget()
        self.file_list_widget.setFixedHeight(95)
        self.file_list_widget.setFont(QFont("Segoe UI", 10))
        form_layout.addWidget(self.file_list_widget)

        out_folder_layout = QHBoxLayout()
        self.lbl_out_folder = QLabel("Guardar en: [Mismo directorio de origen]")
        self.lbl_out_folder.setFont(QFont("Segoe UI", 10))

        self.btn_select_out = QPushButton("Cambiar Carpeta")
        self.btn_select_out.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_select_out.setFont(QFont("Segoe UI", 10))
        self.btn_select_out.clicked.connect(self.select_output_folder)

        out_folder_layout.addWidget(self.lbl_out_folder)
        out_folder_layout.addStretch()
        out_folder_layout.addWidget(self.btn_select_out)
        form_layout.addLayout(out_folder_layout)

        self.lbl_algo = QLabel("Algoritmo de cifrado")
        self.lbl_algo.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        form_layout.addWidget(self.lbl_algo)

        self.combo_algo = QComboBox()
        self.combo_algo.setFixedHeight(36)
        self.combo_algo.addItems(["AES-256-GCM", "ChaCha20-Poly1305", "AES-128-CBC"])
        self.combo_algo.setFont(QFont("Segoe UI", 11))
        form_layout.addWidget(self.combo_algo)

        self.lbl_pass = QLabel("Contraseña de cifrado")
        self.lbl_pass.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        form_layout.addWidget(self.lbl_pass)

        self.txt_pass = QLineEdit()
        self.txt_pass.setFixedHeight(36)
        self.txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_pass.setPlaceholderText("••••••••••••")
        self.txt_pass.setFont(QFont("Segoe UI", 11))
        form_layout.addWidget(self.txt_pass)

        form_layout.addSpacing(4)

        self.btn_action = QPushButton("Cifrar archivo(s)")
        self.btn_action.setFixedHeight(40)
        self.btn_action.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.btn_action.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_action.clicked.connect(self.process_action)

        form_layout.addWidget(self.btn_action)

        self.body_layout.addWidget(self.form_card, stretch=3)

        right_box = QVBoxLayout()
        side_header = QHBoxLayout()
        self.lbl_side_title = QLabel("Archivos Procesados")
        self.lbl_side_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))

        self.lbl_side_count = QLabel("0 archivos")
        self.lbl_side_count.setFont(QFont("Segoe UI", 10))

        side_header.addWidget(self.lbl_side_title)
        side_header.addStretch()
        side_header.addWidget(self.lbl_side_count)

        right_box.addLayout(side_header)

        self.side_card = QFrame()
        self.side_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        side_card_layout = QVBoxLayout(self.side_card)
        side_card_layout.setContentsMargins(10, 10, 10, 10)

        sub_act_header = QHBoxLayout()
        self.lbl_act = QLabel("ACTIVIDAD")
        self.lbl_act.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))

        self.btn_ver_todo = QPushButton("ver todo")
        self.btn_ver_todo.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ver_todo.setFont(QFont("Segoe UI", 9))

        sub_act_header.addWidget(self.lbl_act)
        sub_act_header.addStretch()
        sub_act_header.addWidget(self.btn_ver_todo)

        side_card_layout.addLayout(sub_act_header)

        self.side_table = QTableWidget(0, 2)
        self.side_table.setHorizontalHeaderLabels(["ARCHIVO", "ESTADO"])
        self.side_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.side_table.horizontalHeader().hide()
        self.side_table.verticalHeader().setVisible(False)
        self.side_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.side_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.side_table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.side_table.setShowGrid(False)

        side_card_layout.addWidget(self.side_table)

        self.lbl_footer = QLabel("la contraseña maestra no se almacena en ningún momento")
        self.lbl_footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_footer.setFont(QFont("Segoe UI", 9))

        side_card_layout.addWidget(self.lbl_footer)

        right_box.addWidget(self.side_card)

        self.body_layout.addLayout(right_box, stretch=2)
        self.main_layout.addLayout(self.body_layout)

        self.scroll_area.setWidget(self.container_widget)
        root_layout.addWidget(self.scroll_area)

        self.apply_theme_style("light")
        self.switch_mode("CIFRAR")
        self.load_history()

    def show_themed_message(self, icon, title, text, buttons=QMessageBox.StandardButton.Ok, _autor="J.M.R.G"):
        msg = QMessageBox(self)
        msg.setIcon(icon)
        msg.setWindowTitle(title)
        msg.setText(text)
        msg.setStandardButtons(buttons)

        if self.current_theme == "light":
            msg.setStyleSheet("""
                QMessageBox {
                    background-color: #ffffff;
                    color: #000000;
                    border: 2px solid #000000;
                }
                QLabel {
                    color: #000000;
                    font-size: 11px;
                }
                QPushButton {
                    background-color: #0078d4;
                    color: #ffffff;
                    border: 2px solid #000000;
                    border-radius: 4px;
                    padding: 6px 16px;
                    font-weight: bold;
                }
                QPushButton:hover {
                    background-color: #106ebe;
                }
            """)
        else:
            msg.setStyleSheet("""
                QMessageBox {
                    background-color: #111827;
                    color: #ffffff;
                    border: 1px solid #1f293d;
                }
                QLabel {
                    color: #ffffff;
                    font-size: 11px;
                }
                QPushButton {
                    background-color: #122838;
                    color: #00f2fe;
                    border: 1px solid #1a3a52;
                    border-radius: 4px;
                    padding: 6px 16px;
                    font-weight: bold;
                }
                QPushButton:hover {
                    background-color: #1b384f;
                }
            """)
        return msg.exec()

    def resizeEvent(self, event, _autor="J.M.R.G"):
        super().resizeEvent(event)
        w = event.size().width()

        if w < 750:
            self.title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 9))
            self.side_table.setFont(QFont("Segoe UI", 9))
            self.body_layout.setDirection(QHBoxLayout.Direction.TopToBottom)
        else:
            self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 11))
            self.side_table.setFont(QFont("Segoe UI", 11))
            self.body_layout.setDirection(QHBoxLayout.Direction.LeftToRight)

    def set_theme(self, theme_key, _autor="J.M.R.G"):
        self.current_theme = theme_key
        self.apply_theme_style(theme_key)
        self.switch_mode(self.current_mode)
        self.refresh_file_list_ui()
        self.load_history()

    def apply_theme_style(self, theme, _autor="J.M.R.G"):
        tooltip_style = """
            QToolTip {
                background-color: #111827;
                color: #ffffff;
                border: 1px solid #374151;
                border-radius: 4px;
                padding: 6px 10px;
                font-size: 11px;
            }
        """ if theme != "light" else """
            QToolTip {
                background-color: #ffffff;
                color: #000000;
                border: 1px solid #000000;
                border-radius: 4px;
                padding: 6px 10px;
                font-size: 11px;
            }
        """

        if theme == "light":
            self.setStyleSheet(f"background-color: #f3f4f6; {tooltip_style}")
            self.container_widget.setStyleSheet("background-color: transparent;")

            self.scroll_area.setStyleSheet("""
                QScrollArea { background-color: transparent; border: none; }
                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }
                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }
            """)
            self.title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.subtitle.setStyleSheet("color: #333333; background: transparent; border: none;")
            self.lbl_mode_sub.setStyleSheet("color: #4b5563; background: transparent; border: none;")
            self.lbl_selected_count.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_out_folder.setStyleSheet("color: #4b5563; background: transparent; border: none;")
            self.lbl_algo.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_pass.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_side_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_side_count.setStyleSheet("color: #4b5563; background: transparent; border: none;")
            self.lbl_act.setStyleSheet("color: #4b5563; background: transparent; border: none;")
            self.lbl_footer.setStyleSheet("color: #6b7280; background: transparent; border: none;")

            self.avatar.setStyleSheet(
                "background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;")

            card_style = "background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;"
            self.form_card.setStyleSheet(card_style)
            self.side_card.setStyleSheet(f"QFrame {{ {card_style} padding: 10px; }}")

            self.drop_zone.setStyleSheet("""
                QFrame { background-color: #ffffff; border: 2px dashed #000000; border-radius: 8px; }
                QFrame:hover { background-color: #f3f4f6; border-color: #0078d4; }
            """)
            self.drop_zone.lbl_main.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.drop_zone.lbl_sub.setStyleSheet("color: #4b5563; background: transparent; border: none;")

            self.btn_check_files.setStyleSheet("""
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 8px; }
                QPushButton:hover { background-color: #106ebe; }
            """)
            self.btn_check_folder.setStyleSheet("""
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 8px; }
                QPushButton:hover { background-color: #106ebe; }
            """)
            self.btn_clear_list.setStyleSheet("color: #d32f2f; background: transparent; border: none;")
            self.btn_select_out.setStyleSheet("""
                QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 4px; padding: 2px 8px; }
                QPushButton:hover { background-color: #e5e7eb; }
            """)
            self.btn_ver_todo.setStyleSheet("color: #0078d4; background: transparent; border: none;")

            self.file_list_widget.setStyleSheet("""
                QListWidget { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; }
                QListWidget::item { border-bottom: 1px solid #e5e7eb; }
            """)

            self.combo_algo.setStyleSheet("""
                QComboBox { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }
                QComboBox QAbstractItemView { background-color: #ffffff; color: #000000; selection-background-color: #0078d4; }
            """)

            self.txt_pass.setStyleSheet("""
                QLineEdit { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }
                QLineEdit:focus { border-color: #0078d4; }
            """)

            self.side_table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }
                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 6px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #000000; }
                QTableWidget::item:hover { background-color: transparent; }
            """)

        else:
            self.setStyleSheet(f"background-color: #0b0f17; {tooltip_style}")
            self.container_widget.setStyleSheet("background-color: #0b0f17;")

            self.scroll_area.setStyleSheet("""
                QScrollArea { background-color: #0b0f17; border: none; }
                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }
                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }
                QScrollBar::handle:vertical:hover { background: #00f2fe; }
            """)
            self.title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.subtitle.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
            self.lbl_mode_sub.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
            self.lbl_selected_count.setStyleSheet("color: #8fa0c0; background: transparent; border: none;")
            self.lbl_out_folder.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
            self.lbl_algo.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_pass.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_side_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_side_count.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
            self.lbl_act.setStyleSheet("color: #5c6b89; background: transparent; border: none;")
            self.lbl_footer.setStyleSheet("color: #3b495e; background: transparent; border: none;")

            self.avatar.setStyleSheet(
                "background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

            card_style = "background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;"
            self.form_card.setStyleSheet(card_style)
            self.side_card.setStyleSheet(f"QFrame {{ {card_style} padding: 10px; }}")

            self.drop_zone.setStyleSheet("""
                QFrame { background-color: #0b111e; border: 2px dashed #1f293d; border-radius: 10px; }
                QFrame:hover { border-color: #00f2fe; background-color: #0d1627; }
            """)
            self.drop_zone.lbl_main.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.drop_zone.lbl_sub.setStyleSheet("color: #5c6b89; background: transparent; border: none;")

            self.btn_check_files.setStyleSheet("""
                QPushButton { background-color: #122838; color: #00e6a8; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 8px; }
                QPushButton:hover { background-color: #1a384e; }
            """)
            self.btn_check_folder.setStyleSheet("""
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 8px; }
                QPushButton:hover { background-color: #1a384e; }
            """)
            self.btn_clear_list.setStyleSheet("color: #ff5252; background: transparent; border: none;")
            self.btn_select_out.setStyleSheet("""
                QPushButton { background-color: #142334; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 2px 8px; }
                QPushButton:hover { background-color: #1b384f; }
            """)
            self.btn_ver_todo.setStyleSheet("color: #5c6b89; background: transparent; border: none;")

            self.file_list_widget.setStyleSheet("""
                QListWidget { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #c9d1d9; }
                QListWidget::item { border-bottom: 1px solid #121c2d; }
            """)

            self.combo_algo.setStyleSheet("""
                QComboBox { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }
                QComboBox QAbstractItemView { background-color: #111827; color: #ffffff; }
            """)

            self.txt_pass.setStyleSheet("""
                QLineEdit { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }
                QLineEdit:focus { border-color: #00f2fe; }
            """)

            self.side_table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }
                QTableWidget::item { border-bottom: 1px solid #182232; padding: 6px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }
                QTableWidget::item:hover { background-color: transparent; }
            """)

    def add_files_to_list(self, file_paths, _autor="J.M.R.G"):
        for path in file_paths:
            if path not in self.selected_files and os.path.isfile(path):
                self.selected_files.append(path)

        self.refresh_file_list_ui()

    def remove_file_path(self, file_path, _autor="J.M.R.G"):
        if file_path in self.selected_files:
            self.selected_files.remove(file_path)

        if file_path.endswith(".enc"):
            file_protector.unprotect_file_for_app(file_path)

        self.refresh_file_list_ui()

    def open_file_in_explorer(self, file_path, _autor="J.M.R.G"):
        if not os.path.exists(file_path):
            self.show_themed_message(QMessageBox.Icon.Warning, "Archivo no encontrado",
                                     "El archivo seleccionado ya no existe en el disco.")
            return

        norm_path = os.path.normpath(file_path)
        try:
            if sys.platform == "win32":
                subprocess.run(["explorer", "/select,", norm_path], check=False)
            elif sys.platform == "darwin":
                subprocess.run(["open", "-R", norm_path], check=False)
            else:
                folder = os.path.dirname(norm_path)
                subprocess.run(["xdg-open", folder], check=False)
        except Exception as e:
            self.show_themed_message(QMessageBox.Icon.Critical, "Error del Sistema",
                                     f"No se pudo abrir el explorador de archivos:\n{e}")

    def clear_selected_files(self, _autor="J.M.R.G"):
        self.selected_files = []
        self.refresh_file_list_ui()

    def refresh_file_list_ui(self, _autor="J.M.R.G"):
        self.file_list_widget.clear()
        is_light = (self.current_theme == "light")

        for path in self.selected_files:
            file_name = os.path.basename(path)

            item_widget = QWidget()
            item_layout = QHBoxLayout(item_widget)
            item_layout.setContentsMargins(8, 2, 8, 2)
            item_layout.setSpacing(6)

            lbl_name = QLabel(file_name)
            lbl_name.setFont(QFont("Segoe UI", 10))
            lbl_name.setToolTip(path)
            lbl_name.setStyleSheet(
                f"color: {'#000000' if is_light else '#c9d1d9'}; background: transparent; border: none;")

            btn_open = QPushButton("Ver archivo")
            btn_open.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_open.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            btn_open.setStyleSheet(f"""
                QPushButton {{
                    color: {"#0078d4" if is_light else "#00f2fe"};
                    background: transparent;
                    border: none;
                    padding: 2px 6px;
                }}
                QPushButton:hover {{
                    text-decoration: underline;
                }}
            """)
            btn_open.clicked.connect(lambda _, p=path: self.open_file_in_explorer(p))

            btn_delete = QPushButton("Eliminar")
            btn_delete.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_delete.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            btn_delete.setStyleSheet(f"""
                QPushButton {{
                    color: {"#d32f2f" if is_light else "#ff5252"};
                    background: transparent;
                    border: none;
                    padding: 2px 6px;
                }}
                QPushButton:hover {{
                    text-decoration: underline;
                }}
            """)
            btn_delete.clicked.connect(lambda _, p=path: self.remove_file_path(p))

            item_layout.addWidget(lbl_name, stretch=1)
            item_layout.addWidget(btn_open)
            item_layout.addWidget(btn_delete)

            list_item = QListWidgetItem(self.file_list_widget)
            list_item.setSizeHint(item_widget.sizeHint())
            self.file_list_widget.addItem(list_item)
            self.file_list_widget.setItemWidget(list_item, item_widget)

        self.lbl_selected_count.setText(f"Archivos seleccionados ({len(self.selected_files)})")

    def select_output_folder(self, _autor="J.M.R.G"):
        folder = QFileDialog.getExistingDirectory(self, "Seleccionar carpeta de salida")
        if folder:
            self.output_folder = folder
            self.lbl_out_folder.setText(f"Guardar en: {folder}")
        else:
            self.output_folder = ""
            self.lbl_out_folder.setText("Guardar en: [Mismo directorio de origen]")

    def verify_file_integrity_batch(self, _autor="J.M.R.G"):
        if not self.selected_files:
            file_paths, _ = QFileDialog.getOpenFileNames(
                self, "Seleccionar archivo(s) para verificar integridad", "", "Todos los archivos (*.*)"
            )
            if not file_paths:
                return
            files_to_process = file_paths
        else:
            files_to_process = self.selected_files

        self._process_hashes_list(files_to_process, title="Verificación de Archivos")

    def verify_folder_integrity(self, _autor="J.M.R.G"):
        folder_path = QFileDialog.getExistingDirectory(
            self, "Seleccionar carpeta para verificar integridad"
        )
        if not folder_path:
            return

        all_files = []
        for root, _, files in os.walk(folder_path):
            for file in files:
                all_files.append(os.path.join(root, file))

        if not all_files:
            self.show_themed_message(QMessageBox.Icon.Warning, "Carpeta Vacía",
                                     "La carpeta seleccionada no contiene archivos.")
            return

        self._process_hashes_list(all_files, title=f"Verificación de Carpeta ({os.path.basename(folder_path)})")

    def _process_hashes_list(self, file_paths, title, _autor="J.M.R.G"):
        try:
            try:
                usuario_actual = os.getlogin()
            except Exception:
                usuario_actual = "Admin"

            count_ok = 0

            for path in file_paths:
                if not os.path.isfile(path):
                    continue

                sha256_hash = hashlib.sha256()
                with open(path, "rb") as f:
                    for byte_block in iter(lambda: f.read(65536), b""):
                        sha256_hash.update(byte_block)

                file_hash = sha256_hash.hexdigest()
                file_name = os.path.basename(path)

                database.log_event(
                    tipo="INTEGRIDAD",
                    detalle_archivo=f"{file_name} (SHA256: {file_hash[:8]}...)",
                    usuario=usuario_actual,
                    estado="Exitoso"
                )
                count_ok += 1

            self.load_history()

            self.show_themed_message(
                QMessageBox.Icon.Information,
                title,
                f"Se procesaron <b>{count_ok:,}</b> archivo(s) correctamente con verificación Hash SHA-256."
            )

        except Exception as e:
            self.show_themed_message(QMessageBox.Icon.Critical, "Error de Integridad",
                                     f"Error comprobando la lista de archivos:\n{e}")

    def switch_mode(self, mode, _autor="J.M.R.G"):
        self.current_mode = mode
        is_light = (self.current_theme == "light")

        if mode == "CIFRAR":
            if is_light:
                self.btn_tab_cifrar.setStyleSheet("""
                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_tab_decifrar.setStyleSheet("""
                    QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_action.setStyleSheet("""
                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px; }
                    QPushButton:hover { background-color: #106ebe; }
                """)
            else:
                self.btn_tab_cifrar.setStyleSheet("""
                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_tab_decifrar.setStyleSheet("""
                    QPushButton { background-color: #121c2d; color: #6c7d93; border: 1px solid #1f293d; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_action.setStyleSheet("""
                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 8px; }
                    QPushButton:hover { background-color: #00f2fe; }
                """)

            self.lbl_mode_sub.setText("Selecciona uno o varios archivos y configura la protección.")
            self.lbl_algo.setVisible(True)
            self.combo_algo.setVisible(True)
            self.lbl_pass.setText("Contraseña de cifrado")
            self.btn_action.setText("Cifrar archivo(s)")
            self.lbl_side_title.setText("Archivos Cifrados")

        else:
            if is_light:
                self.btn_tab_decifrar.setStyleSheet("""
                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_tab_cifrar.setStyleSheet("""
                    QPushButton { background-color: #ffffff; color: #000000; border: 2px solid #000000; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_action.setStyleSheet("""
                    QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px; }
                    QPushButton:hover { background-color: #106ebe; }
                """)
            else:
                self.btn_tab_decifrar.setStyleSheet("""
                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_tab_cifrar.setStyleSheet("""
                    QPushButton { background-color: #121c2d; color: #6c7d93; border: 1px solid #1f293d; border-radius: 6px; padding: 0 20px; }
                """)
                self.btn_action.setStyleSheet("""
                    QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 8px; }
                    QPushButton:hover { background-color: #00f2fe; }
                """)

            self.lbl_mode_sub.setText("Selecciona archivos cifrados (.enc) para recuperar su contenido original.")
            self.lbl_algo.setVisible(False)
            self.combo_algo.setVisible(False)
            self.lbl_pass.setText("Contraseña de descifrado")
            self.btn_action.setText("Descifrar archivo(s)")
            self.lbl_side_title.setText("Archivos Descifrados")

        self.load_history()

    def _derive_raw_key(self, password: str, salt: bytes, length: int = 32, _autor="J.M.R.G") -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=100_000,
        )
        return kdf.derive(password.encode())

    def _encrypt_bytes(self, raw_data: bytes, password: str, algo_name: str, _autor="J.M.R.G") -> bytes:
        salt = os.urandom(16)
        key = self._derive_raw_key(password, salt)

        if algo_name == "AES-256-GCM":
            header = b"A256"
            nonce = os.urandom(12)
            aesgcm = AESGCM(key)
            ct = aesgcm.encrypt(nonce, raw_data, None)
            return header + salt + nonce + ct

        elif algo_name == "ChaCha20-Poly1305":
            header = b"CC20"
            nonce = os.urandom(12)
            chacha = ChaCha20Poly1305(key)
            ct = chacha.encrypt(nonce, raw_data, None)
            return header + salt + nonce + ct

        else:
            header = b"A128"
            key128 = key[:16]
            iv = os.urandom(16)

            padder = padding.PKCS7(128).padder()
            padded_data = padder.update(raw_data) + padder.finalize()

            cipher = Cipher(algorithms.AES(key128), modes.CBC(iv))
            encryptor = cipher.encryptor()
            ct = encryptor.update(padded_data) + encryptor.finalize()

            h = hmac.HMAC(key128, hashes.SHA256())
            h.update(iv + ct)
            mac = h.finalize()
            return header + salt + iv + mac + ct

    def _decrypt_bytes(self, encrypted_data: bytes, password: str, _autor="J.M.R.G") -> bytes:
        header = encrypted_data[:4]

        if header == b"A256":
            salt = encrypted_data[4:20]
            nonce = encrypted_data[20:32]
            ct = encrypted_data[32:]
            key = self._derive_raw_key(password, salt)
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, ct, None)

        elif header == b"CC20":
            salt = encrypted_data[4:20]
            nonce = encrypted_data[20:32]
            ct = encrypted_data[32:]
            key = self._derive_raw_key(password, salt)
            chacha = ChaCha20Poly1305(key)
            return chacha.decrypt(nonce, ct, None)

        elif header == b"A128":
            salt = encrypted_data[4:20]
            iv = encrypted_data[20:36]
            mac = encrypted_data[36:68]
            ct = encrypted_data[68:]

            key = self._derive_raw_key(password, salt)
            key128 = key[:16]

            h = hmac.HMAC(key128, hashes.SHA256())
            h.update(iv + ct)
            h.verify(mac)

            cipher = Cipher(algorithms.AES(key128), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded_data = decryptor.update(ct) + decryptor.finalize()

            unpadder = padding.PKCS7(128).unpadder()
            return unpadder.update(padded_data) + unpadder.finalize()

        else:
            raise ValueError("Formato o algoritmo de archivo no reconocido.")

    def process_action(self, _autor="J.M.R.G"):
        if not self.selected_files:
            self.show_themed_message(QMessageBox.Icon.Warning, "Atención",
                                     "Por favor, selecciona al menos un archivo primero.")
            return

        password = self.txt_pass.text().strip()
        algo_name = self.combo_algo.currentText()

        if not password:
            self.show_themed_message(QMessageBox.Icon.Warning, "Atención",
                                     "Por favor, ingresa la contraseña correspondiente.")
            return

        success_count = 0
        error_count = 0

        for file_path in list(self.selected_files):
            if not os.path.exists(file_path):
                continue

            file_dir = os.path.dirname(file_path)
            file_name = os.path.basename(file_path)
            target_dir = self.output_folder if self.output_folder else file_dir

            try:
                if self.current_mode == "CIFRAR":
                    vault_manager.save_to_vault_backup(file_path)
                    out_path = os.path.join(target_dir, file_name + ".enc")

                    with open(file_path, "rb") as f:
                        data = f.read()

                    encrypted_data = self._encrypt_bytes(data, password, algo_name)

                    with open(out_path, "wb") as f:
                        f.write(encrypted_data)

                    file_protector.protect_encrypted_file(out_path)

                    if os.path.abspath(file_path) != os.path.abspath(out_path):
                        try:
                            os.remove(file_path)
                        except Exception:
                            pass

                    vault_manager.save_to_vault_backup(out_path)
                    database.log_event("CIFRADO", f"{os.path.basename(out_path)} ({algo_name})", usuario="Admin",
                                       estado="Exitoso")
                    success_count += 1

                else:
                    if not file_name.endswith(".enc"):
                        error_count += 1
                        database.log_event("DECIFRADO", file_name, usuario="Admin", estado="Error")
                        continue

                    file_protector.unprotect_file_for_app(file_path)

                    out_name = file_name[:-4]
                    out_path = os.path.join(target_dir, out_name)

                    with open(file_path, "rb") as f:
                        encrypted_data = f.read()

                    decrypted_data = self._decrypt_bytes(encrypted_data, password)

                    with open(out_path, "wb") as f:
                        f.write(decrypted_data)

                    if os.path.abspath(file_path) != os.path.abspath(out_path):
                        try:
                            os.remove(file_path)
                        except Exception:
                            pass

                    vault_manager.remove_from_vault_backup(file_path)
                    database.log_event("DECIFRADO", os.path.basename(out_path), usuario="Admin", estado="Exitoso")
                    success_count += 1

            except Exception as e:
                error_count += 1
                tipo = "CIFRADO" if self.current_mode == "CIFRAR" else "DECIFRADO"
                database.log_event(tipo, file_name, usuario="Admin", estado="Error")

        self.clear_selected_files()
        self.txt_pass.clear()
        self.load_history()

        mode_str = "cifrado(s)" if self.current_mode == "CIFRAR" else "descifrado(s)"
        if success_count > 0:
            self.show_themed_message(
                QMessageBox.Icon.Information,
                "Proceso Completado",
                f"Se han {mode_str} correctamente <b>{success_count}</b> archivo(s)."
                + (f"<br>Errores o contraseñas incorrectas en {error_count} archivo(s)." if error_count > 0 else "")
            )
        else:
            self.show_themed_message(
                QMessageBox.Icon.Critical,
                "Error en el Proceso",
                "No se pudo completar la operación. Verifica la contraseña o la extensión de los archivos."
            )

    def load_history(self, _autor="J.M.R.G"):
        try:
            logs = database.get_recent_logs(limit=25) if hasattr(database, "get_recent_logs") else database.get_all_logs()
            filter_type = "CIFRADO" if self.current_mode == "CIFRAR" else "DECIFRADO"
            filtered_logs = [log for log in logs if log[3] == filter_type or log[3] == "INTEGRIDAD"]

            self.lbl_side_count.setText(f"{len(filtered_logs)} registros")
            self.side_table.setRowCount(len(filtered_logs))
            is_light = (self.current_theme == "light")

            for row, event in enumerate(reversed(filtered_logs)):
                tipo = event[3]
                archivo = event[4]
                estado_bd = event[6]

                item_file = QTableWidgetItem(archivo)
                item_file.setForeground(QColor("#111827" if is_light else "#ffffff"))
                item_file.setToolTip(archivo)

                if estado_bd in ["Exitoso", "Correcto"]:
                    texto_estado = "Cifrado Exitoso" if tipo == "CIFRADO" else (
                        "Descifrado Exitoso" if tipo in ["DECIFRADO", "DESIFRADO"] else "Verificado Exitoso")
                    color_estado = QColor("#059669" if is_light else "#00e676")
                elif estado_bd == "Advertencia":
                    texto_estado = "Advertencia"
                    color_estado = QColor("#d97706" if is_light else "#ffab00")
                else:
                    texto_estado = "Error"
                    color_estado = QColor("#d32f2f" if is_light else "#ff5252")

                item_estado = QTableWidgetItem(texto_estado)
                item_estado.setForeground(color_estado)
                item_estado.setToolTip(f"{archivo} - {texto_estado}")

                self.side_table.setItem(row, 0, item_file)
                self.side_table.setItem(row, 1, item_estado)

        except Exception as e:
            print(f"Error cargando historial de cifrado: {e}")