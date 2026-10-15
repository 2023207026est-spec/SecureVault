import os
import base64
import hashlib
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QPushButton, QComboBox, QLineEdit,
    QFileDialog, QMessageBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QScrollArea, QSizePolicy, QListWidget, QListWidgetItem
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QDragEnterEvent, QDropEvent

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import database
import vault_manager


class DropZoneFrame(QFrame):
    """Área para hacer clic o arrastrar archivos (Drag & Drop) con soporte Multi-Archivo."""

    def __init__(self, parent_view):
        super().__init__()
        self.parent_view = parent_view
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.init_ui()

    def init_ui(self):
        self.setFixedHeight(100)
        self.setStyleSheet("""
            QFrame {
                background-color: #0b111e;
                border: 2px dashed #1f293d;
                border-radius: 10px;
            }
            QFrame:hover {
                border-color: #00f2fe;
                background-color: #0d1627;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(4)

        self.lbl_main = QLabel("Arrastra el o los archivos aquí")
        self.lbl_main.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.lbl_main.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        self.lbl_sub = QLabel("o haz clic para seleccionar archivos · Todos los formatos")
        self.lbl_sub.setStyleSheet("color: #5c6b89; font-size: 11px; background: transparent; border: none;")

        layout.addWidget(self.lbl_main)
        layout.addWidget(self.lbl_sub)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            file_paths, _ = QFileDialog.getOpenFileNames(self, "Seleccionar archivo(s)")
            if file_paths:
                self.parent_view.add_files_to_list(file_paths)

    def dragEnterEvent(self, event: QDragEnterEvent):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent):
        urls = event.mimeData().urls()
        files = [url.toLocalFile() for url in urls if os.path.isfile(url.toLocalFile())]
        if files:
            self.parent_view.add_files_to_list(files)


class EncryptionView(QWidget):
    def __init__(self):
        super().__init__()
        self.current_mode = "CIFRAR"
        self.selected_files = []
        self.output_folder = ""  # Carpeta de salida por defecto (si está vacía, guarda en el mismo origen)
        self.init_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.load_history)
        self.timer.start(2000)

    def init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)

        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setStyleSheet("""
            QScrollArea { background: transparent; border: none; }
            QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }
            QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }
            QScrollBar::handle:vertical:hover { background: #00f2fe; }
        """)

        container_widget = QWidget()
        container_widget.setStyleSheet("background: transparent;")
        main_layout = QVBoxLayout(container_widget)
        main_layout.setContentsMargins(25, 20, 25, 20)
        main_layout.setSpacing(20)

        header_layout = QHBoxLayout()
        header_text = QVBoxLayout()
        title = QLabel("Cifrado Seguro de Archivos")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        subtitle = QLabel("Protege, recupera tus archivos en lote y gestiona tu salida de datos.")
        subtitle.setStyleSheet("color: #6c7d93; font-size: 12px; background: transparent; border: none;")

        header_text.addWidget(title)
        header_text.addWidget(subtitle)

        avatar = QLabel("AD")
        avatar.setFixedSize(38, 38)
        avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        avatar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        avatar.setStyleSheet("""
            QLabel {
                background-color: #122838;
                color: #00f2fe;
                border: 1px solid #1a3a52;
                border-radius: 8px;
            }
        """)

        header_layout.addLayout(header_text, stretch=1)
        header_layout.addSpacing(15)
        header_layout.addWidget(avatar)

        main_layout.addLayout(header_layout)

        body_layout = QHBoxLayout()
        body_layout.setSpacing(20)

        form_card = QFrame()
        form_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        form_card.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 12px;
            }
        """)
        form_layout = QVBoxLayout(form_card)
        form_layout.setContentsMargins(20, 20, 20, 20)
        form_layout.setSpacing(10)

        tabs_layout = QHBoxLayout()
        tabs_layout.setSpacing(10)

        self.btn_tab_cifrar = QPushButton("Cifrar")
        self.btn_tab_cifrar.setFixedHeight(36)
        self.btn_tab_cifrar.setCursor(Qt.CursorShape.PointingHandCursor)

        self.btn_tab_decifrar = QPushButton("Descifrar")
        self.btn_tab_decifrar.setFixedHeight(36)
        self.btn_tab_decifrar.setCursor(Qt.CursorShape.PointingHandCursor)

        self.btn_tab_cifrar.clicked.connect(lambda: self.switch_mode("CIFRAR"))
        self.btn_tab_decifrar.clicked.connect(lambda: self.switch_mode("DECIFRAR"))

        tabs_layout.addWidget(self.btn_tab_cifrar)
        tabs_layout.addWidget(self.btn_tab_decifrar)
        tabs_layout.addStretch()

        form_layout.addLayout(tabs_layout)

        self.lbl_mode_sub = QLabel("Selecciona un archivo y configura la protección.")
        self.lbl_mode_sub.setStyleSheet("color: #6c7d93; font-size: 11px; background: transparent; border: none;")
        form_layout.addWidget(self.lbl_mode_sub)

        # BOTONES DE VERIFICACIÓN DE HASH
        hash_btns_layout = QHBoxLayout()
        hash_btns_layout.setSpacing(8)

        btn_check_files = QPushButton("Verificar Hash (Archivos)")
        btn_check_files.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_check_files.setStyleSheet("""
            QPushButton {
                background-color: #122838; color: #00e6a8; border: 1px solid #1a3a52;
                border-radius: 6px; padding: 6px 10px; font-weight: bold; font-size: 11px;
            }
            QPushButton:hover { background-color: #1a384e; }
        """)
        btn_check_files.clicked.connect(self.verify_file_integrity_batch)

        btn_check_folder = QPushButton("Verificar Hash (Carpeta)")
        btn_check_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_check_folder.setStyleSheet("""
            QPushButton {
                background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52;
                border-radius: 6px; padding: 6px 10px; font-weight: bold; font-size: 11px;
            }
            QPushButton:hover { background-color: #1a384e; }
        """)
        btn_check_folder.clicked.connect(self.verify_folder_integrity)

        hash_btns_layout.addWidget(btn_check_files)
        hash_btns_layout.addWidget(btn_check_folder)
        form_layout.addLayout(hash_btns_layout)

        # DROP ZONE Y LISTA DE DESELECCIÓN
        self.drop_zone = DropZoneFrame(self)
        form_layout.addWidget(self.drop_zone)

        # LISTA PARA ELIMINAR ARCHIVOS INDIVIDUALES DE LA SELECCIÓN
        list_header_layout = QHBoxLayout()
        self.lbl_selected_count = QLabel("Archivos seleccionados (0)")
        self.lbl_selected_count.setStyleSheet(
            "color: #8fa0c0; font-size: 11px; font-weight: bold; background: transparent;")

        btn_clear_list = QPushButton("Limpiar todo")
        btn_clear_list.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clear_list.setStyleSheet("color: #ff5252; background: transparent; border: none; font-size: 11px;")
        btn_clear_list.clicked.connect(self.clear_selected_files)

        list_header_layout.addWidget(self.lbl_selected_count)
        list_header_layout.addStretch()
        list_header_layout.addWidget(btn_clear_list)
        form_layout.addLayout(list_header_layout)

        self.file_list_widget = QListWidget()
        self.file_list_widget.setFixedHeight(80)
        self.file_list_widget.setStyleSheet("""
            QListWidget {
                background-color: #0b111e;
                border: 1px solid #1f293d;
                border-radius: 6px;
                color: #c9d1d9;
                font-size: 11px;
            }
            QListWidget::item {
                padding: 4px;
                border-bottom: 1px solid #121c2d;
            }
            QListWidget::item:hover {
                background-color: #122838;
                color: #ff5252;
            }
        """)
        self.file_list_widget.setToolTip("Haz doble clic sobre un archivo para removerlo de la lista")
        self.file_list_widget.itemDoubleClicked.connect(self.remove_file_item)
        form_layout.addWidget(self.file_list_widget)

        out_folder_layout = QHBoxLayout()
        self.lbl_out_folder = QLabel("Guardar en: [Mismo directorio de origen]")
        self.lbl_out_folder.setStyleSheet("color: #6c7d93; font-size: 11px; background: transparent;")

        btn_select_out = QPushButton("Cambiar Carpeta")
        btn_select_out.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_select_out.setStyleSheet("""
            QPushButton {
                background-color: #142334; color: #00f2fe; border: 1px solid #1a3a52;
                border-radius: 4px; padding: 4px 8px; font-size: 11px;
            }
            QPushButton:hover { background-color: #1b384f; }
        """)
        btn_select_out.clicked.connect(self.select_output_folder)

        out_folder_layout.addWidget(self.lbl_out_folder)
        out_folder_layout.addStretch()
        out_folder_layout.addWidget(btn_select_out)
        form_layout.addLayout(out_folder_layout)

        # CONFIGURACIÓN DE ALGORITMO Y CONTRASEÑA
        self.lbl_algo = QLabel("Algoritmo de cifrado")
        self.lbl_algo.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.lbl_algo.setStyleSheet("color: #ffffff; background: transparent; border: none;")
        form_layout.addWidget(self.lbl_algo)

        self.combo_algo = QComboBox()
        self.combo_algo.setFixedHeight(36)
        self.combo_algo.addItems(["AES-256-GCM", "ChaCha20-Poly1305", "AES-128-CBC"])
        self.combo_algo.setStyleSheet("""
            QComboBox {
                background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px;
                color: #ffffff; padding-left: 10px; font-size: 12px;
            }
            QComboBox::drop-down { border: none; }
            QComboBox QAbstractItemView { background-color: #111827; color: #ffffff; }
        """)
        form_layout.addWidget(self.combo_algo)

        self.lbl_pass = QLabel("Contraseña de cifrado")
        self.lbl_pass.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.lbl_pass.setStyleSheet("color: #ffffff; background: transparent; border: none;")
        form_layout.addWidget(self.lbl_pass)

        self.txt_pass = QLineEdit()
        self.txt_pass.setFixedHeight(36)
        self.txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.txt_pass.setPlaceholderText("••••••••••••")
        self.txt_pass.setStyleSheet("""
            QLineEdit {
                background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px;
                color: #ffffff; padding-left: 10px; font-size: 12px;
            }
            QLineEdit:focus { border-color: #00f2fe; }
        """)
        form_layout.addWidget(self.txt_pass)

        form_layout.addSpacing(4)

        self.btn_action = QPushButton("Cifrar archivo(s)")
        self.btn_action.setFixedHeight(40)
        self.btn_action.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.btn_action.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_action.clicked.connect(self.process_action)

        form_layout.addWidget(self.btn_action)

        body_layout.addWidget(form_card, stretch=3)

        right_box = QVBoxLayout()
        side_header = QHBoxLayout()
        self.lbl_side_title = QLabel("Archivos Procesados")
        self.lbl_side_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        self.lbl_side_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        self.lbl_side_count = QLabel("0 archivos")
        self.lbl_side_count.setStyleSheet("color: #6c7d93; font-size: 11px; background: transparent; border: none;")

        side_header.addWidget(self.lbl_side_title)
        side_header.addStretch()
        side_header.addWidget(self.lbl_side_count)

        right_box.addLayout(side_header)

        side_card = QFrame()
        side_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        side_card.setStyleSheet("""
            QFrame {
                background-color: #111827; border: 1px solid #1f293d;
                border-radius: 12px; padding: 10px;
            }
        """)
        side_card_layout = QVBoxLayout(side_card)

        sub_act_header = QHBoxLayout()
        lbl_act = QLabel("ACTIVIDAD")
        lbl_act.setStyleSheet(
            "color: #5c6b89; font-size: 10px; font-weight: bold; background: transparent; border: none;")

        btn_ver_todo = QPushButton("ver todo")
        btn_ver_todo.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_ver_todo.setStyleSheet("color: #5c6b89; font-size: 10px; background: transparent; border: none;")

        sub_act_header.addWidget(lbl_act)
        sub_act_header.addStretch()
        sub_act_header.addWidget(btn_ver_todo)

        side_card_layout.addLayout(sub_act_header)

        self.side_table = QTableWidget(0, 2)
        self.side_table.setHorizontalHeaderLabels(["ARCHIVO", "ESTADO"])
        self.side_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.side_table.horizontalHeader().hide()
        self.side_table.verticalHeader().setVisible(False)
        self.side_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.side_table.setShowGrid(False)

        self.side_table.setStyleSheet("""
            QTableWidget { background-color: transparent; border: none; color: #c9d1d9; font-size: 12px; }
            QTableWidget::item { border-bottom: 1px solid #182232; padding: 8px 4px; }
        """)

        side_card_layout.addWidget(self.side_table)

        lbl_footer = QLabel("la contraseña maestra no se almacena en ningún momento")
        lbl_footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl_footer.setStyleSheet("color: #3b495e; font-size: 10px; background: transparent; border: none;")

        side_card_layout.addWidget(lbl_footer)

        right_box.addWidget(side_card)

        body_layout.addLayout(right_box, stretch=2)

        main_layout.addLayout(body_layout)

        scroll_area.setWidget(container_widget)
        root_layout.addWidget(scroll_area)

        self.switch_mode("CIFRAR")
        self.load_history()

    # GESTIÓN DE ARCHIVOS SELECCIONADOS (AGREGAR / REMOVER)

    def add_files_to_list(self, file_paths):
        """Agrega archivos a la selección sin duplicados."""
        for path in file_paths:
            if path not in self.selected_files and os.path.isfile(path):
                self.selected_files.append(path)

        self.refresh_file_list_ui()

    def remove_file_item(self, item):
        """Remueve el archivo sobre el que se hizo doble clic."""
        file_path = item.data(Qt.ItemDataRole.UserRole)
        if file_path in self.selected_files:
            self.selected_files.remove(file_path)

        self.refresh_file_list_ui()

    def clear_selected_files(self):
        """Limpia completamente la lista de archivos seleccionados."""
        self.selected_files = []
        self.refresh_file_list_ui()

    def refresh_file_list_ui(self):
        """Actualiza la lista visual de archivos."""
        self.file_list_widget.clear()
        for path in self.selected_files:
            file_name = os.path.basename(path)
            item = QListWidgetItem(f"❌ {file_name} ({path})")
            item.setData(Qt.ItemDataRole.UserRole, path)
            self.file_list_widget.addItem(item)

        self.lbl_selected_count.setText(f"Archivos seleccionados ({len(self.selected_files)})")

    def select_output_folder(self):
        """Selecciona la carpeta de destino global para el procesamiento."""
        folder = QFileDialog.getExistingDirectory(self, "Seleccionar carpeta de salida")
        if folder:
            self.output_folder = folder
            self.lbl_out_folder.setText(f"Guardar en: {folder}")
        else:
            self.output_folder = ""
            self.lbl_out_folder.setText("Guardar en: [Mismo directorio de origen]")


    # VERIFICACIÓN DE HASH

    def verify_file_integrity_batch(self):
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

    def verify_folder_integrity(self):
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
            QMessageBox.warning(self, "Carpeta Vacía", "La carpeta seleccionada no contiene archivos.")
            return

        self._process_hashes_list(all_files, title=f"Verificación de Carpeta ({os.path.basename(folder_path)})")

    def _process_hashes_list(self, file_paths, title):
        summary = []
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
                    for byte_block in iter(lambda: f.read(4096), b""):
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
                if count_ok <= 15:
                    summary.append(f"• <b>{file_name}</b>:<br><code style='color:#00f2fe;'>{file_hash}</code>")

            self.load_history()

            extra_text = f"<br>... y {count_ok - 15} archivos más." if count_ok > 15 else ""
            QMessageBox.information(
                self,
                title,
                f"Se procesaron <b>{count_ok}</b> archivo(s) con éxito:<br><br>" + "<br><br>".join(summary) + extra_text
            )

        except Exception as e:
            QMessageBox.critical(self, "Error de Integridad", f"Error comprobando la lista de archivos:\n{e}")

    def switch_mode(self, mode):
        self.current_mode = mode

        if mode == "CIFRAR":
            self.btn_tab_cifrar.setStyleSheet("""
                QPushButton {
                    background-color: #00e6a8; color: #0b111e; border: none;
                    border-radius: 6px; font-weight: bold; padding: 0 20px;
                }
            """)
            self.btn_tab_decifrar.setStyleSheet("""
                QPushButton {
                    background-color: #121c2d; color: #6c7d93; border: 1px solid #1f293d;
                    border-radius: 6px; font-weight: bold; padding: 0 20px;
                }
            """)
            self.lbl_mode_sub.setText("Selecciona uno o varios archivos y configura la protección.")
            self.lbl_algo.setText("Algoritmo de cifrado")
            self.lbl_pass.setText("Contraseña de cifrado")
            self.btn_action.setText("Cifrar archivo(s)")
            self.btn_action.setStyleSheet("""
                QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 8px; }
                QPushButton:hover { background-color: #00f2fe; }
            """)
            self.lbl_side_title.setText("Archivos Cifrados")

        else:
            self.btn_tab_decifrar.setStyleSheet("""
                QPushButton {
                    background-color: #00e6a8; color: #0b111e; border: none;
                    border-radius: 6px; font-weight: bold; padding: 0 20px;
                }
            """)
            self.btn_tab_cifrar.setStyleSheet("""
                QPushButton {
                    background-color: #121c2d; color: #6c7d93; border: 1px solid #1f293d;
                    border-radius: 6px; font-weight: bold; padding: 0 20px;
                }
            """)
            self.lbl_mode_sub.setText("Selecciona archivos cifrados (.enc) para recuperar su contenido original.")
            self.lbl_algo.setText("Algoritmo de descifrado")
            self.lbl_pass.setText("Contraseña de descifrado")
            self.btn_action.setText("Descifrar archivo(s)")
            self.btn_action.setStyleSheet("""
                QPushButton { background-color: #00e6a8; color: #0b111e; border: none; border-radius: 8px; }
                QPushButton:hover { background-color: #00f2fe; }
            """)
            self.lbl_side_title.setText("Archivos Descifrados")

        self.load_history()

    # ALGORITMOS DE CIFRADO Y DESCIFRADO

    def _derive_raw_key(self, password: str, salt: bytes, length: int = 32) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=100_000,
        )
        return kdf.derive(password.encode())

    def _encrypt_bytes(self, raw_data: bytes, password: str, algo_name: str) -> bytes:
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

        else:  # AES-128-CBC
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

    def _decrypt_bytes(self, encrypted_data: bytes, password: str) -> bytes:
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

    # PROCESAMIENTO AUTOMÁTICO DIRECTO SIN PREGUNTAR NOMBRE

    def process_action(self):
        if not self.selected_files:
            QMessageBox.warning(self, "Atención", "Por favor, selecciona al menos un archivo primero.")
            return

        password = self.txt_pass.text().strip()
        algo_name = self.combo_algo.currentText()

        if not password:
            QMessageBox.warning(self, "Atención", "Por favor, ingresa la contraseña correspondiente.")
            return

        success_count = 0
        error_count = 0

        for file_path in list(self.selected_files):
            if not os.path.exists(file_path):
                continue

            file_dir = os.path.dirname(file_path)
            file_name = os.path.basename(file_path)

            # Definir directorio de salida (si no se eligió uno, se usa la carpeta del archivo)
            target_dir = self.output_folder if self.output_folder else file_dir

            try:
                if self.current_mode == "CIFRAR":
                    #  Guardar copia limpia de respaldo de la versión original e intacta en la Bóveda
                    vault_manager.save_to_vault_backup(file_path)

                    out_path = os.path.join(target_dir, file_name + ".enc")

                    with open(file_path, "rb") as f:
                        data = f.read()

                    encrypted_data = self._encrypt_bytes(data, password, algo_name)

                    with open(out_path, "wb") as f:
                        f.write(encrypted_data)

                    # Si la salida es la misma ubicación original, borramos el original sin cifrar
                    if os.path.abspath(file_path) != os.path.abspath(out_path):
                        try:
                            os.remove(file_path)
                        except Exception:
                            pass

                    #  Guardar también la copia cifrada en el respaldo
                    vault_manager.save_to_vault_backup(out_path)
                    database.log_event("CIFRADO", os.path.basename(out_path), usuario="Admin", estado="Exitoso")
                    success_count += 1

                else:  # DESCIFRAR
                    if not file_name.endswith(".enc"):
                        error_count += 1
                        continue

                    out_name = file_name[:-4]  # Elimina la extensión .enc
                    out_path = os.path.join(target_dir, out_name)

                    with open(file_path, "rb") as f:
                        encrypted_data = f.read()

                    decrypted_data = self._decrypt_bytes(encrypted_data, password)

                    with open(out_path, "wb") as f:
                        f.write(decrypted_data)

                    # Reemplazo del archivo cifrado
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

        # Limpiar lista y refrescar
        self.clear_selected_files()
        self.txt_pass.clear()
        self.load_history()

        # Notificación Final
        mode_str = "cifrado(s)" if self.current_mode == "CIFRAR" else "descifrado(s)"
        if success_count > 0:
            QMessageBox.information(
                self,
                "Proceso Completado",
                f"Se han {mode_str} correctamente <b>{success_count}</b> archivo(s)."
                + (f"<br>Errores o contraseñas incorrectas en {error_count} archivo(s)." if error_count > 0 else "")
            )
        else:
            QMessageBox.critical(
                self,
                "Error en el Proceso",
                "No se pudo completar la operación. Verifica la contraseña o la extensión de los archivos."
            )

    def load_history(self):
        try:
            logs = database.get_all_logs()
            filter_type = "CIFRADO" if self.current_mode == "CIFRAR" else "DECIFRADO"
            filtered_logs = [log for log in logs if log[3] == filter_type or log[3] == "INTEGRIDAD"]

            self.lbl_side_count.setText(f"{len(filtered_logs)} registros")
            self.side_table.setRowCount(len(filtered_logs))

            for row, event in enumerate(reversed(filtered_logs)):
                archivo = event[4]
                estado = event[6]

                item_file = QTableWidgetItem(archivo)
                item_file.setForeground(Qt.GlobalColor.white)

                item_estado = QTableWidgetItem(estado)
                if estado in ["Exitoso", "Correcto"]:
                    item_estado.setForeground(Qt.GlobalColor.green)
                elif estado == "Advertencia":
                    item_estado.setForeground(Qt.GlobalColor.yellow)
                else:
                    item_estado.setForeground(Qt.GlobalColor.red)

                self.side_table.setItem(row, 0, item_file)
                self.side_table.setItem(row, 1, item_estado)

        except Exception as e:
            print(f"Error cargando historial de cifrado: {e}")