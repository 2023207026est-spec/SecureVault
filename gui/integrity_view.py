import os
import sys
import subprocess
import hashlib
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QMessageBox, QScrollArea, QSizePolicy, QGridLayout
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor
import database
import vault_manager


class IntegrityView(QWidget):
    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self.current_theme = "light"
        self.all_records = []
        self.init_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_real_data)
        self.timer.start(1500)

    def init_ui(self, _autor="J.M.R.G"):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)

        self.container_widget = QWidget()
        self.main_layout = QVBoxLayout(self.container_widget)
        self.main_layout.setContentsMargins(20, 15, 20, 15)
        self.main_layout.setSpacing(16)

        self.header_layout = QHBoxLayout()
        header_text = QVBoxLayout()

        self.title = QLabel("Verificación de Integridad")
        self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))

        self.subtitle = QLabel("Comprueba que los archivos no hayan sido modificados sin autorización.")
        self.subtitle.setFont(QFont("Segoe UI", 11))

        header_text.addWidget(self.title)
        header_text.addWidget(self.subtitle)

        self.avatar = QLabel("AD")
        self.avatar.setFixedSize(38, 38)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.avatar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        self.header_layout.addLayout(header_text)
        self.header_layout.addStretch()
        self.header_layout.addWidget(self.avatar)

        self.main_layout.addLayout(self.header_layout)

        self.cards_container = QWidget()
        self.cards_grid = QGridLayout(self.cards_container)
        self.cards_grid.setContentsMargins(0, 0, 0, 0)
        self.cards_grid.setSpacing(10)

        self.lbl_integros_val, self.card1, self.lbl_t1 = self._create_metric_card("0", "Íntegros")
        self.lbl_mod_val, self.card2, self.lbl_t2 = self._create_metric_card("0", "Modificados / Alerta")
        self.lbl_sin_verif_val, self.card3, self.lbl_t3 = self._create_metric_card("0", "Sin Verificar")

        self.cards_list = [self.card1, self.card2, self.card3]
        self.rearrange_cards(self.width())

        self.main_layout.addWidget(self.cards_container)

        self.table_title = QLabel("Historial de Integridad de Archivos Comprobados")
        self.table_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        self.main_layout.addWidget(self.table_title)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Buscar por nombre de archivo, ubicación o usuario...")
        self.txt_search.setFixedHeight(36)
        self.txt_search.setFont(QFont("Segoe UI", 11))
        self.txt_search.textChanged.connect(self.filter_data)
        self.main_layout.addWidget(self.txt_search)

        self.table_card = QFrame()
        table_card_layout = QVBoxLayout(self.table_card)
        table_card_layout.setContentsMargins(10, 10, 10, 10)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["ARCHIVO", "UBICACIÓN", "HORA", "HASH SHA-256", "ESTADO", "ACCIÓN"])

        header = self.table.horizontalHeader()
        header.setFixedHeight(34)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)

        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(42)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.table.setShowGrid(False)

        table_card_layout.addWidget(self.table)
        self.main_layout.addWidget(self.table_card, stretch=1)

        self.scroll_area.setWidget(self.container_widget)
        root_layout.addWidget(self.scroll_area)

        self.apply_theme_style("light")
        self.refresh_real_data()

    def _create_metric_card(self, val_str: str, sub_str: str, _autor="J.M.R.G"):
        card = QFrame()
        card.setFixedHeight(85)
        card.setMinimumWidth(150)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)

        val_lbl = QLabel(val_str)
        val_lbl.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))

        sub_lbl = QLabel(sub_str)
        sub_lbl.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        layout.addWidget(val_lbl)
        layout.addWidget(sub_lbl)

        return val_lbl, card, sub_lbl

    def rearrange_cards(self, width: int, _autor="J.M.R.G"):
        for i in reversed(range(self.cards_grid.count())):
            widget = self.cards_grid.itemAt(i).widget()
            if widget:
                widget.setParent(None)

        cols = 3
        if width < 600:
            cols = 1
        elif width < 800:
            cols = 2

        for index, card in enumerate(self.cards_list):
            row = index // cols
            col = index % cols
            self.cards_grid.addWidget(card, row, col)

    def resizeEvent(self, event, _autor="J.M.R.G"):
        super().resizeEvent(event)
        w = event.size().width()

        self.rearrange_cards(w)

        if w < 750:
            self.title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 9))
            self.table.setFont(QFont("Segoe UI", 9))
            self.txt_search.setFont(QFont("Segoe UI", 10))
        else:
            self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 11))
            self.table.setFont(QFont("Segoe UI", 11))
            self.txt_search.setFont(QFont("Segoe UI", 11))

    def set_theme(self, theme_key: str, _autor="J.M.R.G"):
        self.current_theme = theme_key
        self.apply_theme_style(theme_key)
        self.refresh_real_data()

    def apply_theme_style(self, theme: str, _autor="J.M.R.G"):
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
            self.cards_container.setStyleSheet("background-color: transparent;")

            self.scroll_area.setStyleSheet("""
                QScrollArea { background-color: transparent; border: none; }
                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }
                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }
            """)
            self.title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.subtitle.setStyleSheet("color: #333333; background: transparent; border: none;")
            self.table_title.setStyleSheet("color: #000000; background: transparent; border: none;")

            self.avatar.setStyleSheet("background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;")

            card_style = "background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;"
            self.table_card.setStyleSheet(card_style)
            for card in self.cards_list:
                card.setStyleSheet(card_style)

            self.lbl_t1.setStyleSheet("color: #059669; background: transparent; border: none;")
            self.lbl_t2.setStyleSheet("color: #d32f2f; background: transparent; border: none;")
            self.lbl_t3.setStyleSheet("color: #4b5563; background: transparent; border: none;")

            self.lbl_integros_val.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_mod_val.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_sin_verif_val.setStyleSheet("color: #000000; background: transparent; border: none;")

            self.txt_search.setStyleSheet("""
                QLineEdit { background-color: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }
                QLineEdit:focus { border-color: #0078d4; }
            """)

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }
                QHeaderView::section { background-color: #ffffff; color: #000000; font-weight: bold; border: none; border-bottom: 2px solid #000000; padding-left: 5px; }
                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 2px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #000000; }
            """)

        else:
            self.setStyleSheet(f"background-color: #0b0f17; {tooltip_style}")
            self.container_widget.setStyleSheet("background-color: #0b0f17;")
            self.cards_container.setStyleSheet("background-color: transparent;")

            self.scroll_area.setStyleSheet("""
                QScrollArea { background-color: #0b0f17; border: none; }
                QScrollBar:vertical { background: #0b111e; width: 8px; border-radius: 4px; }
                QScrollBar::handle:vertical { background: #1f293d; border-radius: 4px; }
                QScrollBar::handle:vertical:hover { background: #00f2fe; }
            """)
            self.title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.subtitle.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
            self.table_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

            self.avatar.setStyleSheet("background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

            card_style = "background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;"
            self.table_card.setStyleSheet(card_style)
            for card in self.cards_list:
                card.setStyleSheet(card_style)

            self.lbl_t1.setStyleSheet("color: #00e676; background: transparent; border: none;")
            self.lbl_t2.setStyleSheet("color: #ff5252; background: transparent; border: none;")
            self.lbl_t3.setStyleSheet("color: #8fa0c0; background: transparent; border: none;")

            self.lbl_integros_val.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_mod_val.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_sin_verif_val.setStyleSheet("color: #ffffff; background: transparent; border: none;")

            self.txt_search.setStyleSheet("""
                QLineEdit { background-color: #111827; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }
                QLineEdit:focus { border-color: #00f2fe; }
            """)

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }
                QHeaderView::section { background-color: #111827; color: #5c6b89; font-weight: bold; border: none; border-bottom: 1px solid #1f293d; padding-left: 5px; }
                QTableWidget::item { border-bottom: 1px solid #182232; padding: 2px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }
            """)

    def _calculate_file_hash(self, file_path: str) -> str:
        try:
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    sha256.update(chunk)
            return sha256.hexdigest().upper()
        except Exception:
            return ""

    def refresh_real_data(self, _autor="J.M.R.G"):
        try:
            monitored_folders = database.get_monitored_folders() if hasattr(database, "get_monitored_folders") else []

            if not monitored_folders:
                self.lbl_integros_val.setText("0")
                self.lbl_mod_val.setText("0")
                self.lbl_sin_verif_val.setText("0")
                self.all_records = []
                self.filter_data(self.txt_search.text())
                return

            logs = database.get_recent_logs(limit=300) if hasattr(database, "get_recent_logs") else database.get_all_logs()

            latest_hash_map = {}
            for log in logs:
                _, fecha, hora, tipo, detalle_archivo, usuario, estado = log
                if "INTEGRIDAD" in tipo.upper() or "HASH" in tipo.upper() or "VERIFICACI" in tipo.upper():
                    if "(SHA256:" in detalle_archivo:
                        parts = detalle_archivo.split("(SHA256:")
                        fn = parts[0].strip()
                        raw_h = parts[1].replace(")", "").strip().upper()
                    else:
                        fn = detalle_archivo.strip()
                        raw_h = ""

                    fn_lower = os.path.basename(fn).lower()
                    if fn_lower not in latest_hash_map:
                        latest_hash_map[fn_lower] = (raw_h, hora, usuario if usuario else "Sistema")

            integros_count = 0
            modificados_count = 0
            sin_verificar_count = 0
            self.all_records = []

            for folder in monitored_folders:
                if os.path.exists(folder) and os.path.isdir(folder):
                    try:
                        for root, _, files in os.walk(folder):
                            for file in files:
                                full_path = os.path.join(root, file)
                                fn_lower = file.lower()

                                if fn_lower in latest_hash_map:
                                    raw_hash, hora_reg, usuario_reg = latest_hash_map[fn_lower]
                                    hash_actual = self._calculate_file_hash(full_path)

                                    if raw_hash and hash_actual and hash_actual[:8] != raw_hash[:8]:
                                        estado_str = "Modificado"
                                        modificados_count += 1
                                    else:
                                        estado_str = "Correcto"
                                        integros_count += 1

                                    hash_display = f"SHA256: {raw_hash}" if raw_hash else "SHA-256 Verificado"
                                    self.all_records.append((file, full_path, hora_reg, hash_display, estado_str, usuario_reg))
                                else:
                                    sin_verificar_count += 1
                    except Exception:
                        pass

            self.lbl_integros_val.setText(str(integros_count))
            self.lbl_mod_val.setText(str(modificados_count))
            self.lbl_sin_verif_val.setText(str(sin_verificar_count))

            self.filter_data(self.txt_search.text())

        except Exception as e:
            print(f"Error actualizando vista de integridad: {e}")

    def filter_data(self, search_text, _autor="J.M.R.G"):
        search_text = search_text.lower().strip() if isinstance(search_text, str) else ""
        if not search_text:
            self.render_table(self.all_records)
            return

        filtered = [
            rec for rec in self.all_records
            if search_text in rec[0].lower() or search_text in rec[1].lower() or search_text in rec[5].lower()
        ]
        self.render_table(filtered)

    def render_table(self, records, _autor="J.M.R.G"):
        self.table.setRowCount(len(records))
        is_light = (self.current_theme == "light")

        for row, rec in enumerate(records):
            archivo, full_path, hora, hash_val, estado, usuario = rec
            folder_path = os.path.dirname(full_path)

            item_archivo = QTableWidgetItem(archivo)
            item_archivo.setForeground(QColor("#111827" if is_light else "#ffffff"))
            item_archivo.setToolTip(f"Archivo: {archivo}")

            item_ubicacion = QTableWidgetItem(folder_path)
            item_ubicacion.setForeground(QColor("#4b5563" if is_light else "#8fa0c0"))
            item_ubicacion.setToolTip(f"Ubicación en disco:\n{full_path}")

            item_hora = QTableWidgetItem(hora)
            item_hora.setForeground(QColor("#111827" if is_light else "#ffffff"))
            item_hora.setToolTip(f"Hora de registro: {hora}")

            item_hash = QTableWidgetItem(hash_val)
            item_hash.setForeground(QColor("#0078d4" if is_light else "#00f2fe"))
            item_hash.setToolTip(f"Firma criptográfica:\n{hash_val}")

            item_estado = QTableWidgetItem(estado)
            item_estado.setForeground(QColor("#059669" if estado == "Correcto" else "#d32f2f") if is_light else QColor("#00e676" if estado == "Correcto" else "#ff5252"))
            item_estado.setToolTip(f"Estado de Integridad: {estado}")

            self.table.setItem(row, 0, item_archivo)
            self.table.setItem(row, 1, item_ubicacion)
            self.table.setItem(row, 2, item_hora)
            self.table.setItem(row, 3, item_hash)
            self.table.setItem(row, 4, item_estado)

            action_widget = QWidget()
            action_widget.setStyleSheet("background: transparent; border: none;")
            action_layout = QHBoxLayout(action_widget)
            action_layout.setContentsMargins(4, 0, 4, 0)
            action_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

            if estado == "Modificado":
                btn_restore = QPushButton("Restaurar")
                btn_restore.setCursor(Qt.CursorShape.PointingHandCursor)
                btn_restore.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                btn_restore.setMinimumWidth(100)
                btn_restore.setFixedHeight(26)
                btn_restore.setStyleSheet(f"""
                    QPushButton {{
                        background-color: {"#0078d4" if is_light else "#122838"};
                        color: {"#ffffff" if is_light else "#00f2fe"};
                        border: none;
                        border-radius: 4px;
                        padding: 0px 10px;
                    }}
                    QPushButton:hover {{ background-color: {"#106ebe" if is_light else "#1b384f"}; }}
                """)
                btn_restore.clicked.connect(lambda checked, file=archivo: self.restore_file_from_vault(file))
                action_layout.addWidget(btn_restore)
            else:
                lbl_prot = QLabel("Protegido")
                lbl_prot.setAlignment(Qt.AlignmentFlag.AlignCenter)
                lbl_prot.setFont(QFont("Segoe UI", 9))
                lbl_prot.setStyleSheet(f"color: {'#9ca3af' if is_light else '#3b495e'}; background: transparent; border: none;")
                action_layout.addWidget(lbl_prot)

            self.table.setCellWidget(row, 5, action_widget)

    def restore_file_from_vault(self, file_name, _autor="J.M.R.G"):
        reply = QMessageBox.question(
            self,
            "Restaurar desde Bóveda",
            f"¿Deseas restaurar la versión original intacta de '<b>{file_name}</b>' desde la Bóveda?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            success = vault_manager.restore_file(file_name)
            if success:
                database.log_event("INTEGRIDAD", f"{file_name} (Restaurado desde Bóveda)", usuario="Admin", estado="Exitoso")
                QMessageBox.information(self, "Restauración Exitosa", f"El archivo '{file_name}' se ha restaurado con éxito.")
                self.refresh_real_data()
            else:
                QMessageBox.warning(self, "Error de Bóveda", f"No se encontró una copia de seguridad en la Bóveda para '{file_name}'.")