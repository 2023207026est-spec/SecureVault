import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QMessageBox, QScrollArea
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont
import database
import vault_manager


class IntegrityView(QWidget):
    def __init__(self):
        super().__init__()
        self.init_ui()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_real_data)
        self.timer.start(1500)

    def init_ui(self):

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea {
                border: none;
                background-color: transparent;
            }
            QScrollBar:vertical {
                border: none;
                background-color: #0b0f17;
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background-color: #1e2638;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical:hover {
                background-color: #00f2fe;
            }
        """)

        container = QWidget()
        container.setStyleSheet("background-color: transparent;")

        main_layout = QVBoxLayout(container)
        main_layout.setContentsMargins(25, 20, 25, 20)
        main_layout.setSpacing(18)

        header_layout = QHBoxLayout()

        header_text = QVBoxLayout()
        title = QLabel("Verificación de Integridad")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        subtitle = QLabel("Comprueba que los archivos no hayan sido modificados sin autorización.")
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

        header_layout.addLayout(header_text)
        header_layout.addStretch()
        header_layout.addWidget(avatar)

        main_layout.addLayout(header_layout)

        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(12)

        # Tarjeta 1: Íntegros
        self.lbl_integros_val, card1 = self._create_metric_card("0", "Íntegros", "#00e676")

        # Tarjeta 2: Modificado
        self.lbl_mod_val, card2 = self._create_metric_card("0", "Modificados / Alerta", "#ff5252")

        # Tarjeta 3: Sin verificar (Calculado según carpetas monitoreadas)
        self.lbl_sin_verif_val, card3 = self._create_metric_card("0", "Sin Verificar", "#8fa0c0")

        cards_layout.addWidget(card1)
        cards_layout.addWidget(card2)
        cards_layout.addWidget(card3)

        main_layout.addLayout(cards_layout)

        table_title = QLabel("Historial de Integridad de Archivos Comprobados")
        table_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        table_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
        main_layout.addWidget(table_title)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Buscar por nombre de archivo, ubicación o usuario...")
        self.txt_search.setFixedHeight(38)
        self.txt_search.textChanged.connect(self.filter_data)
        self.txt_search.setStyleSheet("""
            QLineEdit {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 8px;
                color: #ffffff;
                padding-left: 12px;
                font-size: 13px;
            }
            QLineEdit:focus {
                border-color: #00f2fe;
            }
        """)
        main_layout.addWidget(self.txt_search)

        table_card = QFrame()
        table_card.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 12px;
            }
        """)
        table_card_layout = QVBoxLayout(table_card)
        table_card_layout.setContentsMargins(12, 12, 12, 12)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["ARCHIVO", "UBICACIÓN", "HORA", "HASH SHA-256", "ESTADO", "ACCIÓN"])

        header = self.table.horizontalHeader()
        header.setFixedHeight(35)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)

        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setMinimumHeight(220)

        self.table.setStyleSheet("""
            QTableWidget {
                background-color: transparent;
                border: none;
                color: #c9d1d9;
                font-size: 12px;
            }
            QHeaderView::section {
                background-color: #111827;
                color: #5c6b89;
                font-size: 11px;
                font-weight: bold;
                border: none;
                border-bottom: 1px solid #1f293d;
                padding-left: 5px;
            }
            QTableWidget::item {
                border-bottom: 1px solid #182232;
                padding: 8px 4px;
            }
        """)

        table_card_layout.addWidget(self.table)
        main_layout.addWidget(table_card, stretch=1)

        scroll.setWidget(container)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.addWidget(scroll)

        self.all_records = []
        self.refresh_real_data()

    def _create_metric_card(self, val_str, sub_str, main_color):
        """Crea una tarjeta superior de métrica."""
        card = QFrame()
        card.setFixedHeight(95)
        card.setStyleSheet(f"""
            QFrame {{
                background-color: #111827;
                border: 1px solid {main_color};
                border-radius: 10px;
            }}
        """)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 10, 16, 10)
        layout.setSpacing(2)

        val_lbl = QLabel(val_str)
        val_lbl.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        val_lbl.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        sub_lbl = QLabel(sub_str)
        sub_lbl.setStyleSheet(f"color: {main_color}; font-size: 11px; font-weight: bold; background: transparent; border: none;")

        layout.addWidget(val_lbl)
        layout.addWidget(sub_lbl)

        return val_lbl, card

    def refresh_real_data(self):
        """Actualiza los indicadores y la tabla en tiempo real consultando la BD."""
        try:
            logs = database.get_all_logs()

            integros_count = 0
            modificados_count = 0
            verificados_nombres = set()

            self.all_records = []

            #  Filtrar únicamente eventos de Integridad
            for log in logs:
                fecha, hora, tipo, detalle_archivo, usuario, estado = log[1], log[2], log[3], log[4], log[5], log[6]

                if "INTEGRIDAD" in tipo.upper():
                    if "(SHA256:" in detalle_archivo:
                        parts = detalle_archivo.split("(SHA256:")
                        archivo_nombre = parts[0].strip()
                        hash_val = "SHA256: " + parts[1].replace(")", "").strip()
                    else:
                        archivo_nombre = detalle_archivo
                        hash_val = "SHA-256 Verificado"

                    verificados_nombres.add(archivo_nombre.lower())

                    if estado in ["Exitoso", "Correcto"]:
                        estado_str = "Correcto"
                        integros_count += 1
                    else:
                        estado_str = "Modificado"
                        modificados_count += 1

                    self.all_records.append((archivo_nombre, "/Archivos Monitoreados/", hora, hash_val, estado_str, usuario))

            #  Obtener carpetas monitoreadas reales directamente desde SQLite
            monitored_folders = database.get_monitored_folders()

            if not monitored_folders:
                sin_verificar_count = 0
            else:
                total_archivos_fisicos = 0
                archivos_ya_verificados_en_carpetas = 0

                for folder in monitored_folders:
                    if os.path.exists(folder):
                        for root, _, files in os.walk(folder):
                            for f_name in files:
                                total_archivos_fisicos += 1
                                if f_name.lower() in verificados_nombres:
                                    archivos_ya_verificados_en_carpetas += 1

                sin_verificar_count = max(0, total_archivos_fisicos - archivos_ya_verificados_en_carpetas)

            self.lbl_integros_val.setText(str(integros_count))
            self.lbl_mod_val.setText(str(modificados_count))
            self.lbl_sin_verif_val.setText(str(sin_verificar_count))

            self.render_table(self.all_records)

        except Exception as e:
            print(f"Error actualizando vista de integridad: {e}")

    def filter_data(self, search_text):
        """Filtra la tabla en tiempo real."""
        search_text = search_text.lower().strip()
        if not search_text:
            self.render_table(self.all_records)
            return

        filtered = [
            rec for rec in self.all_records
            if search_text in rec[0].lower() or search_text in rec[1].lower() or search_text in rec[5].lower()
        ]
        self.render_table(filtered)

    def render_table(self, records):
        """Dibuja las filas de la tabla con la opción de restaurar si el estado es Modificado."""
        self.table.setRowCount(len(records))

        for row, rec in enumerate(records):
            archivo, ubicacion, hora, hash_val, estado, usuario = rec

            item_archivo = QTableWidgetItem(archivo)
            item_archivo.setForeground(Qt.GlobalColor.white)

            item_ubicacion = QTableWidgetItem(ubicacion)
            item_ubicacion.setForeground(Qt.GlobalColor.gray)

            item_hora = QTableWidgetItem(hora)
            item_hora.setForeground(Qt.GlobalColor.white)

            item_hash = QTableWidgetItem(hash_val)
            item_hash.setForeground(Qt.GlobalColor.cyan)

            item_estado = QTableWidgetItem(estado)
            item_estado.setForeground(Qt.GlobalColor.green if estado == "Correcto" else Qt.GlobalColor.red)

            self.table.setItem(row, 0, item_archivo)
            self.table.setItem(row, 1, item_ubicacion)
            self.table.setItem(row, 2, item_hora)
            self.table.setItem(row, 3, item_hash)
            self.table.setItem(row, 4, item_estado)

            btn_restore = QPushButton("Restaurar")
            btn_restore.setCursor(Qt.CursorShape.PointingHandCursor)

            if estado == "Modificado":
                btn_restore.setStyleSheet("""
                    QPushButton {
                        background-color: #122838;
                        color: #00f2fe;
                        border: 1px solid #1a3a52;
                        border-radius: 4px;
                        padding: 3px 8px;
                        font-size: 11px;
                        font-weight: bold;
                    }
                    QPushButton:hover { background-color: #1b384f; }
                """)
                btn_restore.clicked.connect(lambda checked, file=archivo: self.restore_file_from_vault(file))
            else:
                btn_restore.setEnabled(False)
                btn_restore.setText("Protegido")
                btn_restore.setStyleSheet("""
                    QPushButton {
                        background-color: transparent;
                        color: #3b495e;
                        border: none;
                        font-size: 11px;
                    }
                """)

            self.table.setCellWidget(row, 5, btn_restore)

    def restore_file_from_vault(self, file_name):
        """Ejecuta la restauración física del archivo seleccionado desde la Bóveda."""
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