import csv
from datetime import datetime
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QMessageBox, QFileDialog, QScrollArea, QGridLayout
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor
import database


class AuditView(QWidget):
    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self.all_logs = []
        self.current_theme = "light"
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
        self.main_layout.setSpacing(14)

        self.header_layout = QHBoxLayout()
        header_text = QVBoxLayout()

        self.title = QLabel("Auditoría y Registro de Eventos")
        self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))

        self.subtitle = QLabel("Registro centralizado de actividad, comportamientos sospechosos y acciones del sistema.")
        self.subtitle.setFont(QFont("Segoe UI", 11))

        header_text.addWidget(self.title)
        header_text.addWidget(self.subtitle)

        self.btn_export = QPushButton("Exportar Reporte (CSV)")
        self.btn_export.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_export.setFixedHeight(36)
        self.btn_export.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_export.clicked.connect(self.export_csv)

        self.avatar = QLabel("AD")
        self.avatar.setFixedSize(38, 38)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.avatar.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        self.header_layout.addLayout(header_text)
        self.header_layout.addStretch()
        self.header_layout.addWidget(self.btn_export)
        self.header_layout.addSpacing(8)
        self.header_layout.addWidget(self.avatar)

        self.main_layout.addLayout(self.header_layout)

        self.cards_container = QWidget()
        self.cards_grid = QGridLayout(self.cards_container)
        self.cards_grid.setContentsMargins(0, 0, 0, 0)
        self.cards_grid.setSpacing(10)

        self.lbl_total_val, self.card1, self.lbl_c1 = self._create_card("Total hoy", "0")
        self.lbl_cifrados_val, self.card2, self.lbl_c2 = self._create_card("Cifrados / Cambios", "0")
        self.lbl_alertas_val, self.card3, self.lbl_c3 = self._create_card("Alertas / Amenazas", "0")
        self.lbl_integridad_val, self.card4, self.lbl_c4 = self._create_card("Borrados / Integridad", "0")
        self.lbl_accesos_val, self.card5, self.lbl_c5 = self._create_card("Accesos / Sistema", "0")

        self.cards_list = [self.card1, self.card2, self.card3, self.card4, self.card5]
        self.rearrange_cards(self.width())

        self.main_layout.addWidget(self.cards_container)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Filtrar por ID, fecha, tipo de evento, archivo o usuario...")
        self.txt_search.setFixedHeight(36)
        self.txt_search.setFont(QFont("Segoe UI", 11))
        self.txt_search.textChanged.connect(self.filter_data)
        self.main_layout.addWidget(self.txt_search)

        self.table_card = QFrame()
        table_card_layout = QVBoxLayout(self.table_card)
        table_card_layout.setContentsMargins(10, 10, 10, 10)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "ID", "FECHA", "HORA", "TIPO / ACCIÓN DETECTADA", "ARCHIVO / DETALLE DEL PROCESO", "USUARIO", "ESTADO"
        ])

        header = self.table.horizontalHeader()
        header.setFixedHeight(34)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self.table.verticalHeader().setVisible(False)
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

    def _create_card(self, label_str: str, val_str: str, _autor="J.M.R.G"):
        card = QFrame()
        card.setFixedHeight(80)
        card.setMinimumWidth(140)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)

        lbl = QLabel(label_str)
        lbl.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        val = QLabel(val_str)
        val.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))

        layout.addWidget(lbl)
        layout.addWidget(val)

        return val, card, lbl

    def rearrange_cards(self, width: int, _autor="J.M.R.G"):
        for i in reversed(range(self.cards_grid.count())):
            widget = self.cards_grid.itemAt(i).widget()
            if widget:
                widget.setParent(None)

        cols = 5
        if width < 650:
            cols = 2
        elif width < 900:
            cols = 3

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
            self.txt_search.setFont(QFont("Segoe UI", 10))
            self.table.setFont(QFont("Segoe UI", 10))
        else:
            self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 11))
            self.txt_search.setFont(QFont("Segoe UI", 11))
            self.table.setFont(QFont("Segoe UI", 12))

    def set_theme(self, theme_key: str, _autor="J.M.R.G"):
        self.current_theme = theme_key
        self.apply_theme_style(theme_key)
        self.render_table(self.all_logs)

    def apply_theme_style(self, theme: str, _autor="J.M.R.G"):
        tooltip_style = """
            QToolTip { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; border-radius: 4px; padding: 6px 10px; font-size: 11px; }
        """ if theme == "light" else """
            QToolTip { background-color: #111827; color: #ffffff; border: 1px solid #374151; border-radius: 4px; padding: 6px 10px; font-size: 11px; }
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

            self.btn_export.setStyleSheet("""
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 12px; }
                QPushButton:hover { background-color: #106ebe; }
            """)
            self.avatar.setStyleSheet("background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;")

            card_style = "background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;"
            self.table_card.setStyleSheet(card_style)

            for card in self.cards_list:
                card.setStyleSheet(card_style)

            self.lbl_c1.setStyleSheet("color: #333333; background: transparent; border: none;")
            self.lbl_c2.setStyleSheet("color: #0078d4; background: transparent; border: none;")
            self.lbl_c3.setStyleSheet("color: #d32f2f; background: transparent; border: none;")
            self.lbl_c4.setStyleSheet("color: #d97706; background: transparent; border: none;")
            self.lbl_c5.setStyleSheet("color: #059669; background: transparent; border: none;")

            for val_lbl in [self.lbl_total_val, self.lbl_cifrados_val, self.lbl_alertas_val, self.lbl_integridad_val, self.lbl_accesos_val]:
                val_lbl.setStyleSheet("color: #000000; background: transparent; border: none;")

            self.txt_search.setStyleSheet("""
                QLineEdit { background: #ffffff; border: 2px solid #000000; border-radius: 6px; color: #000000; padding-left: 10px; }
                QLineEdit:focus { border-color: #0078d4; }
            """)

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }
                QHeaderView::section { background-color: #ffffff; color: #000000; font-weight: bold; border: none; border-bottom: 2px solid #000000; padding-left: 4px; }
                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 6px 4px; }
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

            self.btn_export.setStyleSheet("""
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 12px; }
                QPushButton:hover { background-color: #1b384f; }
            """)
            self.avatar.setStyleSheet("background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

            card_style = "background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;"
            self.table_card.setStyleSheet(card_style)

            for card in self.cards_list:
                card.setStyleSheet(card_style)

            self.lbl_c1.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
            self.lbl_c2.setStyleSheet("color: #00f2fe; background: transparent; border: none;")
            self.lbl_c3.setStyleSheet("color: #ff5252; background: transparent; border: none;")
            self.lbl_c4.setStyleSheet("color: #ffb300; background: transparent; border: none;")
            self.lbl_c5.setStyleSheet("color: #00e676; background: transparent; border: none;")

            for val_lbl in [self.lbl_total_val, self.lbl_cifrados_val, self.lbl_alertas_val, self.lbl_integridad_val, self.lbl_accesos_val]:
                val_lbl.setStyleSheet("color: #ffffff; background: transparent; border: none;")

            self.txt_search.setStyleSheet("""
                QLineEdit { background: #111827; border: 1px solid #1f293d; border-radius: 6px; color: #ffffff; padding-left: 10px; }
                QLineEdit:focus { border-color: #00f2fe; }
            """)

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }
                QHeaderView::section { background-color: #111827; color: #5c6b89; font-weight: bold; border: none; border-bottom: 1px solid #1f293d; padding-left: 4px; }
                QTableWidget::item { border-bottom: 1px solid #182232; padding: 6px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }
            """)

    def refresh_real_data(self, _autor="J.M.R.G"):
        try:
            self.all_logs = database.get_recent_logs(limit=100) if hasattr(database, "get_recent_logs") else database.get_all_logs()

            today_str = datetime.now().strftime("%Y-%m-%d")
            cifrados_count = 0
            alertas_count = 0
            integridad_count = 0
            accesos_count = 0
            today_total = 0

            for log in self.all_logs:
                _, fecha, _, tipo, _, _, estado = log

                if fecha == today_str:
                    today_total += 1

                tipo_upper = str(tipo).upper()
                estado_upper = str(estado).upper()

                if "RANSOMWARE" in tipo_upper or "ALERTA" in tipo_upper or "BLOQUEO" in tipo_upper or estado_upper in ["ALERTA", "BLOQUEADO", "ERROR"]:
                    alertas_count += 1
                elif "ELIMINACI" in tipo_upper or "BORRADO" in tipo_upper or "INTEGRIDAD" in tipo_upper:
                    integridad_count += 1
                elif "CIFRADO" in tipo_upper or "MODIFICACI" in tipo_upper or "RENOMBRADO" in tipo_upper:
                    cifrados_count += 1
                elif "LOGIN" in tipo_upper or "ACCESO" in tipo_upper or "CREACI" in tipo_upper or "SISTEMA" in tipo_upper:
                    accesos_count += 1

            self.lbl_total_val.setText(str(today_total))
            self.lbl_cifrados_val.setText(str(cifrados_count))
            self.lbl_alertas_val.setText(str(alertas_count))
            self.lbl_integridad_val.setText(str(integridad_count))
            self.lbl_accesos_val.setText(str(accesos_count))

            self.filter_data(self.txt_search.text())

        except Exception as e:
            print(f"Error cargando datos de auditoría: {e}")

    def filter_data(self, search_text, _autor="J.M.R.G"):
        search_text = search_text.lower().strip() if isinstance(search_text, str) else ""
        if not search_text:
            self.render_table(self.all_logs)
            return

        filtered = [
            log for log in self.all_logs
            if search_text in str(log[0]).lower()
            or search_text in str(log[1]).lower()
            or search_text in str(log[3]).lower()
            or search_text in str(log[4]).lower()
            or search_text in str(log[5]).lower()
            or search_text in str(log[6]).lower()
        ]
        self.render_table(filtered)

    def render_table(self, records, _autor="J.M.R.G"):
        self.table.setRowCount(len(records))
        is_light = (self.current_theme == "light")

        for row, log in enumerate(records):
            audit_id, fecha, hora, tipo, ruta, usuario, estado = log

            item_id = QTableWidgetItem(str(audit_id))
            item_id.setForeground(QColor("#0078d4" if is_light else "#00f2fe"))
            item_id.setToolTip(f"ID Evento: {audit_id}")

            item_fecha = QTableWidgetItem(str(fecha))
            item_fecha.setForeground(QColor("#4b5563" if is_light else "#6c7d93"))
            item_fecha.setToolTip(f"Fecha: {fecha}")

            item_hora = QTableWidgetItem(str(hora))
            item_hora.setForeground(QColor("#111827" if is_light else "#ffffff"))
            item_hora.setToolTip(f"Hora: {hora}")

            tipo_str = str(tipo).upper()
            item_tipo = QTableWidgetItem(tipo_str)
            item_tipo.setToolTip(f"Acción: {tipo_str}")

            if "RANSOMWARE" in tipo_str or "ALERTA" in tipo_str or "BLOQUEO" in tipo_str:
                item_tipo.setForeground(QColor("#d32f2f" if is_light else "#ff5252"))
            elif "ELIMINACI" in tipo_str:
                item_tipo.setForeground(QColor("#d97706" if is_light else "#ffab00"))
            elif "RENOMBRADO" in tipo_str:
                item_tipo.setForeground(QColor("#c026d3" if is_light else "#ff4081"))
            elif "MODIFICACI" in tipo_str:
                item_tipo.setForeground(QColor("#0284c7" if is_light else "#00e5ff"))
            elif "CREACI" in tipo_str:
                item_tipo.setForeground(QColor("#059669" if is_light else "#00e676"))
            elif "CIFRADO" in tipo_str:
                item_tipo.setForeground(QColor("#0078d4" if is_light else "#00f2fe"))
            else:
                item_tipo.setForeground(QColor("#374151" if is_light else "#8fa0c0"))

            item_ruta = QTableWidgetItem(str(ruta))
            item_ruta.setForeground(QColor("#111827" if is_light else "#ffffff"))
            item_ruta.setToolTip(f"Detalle / Ruta:\n{ruta}")

            item_usuario = QTableWidgetItem(str(usuario) if usuario else "Sistema")
            item_usuario.setForeground(QColor("#4b5563" if is_light else "#8fa0c0"))
            item_usuario.setToolTip(f"Usuario: {usuario if usuario else 'Sistema'}")

            item_estado = QTableWidgetItem(str(estado))
            estado_str = str(estado)
            item_estado.setToolTip(f"Estado: {estado_str}")

            if estado_str in ["Exitoso", "Correcto"]:
                item_estado.setForeground(QColor("#059669" if is_light else "#00e676"))
            elif estado_str in ["ALERTA", "Bloqueado", "Error", "Fallida"]:
                item_estado.setForeground(QColor("#d32f2f" if is_light else "#ff5252"))
            elif estado_str in ["Advertencia", "Modificado"]:
                item_estado.setForeground(QColor("#d97706" if is_light else "#ffab00"))
            else:
                item_estado.setForeground(QColor("#059669" if is_light else "#00e676"))

            self.table.setItem(row, 0, item_id)
            self.table.setItem(row, 1, item_fecha)
            self.table.setItem(row, 2, item_hora)
            self.table.setItem(row, 3, item_tipo)
            self.table.setItem(row, 4, item_ruta)
            self.table.setItem(row, 5, item_usuario)
            self.table.setItem(row, 6, item_estado)

    def export_csv(self, _autor="J.M.R.G"):
        full_logs = database.get_all_logs()
        if not full_logs:
            QMessageBox.warning(self, "Atención", "No hay registros disponibles para exportar.")
            return

        save_path, _ = QFileDialog.getSaveFileName(
            self, "Exportar Registro de Auditoría", "reporte_auditoria_securevault.csv", "Archivos CSV (*.csv)"
        )
        if not save_path:
            return

        try:
            with open(save_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["ID AUDITORIA", "FECHA", "HORA", "EVENTO", "DETALLE", "USUARIO", "ESTADO"])
                for log in full_logs:
                    writer.writerow(log)

            QMessageBox.information(self, "Exportación Exitosa", f"El informe fue guardado correctamente en:\n{save_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error al Exportar", f"No se pudo guardar el archivo CSV:\n{e}")