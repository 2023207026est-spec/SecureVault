import csv
from datetime import datetime
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QMessageBox, QFileDialog, QScrollArea
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QColor
import database


class AuditView(QWidget):
    def __init__(self):
        super().__init__()
        self.all_logs = []
        self.init_ui()

        # Temporizador para actualizar los datos reales desde la BD cada 1.5 segundos
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_real_data)
        self.timer.start(1500)

    def init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setStyleSheet("""
            QScrollArea {
                background: transparent;
                border: none;
            }
            QScrollBar:vertical {
                background: #0b111e;
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background: #1f293d;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical:hover {
                background: #00f2fe;
            }
        """)

        container_widget = QWidget()
        container_widget.setStyleSheet("background: transparent;")

        main_layout = QVBoxLayout(container_widget)
        main_layout.setContentsMargins(25, 20, 25, 20)
        main_layout.setSpacing(18)

        header_layout = QHBoxLayout()

        header_text = QVBoxLayout()
        title = QLabel("Auditoría y Registro de Eventos")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        subtitle = QLabel("Registro centralizado de actividad, comportamientos sospechosos y acciones del sistema.")
        subtitle.setStyleSheet("color: #6c7d93; font-size: 12px; background: transparent; border: none;")

        header_text.addWidget(title)
        header_text.addWidget(subtitle)

        btn_export = QPushButton("Exportar Reporte (CSV)")
        btn_export.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_export.setStyleSheet("""
            QPushButton {
                background-color: #122838;
                color: #00f2fe;
                border: 1px solid #1a3a52;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: bold;
                font-size: 11px;
            }
            QPushButton:hover { background-color: #1b384f; }
        """)
        btn_export.clicked.connect(self.export_csv)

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
        header_layout.addWidget(btn_export)
        header_layout.addSpacing(10)
        header_layout.addWidget(avatar)

        main_layout.addLayout(header_layout)

        # 2. TARJETAS MÉTRICAS SUPERIORES
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(10)

        self.lbl_total_val, card1 = self._create_card("Total hoy", "0", "#6c7d93")
        self.lbl_cifrados_val, card2 = self._create_card("Cifrados / Cambios", "0", "#00f2fe")
        self.lbl_alertas_val, card3 = self._create_card("Alertas / Amenazas", "0", "#ff5252")
        self.lbl_integridad_val, card4 = self._create_card("Borrados / Integridad", "0", "#ffb300")
        self.lbl_accesos_val, card5 = self._create_card("Accesos / Sistema", "0", "#00e676")

        cards_layout.addWidget(card1)
        cards_layout.addWidget(card2)
        cards_layout.addWidget(card3)
        cards_layout.addWidget(card4)
        cards_layout.addWidget(card5)

        main_layout.addLayout(cards_layout)

        # 3. BUSCADOR EN TIEMPO REAL

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Filtrar por ID, fecha, tipo de evento, archivo o usuario...")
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


        # 4. CONTENEDOR DE LA TABLA DE AUDITORÍA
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

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "ID", "FECHA", "HORA", "TIPO / ACCIÓN DETECTADA", "ARCHIVO / DETALLE DEL PROCESO", "USUARIO", "ESTADO"
        ])

        header = self.table.horizontalHeader()
        header.setFixedHeight(35)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setMinimumHeight(280)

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

        scroll_area.setWidget(container_widget)
        root_layout.addWidget(scroll_area)

        self.refresh_real_data()

    """Crea cada una de las tarjetas superiores de métricas."""
    def _create_card(self, label_str, val_str, color_str):
        card = QFrame()
        card.setFixedHeight(90)
        card.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 10px;
            }
        """)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(2)

        lbl = QLabel(label_str)
        lbl.setStyleSheet(
            f"color: {color_str}; font-size: 11px; font-weight: bold; background: transparent; border: none;")

        val = QLabel(val_str)
        val.setFont(QFont("Segoe UI", 18, QFont.Weight.Bold))
        val.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        layout.addWidget(lbl)
        layout.addWidget(val)

        return val, card
    """Lee los eventos reales desde SQLite y actualiza métricas y la tabla."""
    def refresh_real_data(self):
        try:
            self.all_logs = database.get_all_logs()

            today_str = datetime.now().strftime("%Y-%m-%d")
            cifrados_count = 0
            alertas_count = 0
            integridad_count = 0
            accesos_count = 0
            today_total = 0

            for log in self.all_logs:
                # log: (audit_id, fecha, hora, tipo_evento, archivo_ruta, usuario, estado)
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

            # Actualizar métricas visuales
            self.lbl_total_val.setText(str(today_total))
            self.lbl_cifrados_val.setText(str(cifrados_count))
            self.lbl_alertas_val.setText(str(alertas_count))
            self.lbl_integridad_val.setText(str(integridad_count))
            self.lbl_accesos_val.setText(str(accesos_count))

            # Aplica filtro de búsqueda actual si existe
            self.filter_data(self.txt_search.text())

        except Exception as e:
            print(f"Error cargando datos de auditoría: {e}")

    """Filtra los eventos de la tabla en tiempo real."""
    def filter_data(self, search_text):
        search_text = search_text.lower().strip()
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

    """Pinta las filas con formato de texto y colores específicos según el evento."""
    def render_table(self, records):
        self.table.setRowCount(len(records))

        for row, log in enumerate(records):
            audit_id, fecha, hora, tipo, ruta, usuario, estado = log

            #  ID (AUD-XXXX)
            item_id = QTableWidgetItem(str(audit_id))
            item_id.setForeground(Qt.GlobalColor.cyan)

            #  Fecha
            item_fecha = QTableWidgetItem(str(fecha))
            item_fecha.setForeground(Qt.GlobalColor.gray)

            #   Hora
            item_hora = QTableWidgetItem(str(hora))
            item_hora.setForeground(Qt.GlobalColor.white)

            #  Tipo de Evento / Acción
            tipo_str = str(tipo).upper()
            item_tipo = QTableWidgetItem(tipo_str)

            if "RANSOMWARE" in tipo_str or "ALERTA" in tipo_str or "BLOQUEO" in tipo_str:
                item_tipo.setForeground(QColor("#ff5252"))  # Rojo
            elif "ELIMINACI" in tipo_str:
                item_tipo.setForeground(QColor("#ffab00"))  # Naranja / Ámbar
            elif "RENOMBRADO" in tipo_str:
                item_tipo.setForeground(QColor("#ff4081"))  # Rosa intenso
            elif "MODIFICACI" in tipo_str:
                item_tipo.setForeground(QColor("#00e5ff"))  # Cyan
            elif "CREACI" in tipo_str:
                item_tipo.setForeground(QColor("#00e676"))  # Verde
            elif "CIFRADO" in tipo_str:
                item_tipo.setForeground(QColor("#00f2fe"))  # Azul neón
            else:
                item_tipo.setForeground(QColor("#8fa0c0"))  # Gris claro

            #  Ruta / Detalle del Proceso
            item_ruta = QTableWidgetItem(str(ruta))
            item_ruta.setForeground(Qt.GlobalColor.white if "RANSOMWARE" in tipo_str or "ELIMINACI" in tipo_str else Qt.GlobalColor.gray)

            # Usuario
            item_usuario = QTableWidgetItem(str(usuario) if usuario else "Sistema")
            item_usuario.setForeground(Qt.GlobalColor.gray)

            # Estado de la Respuesta
            item_estado = QTableWidgetItem(str(estado))
            estado_str = str(estado)

            if estado_str in ["Exitoso", "Correcto"]:
                item_estado.setForeground(QColor("#00e676"))
            elif estado_str in ["ALERTA", "Bloqueado", "Error", "Fallida"]:
                item_estado.setForeground(QColor("#ff5252"))
            elif estado_str in ["Advertencia", "Modificado"]:
                item_estado.setForeground(QColor("#ffab00"))
            else:
                item_estado.setForeground(QColor("#00e676"))

            self.table.setItem(row, 0, item_id)
            self.table.setItem(row, 1, item_fecha)
            self.table.setItem(row, 2, item_hora)
            self.table.setItem(row, 3, item_tipo)
            self.table.setItem(row, 4, item_ruta)
            self.table.setItem(row, 5, item_usuario)
            self.table.setItem(row, 6, item_estado)

    """Exporta el historial de auditoría a un archivo CSV."""
    def export_csv(self):
        if not self.all_logs:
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
                for log in self.all_logs:
                    writer.writerow(log)

            QMessageBox.information(self, "Exportación Exitosa", f"El informe fue guardado correctamente en:\n{save_path}")
        except Exception as e:
            QMessageBox.critical(self, "Error al Exportar", f"No se pudo guardar el archivo CSV:\n{e}")