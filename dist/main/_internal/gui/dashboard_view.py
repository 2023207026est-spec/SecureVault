import sys
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFont
from datetime import datetime
import database


class DashboardView(QWidget):
    # SEÑAL DECLARADA PARA EVITAR EL ATTRIBUTEERROR
    request_audit_page = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.init_ui()

        # Actualización en tiempo real cada 1.5 segundos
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
        main_layout.setSpacing(20)

        header_layout = QHBoxLayout()

        header_text = QVBoxLayout()
        today_str = datetime.now().strftime("%d %b %Y")
        title = QLabel("Panel de Control")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        self.subtitle = QLabel(f"Estado general del sistema de protección · {today_str}")
        self.subtitle.setStyleSheet("color: #6c7d93; font-size: 12px; background: transparent; border: none;")

        header_text.addWidget(title)
        header_text.addWidget(self.subtitle)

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

        self.alert_banner = QFrame()
        self.alert_banner.setStyleSheet("""
            QFrame {
                background-color: #2a1810;
                border: 1px solid #522713;
                border-radius: 8px;
            }
        """)
        alert_layout = QHBoxLayout(self.alert_banner)
        alert_layout.setContentsMargins(15, 8, 15, 8)

        self.lbl_alert_msg = QLabel("Actividad sospechosa detectada")
        self.lbl_alert_msg.setStyleSheet(
            "color: #ffb300; font-size: 12px; font-weight: bold; background: transparent; border: none;")

        btn_details = QPushButton("Ver detalles")
        btn_details.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_details.setStyleSheet(
            "color: #ffb300; background: transparent; border: none; font-size: 12px; font-weight: bold;")
        btn_details.clicked.connect(self.request_audit_page.emit)

        alert_layout.addWidget(self.lbl_alert_msg)
        alert_layout.addStretch()
        alert_layout.addWidget(btn_details)

        main_layout.addWidget(self.alert_banner)
        self.alert_banner.setVisible(False)

        # TARJETAS DE MÉTRICAS
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(12)

        self.lbl_cifrados_val, self.lbl_cifrados_sub, card1 = self._create_metric_card("Archivos Cifrados", "0", "0 hoy", "#00f2fe")
        self.lbl_alertas_val, self.lbl_alertas_sub, card2 = self._create_metric_card("Alertas Activas", "0", "0 critico", "#3b82f6")
        self.lbl_verif_val, self.lbl_verif_sub, card3 = self._create_metric_card("Verificaciones", "0", "Integridad 0%", "#00e676")
        self.lbl_eventos_val, self.lbl_eventos_sub, card4 = self._create_metric_card("Eventos hoy", "0", "Ultima: --:--", "#ffb300")

        cards_layout.addWidget(card1)
        cards_layout.addWidget(card2)
        cards_layout.addWidget(card3)
        cards_layout.addWidget(card4)

        main_layout.addLayout(cards_layout)

        body_layout = QHBoxLayout()
        body_layout.setSpacing(18)

        left_box = QVBoxLayout()
        act_header = QHBoxLayout()
        act_title = QLabel("Actividad reciente")
        act_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        act_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        btn_ver_todo = QPushButton("ver todo")
        btn_ver_todo.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_ver_todo.setStyleSheet("""
            QPushButton {
                background-color: #122838;
                color: #00f2fe;
                border: 1px solid #1a3a52;
                border-radius: 6px;
                padding: 4px 10px;
                font-size: 11px;
            }
            QPushButton:hover { background-color: #1b384f; }
        """)
        btn_ver_todo.clicked.connect(self.request_audit_page.emit)

        act_header.addWidget(act_title)
        act_header.addStretch()
        act_header.addWidget(btn_ver_todo)

        left_box.addLayout(act_header)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["TIPO", "ARCHIVO / DETALLE", "ESTADO"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().hide()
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
            QTableWidget::item {
                border-bottom: 1px solid #182232;
                padding: 8px 4px;
            }
        """)

        left_box.addWidget(self.table)
        body_layout.addLayout(left_box, stretch=3)

        vault_card = QFrame()
        vault_card.setMinimumWidth(260)
        vault_card.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 12px;
                padding: 15px;
            }
        """)
        vault_layout = QVBoxLayout(vault_card)

        v_title = QLabel("Estado de la Bóveda")
        v_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        v_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        icon_lbl = QLabel("🛡️")
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setFont(QFont("Segoe UI", 32))
        icon_lbl.setStyleSheet("background: transparent; border: none; padding: 4px 0px;")

        v_status = QLabel("Bóveda Activa")
        v_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v_status.setStyleSheet(
            "color: #00e676; font-size: 14px; font-weight: bold; background: transparent; border: none;")

        v_algo = QLabel("AES-256-GCM · Salt aleatorio")
        v_algo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v_algo.setStyleSheet("color: #5c6b89; font-size: 11px; background: transparent; border: none;")

        vault_layout.addWidget(v_title)
        vault_layout.addWidget(icon_lbl)
        vault_layout.addWidget(v_status)
        vault_layout.addWidget(v_algo)
        vault_layout.addSpacing(12)

        self.lbl_carpetas_val = QLabel("1")
        self.lbl_archivos_val = QLabel("0")
        self.lbl_ult_cifrado_val = QLabel("--:--")

        details = [
            ("Carpetas monitoreadas", self.lbl_carpetas_val),
            ("Archivos protegidos", self.lbl_archivos_val),
            ("Último cifrado", self.lbl_ult_cifrado_val),
            ("Algoritmo", QLabel("AES-256-GCM")),
            ("KDF activo", QLabel("PBKDF2-SHA256"))
        ]

        for lbl, widget_val in details:
            d_row = QHBoxLayout()
            d_lbl = QLabel(lbl)
            d_lbl.setStyleSheet("color: #6c7d93; font-size: 11px; background: transparent; border: none;")

            if type(widget_val) is str:
                widget_val = QLabel(widget_val)

            widget_val.setStyleSheet(
                "color: #ffffff; font-size: 11px; font-weight: bold; background: transparent; border: none;")
            d_row.addWidget(d_lbl)
            d_row.addStretch()
            d_row.addWidget(widget_val)
            vault_layout.addLayout(d_row)

        body_layout.addWidget(vault_card, stretch=2)

        main_layout.addLayout(body_layout)

        scroll.setWidget(container)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.addWidget(scroll)

        self.refresh_real_data()

    def _create_metric_card(self, title_text, value_text, sub_text, sub_color):
        card = QFrame()
        card.setMinimumHeight(95)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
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

        lbl_title = QLabel(title_text)
        lbl_title.setStyleSheet("color: #6c7d93; font-size: 11px; background: transparent; border: none;")

        lbl_val = QLabel(value_text)
        lbl_val.setFont(QFont("Segoe UI", 18, QFont.Weight.Bold))
        lbl_val.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        lbl_sub = QLabel(sub_text)
        lbl_sub.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        lbl_sub.setStyleSheet(f"color: {sub_color}; background: transparent; border: none;")

        layout.addWidget(lbl_title)
        layout.addWidget(lbl_val)
        layout.addWidget(lbl_sub)

        return lbl_val, lbl_sub, card

    def refresh_real_data(self):
        try:
            (
                cifrados,
                alertas,
                verif,
                porcentaje_integrity,
                eventos_hoy,
                ult_hora,
                ultimos_eventos
            ) = database.get_dashboard_stats()

            self.lbl_cifrados_val.setText(f"{cifrados:,}")
            self.lbl_cifrados_sub.setText(f"+{cifrados} hoy" if cifrados > 0 else "0 hoy")

            self.lbl_alertas_val.setText(f"{alertas:,}" if alertas > 0 else "0")
            self.lbl_alertas_sub.setText(f"{alertas} critico" if alertas > 0 else "0 critico")

            self.lbl_verif_val.setText(f"{verif:,}")
            self.lbl_verif_sub.setText(f"Integridad {porcentaje_integrity}%")

            self.lbl_eventos_val.setText(f"{eventos_hoy:,}")
            self.lbl_eventos_sub.setText(f"Ultima: {ult_hora}")

            self.lbl_archivos_val.setText(f"{cifrados:,}")
            self.lbl_ult_cifrado_val.setText(f"{ult_hora} hoy" if ult_hora != "--:--" else "--:--")

            if alertas > 0:
                self.alert_banner.setVisible(True)
                self.lbl_alert_msg.setText(f"Actividad sospechosa detectada ({alertas} alerta/s)")
            else:
                self.alert_banner.setVisible(False)

            self.table.setRowCount(len(ultimos_eventos))
            for row, event in enumerate(ultimos_eventos):
                fecha, hora, tipo, archivo, estado = event

                item_tipo = QTableWidgetItem(tipo)
                if tipo == "CIFRADO":
                    item_tipo.setForeground(Qt.GlobalColor.cyan)
                elif tipo in ["ALERTA", "BLOQUEADO"]:
                    item_tipo.setForeground(Qt.GlobalColor.red)
                elif tipo in ["DECIFRADO", "DESIFRADO"]:
                    item_tipo.setForeground(Qt.GlobalColor.magenta)
                else:
                    item_tipo.setForeground(Qt.GlobalColor.green)

                self.table.setItem(row, 0, item_tipo)
                self.table.setItem(row, 1, QTableWidgetItem(archivo))

                item_estado = QTableWidgetItem(estado)
                if estado == "Exitoso":
                    item_estado.setForeground(Qt.GlobalColor.green)
                elif estado == "Advertencia":
                    item_estado.setForeground(Qt.GlobalColor.yellow)
                else:
                    item_estado.setForeground(Qt.GlobalColor.red)

                self.table.setItem(row, 2, item_estado)

        except Exception as e:
            print(f"Error cargando dashboard: {e}")