import sys
import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QScrollArea, QSizePolicy, QGridLayout
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from datetime import datetime

import database
import vault_manager


class DashboardView(QWidget):
    request_audit_page = pyqtSignal()

    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self.current_theme = "light"
        self.init_ui()

        # Temporizador para actualizar datos reales cada 1.5s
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

        # Encabezado
        self.header_layout = QHBoxLayout()
        header_text = QVBoxLayout()
        today_str = datetime.now().strftime("%d %b %Y")

        self.title = QLabel("Panel de Control")
        self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))

        self.subtitle = QLabel(f"Estado general del sistema de protección · {today_str}")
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

        # Banner de alerta
        self.alert_banner = QFrame()
        alert_layout = QHBoxLayout(self.alert_banner)
        alert_layout.setContentsMargins(15, 8, 15, 8)

        self.lbl_alert_msg = QLabel("Actividad sospechosa detectada")
        self.lbl_alert_msg.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))

        self.btn_details = QPushButton("Ver detalles")
        self.btn_details.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_details.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        self.btn_details.clicked.connect(self.request_audit_page.emit)

        alert_layout.addWidget(self.lbl_alert_msg)
        alert_layout.addStretch()
        alert_layout.addWidget(self.btn_details)

        self.main_layout.addWidget(self.alert_banner)
        self.alert_banner.setVisible(False)

        # Rejilla Adaptable de Tarjetas Métricas
        self.cards_container = QWidget()
        self.cards_grid = QGridLayout(self.cards_container)
        self.cards_grid.setContentsMargins(0, 0, 0, 0)
        self.cards_grid.setSpacing(10)

        self.lbl_cifrados_val, self.lbl_cifrados_sub, self.card1, self.lbl_t1 = self._create_metric_card("Archivos Cifrados", "0", "0 hoy")
        self.lbl_alertas_val, self.lbl_alertas_sub, self.card2, self.lbl_t2 = self._create_metric_card("Alertas Activas", "0", "0 crítico")
        self.lbl_verif_val, self.lbl_verif_sub, self.card3, self.lbl_t3 = self._create_metric_card("Verificaciones", "0", "Integridad 0%")
        self.lbl_eventos_val, self.lbl_eventos_sub, self.card4, self.lbl_t4 = self._create_metric_card("Eventos hoy", "0", "Última: --:--")

        self.cards_list = [self.card1, self.card2, self.card3, self.card4]
        self.rearrange_cards(self.width())

        self.main_layout.addWidget(self.cards_container)

        # Cuerpo principal adaptable
        self.body_layout = QHBoxLayout()
        self.body_layout.setSpacing(16)

        left_box = QVBoxLayout()
        act_header = QHBoxLayout()

        self.act_title = QLabel("Actividad reciente")
        self.act_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))

        self.btn_ver_todo = QPushButton("ver todo")
        self.btn_ver_todo.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ver_todo.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_ver_todo.clicked.connect(self.request_audit_page.emit)

        act_header.addWidget(self.act_title)
        act_header.addStretch()
        act_header.addWidget(self.btn_ver_todo)

        left_box.addLayout(act_header)

        self.table_card = QFrame()
        table_card_layout = QVBoxLayout(self.table_card)
        table_card_layout.setContentsMargins(10, 10, 10, 10)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["TIPO", "ARCHIVO / DETALLE", "ESTADO"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().hide()
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)

        table_card_layout.addWidget(self.table)
        left_box.addWidget(self.table_card)
        self.body_layout.addLayout(left_box, stretch=3)

        # Panel Bóveda y Métricas por Algoritmo
        self.vault_card = QFrame()
        self.vault_card.setMinimumWidth(240)
        vault_layout = QVBoxLayout(self.vault_card)
        vault_layout.setSpacing(8)

        self.v_title = QLabel("Estado de la Bóveda")
        self.v_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))

        self.icon_lbl = QLabel("🛡️")
        self.icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_lbl.setFont(QFont("Segoe UI", 32))

        self.v_status = QLabel("Bóveda Activa")
        self.v_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.v_status.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))

        self.v_algo = QLabel("Cifrado multinivel activo")
        self.v_algo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.v_algo.setFont(QFont("Segoe UI", 10))

        vault_layout.addWidget(self.v_title)
        vault_layout.addWidget(self.icon_lbl)
        vault_layout.addWidget(self.v_status)
        vault_layout.addWidget(self.v_algo)
        vault_layout.addSpacing(8)

        # Labels de Métricas Reales Dinámicas
        self.lbl_carpetas_val = QLabel("0")
        self.lbl_archivos_val = QLabel("0")
        self.lbl_vault_backups_val = QLabel("0")
        self.lbl_aes_gcm_val = QLabel("0")
        self.lbl_chacha_val = QLabel("0")
        self.lbl_aes_cbc_val = QLabel("0")

        self.detail_labels = []
        details = [
            ("Carpetas monitoreadas", self.lbl_carpetas_val),
            ("Archivos protegidos", self.lbl_archivos_val),
            ("Respaldos en Bóveda", self.lbl_vault_backups_val),
            ("AES-256-GCM", self.lbl_aes_gcm_val),
            ("ChaCha20-Poly1305", self.lbl_chacha_val),
            ("AES-128-CBC", self.lbl_aes_cbc_val)
        ]

        for lbl_str, widget_val in details:
            d_row = QHBoxLayout()
            d_lbl = QLabel(lbl_str)
            d_lbl.setFont(QFont("Segoe UI", 10))

            widget_val.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
            d_row.addWidget(d_lbl)
            d_row.addStretch()
            d_row.addWidget(widget_val)

            self.detail_labels.append((d_lbl, widget_val))
            vault_layout.addLayout(d_row)

        self.body_layout.addWidget(self.vault_card, stretch=2)
        self.main_layout.addLayout(self.body_layout)

        self.scroll_area.setWidget(self.container_widget)
        root_layout.addWidget(self.scroll_area)

        self.apply_theme_style("light")
        self.refresh_real_data()

    def _create_metric_card(self, title_text: str, value_text: str, sub_text: str, _autor="J.M.R.G"):
        card = QFrame()
        card.setFixedHeight(85)
        card.setMinimumWidth(140)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)

        lbl_title = QLabel(title_text)
        lbl_title.setFont(QFont("Segoe UI", 10))

        lbl_val = QLabel(value_text)
        lbl_val.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))

        lbl_sub = QLabel(sub_text)
        lbl_sub.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))

        layout.addWidget(lbl_title)
        layout.addWidget(lbl_val)
        layout.addWidget(lbl_sub)

        return lbl_val, lbl_sub, card, lbl_title

    def rearrange_cards(self, width: int, _autor="J.M.R.G"):
        for i in reversed(range(self.cards_grid.count())):
            widget = self.cards_grid.itemAt(i).widget()
            if widget:
                widget.setParent(None)

        cols = 4
        if width < 650:
            cols = 2
        elif width < 850:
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
            self.table.setFont(QFont("Segoe UI", 9))
            self.body_layout.setDirection(QHBoxLayout.Direction.TopToBottom)
        else:
            self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 11))
            self.table.setFont(QFont("Segoe UI", 11))
            self.body_layout.setDirection(QHBoxLayout.Direction.LeftToRight)

    def set_theme(self, theme_key: str, _autor="J.M.R.G"):
        self.current_theme = theme_key
        self.apply_theme_style(theme_key)
        self.refresh_real_data()

    def apply_theme_style(self, theme: str, _autor="J.M.R.G"):
        if theme == "light":
            self.setStyleSheet("background-color: #f3f4f6;")
            self.container_widget.setStyleSheet("background-color: transparent;")
            self.cards_container.setStyleSheet("background-color: transparent;")

            self.scroll_area.setStyleSheet("""
                QScrollArea { background-color: transparent; border: none; }
                QScrollBar:vertical { background: transparent; width: 8px; border-radius: 4px; }
                QScrollBar::handle:vertical { background: #000000; border-radius: 4px; }
            """)
            self.title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.subtitle.setStyleSheet("color: #333333; background: transparent; border: none;")
            self.act_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.v_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.icon_lbl.setStyleSheet("background: transparent; border: none; padding: 4px 0px;")
            self.v_status.setStyleSheet("color: #059669; background: transparent; border: none;")
            self.v_algo.setStyleSheet("color: #4b5563; background: transparent; border: none;")

            self.btn_ver_todo.setStyleSheet("""
                QPushButton { background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 6px; padding: 4px 10px; }
                QPushButton:hover { background-color: #106ebe; }
            """)
            self.btn_details.setStyleSheet("color: #d97706; background: transparent; border: none;")
            self.avatar.setStyleSheet("background-color: #0078d4; color: #ffffff; border: 2px solid #000000; border-radius: 8px;")

            self.alert_banner.setStyleSheet("background-color: #fef3c7; border: 2px solid #000000; border-radius: 8px;")
            self.lbl_alert_msg.setStyleSheet("color: #d97706; background: transparent; border: none;")

            card_style = "background-color: #ffffff; border: 2px solid #000000; border-radius: 8px;"
            self.table_card.setStyleSheet(card_style)
            self.vault_card.setStyleSheet(f"QFrame {{ {card_style} padding: 12px; }}")

            for card in self.cards_list:
                card.setStyleSheet(card_style)

            for lbl_t in [self.lbl_t1, self.lbl_t2, self.lbl_t3, self.lbl_t4]:
                lbl_t.setStyleSheet("color: #333333; background: transparent; border: none;")

            for val_lbl in [self.lbl_cifrados_val, self.lbl_alertas_val, self.lbl_verif_val, self.lbl_eventos_val]:
                val_lbl.setStyleSheet("color: #000000; background: transparent; border: none;")

            self.lbl_cifrados_sub.setStyleSheet("color: #0078d4; background: transparent; border: none;")
            self.lbl_alertas_sub.setStyleSheet("color: #0078d4; background: transparent; border: none;")
            self.lbl_verif_sub.setStyleSheet("color: #059669; background: transparent; border: none;")
            self.lbl_eventos_sub.setStyleSheet("color: #d97706; background: transparent; border: none;")

            for d_lbl, w_val in self.detail_labels:
                d_lbl.setStyleSheet("color: #4b5563; background: transparent; border: none;")
                w_val.setStyleSheet("color: #000000; background: transparent; border: none;")

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #000000; }
                QTableWidget::item { border-bottom: 1px solid #e5e7eb; padding: 6px 4px; }
            """)

        else:
            self.setStyleSheet("background-color: #0b0f17;")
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
            self.act_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.v_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.icon_lbl.setStyleSheet("background: transparent; border: none; padding: 4px 0px;")
            self.v_status.setStyleSheet("color: #00e676; background: transparent; border: none;")
            self.v_algo.setStyleSheet("color: #5c6b89; background: transparent; border: none;")

            self.btn_ver_todo.setStyleSheet("""
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 10px; }
                QPushButton:hover { background-color: #1b384f; }
            """)
            self.btn_details.setStyleSheet("color: #ffb300; background: transparent; border: none;")
            self.avatar.setStyleSheet("background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

            self.alert_banner.setStyleSheet("background-color: #2a1810; border: 1px solid #522713; border-radius: 8px;")
            self.lbl_alert_msg.setStyleSheet("color: #ffb300; background: transparent; border: none;")

            card_style = "background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;"
            self.table_card.setStyleSheet(card_style)
            self.vault_card.setStyleSheet(f"QFrame {{ {card_style} padding: 12px; }}")

            for card in self.cards_list:
                card.setStyleSheet(card_style)

            for lbl_t in [self.lbl_t1, self.lbl_t2, self.lbl_t3, self.lbl_t4]:
                lbl_t.setStyleSheet("color: #6c7d93; background: transparent; border: none;")

            for val_lbl in [self.lbl_cifrados_val, self.lbl_alertas_val, self.lbl_verif_val, self.lbl_eventos_val]:
                val_lbl.setStyleSheet("color: #ffffff; background: transparent; border: none;")

            self.lbl_cifrados_sub.setStyleSheet("color: #00f2fe; background: transparent; border: none;")
            self.lbl_alertas_sub.setStyleSheet("color: #3b82f6; background: transparent; border: none;")
            self.lbl_verif_sub.setStyleSheet("color: #00e676; background: transparent; border: none;")
            self.lbl_eventos_sub.setStyleSheet("color: #ffb300; background: transparent; border: none;")

            for d_lbl, w_val in self.detail_labels:
                d_lbl.setStyleSheet("color: #6c7d93; background: transparent; border: none;")
                w_val.setStyleSheet("color: #ffffff; background: transparent; border: none;")

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; }
                QTableWidget::item { border-bottom: 1px solid #182232; padding: 6px 4px; }
            """)

    def refresh_real_data(self, _autor="J.M.R.G"):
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
            self.lbl_alertas_sub.setText(f"{alertas} crítico" if alertas > 0 else "0 crítico")

            self.lbl_verif_val.setText(f"{verif:,}")
            self.lbl_verif_sub.setText(f"Integridad {porcentaje_integrity}%")

            self.lbl_eventos_val.setText(f"{eventos_hoy:,}")
            self.lbl_eventos_sub.setText(f"Última: {ult_hora}")

            # 1. Obtener carpetas monitoreadas reales en tiempo real
            try:
                monitored_paths = database.get_monitored_folders()
                carpetas_count = len(monitored_paths)
            except Exception:
                carpetas_count = 0

            self.lbl_carpetas_val.setText(str(carpetas_count))

            if carpetas_count == 0:
                self.lbl_archivos_val.setText("0")
                self.lbl_vault_backups_val.setText("0")
                self.lbl_aes_gcm_val.setText("0")
                self.lbl_chacha_val.setText("0")
                self.lbl_aes_cbc_val.setText("0")
            else:
                # Bounded queries: Usamos los últimos 50 registros para métricas ultra veloces sin sobrecargar RAM
                logs = database.get_recent_logs(limit=50) if hasattr(database, "get_recent_logs") else database.get_all_logs()

                # 2. Archivos protegidos dinámicos
                cifrados_exitosos = sum(1 for l in logs if l[3] == "CIFRADO" and l[6] == "Exitoso")
                descifrados_exitosos = sum(1 for l in logs if l[3] in ["DECIFRADO", "DESIFRADO"] and l[6] == "Exitoso")
                archivos_protegidos = max(0, cifrados_exitosos - descifrados_exitosos)
                self.lbl_archivos_val.setText(str(archivos_protegidos))

                # 3. Respaldos en Bóveda reales optimizados con os.scandir
                vault_dir = getattr(vault_manager, "VAULT_BACKUP_DIR", ".vault_protection_backup")
                vault_files_count = 0
                if os.path.exists(vault_dir):
                    try:
                        with os.scandir(vault_dir) as entries:
                            vault_files_count = sum(1 for entry in entries if entry.is_file())
                    except Exception:
                        vault_files_count = 0
                self.lbl_vault_backups_val.setText(str(vault_files_count))

                # 4. Distribución por algoritmos activa en tiempo real
                if archivos_protegidos == 0:
                    cnt_aes_gcm = 0
                    cnt_chacha = 0
                    cnt_aes_cbc = 0
                else:
                    cifrados_logs = [log for log in logs if log[3] == "CIFRADO" and log[6] == "Exitoso"]
                    total_historico_cifrados = len(cifrados_logs)

                    if total_historico_cifrados == 0:
                        cnt_aes_gcm = 0
                        cnt_chacha = 0
                        cnt_aes_cbc = 0
                    else:
                        hist_aes_gcm = sum(1 for l in cifrados_logs if "AES-256-GCM" in str(l[4]))
                        hist_chacha = sum(1 for l in cifrados_logs if "ChaCha20-Poly1305" in str(l[4]))
                        hist_aes_cbc = sum(1 for l in cifrados_logs if "AES-128-CBC" in str(l[4]))

                        if hist_aes_gcm == 0 and hist_chacha == 0 and hist_aes_cbc == 0:
                            hist_aes_gcm = total_historico_cifrados

                        ratio = archivos_protegidos / total_historico_cifrados
                        cnt_aes_gcm = round(hist_aes_gcm * ratio)
                        cnt_chacha = round(hist_chacha * ratio)
                        cnt_aes_cbc = round(hist_aes_cbc * ratio)

                        diferencia = archivos_protegidos - (cnt_aes_gcm + cnt_chacha + cnt_aes_cbc)
                        if diferencia != 0:
                            if cnt_aes_gcm + diferencia >= 0:
                                cnt_aes_gcm += diferencia
                            elif cnt_chacha + diferencia >= 0:
                                cnt_chacha += diferencia
                            else:
                                cnt_aes_cbc += diferencia

                self.lbl_aes_gcm_val.setText(str(cnt_aes_gcm))
                self.lbl_chacha_val.setText(str(cnt_chacha))
                self.lbl_aes_cbc_val.setText(str(cnt_aes_cbc))

            if alertas > 0:
                self.alert_banner.setVisible(True)
                self.lbl_alert_msg.setText(f"Actividad sospechosa detectada ({alertas} alerta/s)")
            else:
                self.alert_banner.setVisible(False)

            self.table.setRowCount(len(ultimos_eventos))
            is_light = (self.current_theme == "light")

            for row, event in enumerate(ultimos_eventos):
                fecha, hora, tipo, archivo, estado = event

                item_tipo = QTableWidgetItem(tipo)
                if tipo == "CIFRADO":
                    item_tipo.setForeground(QColor("#0078d4" if is_light else "#00f2fe"))
                elif tipo in ["ALERTA", "BLOQUEADO"]:
                    item_tipo.setForeground(QColor("#d32f2f" if is_light else "#ff5252"))
                elif tipo in ["DECIFRADO", "DESIFRADO"]:
                    item_tipo.setForeground(QColor("#c026d3" if is_light else "#ff4081"))
                else:
                    item_tipo.setForeground(QColor("#059669" if is_light else "#00e676"))

                item_archivo = QTableWidgetItem(archivo)
                item_archivo.setForeground(QColor("#111827" if is_light else "#ffffff"))

                item_estado = QTableWidgetItem(estado)
                if estado == "Exitoso":
                    item_estado.setForeground(QColor("#059669" if is_light else "#00e676"))
                elif estado == "Advertencia":
                    item_estado.setForeground(QColor("#d97706" if is_light else "#ffab00"))
                else:
                    item_estado.setForeground(QColor("#d32f2f" if is_light else "#ff5252"))

                self.table.setItem(row, 0, item_tipo)
                self.table.setItem(row, 1, item_archivo)
                self.table.setItem(row, 2, item_estado)

        except Exception as e:
            print(f"Error cargando dashboard: {e}")