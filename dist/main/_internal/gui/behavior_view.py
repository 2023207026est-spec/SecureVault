import os
import time
import psutil
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QPushButton, QSlider, QCheckBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QFileDialog, QMessageBox,
    QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt, QTimer, QThread, pyqtSignal
from PyQt6.QtGui import QFont

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import database
import vault_manager


# MANEJADOR DE EVENTOS CON WATCHDOG

class AdvancedFileHandler(FileSystemEventHandler):
    def __init__(self, callback_event):
        super().__init__()
        self.callback_event = callback_event

    def process_event(self, event, event_type):
        if event.is_directory:
            return

        # Obtener información del proceso que ejecuta la acción
        process_name = "Desconocido"
        pid = "-"
        try:
            for proc in psutil.process_iter(['pid', 'name', 'open_files']):
                try:
                    open_files = proc.info.get('open_files')
                    if open_files:
                        for f in open_files:
                            if f.path == event.src_path:
                                process_name = proc.info['name']
                                pid = proc.info['pid']
                                break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception:
            pass

        self.callback_event({
            "path": event.src_path,
            "dest_path": getattr(event, 'dest_path', None),
            "type": event_type,
            "process": process_name,
            "pid": pid,
            "timestamp": time.time()
        })

    def on_created(self, event):
        self.process_event(event, "Creación de archivos")

    def on_modified(self, event):
        self.process_event(event, "Modificación de archivos")

    def on_deleted(self, event):
        self.process_event(event, "Eliminación de archivos")

    def on_moved(self, event):
        self.process_event(event, "Renombrado de archivos")


# HILO DE MONITOREO RECURSIVO

class WatchdogThread(QThread):
    event_detected = pyqtSignal(dict)

    def __init__(self, active_paths):
        super().__init__()
        self.active_paths = active_paths
        self.observer = None

    def run(self):
        self.observer = Observer()
        handler = AdvancedFileHandler(self.handle_event)

        for path in self.active_paths:
            if os.path.exists(path):
                self.observer.schedule(handler, path, recursive=True)

        self.observer.start()
        self.observer.join()

    def handle_event(self, data):
        self.event_detected.emit(data)

    def stop(self):
        if self.observer and self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
        self.quit()


# VISTA PRINCIPAL DE DETECCIÓN DE COMPORTAMIENTO

class BehaviorView(QWidget):
    def __init__(self):
        super().__init__()
        self.monitored_folders = []
        self.modification_timestamps = []
        self.watchdog_thread = None

        self.init_ui()
        self.load_folders_from_db()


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
        main_layout.setSpacing(20)

        # 1. ENCABEZADO SUPERIOR
        header_layout = QHBoxLayout()

        header_text = QVBoxLayout()
        title = QLabel("Detección de Comportamiento")
        title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        title.setWordWrap(True)
        title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        subtitle = QLabel("Supervisa actividades inusuales y administra las reglas de detección.")
        subtitle.setWordWrap(True)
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

        # 2. SECCIÓN SUPERIOR: CARPETAS + PANEL UMBRALES
        top_body_layout = QHBoxLayout()
        top_body_layout.setSpacing(20)

        folders_box = QVBoxLayout()
        folders_header = QHBoxLayout()
        f_title = QLabel("Carpetas Monitoreadas")
        f_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        f_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        btn_add_folder = QPushButton("+ Agregar Carpeta")
        btn_add_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_add_folder.setStyleSheet("""
            QPushButton {
                background-color: #122838;
                color: #00f2fe;
                border: 1px solid #1a3a52;
                border-radius: 6px;
                padding: 6px 14px;
                font-size: 11px;
                font-weight: bold;
            }
            QPushButton:hover { background-color: #1b384f; }
        """)
        btn_add_folder.clicked.connect(self.add_folder)

        folders_header.addWidget(f_title)
        folders_header.addStretch()
        folders_header.addWidget(btn_add_folder)

        folders_box.addLayout(folders_header)

        self.folders_container = QVBoxLayout()
        self.folders_container.setSpacing(8)
        folders_box.addLayout(self.folders_container)
        folders_box.addStretch()

        top_body_layout.addLayout(folders_box, stretch=3)

        # PANEL DE UMBRALES DE ALERTA
        threshold_card = QFrame()
        threshold_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        threshold_card.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 12px;
                padding: 15px;
            }
        """)
        t_layout = QVBoxLayout(threshold_card)
        t_layout.setSpacing(10)

        t_title = QLabel("Umbrales de Alerta")
        t_title.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
        t_layout.addWidget(t_title)

        mod_row = QHBoxLayout()
        lbl_mod_t = QLabel("Modificaciones / min")
        lbl_mod_t.setStyleSheet("color: #8fa0c0; font-size: 11px; background: transparent; border: none;")
        self.lbl_slider_val = QLabel("30")
        self.lbl_slider_val.setStyleSheet(
            "color: #00f2fe; font-size: 11px; font-weight: bold; background: transparent; border: none;")
        mod_row.addWidget(lbl_mod_t)
        mod_row.addStretch()
        mod_row.addWidget(self.lbl_slider_val)
        t_layout.addLayout(mod_row)

        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setMinimum(5)
        self.slider.setMaximum(100)
        self.slider.setValue(30)
        self.slider.setStyleSheet("""
            QSlider::groove:horizontal {
                height: 4px;
                background: #1f293d;
                border-radius: 2px;
            }
            QSlider::sub-page:horizontal {
                background: #00f2fe;
                border-radius: 2px;
            }
            QSlider::handle:horizontal {
                background: #00f2fe;
                width: 14px;
                height: 14px;
                margin: -5px 0;
                border-radius: 7px;
            }
        """)
        self.slider.valueChanged.connect(lambda v: self.lbl_slider_val.setText(str(v)))
        t_layout.addWidget(self.slider)

        slider_limits = QHBoxLayout()
        lbl_min = QLabel("5")
        lbl_max = QLabel("100")
        lbl_min.setStyleSheet("color: #5c6b89; font-size: 9px; background: transparent;")
        lbl_max.setStyleSheet("color: #5c6b89; font-size: 9px; background: transparent;")
        slider_limits.addWidget(lbl_min)
        slider_limits.addStretch()
        slider_limits.addWidget(lbl_max)
        t_layout.addLayout(slider_limits)

        block_row = QHBoxLayout()
        block_text = QVBoxLayout()
        lbl_b_title = QLabel("Bloqueo automático")
        lbl_b_title.setStyleSheet(
            "color: #ffffff; font-size: 11px; font-weight: bold; background: transparent; border: none;")
        lbl_b_sub = QLabel("Bloquear bóveda al superar umbral")
        lbl_b_sub.setStyleSheet("color: #5c6b89; font-size: 9px; background: transparent; border: none;")
        block_text.addWidget(lbl_b_title)
        block_text.addWidget(lbl_b_sub)

        self.chk_auto_block = QCheckBox()
        self.chk_auto_block.setCursor(Qt.CursorShape.PointingHandCursor)

        block_row.addLayout(block_text)
        block_row.addStretch()
        block_row.addWidget(self.chk_auto_block)
        t_layout.addLayout(block_row)

        lbl_ev_title = QLabel("EVENTOS MONITOREADOS")
        lbl_ev_title.setStyleSheet(
            "color: #5c6b89; font-size: 10px; font-weight: bold; background: transparent; margin-top: 4px;")
        t_layout.addWidget(lbl_ev_title)

        events_list = [
            "Creación de archivos",
            "Modificación de archivos",
            "Eliminación de archivos",
            "Renombrado de archivos"
        ]
        for ev in events_list:
            lbl_item = QLabel(f"✔  {ev}")
            lbl_item.setStyleSheet("color: #00e6a8; font-size: 11px; background: transparent; border: none;")
            t_layout.addWidget(lbl_item)

        top_body_layout.addWidget(threshold_card, stretch=2)

        main_layout.addLayout(top_body_layout)

        # SECCIÓN INFERIOR: ACTIVIDAD SOSPECHOSA DETECTADA
        act_header = QHBoxLayout()
        act_title = QLabel("Actividad Sospechosa Detectada")
        act_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        act_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")

        self.lbl_alerts_count = QLabel("hoy _ 0 Alertas")
        self.lbl_alerts_count.setStyleSheet("color: #6c7d93; font-size: 11px; background: transparent; border: none;")

        act_header.addWidget(act_title)
        act_header.addStretch()
        act_header.addWidget(self.lbl_alerts_count)

        main_layout.addLayout(act_header)

        table_card = QFrame()
        table_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        table_card.setMinimumHeight(240)
        table_card.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #1f293d;
                border-radius: 12px;
            }
        """)
        table_card_layout = QVBoxLayout(table_card)
        table_card_layout.setContentsMargins(12, 10, 12, 10)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["HORA / ARCHIVO", "TIPO DE MONITOREO", "NIVEL", "DETALLE", "ACCIÓN"])

        header = self.table.horizontalHeader()
        header.setFixedHeight(32)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)

        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)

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
                padding-left: 4px;
            }
            QTableWidget::item {
                border-bottom: 1px solid #182232;
                padding: 6px 4px;
            }
        """)

        table_card_layout.addWidget(self.table)
        main_layout.addWidget(table_card, stretch=1)

        scroll_area.setWidget(container_widget)
        root_layout.addWidget(scroll_area)

        self.refresh_real_data()

    # GESTIÓN DE CARPETAS CON PERSISTENCIA EN BD
    def load_folders_from_db(self):
        """Carga las carpetas monitoreadas almacenadas en la base de datos."""
        saved_paths = database.get_monitored_folders()
        self.monitored_folders = []
        for path in saved_paths:
            self.monitored_folders.append({"path": path, "status": "Activo", "warning": False})

        self.render_folders()
        self.update_watcher_paths()

    def add_folder(self):
        """Agrega una nueva carpeta a monitorear y la guarda en la BD."""
        folder = QFileDialog.getExistingDirectory(self, "Seleccionar Carpeta para Monitorear")
        if folder:
            success = database.add_monitored_folder(folder)
            if success:
                self.load_folders_from_db()
            else:
                QMessageBox.information(self, "Atención", "La carpeta ya está registrada en la lista.")

    def remove_folder(self, folder_path):
        """Elimina la carpeta seleccionada de la lista y la BD."""
        reply = QMessageBox.question(
            self,
            "Remover Monitoreo",
            f"¿Deseas remover de la lista la carpeta:\n<b>{folder_path}</b>?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            database.remove_monitored_folder(folder_path)
            self.load_folders_from_db()

    def render_folders(self):
        """Renderiza los elementos visuales de la lista de carpetas."""
        while self.folders_container.count():
            item = self.folders_container.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        if not self.monitored_folders:
            empty_lbl = QLabel("No hay carpetas en monitoreo. Haz clic en '+ Agregar Carpeta'.")
            empty_lbl.setStyleSheet("color: #5c6b89; font-size: 11px; background: transparent; padding: 10px 0;")
            self.folders_container.addWidget(empty_lbl)
            return

        for idx, item in enumerate(self.monitored_folders):
            row_frame = QFrame()
            row_frame.setMinimumHeight(38)
            row_frame.setStyleSheet("""
                QFrame {
                    background-color: #0b111e;
                    border: 1px solid #1f293d;
                    border-radius: 6px;
                }
            """)
            r_layout = QHBoxLayout(row_frame)
            r_layout.setContentsMargins(10, 4, 10, 4)

            lbl_path = QLabel(item["path"])
            lbl_path.setWordWrap(True)
            path_color = "#ffb300" if item["warning"] else "#ffffff"
            lbl_path.setStyleSheet(f"color: {path_color}; font-size: 11px; background: transparent; border: none;")

            r_layout.addWidget(lbl_path, stretch=1)

            btn_del = QPushButton("Eliminar")
            btn_del.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_del.setStyleSheet("""
                QPushButton {
                    background-color: transparent;
                    color: #ff5252;
                    border: none;
                    font-size: 11px;
                }
                QPushButton:hover { text-decoration: underline; }
            """)
            btn_del.clicked.connect(lambda _, p=item["path"]: self.remove_folder(p))

            btn_status = QPushButton(item["status"])
            btn_status.setFixedWidth(70)
            btn_status.setFixedHeight(24)
            btn_status.setCursor(Qt.CursorShape.PointingHandCursor)

            if item["status"] == "Activo":
                btn_status.setStyleSheet("""
                    QPushButton {
                        background-color: #122232; color: #00f2fe; border: 1px solid #1a3a52;
                        border-radius: 4px; font-size: 10px;
                    }
                """)
            else:
                btn_status.setStyleSheet("""
                    QPushButton {
                        background-color: #151d2a; color: #5c6b89; border: 1px solid #1f293d;
                        border-radius: 4px; font-size: 10px;
                    }
                """)

            btn_status.clicked.connect(lambda _, i=idx: self.toggle_folder_status(i))

            r_layout.addWidget(btn_status)
            r_layout.addWidget(btn_del)

            self.folders_container.addWidget(row_frame)

    def toggle_folder_status(self, index):
        curr = self.monitored_folders[index]["status"]
        self.monitored_folders[index]["status"] = "Pausado" if curr == "Activo" else "Activo"
        self.render_folders()
        self.update_watcher_paths()


    # MONITOREO WATCHDOG EN TIEMPO REAL

    def update_watcher_paths(self):
        if self.watchdog_thread:
            self.watchdog_thread.stop()

        active_paths = [f["path"] for f in self.monitored_folders if
                        f["status"] == "Activo" and os.path.exists(f["path"])]

        if active_paths:
            self.watchdog_thread = WatchdogThread(active_paths)
            self.watchdog_thread.event_detected.connect(self.process_watchdog_event)
            self.watchdog_thread.start()

    def process_watchdog_event(self, data):
        now = time.time()
        filepath = data["path"]
        event_type = data["type"]

        # RESPALDO AUTOMÁTICO EN LA BÓVEDA SI EL ARCHIVO ES CREADO O MODIFICADO
        if event_type in ["Creación de archivos", "Modificación de archivos"]:
            if os.path.exists(filepath):
                vault_manager.save_to_vault_backup(filepath)

        self.modification_timestamps.append(now)
        self.modification_timestamps = [t for t in self.modification_timestamps if now - t <= 60]

        threshold = self.slider.value()
        count_last_minute = len(self.modification_timestamps)

        process = data["process"]
        pid = data["pid"]

        ext = os.path.splitext(filepath)[1].lower()
        suspicious_extensions = ['.locked', '.crypto', '.enc', '.ransom', '.crypted']
        is_suspicious_ext = ext in suspicious_extensions

        for f in self.monitored_folders:
            if f["path"] in filepath:
                f["warning"] = True
        self.render_folders()

        if count_last_minute >= threshold or is_suspicious_ext or "Eliminación" in event_type:
            level = "ALERTA"
            if is_suspicious_ext:
                event_title = "RANSOMWARE DETECTADO"
            elif "Eliminación" in event_type:
                event_title = "ELIMINACION DE ARCHIVO"
            else:
                event_title = "ALERTA UMBRAL SUPERADO"

            if self.chk_auto_block.isChecked():
                event_title = "BLOQUEO AUTOMÁTICO BÓVEDA"
                vault_manager.lock_vault()
        else:
            level = "Advertencia"
            event_title = f"MONITOREO: {event_type.upper()}"

        detalle = f"{filepath} | Proc: {process} (PID: {pid})"
        if data.get("dest_path"):
            detalle += f" -> {data['dest_path']}"

        try:
            try:
                usuario_actual = os.getlogin()
            except Exception:
                usuario_actual = "Sistema"

            database.log_event(
                tipo=event_title,
                detalle_archivo=detalle,
                usuario=usuario_actual,
                estado=level
            )
        except Exception as e:
            print(f"Error registrando evento en la BD: {e}")

        self.refresh_real_data()

    def refresh_real_data(self):
        try:
            logs = database.get_all_logs()
            alerts = [
                l for l in logs
                if "MONITOREO" in l[3] or "ALERTA" in l[3] or "BLOQUEO" in l[3] or "RANSOMWARE" in l[3] or "ELIMINACION" in l[3] or l[6] in [
                    "Advertencia", "ALERTA", "Bloqueado", "Error"]
            ]

            self.lbl_alerts_count.setText(f"hoy _ {len(alerts)} Alertas")
            self.table.setRowCount(len(alerts))

            for row, log in enumerate(reversed(alerts)):
                hora = log[2]
                tipo = log[3]
                archivo_detalle = log[4]
                estado = log[6]

                file_path_clean = archivo_detalle.split(" | ")[0]
                file_name = os.path.basename(file_path_clean)

                item_hora_path = QTableWidgetItem(f"{hora}   {file_name}")
                item_hora_path.setForeground(Qt.GlobalColor.white)

                item_tipo = QTableWidgetItem(f"{tipo}")
                item_tipo.setForeground(Qt.GlobalColor.gray)

                level_text = "Alta" if estado in ["ALERTA", "Bloqueado", "Error"] or "ELIMINACION" in tipo or "RANSOMWARE" in tipo else "Media"
                level_lbl = QLabel(level_text)
                level_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                level_color = "#ff5252" if level_text == "Alta" else "#ffb300"
                bg_color = "#38181a" if level_text == "Alta" else "#382d18"
                level_lbl.setStyleSheet(f"""
                    QLabel {{
                        color: {level_color}; background-color: {bg_color};
                        border-radius: 8px; font-size: 10px; font-weight: bold; padding: 2px 8px;
                    }}
                """)

                # Botón Revisar Detalle
                btn_rev = QPushButton("Revisar")
                btn_rev.setCursor(Qt.CursorShape.PointingHandCursor)
                btn_rev.setStyleSheet("""
                    QPushButton { color: #00e6a8; background: transparent; border: none; font-weight: bold; font-size: 11px; }
                    QPushButton:hover { text-decoration: underline; }
                """)
                btn_rev.clicked.connect(
                    lambda _, a=archivo_detalle: QMessageBox.information(self, "Detalles del Evento", f"Información completa:\n{a}")
                )

                # Botón Restaurar desde Bóveda
                btn_restore = QPushButton("Restaurar Bóveda")
                btn_restore.setCursor(Qt.CursorShape.PointingHandCursor)

                if "ELIMINACION" in tipo or "RANSOMWARE" in tipo or level_text == "Alta":
                    btn_restore.setStyleSheet("""
                        QPushButton {
                            background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52;
                            border-radius: 4px; padding: 2px 6px; font-size: 10px; font-weight: bold;
                        }
                        QPushButton:hover { background-color: #1b384f; }
                    """)
                    btn_restore.clicked.connect(lambda _, f=file_name: self.restore_from_vault(f))
                else:
                    btn_restore.setEnabled(False)
                    btn_restore.setText("Protegido")
                    btn_restore.setStyleSheet("QPushButton { background: transparent; color: #3b495e; border: none; font-size: 10px; }")

                self.table.setItem(row, 0, item_hora_path)
                self.table.setItem(row, 1, item_tipo)
                self.table.setCellWidget(row, 2, level_lbl)
                self.table.setCellWidget(row, 3, btn_rev)
                self.table.setCellWidget(row, 4, btn_restore)

        except Exception as e:
            print(f"Error cargando eventos de comportamiento: {e}")

    def restore_from_vault(self, file_name):
        """Restaura una copia del archivo eliminado o alterado desde la Bóveda de forma segura."""
        # Pausar el temporizador para evitar colisión de hilos durante la interfaz
        self.timer.stop()

        try:
            reply = QMessageBox.question(
                self,
                "Restauración de Seguridad",
                f"¿Deseas restaurar la versión original de '<b>{file_name}</b>' desde la Bóveda de Respaldo?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )

            if reply == QMessageBox.StandardButton.Yes:
                success = vault_manager.restore_file(file_name)
                if success:
                    database.log_event("INTEGRIDAD", f"{file_name} (Restaurado desde Bóveda)", usuario="Admin", estado="Exitoso")
                    QMessageBox.information(self, "Restauración Completada", f"El archivo '{file_name}' ha sido restaurado con éxito en su carpeta original.")
                else:
                    QMessageBox.warning(self, "Atención", f"No se encontró un respaldo disponible en la Bóveda para '{file_name}'.")

        except Exception as e:
            print(f"Error durante la restauración desde behavior_view: {e}")
            QMessageBox.critical(self, "Error Inesperado", f"Ocurrió un problema al procesar la restauración:\n{e}")

        finally:
            #  Reanudar el temporizador y actualizar los datos
            self.refresh_real_data()
            self.timer.start(1500)