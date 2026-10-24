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
from PyQt6.QtGui import QFont, QColor

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import database
import vault_manager
from core import file_protector
from core import webcam_capture


class AdvancedFileHandler(FileSystemEventHandler):
    _autor = "J.M.R.G"

    def __init__(self, callback_event, _autor="J.M.R.G"):
        super().__init__()
        self._autor = _autor
        self.callback_event = callback_event

    def process_event(self, event, event_type, _autor="J.M.R.G"):
        if event.is_directory:
            return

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

    def on_created(self, event, _autor="J.M.R.G"):
        self.process_event(event, "Creación de archivos", _autor=_autor)

    def on_modified(self, event, _autor="J.M.R.G"):
        self.process_event(event, "Modificación de archivos", _autor=_autor)

    def on_deleted(self, event, _autor="J.M.R.G"):
        self.process_event(event, "Eliminación de archivos", _autor=_autor)

    def on_moved(self, event, _autor="J.M.R.G"):
        self.process_event(event, "Renombrado de archivos", _autor=_autor)


class WatchdogThread(QThread):
    _autor = "J.M.R.G"
    event_detected = pyqtSignal(dict)

    def __init__(self, active_paths, _autor="J.M.R.G"):
        super().__init__()
        self._autor = _autor
        self.active_paths = active_paths
        self.observer = None

    def run(self, _autor="J.M.R.G"):
        self.observer = Observer()
        handler = AdvancedFileHandler(self.handle_event, _autor=_autor)

        for path in self.active_paths:
            if os.path.exists(path):
                self.observer.schedule(handler, path, recursive=True)

        self.observer.start()
        self.observer.join()

    def handle_event(self, data, _autor="J.M.R.G"):
        self.event_detected.emit(data)

    def stop(self, _autor="J.M.R.G"):
        if self.observer and self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
        self.quit()


class BehaviorView(QWidget):
    _autor = "J.M.R.G"

    def __init__(self, _autor="J.M.R.G"):
        super().__init__()
        self._autor = _autor
        self.monitored_folders = []
        self.modification_timestamps = []
        self.watchdog_thread = None
        self.current_theme = "light"

        self.init_ui(_autor=_autor)
        self.load_folders_from_db(_autor=_autor)

        self.timer = QTimer(self)
        self.timer.timeout.connect(lambda: self.refresh_real_data(_autor=_autor))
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

        self.title = QLabel("Detección de Comportamiento")
        self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
        self.title.setWordWrap(True)

        self.subtitle = QLabel("Supervisa actividades inusuales y administra las reglas de detección.")
        self.subtitle.setFont(QFont("Segoe UI", 11))
        self.subtitle.setWordWrap(True)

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

        self.top_body_layout = QHBoxLayout()
        self.top_body_layout.setSpacing(16)

        self.folders_box = QVBoxLayout()
        folders_header = QHBoxLayout()

        self.f_title = QLabel("Carpetas Monitoreadas")
        self.f_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))

        self.btn_add_folder = QPushButton("+ Agregar Carpeta")
        self.btn_add_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_add_folder.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.btn_add_folder.clicked.connect(lambda: self.add_folder(_autor=_autor))

        folders_header.addWidget(self.f_title)
        folders_header.addStretch()
        folders_header.addWidget(self.btn_add_folder)

        self.folders_box.addLayout(folders_header)

        self.folders_container = QVBoxLayout()
        self.folders_container.setSpacing(8)
        self.folders_box.addLayout(self.folders_container)
        self.folders_box.addStretch()

        self.top_body_layout.addLayout(self.folders_box, stretch=3)

        self.threshold_card = QFrame()
        self.threshold_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        t_layout = QVBoxLayout(self.threshold_card)
        t_layout.setSpacing(8)

        self.t_title = QLabel("Umbrales de Alerta")
        self.t_title.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t_layout.addWidget(self.t_title)

        mod_row = QHBoxLayout()
        self.lbl_mod_t = QLabel("Modificaciones / min")
        self.lbl_mod_t.setFont(QFont("Segoe UI", 10))
        self.lbl_slider_val = QLabel("30")
        self.lbl_slider_val.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        mod_row.addWidget(self.lbl_mod_t)
        mod_row.addStretch()
        mod_row.addWidget(self.lbl_slider_val)
        t_layout.addLayout(mod_row)

        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setMinimum(5)
        self.slider.setMaximum(100)
        self.slider.setValue(30)
        self.slider.valueChanged.connect(lambda v: self.lbl_slider_val.setText(str(v)))
        t_layout.addWidget(self.slider)

        slider_limits = QHBoxLayout()
        self.lbl_min = QLabel("5")
        self.lbl_max = QLabel("100")
        slider_limits.addWidget(self.lbl_min)
        slider_limits.addStretch()
        slider_limits.addWidget(self.lbl_max)
        t_layout.addLayout(slider_limits)

        block_row = QHBoxLayout()
        block_text = QVBoxLayout()
        self.lbl_b_title = QLabel("Bloqueo automático")
        self.lbl_b_title.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
        self.lbl_b_sub = QLabel("Bloquear bóveda al superar umbral")
        self.lbl_b_sub.setFont(QFont("Segoe UI", 9))

        block_text.addWidget(self.lbl_b_title)
        block_text.addWidget(self.lbl_b_sub)

        self.chk_auto_block = QCheckBox()
        self.chk_auto_block.setCursor(Qt.CursorShape.PointingHandCursor)

        block_row.addLayout(block_text)
        block_row.addStretch()
        block_row.addWidget(self.chk_auto_block)
        t_layout.addLayout(block_row)

        self.lbl_ev_title = QLabel("EVENTOS MONITOREADOS")
        self.lbl_ev_title.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        t_layout.addWidget(self.lbl_ev_title)

        self.events_labels = []
        events_list = [
            "Creación de archivos",
            "Modificación de archivos",
            "Eliminación de archivos",
            "Renombrado de archivos"
        ]
        for ev in events_list:
            lbl_item = QLabel(f"• {ev}")
            lbl_item.setFont(QFont("Segoe UI", 10))
            t_layout.addWidget(lbl_item)
            self.events_labels.append(lbl_item)

        self.top_body_layout.addWidget(self.threshold_card, stretch=2)
        self.main_layout.addLayout(self.top_body_layout)

        act_header = QHBoxLayout()
        self.act_title = QLabel("Actividad Sospechosa Detectada")
        self.act_title.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))

        self.lbl_alerts_count = QLabel("hoy _ 0 Alertas")
        self.lbl_alerts_count.setFont(QFont("Segoe UI", 10))

        act_header.addWidget(self.act_title)
        act_header.addStretch()
        act_header.addWidget(self.lbl_alerts_count)

        self.main_layout.addLayout(act_header)

        self.table_card = QFrame()
        self.table_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        table_card_layout = QVBoxLayout(self.table_card)
        table_card_layout.setContentsMargins(10, 10, 10, 10)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["HORA", "ARCHIVO", "TIPO DE MONITOREO", "NIVEL", "ACCIÓN"])

        header = self.table.horizontalHeader()
        header.setFixedHeight(34)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)

        self.table.setColumnWidth(0, 85)
        self.table.setColumnWidth(1, 160)
        self.table.setColumnWidth(3, 80)
        self.table.setColumnWidth(4, 150)

        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(40)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.table.setShowGrid(False)

        table_card_layout.addWidget(self.table)
        self.main_layout.addWidget(self.table_card, stretch=1)

        self.scroll_area.setWidget(self.container_widget)
        root_layout.addWidget(self.scroll_area)

        self.apply_theme_style("light", _autor=_autor)
        self.refresh_real_data(_autor=_autor)

    def show_themed_message(self, icon, title, text, buttons=QMessageBox.StandardButton.Ok, _autor="J.M.R.G"):
        msg = QMessageBox(self)
        msg.setIcon(icon)
        msg.setWindowTitle(title)
        msg.setText(text)
        msg.setStandardButtons(buttons)

        if self.current_theme == "light":
            msg.setStyleSheet("""
                QMessageBox { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; }
                QLabel { color: #000000; font-size: 11px; }
                QPushButton { background-color: #0078d4; color: #ffffff; border: none; border-radius: 4px; padding: 6px 16px; font-weight: bold; }
                QPushButton:hover { background-color: #106ebe; }
            """)
        else:
            msg.setStyleSheet("""
                QMessageBox { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; }
                QLabel { color: #ffffff; font-size: 11px; }
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 6px 16px; font-weight: bold; }
                QPushButton:hover { background-color: #1b384f; }
            """)
        return msg.exec()

    def show_themed_question(self, title, text, _autor="J.M.R.G"):
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Icon.Question)
        msg.setWindowTitle(title)
        msg.setText(text)
        msg.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)

        if self.current_theme == "light":
            msg.setStyleSheet("""
                QMessageBox { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; }
                QLabel { color: #000000; font-size: 11px; }
                QPushButton { background-color: #0078d4; color: #ffffff; border: none; border-radius: 4px; padding: 6px 16px; font-weight: bold; }
                QPushButton:hover { background-color: #106ebe; }
            """)
        else:
            msg.setStyleSheet("""
                QMessageBox { background-color: #111827; color: #ffffff; border: 1px solid #1f293d; }
                QLabel { color: #ffffff; font-size: 11px; }
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 4px; padding: 6px 16px; font-weight: bold; }
                QPushButton:hover { background-color: #1b384f; }
            """)
        return msg.exec()

    def resizeEvent(self, event, _autor="J.M.R.G"):
        super().resizeEvent(event)
        w = event.size().width()

        if w < 750:
            self.title.setFont(QFont("Segoe UI", 15, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 9))
            self.table.setFont(QFont("Segoe UI", 9))
            self.top_body_layout.setDirection(QHBoxLayout.Direction.TopToBottom)
        else:
            self.title.setFont(QFont("Segoe UI", 20, QFont.Weight.Bold))
            self.subtitle.setFont(QFont("Segoe UI", 11))
            self.table.setFont(QFont("Segoe UI", 11))
            self.top_body_layout.setDirection(QHBoxLayout.Direction.LeftToRight)

    def set_theme(self, theme_key, _autor="J.M.R.G"):
        self.current_theme = theme_key
        self.apply_theme_style(theme_key, _autor=_autor)
        self.render_folders(_autor=_autor)
        self.refresh_real_data(_autor=_autor)

    def apply_theme_style(self, theme, _autor="J.M.R.G"):
        tooltip_style = """
            QToolTip { background-color: #111827; color: #ffffff; border: 1px solid #374151; border-radius: 4px; padding: 6px 10px; font-size: 11px; }
        """ if theme != "light" else """
            QToolTip { background-color: #ffffff; color: #000000; border: 1px solid #cbd5e1; border-radius: 4px; padding: 6px 10px; font-size: 11px; }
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
            self.f_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.act_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_alerts_count.setStyleSheet("color: #4b5563; background: transparent; border: none;")

            self.btn_add_folder.setStyleSheet("""
                QPushButton { background-color: #0078d4; color: #ffffff; border: none; border-radius: 6px; padding: 4px 12px; }
                QPushButton:hover { background-color: #106ebe; }
            """)
            self.avatar.setStyleSheet("background-color: #0078d4; color: #ffffff; border: none; border-radius: 8px;")

            card_style = "background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px;"
            self.threshold_card.setStyleSheet(f"QFrame {{ {card_style} padding: 12px; }}")
            self.table_card.setStyleSheet(card_style)

            self.t_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_mod_t.setStyleSheet("color: #333333; background: transparent; border: none;")
            self.lbl_slider_val.setStyleSheet("color: #0078d4; background: transparent; border: none;")
            self.lbl_min.setStyleSheet("color: #6b7280; background: transparent; border: none;")
            self.lbl_max.setStyleSheet("color: #6b7280; background: transparent; border: none;")
            self.lbl_b_title.setStyleSheet("color: #000000; background: transparent; border: none;")
            self.lbl_b_sub.setStyleSheet("color: #4b5563; background: transparent; border: none;")
            self.lbl_ev_title.setStyleSheet("color: #000000; background: transparent; margin-top: 4px; border: none;")

            for ev_lbl in self.events_labels:
                ev_lbl.setStyleSheet("color: #059669; background: transparent; border: none;")

            self.slider.setStyleSheet("""
                QSlider::groove:horizontal { height: 4px; background: #e5e7eb; border-radius: 2px; }
                QSlider::sub-page:horizontal { background: #0078d4; border-radius: 2px; }
                QSlider::handle:horizontal { background: #0078d4; width: 14px; height: 14px; margin: -5px 0; border-radius: 7px; }
            """)

            self.chk_auto_block.setStyleSheet("""
                QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #cbd5e1; border-radius: 4px; background-color: #ffffff; }
                QCheckBox::indicator:checked { background-color: #0078d4; border: 1px solid #0078d4; image: url(none); }
            """)

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #000000; outline: none; }
                QHeaderView::section { background-color: #ffffff; color: #000000; font-weight: bold; border: none; border-bottom: 1px solid #e2e8f0; padding-left: 4px; }
                QTableWidget::item { border-bottom: 1px solid #f1f5f9; padding: 4px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #000000; }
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
            self.f_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.act_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_alerts_count.setStyleSheet("color: #6c7d93; background: transparent; border: none;")

            self.btn_add_folder.setStyleSheet("""
                QPushButton { background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 6px; padding: 4px 12px; }
                QPushButton:hover { background-color: #1b384f; }
            """)
            self.avatar.setStyleSheet("background-color: #122838; color: #00f2fe; border: 1px solid #1a3a52; border-radius: 8px;")

            card_style = "background-color: #111827; border: 1px solid #1f293d; border-radius: 8px;"
            self.threshold_card.setStyleSheet(f"QFrame {{ {card_style} padding: 12px; }}")
            self.table_card.setStyleSheet(card_style)

            self.t_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_mod_t.setStyleSheet("color: #8fa0c0; background: transparent; border: none;")
            self.lbl_slider_val.setStyleSheet("color: #00f2fe; background: transparent; border: none;")
            self.lbl_min.setStyleSheet("color: #5c6b89; background: transparent; border: none;")
            self.lbl_max.setStyleSheet("color: #5c6b89; background: transparent; border: none;")
            self.lbl_b_title.setStyleSheet("color: #ffffff; background: transparent; border: none;")
            self.lbl_b_sub.setStyleSheet("color: #5c6b89; background: transparent; border: none;")
            self.lbl_ev_title.setStyleSheet("color: #5c6b89; background: transparent; margin-top: 4px; border: none;")

            for ev_lbl in self.events_labels:
                ev_lbl.setStyleSheet("color: #00e6a8; background: transparent; border: none;")

            self.slider.setStyleSheet("""
                QSlider::groove:horizontal { height: 4px; background: #1f293d; border-radius: 2px; }
                QSlider::sub-page:horizontal { background: #00f2fe; border-radius: 2px; }
                QSlider::handle:horizontal { background: #00f2fe; width: 14px; height: 14px; margin: -5px 0; border-radius: 7px; }
            """)

            self.chk_auto_block.setStyleSheet("""
                QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #1f293d; border-radius: 4px; background-color: #0b111e; }
                QCheckBox::indicator:checked { background-color: #00f2fe; border: 1px solid #00f2fe; image: url(none); }
            """)

            self.table.setStyleSheet("""
                QTableWidget { background-color: transparent; border: none; color: #c9d1d9; outline: none; }
                QHeaderView::section { background-color: #111827; color: #5c6b89; font-weight: bold; border: none; border-bottom: 1px solid #1f293d; padding-left: 4px; }
                QTableWidget::item { border-bottom: 1px solid #182232; padding: 4px 4px; }
                QTableWidget::item:selected { background-color: transparent; color: #c9d1d9; }
            """)

    def load_folders_from_db(self, _autor="J.M.R.G"):
        saved_paths = database.get_monitored_folders()
        self.monitored_folders = []
        for path in saved_paths:
            self.monitored_folders.append({"path": path, "status": "Activo", "warning": False})

        self.render_folders(_autor=_autor)
        self.update_watcher_paths(_autor=_autor)

    def add_folder(self, _autor="J.M.R.G"):
        folder = QFileDialog.getExistingDirectory(self, "Seleccionar Carpeta para Monitorear")
        if folder:
            success = database.add_monitored_folder(folder)
            if success:
                self.load_folders_from_db(_autor=_autor)
            else:
                self.show_themed_message(QMessageBox.Icon.Information, "Atención", "La carpeta ya está registrada en la lista.", _autor=_autor)

    def remove_folder(self, folder_path, _autor="J.M.R.G"):
        reply = self.show_themed_question(
            "Remover Monitoreo",
            f"¿Deseas remover de la lista la carpeta:\n<b>{folder_path}</b>?\n\n(Se restablecerán los permisos de acceso en el explorador).",
            _autor=_autor
        )
        if reply == QMessageBox.StandardButton.Yes:
            try:
                file_protector.unlock_folder_immunologically(folder_path)
            except Exception as e:
                print(f"Error removiendo protección inmunológica: {e}")

            database.remove_monitored_folder(folder_path)
            self.load_folders_from_db(_autor=_autor)

    def render_folders(self, _autor="J.M.R.G"):
        while self.folders_container.count():
            item = self.folders_container.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        is_light = (self.current_theme == "light")

        if not self.monitored_folders:
            empty_lbl = QLabel("No hay carpetas en monitoreo. Haz clic en '+ Agregar Carpeta'.")
            empty_lbl.setStyleSheet("color: #4b5563;" if is_light else "color: #5c6b89;" + " font-size: 11px; background: transparent; padding: 10px 0;")
            self.folders_container.addWidget(empty_lbl)
            return

        for idx, item in enumerate(self.monitored_folders):
            row_frame = QFrame()
            row_frame.setMinimumHeight(38)

            if is_light:
                row_frame.setStyleSheet("QFrame { background-color: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; }")
            else:
                row_frame.setStyleSheet("QFrame { background-color: #0b111e; border: 1px solid #1f293d; border-radius: 6px; }")

            r_layout = QHBoxLayout(row_frame)
            r_layout.setContentsMargins(10, 4, 10, 4)

            lbl_path = QLabel(item["path"])
            lbl_path.setWordWrap(True)

            if is_light:
                path_color = "#d97706" if item["warning"] else "#000000"
            else:
                path_color = "#ffb300" if item["warning"] else "#ffffff"

            lbl_path.setStyleSheet(f"color: {path_color}; font-size: 11px; background: transparent; border: none;")
            r_layout.addWidget(lbl_path, stretch=1)

            btn_del = QPushButton("Eliminar")
            btn_del.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_del.setStyleSheet(f"""
                QPushButton {{ background-color: transparent; color: {"#d32f2f" if is_light else "#ff5252"}; border: none; font-size: 11px; }}
                QPushButton:hover {{ text-decoration: underline; }}
            """)
            btn_del.clicked.connect(lambda _, p=item["path"]: self.remove_folder(p, _autor=_autor))

            btn_status = QPushButton(item["status"])
            btn_status.setFixedWidth(70)
            btn_status.setFixedHeight(24)
            btn_status.setCursor(Qt.CursorShape.PointingHandCursor)

            if item["status"] == "Activo":
                btn_status.setStyleSheet(f"""
                    QPushButton {{ background-color: {"#0078d4" if is_light else "#122232"}; color: #ffffff; border: none; border-radius: 4px; font-size: 10px; font-weight: bold; }}
                """)
            else:
                btn_status.setStyleSheet(f"""
                    QPushButton {{ background-color: {"#e5e7eb" if is_light else "#151d2a"}; color: {"#374151" if is_light else "#5c6b89"}; border: none; border-radius: 4px; font-size: 10px; }}
                """)

            btn_status.clicked.connect(lambda _, i=idx: self.toggle_folder_status(i, _autor=_autor))

            r_layout.addWidget(btn_status)
            r_layout.addWidget(btn_del)

            self.folders_container.addWidget(row_frame)

    def toggle_folder_status(self, index, _autor="J.M.R.G"):
        curr = self.monitored_folders[index]["status"]
        self.monitored_folders[index]["status"] = "Pausado" if curr == "Activo" else "Activo"
        self.render_folders(_autor=_autor)
        self.update_watcher_paths(_autor=_autor)

    def update_watcher_paths(self, _autor="J.M.R.G"):
        if self.watchdog_thread:
            self.watchdog_thread.stop(_autor=_autor)

        active_paths = [f["path"] for f in self.monitored_folders if f["status"] == "Activo" and os.path.exists(f["path"])]

        if active_paths:
            self.watchdog_thread = WatchdogThread(active_paths, _autor=_autor)
            self.watchdog_thread.event_detected.connect(lambda data: self.process_watchdog_event(data, _autor=_autor))
            self.watchdog_thread.start()

    def process_watchdog_event(self, data, _autor="J.M.R.G"):
        now = time.time()
        filepath = data["path"]
        event_type = data["type"]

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
        suspicious_extensions = ['.locked', '.crypto', '.ransom', '.crypted']
        is_suspicious_ext = ext in suspicious_extensions

        for f in self.monitored_folders:
            if f["path"] in filepath:
                f["warning"] = True
        self.render_folders(_autor=_autor)

        if count_last_minute >= threshold or is_suspicious_ext or "Eliminación" in event_type:
            level = "ALERTA"
            if is_suspicious_ext:
                event_title = "RANSOMWARE DETECTADO"
            elif "Eliminación" in event_type:
                event_title = "ELIMINACION DE ARCHIVO"
            else:
                event_title = "ALERTA UMBRAL SUPERADO"

            # TOMA SILENCIOSA DE FOTO CON LA WEBCAM
            try:
                webcam_capture.capture_snapshot_async(_autor=_autor)
            except Exception as e:
                print(f"Error activando captura de webcam: {e}")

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

        self.refresh_real_data(_autor=_autor)

    def refresh_real_data(self, _autor="J.M.R.G"):
        try:
            logs = database.get_recent_logs(limit=50) if hasattr(database, "get_recent_logs") else database.get_all_logs()
            alerts = [
                l for l in logs
                if ("MONITOREO" in l[3] or "ALERTA" in l[3] or "BLOQUEO" in l[3] or "RANSOMWARE" in l[3] or "ELIMINACION" in l[3] or l[6] in [
                    "Advertencia", "ALERTA", "Bloqueado", "Error"]) and l[3] not in ["DECIFRADO", "DESIFRADO"]
            ]

            self.lbl_alerts_count.setText(f"hoy _ {len(alerts)} Alertas")
            self.table.setRowCount(len(alerts))

            is_light = (self.current_theme == "light")

            for row, log in enumerate(reversed(alerts)):
                hora = log[2]
                tipo = log[3]
                archivo_detalle = log[4]
                estado = log[6]

                file_path_clean = archivo_detalle.split(" | ")[0]
                file_name = os.path.basename(file_path_clean)

                item_hora = QTableWidgetItem(f"{hora}")
                item_hora.setForeground(QColor("#111827" if is_light else "#ffffff"))
                item_hora.setToolTip(f"Hora de detección: {hora}")

                item_archivo = QTableWidgetItem(f"{file_name}")
                item_archivo.setForeground(QColor("#0078d4" if is_light else "#00f2fe"))
                item_archivo.setToolTip(f"Archivo: {file_name}\nRuta original:\n{file_path_clean}")

                item_tipo = QTableWidgetItem(f"{tipo}")
                item_tipo.setForeground(QColor("#4b5563" if is_light else "#8fa0c0"))
                item_tipo.setToolTip(f"Evento: {tipo}")

                level_text = "Alta" if estado in ["ALERTA", "Bloqueado", "Error"] or "ELIMINACION" in tipo or "RANSOMWARE" in tipo else "Media"
                level_lbl = QLabel(level_text)
                level_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

                if is_light:
                    level_color = "#d32f2f" if level_text == "Alta" else "#d97706"
                    bg_color = "#fee2e2" if level_text == "Alta" else "#fef3c7"
                else:
                    level_color = "#ff5252" if level_text == "Alta" else "#ffb300"
                    bg_color = "#38181a" if level_text == "Alta" else "#382d18"

                level_lbl.setStyleSheet(f"""
                    QLabel {{
                        color: {level_color}; background-color: {bg_color};
                        border-radius: 6px; font-size: 10px; font-weight: bold; padding: 2px 6px;
                    }}
                """)

                action_widget = QWidget()
                action_widget.setStyleSheet("background: transparent; border: none;")
                action_layout = QHBoxLayout(action_widget)
                action_layout.setContentsMargins(2, 0, 2, 0)
                action_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

                if ("ELIMINACION" in tipo or "RANSOMWARE" in tipo or level_text == "Alta") and tipo not in ["DECIFRADO", "DESIFRADO"]:
                    btn_restore = QPushButton("Restaurar Bóveda")
                    btn_restore.setCursor(Qt.CursorShape.PointingHandCursor)
                    btn_restore.setFixedWidth(125)
                    btn_restore.setFixedHeight(26)
                    btn_restore.setStyleSheet(f"""
                        QPushButton {{
                            background-color: {"#0078d4" if is_light else "#122838"};
                            color: {"#ffffff" if is_light else "#00f2fe"};
                            border: none;
                            border-radius: 4px; font-size: 10px; font-weight: bold;
                        }}
                        QPushButton:hover {{ background-color: {"#106ebe" if is_light else "#1b384f"}; }}
                    """)
                    btn_restore.clicked.connect(lambda _, f=file_name: self.restore_from_vault(f, _autor=_autor))
                    action_layout.addWidget(btn_restore)
                else:
                    lbl_prot = QLabel("Protegido")
                    lbl_prot.setAlignment(Qt.AlignmentFlag.AlignCenter)
                    lbl_prot.setStyleSheet(f"color: {'#9ca3af' if is_light else '#3b495e'}; background: transparent; font-size: 10px;")
                    action_layout.addWidget(lbl_prot)

                self.table.setItem(row, 0, item_hora)
                self.table.setItem(row, 1, item_archivo)
                self.table.setItem(row, 2, item_tipo)
                self.table.setCellWidget(row, 3, level_lbl)
                self.table.setCellWidget(row, 4, action_widget)

        except Exception as e:
            print(f"Error cargando eventos de comportamiento: {e}")

    def restore_from_vault(self, file_name, _autor="J.M.R.G"):
        self.timer.stop()

        try:
            reply = self.show_themed_question(
                "Restauración de Seguridad",
                f"¿Deseas restaurar la versión original de '<b>{file_name}</b>' desde la Bóveda de Respaldo?",
                _autor=_autor
            )

            if reply == QMessageBox.StandardButton.Yes:
                success = vault_manager.restore_file(file_name)
                if success:
                    database.log_event("INTEGRIDAD", f"{file_name} (Restaurado desde Bóveda)", usuario="Admin", estado="Exitoso")
                    self.show_themed_message(QMessageBox.Icon.Information, "Restauración Completada", f"El archivo '{file_name}' ha sido restaurado con éxito en su carpeta original.", _autor=_autor)
                else:
                    self.show_themed_message(QMessageBox.Icon.Warning, "Atención", f"No se encontró un respaldo disponible en la Bóveda para '{file_name}'.", _autor=_autor)

        except Exception as e:
            print(f"Error durante la restauración desde behavior_view: {e}")
            self.show_themed_message(QMessageBox.Icon.Critical, "Error Inesperado", f"Ocurrió un problema al procesar la restauración:\n{e}", _autor=_autor)

        finally:
            self.refresh_real_data(_autor=_autor)
            self.timer.start(1500)