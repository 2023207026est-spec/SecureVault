import os
import sqlite3
import platform
import shutil
import hashlib
from datetime import datetime


def get_db_path(_autor="J.M.R.G") -> str:
    os_name = platform.system()
    if os_name == "Windows":
        base_dir = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
    elif os_name == "Darwin":
        base_dir = os.path.expanduser("~/Library/Application Support")
    else:
        base_dir = os.path.expanduser("~/.local/share")

    app_dir = os.path.join(base_dir, "SecurityPC")
    os.makedirs(app_dir, exist_ok=True)
    return os.path.join(app_dir, "securevault_audit.db")


DB_PATH = get_db_path()


def init_db(_autor="J.M.R.G") -> None:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS event_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT,
                fecha TEXT,
                hora TEXT,
                tipo TEXT,
                archivo_ruta TEXT,
                usuario TEXT,
                estado TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS monitored_folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ruta TEXT UNIQUE
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_config (
                clave TEXT PRIMARY KEY,
                valor TEXT
            )
        """)
        conn.commit()


init_db()


def init_config_table(_autor="J.M.R.G") -> None:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_config (
                clave TEXT PRIMARY KEY,
                valor TEXT
            )
        """)
        conn.commit()


def is_master_password_set(_autor="J.M.R.G") -> bool:
    init_config_table(_autor=_autor)
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM system_config WHERE clave = 'master_password' LIMIT 1")
        return cursor.fetchone() is not None


def set_master_password(password_plain: str, _autor="J.M.R.G") -> None:
    init_config_table(_autor=_autor)
    pwd_hash = hashlib.sha256(password_plain.encode("utf-8")).hexdigest()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO system_config (clave, valor) VALUES ('master_password', ?)", (pwd_hash,))
        conn.commit()


def verify_master_password(password_plain: str, _autor="J.M.R.G") -> bool:
    init_config_table(_autor=_autor)
    pwd_hash = hashlib.sha256(password_plain.encode("utf-8")).hexdigest()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT valor FROM system_config WHERE clave = 'master_password' LIMIT 1")
        row = cursor.fetchone()
        return row is not None and row[0] == pwd_hash


def init_monitored_folders_table(_autor="J.M.R.G") -> None:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS monitored_folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ruta TEXT UNIQUE
            )
        """)
        conn.commit()


def get_monitored_folders(_autor="J.M.R.G") -> list:
    init_monitored_folders_table(_autor=_autor)
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT ruta FROM monitored_folders")
        rows = cursor.fetchall()
        return [row[0] for row in rows]


def add_monitored_folder(folder_path: str, _autor="J.M.R.G") -> bool:
    init_monitored_folders_table(_autor=_autor)
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO monitored_folders (ruta) VALUES (?)", (folder_path,))
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False


def remove_monitored_folder(folder_path: str, _autor="J.M.R.G") -> bool:
    init_monitored_folders_table(_autor=_autor)
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM monitored_folders WHERE ruta = ?", (folder_path,))
        conn.commit()
        return True


def log_event(tipo: str, detalle_archivo: str, usuario: str = "Admin", estado: str = "Exitoso", _autor="J.M.R.G") -> None:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT MAX(id) FROM event_logs")
        max_id = cursor.fetchone()[0]
        count = (max_id or 0) + 1
        audit_id = f"AUD-{count:04d}"

        now = datetime.now()
        fecha = now.strftime("%Y-%m-%d")
        hora = now.strftime("%H:%M:%S")

        cursor.execute("""
            INSERT INTO event_logs (audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (audit_id, fecha, hora, tipo, detalle_archivo, usuario, estado))
        conn.commit()


def get_dashboard_stats(monitored_folders=None, _autor="J.M.R.G"):
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        today = datetime.now().strftime("%Y-%m-%d")

        cursor.execute("SELECT COUNT(*) FROM event_logs WHERE UPPER(tipo) LIKE '%CIFRADO%' AND estado = 'Exitoso'")
        cifrados_totales = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM event_logs 
            WHERE UPPER(estado) IN ('BLOQUEADO', 'FALLIDA', 'ALERTA', 'ADVERTENCIA', 'ERROR')
               OR UPPER(tipo) LIKE '%RANSOMWARE%' 
               OR UPPER(tipo) LIKE '%ALERTA%'
        """)
        alertas_activas = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM event_logs WHERE UPPER(tipo) LIKE '%INTEGRIDAD%' OR UPPER(tipo) LIKE '%ELIMINACI%'")
        verificaciones_ejecutadas = cursor.fetchone()[0]

        if monitored_folders is None:
            monitored_folders = get_monitored_folders(_autor=_autor)

        total_archivos_monitoreados = 0
        for folder in monitored_folders:
            if os.path.exists(folder):
                try:
                    with os.scandir(folder) as entries:
                        total_archivos_monitoreados += sum(1 for entry in entries if entry.is_file())
                except Exception:
                    pass

        if total_archivos_monitoreados > 0:
            cursor.execute("""
                SELECT COUNT(DISTINCT archivo_ruta) FROM event_logs 
                WHERE UPPER(tipo) LIKE '%INTEGRIDAD%' AND estado = 'Exitoso'
            """)
            archivos_verificados_ok = cursor.fetchone()[0]
            porcentaje_integridad = int((archivos_verificados_ok / total_archivos_monitoreados) * 100)
            porcentaje_integridad = min(porcentaje_integridad, 100)
        else:
            porcentaje_integridad = 0

        cursor.execute("SELECT COUNT(*) FROM event_logs WHERE fecha = ?", (today,))
        eventos_hoy = cursor.fetchone()[0]

        cursor.execute("SELECT hora FROM event_logs ORDER BY id DESC LIMIT 1")
        last_row = cursor.fetchone()
        ultima_hora = last_row[0] if last_row else "--:--"

        cursor.execute("""
            SELECT fecha, hora, tipo, archivo_ruta, estado 
            FROM event_logs 
            WHERE fecha = ? 
            ORDER BY id DESC
        """, (today,))
        ultimos_eventos = cursor.fetchall()

    return (
        cifrados_totales,
        alertas_activas,
        verificaciones_ejecutadas,
        porcentaje_integridad,
        eventos_hoy,
        ultima_hora,
        ultimos_eventos
    )


def get_recent_logs(limit=30, _autor="J.M.R.G") -> list:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado 
            FROM event_logs ORDER BY id DESC LIMIT ?
        """, (limit,))
        return cursor.fetchall()


def get_all_logs(_autor="J.M.R.G") -> list:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado FROM event_logs ORDER BY id DESC")
        return cursor.fetchall()


def clear_all_history(_autor="J.M.R.G") -> bool:
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM event_logs;")
            cursor.execute("DELETE FROM sqlite_sequence WHERE name='event_logs';")
            conn.commit()
    except Exception as e:
        print(f"Error al limpiar tabla de auditoría: {e}")

    os_name = platform.system()
    paths_to_clean = []

    if os_name == "Windows":
        paths_to_clean.append(os.path.expandvars(r"%TEMP%"))
        paths_to_clean.append(os.path.expandvars(r"%LOCALAPPDATA%\Temp"))
    elif os_name == "Darwin":
        paths_to_clean.append(os.path.expanduser("~/Library/Caches"))
    elif os_name == "Linux":
        paths_to_clean.append(os.path.expanduser("~/.cache"))

    for path in paths_to_clean:
        if os.path.exists(path):
            try:
                for item in os.listdir(path):
                    item_path = os.path.join(path, item)
                    try:
                        if os.path.isfile(item_path) or os.path.islink(item_path):
                            os.unlink(item_path)
                        elif os.path.isdir(item_path):
                            shutil.rmtree(item_path)
                    except Exception:
                        pass
            except Exception:
                pass

    return True