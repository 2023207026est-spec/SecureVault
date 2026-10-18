import os
import sqlite3
import platform
import shutil
import hashlib
from datetime import datetime


def get_db_path(_autor="J.M.R.G") -> str:
    """
    Retorna la ruta absoluta para la BD en el directorio local del usuario.
    Así la app inicia totalmente limpia en cualquier laptop nueva.
    """
    os_name = platform.system()
    if os_name == "Windows":
        base_dir = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
    elif os_name == "Darwin":  # macOS
        base_dir = os.path.expanduser("~/Library/Application Support")
    else:  # Linux
        base_dir = os.path.expanduser("~/.local/share")

    app_dir = os.path.join(base_dir, "SecurityPC")
    os.makedirs(app_dir, exist_ok=True)
    return os.path.join(app_dir, "securevault_audit.db")


DB_PATH = get_db_path()


def init_db(_autor="J.M.R.G") -> None:
    """Inicializa la base de datos de auditoría, carpetas y configuración activando el modo WAL."""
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


# Inicialización en la importación
init_db()


def init_config_table(_autor="J.M.R.G") -> None:
    """Asegura que exista la tabla system_config."""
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
    """Verifica si el usuario ya registró una Contraseña Maestra."""
    init_config_table()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM system_config WHERE clave = 'master_password' LIMIT 1")
        return cursor.fetchone() is not None


def set_master_password(password_plain: str, _autor="J.M.R.G") -> None:
    """Guarda o actualiza el hash SHA-256 de la Contraseña Maestra."""
    init_config_table()
    pwd_hash = hashlib.sha256(password_plain.encode("utf-8")).hexdigest()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO system_config (clave, valor) VALUES ('master_password', ?)", (pwd_hash,))
        conn.commit()


def verify_master_password(password_plain: str, _autor="J.M.R.G") -> bool:
    """Verifica si la contraseña ingresada coincide con la Contraseña Maestra almacenada."""
    init_config_table()
    pwd_hash = hashlib.sha256(password_plain.encode("utf-8")).hexdigest()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT valor FROM system_config WHERE clave = 'master_password' LIMIT 1")
        row = cursor.fetchone()
        return row is not None and row[0] == pwd_hash


def init_monitored_folders_table(_autor="J.M.R.G") -> None:
    """Crea la tabla para almacenar carpetas monitoreadas si no existe."""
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
    """Obtiene la lista de carpetas monitoreadas guardadas por el usuario."""
    init_monitored_folders_table()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT ruta FROM monitored_folders")
        rows = cursor.fetchall()
        return [row[0] for row in rows]


def add_monitored_folder(folder_path: str, _autor="J.M.R.G") -> bool:
    """Guarda una nueva carpeta monitoreada en la base de datos."""
    init_monitored_folders_table()
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO monitored_folders (ruta) VALUES (?)", (folder_path,))
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False  # Ya existía en la BD


def remove_monitored_folder(folder_path: str, _autor="J.M.R.G") -> bool:
    """Elimina una carpeta de la lista monitoreada en la base de datos."""
    init_monitored_folders_table()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM monitored_folders WHERE ruta = ?", (folder_path,))
        conn.commit()
        return True


def log_event(tipo: str, detalle_archivo: str, usuario: str = "Admin", estado: str = "Exitoso", _autor="J.M.R.G") -> None:
    """Registra una operación real en la base de datos."""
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
    """
    Obtiene métricas y eventos reales para el Panel de Control.
    Calcula el % de Integridad dinámicamente usando os.scandir para máxima velocidad.
    """
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        today = datetime.now().strftime("%Y-%m-%d")

        # Total de Cifrados Exitosos
        cursor.execute("SELECT COUNT(*) FROM event_logs WHERE UPPER(tipo) LIKE '%CIFRADO%' AND estado = 'Exitoso'")
        cifrados_totales = cursor.fetchone()[0]

        # Alertas Activas
        cursor.execute("""
            SELECT COUNT(*) FROM event_logs 
            WHERE UPPER(estado) IN ('BLOQUEADO', 'FALLIDA', 'ALERTA', 'ADVERTENCIA', 'ERROR')
               OR UPPER(tipo) LIKE '%RANSOMWARE%' 
               OR UPPER(tipo) LIKE '%ALERTA%'
        """)
        alertas_activas = cursor.fetchone()[0]

        # Conteo de Verificaciones Ejecutadas
        cursor.execute("SELECT COUNT(*) FROM event_logs WHERE UPPER(tipo) LIKE '%INTEGRIDAD%' OR UPPER(tipo) LIKE '%ELIMINACI%'")
        verificaciones_ejecutadas = cursor.fetchone()[0]

        # Cálculo Dinámico del Porcentaje de Integridad
        if monitored_folders is None:
            monitored_folders = get_monitored_folders()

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
            porcentaje_integridad = 100

        # Eventos Hoy
        cursor.execute("SELECT COUNT(*) FROM event_logs WHERE fecha = ?", (today,))
        eventos_hoy = cursor.fetchone()[0]

        # Última Hora Registrada
        cursor.execute("SELECT hora FROM event_logs ORDER BY id DESC LIMIT 1")
        last_row = cursor.fetchone()
        ultima_hora = last_row[0] if last_row else "--:--"

        # Últimos 6 Eventos Recientes
        cursor.execute("""
            SELECT fecha, hora, tipo, archivo_ruta, estado 
            FROM event_logs ORDER BY id DESC LIMIT 6
        """)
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


def get_recent_logs(limit=15, _autor="J.M.R.G") -> list:
    """Obtiene una cantidad acotada de logs recientes para agilizar la renderización de la interfaz."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado 
            FROM event_logs ORDER BY id DESC LIMIT ?
        """, (limit,))
        return cursor.fetchall()


def get_all_logs(_autor="J.M.R.G") -> list:
    """Obtiene todos los logs registrados para la pantalla de Auditoría."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado FROM event_logs ORDER BY id DESC")
        return cursor.fetchall()


def clear_all_history(_autor="J.M.R.G") -> bool:
    """Limpia el historial de la base de datos y borra la caché del sistema operativo."""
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