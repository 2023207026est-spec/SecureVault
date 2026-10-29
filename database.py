import os
import sqlite3
import platform
import shutil
import hashlib
from datetime import datetime

def JMRGget_db_path() -> str:
    JMRGos_name = platform.system()
    if JMRGos_name == 'Windows':
        JMRGbase_dir = os.environ.get('LOCALAPPDATA', os.path.expanduser('~'))
    elif JMRGos_name == 'Darwin':
        JMRGbase_dir = os.path.expanduser('~/Library/Application Support')
    else:
        JMRGbase_dir = os.path.expanduser('~/.local/share')
    JMRGapp_dir = os.path.join(JMRGbase_dir, 'SecurityPC')
    os.makedirs(JMRGapp_dir, exist_ok=True)
    return os.path.join(JMRGapp_dir, 'securevault_audit.db')
JMRGDB_PATH = JMRGget_db_path()

def JMRGinit_db() -> None:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('PRAGMA journal_mode=WAL;')
        JMRGcursor.execute('\n            CREATE TABLE IF NOT EXISTS event_logs (\n                id INTEGER PRIMARY KEY AUTOINCREMENT,\n                audit_id TEXT,\n                fecha TEXT,\n                hora TEXT,\n                tipo TEXT,\n                archivo_ruta TEXT,\n                usuario TEXT,\n                estado TEXT\n            )\n        ')
        JMRGcursor.execute('\n            CREATE TABLE IF NOT EXISTS monitored_folders (\n                id INTEGER PRIMARY KEY AUTOINCREMENT,\n                ruta TEXT UNIQUE\n            )\n        ')
        JMRGcursor.execute('\n            CREATE TABLE IF NOT EXISTS system_config (\n                clave TEXT PRIMARY KEY,\n                valor TEXT\n            )\n        ')
        JMRGconn.commit()
JMRGinit_db()

def JMRGinit_config_table() -> None:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('\n            CREATE TABLE IF NOT EXISTS system_config (\n                clave TEXT PRIMARY KEY,\n                valor TEXT\n            )\n        ')
        JMRGconn.commit()

def JMRGis_master_password_set() -> bool:
    JMRGinit_config_table()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute("SELECT 1 FROM system_config WHERE clave = 'master_password' LIMIT 1")
        return JMRGcursor.fetchone() is not None

def JMRGset_master_password(JMRGpassword_plain: str) -> None:
    JMRGinit_config_table()
    JMRGpwd_hash = hashlib.sha256(JMRGpassword_plain.encode('utf-8')).hexdigest()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute("INSERT OR REPLACE INTO system_config (clave, valor) VALUES ('master_password', ?)", (JMRGpwd_hash,))
        JMRGconn.commit()

def JMRGverify_master_password(JMRGpassword_plain: str) -> bool:
    JMRGinit_config_table()
    JMRGpwd_hash = hashlib.sha256(JMRGpassword_plain.encode('utf-8')).hexdigest()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute("SELECT valor FROM system_config WHERE clave = 'master_password' LIMIT 1")
        JMRGrow = JMRGcursor.fetchone()
        return JMRGrow is not None and JMRGrow[0] == JMRGpwd_hash

def JMRGinit_monitored_folders_table() -> None:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('\n            CREATE TABLE IF NOT EXISTS monitored_folders (\n                id INTEGER PRIMARY KEY AUTOINCREMENT,\n                ruta TEXT UNIQUE\n            )\n        ')
        JMRGconn.commit()

def JMRGget_monitored_folders() -> list:
    JMRGinit_monitored_folders_table()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('SELECT ruta FROM monitored_folders')
        JMRGrows = JMRGcursor.fetchall()
        return [JMRGrow[0] for JMRGrow in JMRGrows]

def JMRGadd_monitored_folder(JMRGfolder_path: str) -> bool:
    JMRGinit_monitored_folders_table()
    try:
        with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
            JMRGcursor = JMRGconn.cursor()
            JMRGcursor.execute('INSERT INTO monitored_folders (ruta) VALUES (?)', (JMRGfolder_path,))
            JMRGconn.commit()
            return True
    except sqlite3.IntegrityError:
        return False

def JMRGremove_monitored_folder(JMRGfolder_path: str) -> bool:
    JMRGinit_monitored_folders_table()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('DELETE FROM monitored_folders WHERE ruta = ?', (JMRGfolder_path,))
        JMRGconn.commit()
        return True

def JMRGlog_event(JMRGtipo: str, JMRGdetalle_archivo: str, JMRGusuario: str='Admin', JMRGestado: str='Exitoso') -> None:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('SELECT MAX(id) FROM event_logs')
        JMRGmax_id = JMRGcursor.fetchone()[0]
        JMRGcount = (JMRGmax_id or 0) + 1
        JMRGaudit_id = f'AUD-{JMRGcount:04d}'
        JMRGnow = datetime.now()
        JMRGfecha = JMRGnow.strftime('%Y-%m-%d')
        JMRGhora = JMRGnow.strftime('%H:%M:%S')
        JMRGcursor.execute('\n            INSERT INTO event_logs (audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado)\n            VALUES (?, ?, ?, ?, ?, ?, ?)\n        ', (JMRGaudit_id, JMRGfecha, JMRGhora, JMRGtipo, JMRGdetalle_archivo, JMRGusuario, JMRGestado))
        JMRGconn.commit()

def JMRGget_dashboard_stats(JMRGmonitored_folders=None):
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGtoday = datetime.now().strftime('%Y-%m-%d')
        JMRGcursor.execute("SELECT COUNT(*) FROM event_logs WHERE UPPER(tipo) LIKE '%CIFRADO%' AND estado = 'Exitoso'")
        JMRGcifrados_totales = JMRGcursor.fetchone()[0]
        JMRGcursor.execute("\n            SELECT COUNT(*) FROM event_logs \n            WHERE UPPER(estado) IN ('BLOQUEADO', 'FALLIDA', 'ALERTA', 'ADVERTENCIA', 'ERROR')\n               OR UPPER(tipo) LIKE '%RANSOMWARE%' \n               OR UPPER(tipo) LIKE '%ALERTA%'\n        ")
        JMRGalertas_activas = JMRGcursor.fetchone()[0]
        JMRGcursor.execute("SELECT COUNT(*) FROM event_logs WHERE UPPER(tipo) LIKE '%INTEGRIDAD%' OR UPPER(tipo) LIKE '%ELIMINACI%'")
        JMRGverificaciones_ejecutadas = JMRGcursor.fetchone()[0]
        if JMRGmonitored_folders is None:
            JMRGmonitored_folders = JMRGget_monitored_folders()
        JMRGtotal_archivos_monitoreados = 0
        for JMRGfolder in JMRGmonitored_folders:
            if os.path.exists(JMRGfolder):
                try:
                    with os.scandir(JMRGfolder) as JMRGentries:
                        JMRGtotal_archivos_monitoreados += sum((1 for JMRGentry in JMRGentries if JMRGentry.is_file()))
                except Exception:
                    pass
        if JMRGtotal_archivos_monitoreados > 0:
            JMRGcursor.execute("\n                SELECT COUNT(DISTINCT archivo_ruta) FROM event_logs \n                WHERE UPPER(tipo) LIKE '%INTEGRIDAD%' AND estado = 'Exitoso'\n            ")
            JMRGarchivos_verificados_ok = JMRGcursor.fetchone()[0]
            JMRGporcentaje_integridad = int(JMRGarchivos_verificados_ok / JMRGtotal_archivos_monitoreados * 100)
            JMRGporcentaje_integridad = min(JMRGporcentaje_integridad, 100)
        else:
            JMRGporcentaje_integridad = 0
        JMRGcursor.execute('SELECT COUNT(*) FROM event_logs WHERE fecha = ?', (JMRGtoday,))
        JMRGeventos_hoy = JMRGcursor.fetchone()[0]
        JMRGcursor.execute('SELECT hora FROM event_logs ORDER BY id DESC LIMIT 1')
        JMRGlast_row = JMRGcursor.fetchone()
        JMRGultima_hora = JMRGlast_row[0] if JMRGlast_row else '--:--'
        JMRGcursor.execute('\n            SELECT fecha, hora, tipo, archivo_ruta, estado \n            FROM event_logs \n            WHERE fecha = ? \n            ORDER BY id DESC\n        ', (JMRGtoday,))
        JMRGultimos_eventos = JMRGcursor.fetchall()
    return (JMRGcifrados_totales, JMRGalertas_activas, JMRGverificaciones_ejecutadas, JMRGporcentaje_integridad, JMRGeventos_hoy, JMRGultima_hora, JMRGultimos_eventos)

def JMRGget_recent_logs(JMRGlimit=30) -> list:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('\n            SELECT audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado \n            FROM event_logs ORDER BY id DESC LIMIT ?\n        ', (JMRGlimit,))
        return JMRGcursor.fetchall()

def JMRGget_all_logs() -> list:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('SELECT audit_id, fecha, hora, tipo, archivo_ruta, usuario, estado FROM event_logs ORDER BY id DESC')
        return JMRGcursor.fetchall()

def JMRGclear_all_history() -> bool:
    try:
        with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
            JMRGcursor = JMRGconn.cursor()
            JMRGcursor.execute('DELETE FROM event_logs;')
            JMRGcursor.execute("DELETE FROM sqlite_sequence WHERE name='event_logs';")
            JMRGconn.commit()
    except Exception as JMRGe:
        print(f'Error al limpiar tabla de auditoría: {JMRGe}')
    JMRGos_name = platform.system()
    JMRGpaths_to_clean = []
    if JMRGos_name == 'Windows':
        JMRGpaths_to_clean.append(os.path.expandvars('%TEMP%'))
        JMRGpaths_to_clean.append(os.path.expandvars('%LOCALAPPDATA%\\Temp'))
    elif JMRGos_name == 'Darwin':
        JMRGpaths_to_clean.append(os.path.expanduser('~/Library/Caches'))
    elif JMRGos_name == 'Linux':
        JMRGpaths_to_clean.append(os.path.expanduser('~/.cache'))
    for JMRGpath in JMRGpaths_to_clean:
        if os.path.exists(JMRGpath):
            try:
                for JMRGitem in os.listdir(JMRGpath):
                    JMRGitem_path = os.path.join(JMRGpath, JMRGitem)
                    try:
                        if os.path.isfile(JMRGitem_path) or os.path.islink(JMRGitem_path):
                            os.unlink(JMRGitem_path)
                        elif os.path.isdir(JMRGitem_path):
                            shutil.rmtree(JMRGitem_path)
                    except Exception:
                        pass
            except Exception:
                pass
    return True
