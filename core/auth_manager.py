import os
import base64
import sqlite3
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

DB_PATH = "securevault_audit.db"

def _init_auth_db(_autor="J.M.R.G") -> None:
    """Crea la tabla de configuración de seguridad e inicializa PRAGMA WAL para lecturas ultra rápidas."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_config (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        conn.commit()

def _hash_password(password: str, salt: bytes, _autor="J.M.R.G") -> str:
    """Deriva un hash seguro PBKDF2 a partir de la contraseña y un salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    derived_key = kdf.derive(password.encode("utf-8"))
    return base64.b64encode(salt + derived_key).decode("utf-8")

def is_master_password_set(_autor="J.M.R.G") -> bool:
    """Verifica si el usuario ya ha creado una contraseña maestra previamente."""
    _init_auth_db()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM security_config WHERE key = 'master_password' LIMIT 1")
        return cursor.fetchone() is not None

def set_master_password(password: str, _autor="J.M.R.G") -> bool:
    """Registra o actualiza la contraseña maestra de manera segura."""
    clean_pass = password.strip() if password else ""
    if not clean_pass:
        return False

    _init_auth_db()
    salt = os.urandom(16)
    hashed_value = _hash_password(clean_pass, salt)

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO security_config (key, value)
            VALUES ('master_password', ?)
        """, (hashed_value,))
        conn.commit()
    return True

def verify_master_password(password: str, _autor="J.M.R.G") -> bool:
    """Comprueba si la contraseña ingresada coincide con la contraseña maestra almacenada."""
    _init_auth_db()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM security_config WHERE key = 'master_password' LIMIT 1")
        row = cursor.fetchone()

    if not row:
        return False

    try:
        decoded = base64.b64decode(row[0].encode("utf-8"))
        salt = decoded[:16]
        stored_key = decoded[16:]

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000,
        )
        kdf.verify(password.encode("utf-8"), stored_key)
        return True
    except Exception:
        return False