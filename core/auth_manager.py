import os
import base64
import sqlite3
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
JMRGDB_PATH = 'securevault_audit.db'

def JMRG_init_auth_db() -> None:
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute('PRAGMA journal_mode=WAL;')
        JMRGcursor.execute('\n            CREATE TABLE IF NOT EXISTS security_config (\n                key TEXT PRIMARY KEY,\n                value TEXT\n            )\n        ')
        JMRGconn.commit()

def JMRG_hash_password(JMRGpassword: str, JMRGsalt: bytes) -> str:
    JMRGkdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=JMRGsalt, iterations=100000)
    JMRGderived_key = JMRGkdf.derive(JMRGpassword.encode('utf-8'))
    return base64.b64encode(JMRGsalt + JMRGderived_key).decode('utf-8')

def JMRGis_master_password_set() -> bool:
    JMRG_init_auth_db()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute("SELECT 1 FROM security_config WHERE key = 'master_password' LIMIT 1")
        return JMRGcursor.fetchone() is not None

def JMRGset_master_password(JMRGpassword: str) -> bool:
    JMRGclean_pass = JMRGpassword.strip() if JMRGpassword else ''
    if not JMRGclean_pass:
        return False
    JMRG_init_auth_db()
    JMRGsalt = os.urandom(16)
    JMRGhashed_value = JMRG_hash_password(JMRGclean_pass, JMRGsalt)
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute("\n            INSERT OR REPLACE INTO security_config (key, value)\n            VALUES ('master_password', ?)\n        ", (JMRGhashed_value,))
        JMRGconn.commit()
    return True

def JMRGverify_master_password(JMRGpassword: str) -> bool:
    JMRG_init_auth_db()
    with sqlite3.connect(JMRGDB_PATH) as JMRGconn:
        JMRGcursor = JMRGconn.cursor()
        JMRGcursor.execute("SELECT value FROM security_config WHERE key = 'master_password' LIMIT 1")
        JMRGrow = JMRGcursor.fetchone()
    if not JMRGrow:
        return False
    try:
        JMRGdecoded = base64.b64decode(JMRGrow[0].encode('utf-8'))
        JMRGsalt = JMRGdecoded[:16]
        JMRGstored_key = JMRGdecoded[16:]
        JMRGkdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=JMRGsalt, iterations=100000)
        JMRGkdf.verify(JMRGpassword.encode('utf-8'), JMRGstored_key)
        return True
    except Exception:
        return False
