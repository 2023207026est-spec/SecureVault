import os
import platform
import subprocess
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

class CryptoEngine:

    @staticmethod
    def JMRGlock_file_against_deletion(JMRGfile_path: str) -> None:
        if not os.path.exists(JMRGfile_path):
            return
        JMRGos_name = platform.system()
        if JMRGos_name == 'Windows':
            try:
                JMRGuser = os.getlogin()
                subprocess.run(['attrib', '+R', '+S', JMRGfile_path], check=False, creationflags=subprocess.CREATE_NO_WINDOW)
                subprocess.run(['icacls', JMRGfile_path, '/deny', f'{JMRGuser}:(D)'], check=False, creationflags=subprocess.CREATE_NO_WINDOW)
            except Exception:
                pass
        else:
            try:
                os.chmod(JMRGfile_path, 292)
            except Exception:
                pass

    @staticmethod
    def JMRGunlock_file_for_decryption(JMRGfile_path: str) -> None:
        if not os.path.exists(JMRGfile_path):
            return
        JMRGos_name = platform.system()
        if JMRGos_name == 'Windows':
            try:
                JMRGuser = os.getlogin()
                subprocess.run(['icacls', JMRGfile_path, '/remove:d', JMRGuser], check=False, creationflags=subprocess.CREATE_NO_WINDOW)
                subprocess.run(['attrib', '-R', '-S', JMRGfile_path], check=False, creationflags=subprocess.CREATE_NO_WINDOW)
            except Exception:
                pass
        else:
            try:
                os.chmod(JMRGfile_path, 438)
            except Exception:
                pass

    @staticmethod
    def JMRG_derive_key(JMRGpassword: str, JMRGsalt: bytes) -> bytes:
        JMRGkdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=JMRGsalt, iterations=100000)
        return JMRGkdf.derive(JMRGpassword.encode('utf-8'))

    @staticmethod
    def JMRGencrypt_file(JMRGfile_path: str, JMRGpassword: str, JMRGoutput_path: str=None) -> str:
        if not JMRGoutput_path:
            JMRGoutput_path = JMRGfile_path + '.sec'
        JMRGsalt = os.urandom(16)
        JMRGkey = CryptoEngine.JMRG_derive_key(JMRGpassword, JMRGsalt)
        JMRGaesgcm = AESGCM(JMRGkey)
        JMRGnonce = os.urandom(12)
        with open(JMRGfile_path, 'rb') as JMRGf:
            JMRGdata = JMRGf.read()
        JMRGencrypted_data = JMRGaesgcm.encrypt(JMRGnonce, JMRGdata, None)
        with open(JMRGoutput_path, 'wb') as JMRGf:
            JMRGf.write(JMRGsalt + JMRGnonce + JMRGencrypted_data)
        try:
            os.remove(JMRGfile_path)
        except Exception:
            pass
        CryptoEngine.JMRGlock_file_against_deletion(JMRGoutput_path)
        return JMRGoutput_path

    @staticmethod
    def JMRGdecrypt_file(JMRGencrypted_file_path: str, JMRGpassword: str, JMRGoutput_path: str=None) -> str:
        if not JMRGoutput_path:
            JMRGoutput_path = JMRGencrypted_file_path.replace('.sec', '')
        CryptoEngine.JMRGunlock_file_for_decryption(JMRGencrypted_file_path)
        with open(JMRGencrypted_file_path, 'rb') as JMRGf:
            JMRGcontent = JMRGf.read()
        JMRGsalt = JMRGcontent[:16]
        JMRGnonce = JMRGcontent[16:28]
        JMRGencrypted_data = JMRGcontent[28:]
        JMRGkey = CryptoEngine.JMRG_derive_key(JMRGpassword, JMRGsalt)
        JMRGaesgcm = AESGCM(JMRGkey)
        JMRGdecrypted_data = JMRGaesgcm.decrypt(JMRGnonce, JMRGencrypted_data, None)
        with open(JMRGoutput_path, 'wb') as JMRGf:
            JMRGf.write(JMRGdecrypted_data)
        try:
            os.remove(JMRGencrypted_file_path)
        except Exception:
            pass
        return JMRGoutput_path

    @staticmethod
    def JMRGcalculate_sha256(JMRGfile_path: str) -> str:
        JMRGsha256 = hashlib.sha256()
        with open(JMRGfile_path, 'rb') as JMRGf:
            while (JMRGchunk := JMRGf.read(8192)):
                JMRGsha256.update(JMRGchunk)
        return JMRGsha256.hexdigest().upper()
