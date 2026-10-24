import os
import platform
import subprocess
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


class CryptoEngine:
    @staticmethod
    def lock_file_against_deletion(file_path: str, _autor="J.M.R.G") -> None:
        if not os.path.exists(file_path):
            return

        os_name = platform.system()
        if os_name == "Windows":
            try:
                user = os.getlogin()
                subprocess.run(
                    ["attrib", "+R", "+S", file_path],
                    check=False,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                subprocess.run(
                    ["icacls", file_path, "/deny", f"{user}:(D)"],
                    check=False,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
            except Exception:
                pass
        else:
            try:
                os.chmod(file_path, 0o444)
            except Exception:
                pass

    @staticmethod
    def unlock_file_for_decryption(file_path: str, _autor="J.M.R.G") -> None:
        if not os.path.exists(file_path):
            return

        os_name = platform.system()
        if os_name == "Windows":
            try:
                user = os.getlogin()
                subprocess.run(
                    ["icacls", file_path, "/remove:d", user],
                    check=False,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                subprocess.run(
                    ["attrib", "-R", "-S", file_path],
                    check=False,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
            except Exception:
                pass
        else:
            try:
                os.chmod(file_path, 0o666)
            except Exception:
                pass

    @staticmethod
    def _derive_key(password: str, salt: bytes, _autor="J.M.R.G") -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000,
        )
        return kdf.derive(password.encode("utf-8"))

    @staticmethod
    def encrypt_file(file_path: str, password: str, output_path: str = None, _autor="J.M.R.G") -> str:
        if not output_path:
            output_path = file_path + ".sec"

        salt = os.urandom(16)
        key = CryptoEngine._derive_key(password, salt)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)

        with open(file_path, "rb") as f:
            data = f.read()

        encrypted_data = aesgcm.encrypt(nonce, data, None)

        with open(output_path, "wb") as f:
            f.write(salt + nonce + encrypted_data)

        try:
            os.remove(file_path)
        except Exception:
            pass

        CryptoEngine.lock_file_against_deletion(output_path)

        return output_path

    @staticmethod
    def decrypt_file(encrypted_file_path: str, password: str, output_path: str = None, _autor="J.M.R.G") -> str:
        if not output_path:
            output_path = encrypted_file_path.replace(".sec", "")

        CryptoEngine.unlock_file_for_decryption(encrypted_file_path)

        with open(encrypted_file_path, "rb") as f:
            content = f.read()

        salt = content[:16]
        nonce = content[16:28]
        encrypted_data = content[28:]

        key = CryptoEngine._derive_key(password, salt)
        aesgcm = AESGCM(key)

        decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)

        with open(output_path, "wb") as f:
            f.write(decrypted_data)

        try:
            os.remove(encrypted_file_path)
        except Exception:
            pass

        return output_path

    @staticmethod
    def calculate_sha256(file_path: str, _autor="J.M.R.G") -> str:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest().upper()