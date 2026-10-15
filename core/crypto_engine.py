import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

class CryptoEngine:
    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000,
        )
        return kdf.derive(password.encode('utf-8'))
    @staticmethod

    def encrypt_file(file_path: str, password: str, output_path: str = None) -> str:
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

        return output_path

    @staticmethod
    def decrypt_file(encrypted_file_path: str, password: str, output_path: str = None) -> str:
        """Descifra un archivo .sec cifrado previamente."""
        if not output_path:
            output_path = encrypted_file_path.replace(".sec", "")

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

        return output_path

    @staticmethod
    def calculate_sha256(file_path: str) -> str:
        """Calcula el hash SHA-256 de un archivo para verificar su integridad."""
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest().upper()