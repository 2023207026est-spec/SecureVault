import os
import sys
import subprocess


def protect_encrypted_file(file_path: str) -> bool:
    """
    Aplica protección a un archivo cifrado (.enc) para evitar que sea
    eliminado o modificado externamente desde el explorador del sistema operativo.
    """
    if not os.path.exists(file_path):
        return False

    try:
        if sys.platform == "win32":
            # 1. Establece atributo de Solo Lectura (+R)
            subprocess.run(["attrib", "+R", file_path], check=False, capture_output=True)

            # 2. Deniega el permiso de eliminación a Todos ("Everyone" y "Todos") mediante icacls
            cmd_everyone = f'icacls "{file_path}" /deny "Everyone":(DE,DEL)'
            cmd_todos = f'icacls "{file_path}" /deny "Todos":(DE,DEL)'

            subprocess.run(cmd_everyone, shell=True, capture_output=True)
            subprocess.run(cmd_todos, shell=True, capture_output=True)
        else:
            # En sistemas UNIX (Linux/macOS), quitar permisos de escritura
            os.chmod(file_path, 0o444)

        return True
    except Exception as e:
        print(f"Error aplicando protección a {file_path}: {e}")
        return False


def unprotect_file_for_app(file_path: str) -> bool:
    """
    Remueve temporalmente la protección de un archivo .enc cuando la aplicación
    SecurityPC necesita descifrarlo o eliminarlo legítimamente.
    """
    if not os.path.exists(file_path):
        return False

    try:
        if sys.platform == "win32":
            # 1. Quitar atributo de Solo Lectura (-R)
            subprocess.run(["attrib", "-R", file_path], check=False, capture_output=True)

            # 2. Remover las denegaciones de eliminación mediante icacls
            cmd_remove_everyone = f'icacls "{file_path}" /remove:d "Everyone"'
            cmd_remove_todos = f'icacls "{file_path}" /remove:d "Todos"'

            subprocess.run(cmd_remove_everyone, shell=True, capture_output=True)
            subprocess.run(cmd_remove_todos, shell=True, capture_output=True)
        else:
            # Restaurar permisos de lectura y escritura
            os.chmod(file_path, 0o666)

        return True
    except Exception as e:
        print(f"Error desprotegiendo archivo {file_path}: {e}")
        return False


def lock_folder_immunologically(folder_path: str) -> bool:
    """
    Bloquea una carpeta completa de forma estricta ante un ataque de malware detectado,
    impidiendo la escritura o modificación de cualquier archivo dentro de ella.
    """
    if not os.path.exists(folder_path):
        return False

    try:
        if sys.platform == "win32":
            # Bloquea permisos de modificación/escritura en la carpeta para 'Everyone' y 'Todos'
            cmd_everyone = f'icacls "{folder_path}" /deny "Everyone":(W,WD,AD,WEA)'
            cmd_todos = f'icacls "{folder_path}" /deny "Todos":(W,WD,AD,WEA)'

            subprocess.run(cmd_everyone, shell=True, capture_output=True)
            subprocess.run(cmd_todos, shell=True, capture_output=True)
        else:
            os.chmod(folder_path, 0o555)

        return True
    except Exception as e:
        print(f"Error aplicando bloqueo inmunológico a carpeta {folder_path}: {e}")
        return False


def unlock_folder_immunologically(folder_path: str) -> bool:
    """
    Desbloquea la carpeta una vez que el usuario da el 'visto bueno' tras verificar la amenaza.
    """
    if not os.path.exists(folder_path):
        return False

    try:
        if sys.platform == "win32":
            cmd_remove_everyone = f'icacls "{folder_path}" /remove:d "Everyone"'
            cmd_remove_todos = f'icacls "{folder_path}" /remove:d "Todos"'

            subprocess.run(cmd_remove_everyone, shell=True, capture_output=True)
            subprocess.run(cmd_remove_todos, shell=True, capture_output=True)
        else:
            os.chmod(folder_path, 0o777)

        return True
    except Exception as e:
        print(f"Error removiendo bloqueo inmunológico de carpeta {folder_path}: {e}")
        return False