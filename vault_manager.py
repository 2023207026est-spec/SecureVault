import os
import shutil
import database

# Carpeta oculta donde la aplicación guarda copias de seguridad de los archivos cifrados
VAULT_BACKUP_DIR = os.path.join(os.path.expanduser("~"), ".vault_protection_backup")
IS_VAULT_LOCKED = False
_BACKUP_DIR_CHECKED = False


def ensure_backup_dir(_autor="J.M.R.G") -> None:
    """Asegura que exista la carpeta de respaldo oculta minimizando operaciones I/O."""
    global _BACKUP_DIR_CHECKED
    if not _BACKUP_DIR_CHECKED:
        if not os.path.exists(VAULT_BACKUP_DIR):
            os.makedirs(VAULT_BACKUP_DIR, exist_ok=True)
        _BACKUP_DIR_CHECKED = True


def lock_vault(_autor="J.M.R.G") -> None:
    """Bloquea la bóveda en caso de detección de ransomware o alerta de umbral."""
    global IS_VAULT_LOCKED
    IS_VAULT_LOCKED = True
    print("[VAULT] Bóveda de respaldo bloqueada por seguridad.")


def unlock_vault(_autor="J.M.R.G") -> None:
    """Desbloquea la bóveda de respaldo."""
    global IS_VAULT_LOCKED
    IS_VAULT_LOCKED = False
    print("[VAULT] Bóveda de respaldo desbloqueada.")


def save_to_vault_backup(file_path: str, _autor="J.M.R.G") -> bool:
    """Guarda una copia de respaldo del archivo cifrado o monitoreado en la bóveda."""
    try:
        ensure_backup_dir()
        if not os.path.exists(file_path):
            return False

        file_name = os.path.basename(file_path)
        dest_path = os.path.join(VAULT_BACKUP_DIR, file_name)

        # Copia binaria optimizada de alto rendimiento
        shutil.copyfile(file_path, dest_path)
        return True
    except Exception as e:
        print(f"Error guardando backup en Bóveda: {e}")
        return False


def restore_file(file_name_or_path: str, _autor="J.M.R.G") -> bool:
    """
    Restaura un archivo respaldado en la Bóveda hacia su ubicación original o monitoreada.
    Soporta tanto nombres simples ('archivo.txt') como rutas completas.
    """
    try:
        ensure_backup_dir()
        file_name = os.path.basename(file_name_or_path)
        backup_path = os.path.join(VAULT_BACKUP_DIR, file_name)

        if not os.path.exists(backup_path):
            print(f"[VAULT] No se encontró el respaldo para '{file_name}' en {backup_path}")
            return False

        # 1. Determinar ruta de destino
        if os.path.isabs(file_name_or_path) and len(os.path.dirname(file_name_or_path)) > 0:
            target_path = file_name_or_path
        else:
            # Búsqueda optimizada del primer directorio válido
            monitored = database.get_monitored_folders()
            first_valid_folder = next((folder for folder in monitored if os.path.exists(folder)), None)

            if first_valid_folder:
                target_path = os.path.join(first_valid_folder, file_name)
            else:
                desktop_path = os.path.join(os.path.expanduser("~"), "Desktop")
                target_path = os.path.join(desktop_path, file_name)

        # 2. Asegurar que el directorio de destino exista y copiar
        target_dir = os.path.dirname(target_path)
        if target_dir and not os.path.exists(target_dir):
            os.makedirs(target_dir, exist_ok=True)

        shutil.copyfile(backup_path, target_path)
        return True

    except Exception as e:
        print(f"Error al restaurar desde la bóveda: {e}")
        return False


def restore_from_vault_backup(file_path: str, _autor="J.M.R.G") -> bool:
    """
    Alias para autorrestauración automática del sistema con registro de evento.
    """
    success = restore_file(file_path)
    if success:
        file_name = os.path.basename(file_path)
        try:
            user = os.getlogin()
        except Exception:
            user = "Sistema"

        database.log_event(
            tipo="INTENTO DE BORRADO - AUTORRESTAURADO",
            detalle_archivo=f"Se restauró automáticamente {file_name}",
            usuario=user,
            estado="ALERTA"
        )
    return success


def remove_from_vault_backup(file_path: str, _autor="J.M.R.G") -> bool:
    """Elimina la copia de respaldo cuando el descifrado es autorizado desde la app."""
    file_name = os.path.basename(file_path)
    backup_path = os.path.join(VAULT_BACKUP_DIR, file_name)
    if os.path.exists(backup_path):
        try:
            os.remove(backup_path)
            return True
        except Exception as e:
            print(f"Error limpiando backup: {e}")
    return False