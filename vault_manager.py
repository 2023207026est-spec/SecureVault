import os
import shutil
import database

# Carpeta oculta donde la aplicación guarda copias de seguridad de los archivos cifrados
VAULT_BACKUP_DIR = os.path.join(os.path.expanduser("~"), ".vault_protection_backup")
IS_VAULT_LOCKED = False

"""Asegura que exista la carpeta de respaldo oculta."""
def ensure_backup_dir():
    if not os.path.exists(VAULT_BACKUP_DIR):
        os.makedirs(VAULT_BACKUP_DIR, exist_ok=True)

"""Bloquea la bóveda en caso de detección de ransomware o alerta de umbral."""
def lock_vault():
    global IS_VAULT_LOCKED
    IS_VAULT_LOCKED = True
    print("[VAULT] Bóveda de respaldo bloqueada por seguridad.")

"""Desbloquea la bóveda de respaldo."""
def unlock_vault():
    global IS_VAULT_LOCKED
    IS_VAULT_LOCKED = False
    print("[VAULT] Bóveda de respaldo desbloqueada.")

"""Guarda una copia de respaldo del archivo cifrado o monitoreado en la bóveda."""
def save_to_vault_backup(file_path):
    try:
        ensure_backup_dir()
        if not os.path.exists(file_path):
            return False

        file_name = os.path.basename(file_path)
        dest_path = os.path.join(VAULT_BACKUP_DIR, file_name)
        shutil.copy2(file_path, dest_path)
        return True
    except Exception as e:
        print(f"Error guardando backup en Bóveda: {e}")
        return False

"""
    Restaura un archivo respaldado en la Bóveda hacia su ubicación original o monitoreada.
    Soporta tanto nombres simples ('archivo.txt') como rutas completas.
    """
def restore_file(file_name_or_path):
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
            # Buscar en las carpetas monitoreadas la ubicación del archivo
            monitored = database.get_monitored_folders()
            target_path = None

            for folder in monitored:
                if os.path.exists(folder):
                    potential_path = os.path.join(folder, file_name)
                    # Si la carpeta existe, la usamos como destino
                    target_path = potential_path
                    break

            # Si no hay carpetas monitoreadas registradas, se restaura en el Escritorio por defecto
            if not target_path:
                desktop_path = os.path.join(os.path.expanduser("~"), "Desktop")
                target_path = os.path.join(desktop_path, file_name)

        # 2. Asegurar que el directorio de destino exista y copiar
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        shutil.copy2(backup_path, target_path)

        return True

    except Exception as e:
        print(f"Error al restaurar desde la bóveda: {e}")
        return False

"""
    Alias para autorrestauración automática del sistema con registro de evento.
    """
def restore_from_vault_backup(file_path):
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

"""Elimina la copia de respaldo cuando el descifrado es autorizado desde la app."""
def remove_from_vault_backup(file_path):
    file_name = os.path.basename(file_path)
    backup_path = os.path.join(VAULT_BACKUP_DIR, file_name)
    if os.path.exists(backup_path):
        try:
            os.remove(backup_path)
            return True
        except Exception as e:
            print(f"Error limpiando backup: {e}")
    return False