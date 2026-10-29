import os
import shutil
import database
JMRGVAULT_BACKUP_DIR = os.path.join(os.path.expanduser('~'), '.vault_protection_backup')
JMRGIS_VAULT_LOCKED = False
JMRG_BACKUP_DIR_CHECKED = False

def JMRGensure_backup_dir() -> None:
    global JMRG_BACKUP_DIR_CHECKED
    if not JMRG_BACKUP_DIR_CHECKED:
        if not os.path.exists(JMRGVAULT_BACKUP_DIR):
            os.makedirs(JMRGVAULT_BACKUP_DIR, exist_ok=True)
        JMRG_BACKUP_DIR_CHECKED = True

def JMRGlock_vault() -> None:
    global JMRGIS_VAULT_LOCKED
    JMRGIS_VAULT_LOCKED = True
    print('[VAULT] Bóveda de respaldo bloqueada por seguridad.')

def JMRGunlock_vault() -> None:
    global JMRGIS_VAULT_LOCKED
    JMRGIS_VAULT_LOCKED = False
    print('[VAULT] Bóveda de respaldo desbloqueada.')

def JMRGsave_to_vault_backup(JMRGfile_path: str) -> bool:
    try:
        JMRGensure_backup_dir()
        if not os.path.exists(JMRGfile_path):
            return False
        JMRGfile_name = os.path.basename(JMRGfile_path)
        JMRGdest_path = os.path.join(JMRGVAULT_BACKUP_DIR, JMRGfile_name)
        shutil.copyfile(JMRGfile_path, JMRGdest_path)
        return True
    except Exception as JMRGe:
        print(f'Error guardando backup en Bóveda: {JMRGe}')
        return False

def JMRGrestore_file(JMRGfile_name_or_path: str) -> bool:
    try:
        JMRGensure_backup_dir()
        JMRGfile_name = os.path.basename(JMRGfile_name_or_path)
        JMRGbackup_path = os.path.join(JMRGVAULT_BACKUP_DIR, JMRGfile_name)
        if not os.path.exists(JMRGbackup_path):
            print(f"[VAULT] No se encontró el respaldo para '{JMRGfile_name}' en {JMRGbackup_path}")
            return False
        if os.path.isabs(JMRGfile_name_or_path) and len(os.path.dirname(JMRGfile_name_or_path)) > 0:
            JMRGtarget_path = JMRGfile_name_or_path
        else:
            JMRGmonitored = database.JMRGget_monitored_folders()
            JMRGfirst_valid_folder = next((JMRGfolder for JMRGfolder in JMRGmonitored if os.path.exists(JMRGfolder)), None)
            if JMRGfirst_valid_folder:
                JMRGtarget_path = os.path.join(JMRGfirst_valid_folder, JMRGfile_name)
            else:
                JMRGdesktop_path = os.path.join(os.path.expanduser('~'), 'Desktop')
                JMRGtarget_path = os.path.join(JMRGdesktop_path, JMRGfile_name)
        JMRGtarget_dir = os.path.dirname(JMRGtarget_path)
        if JMRGtarget_dir and (not os.path.exists(JMRGtarget_dir)):
            os.makedirs(JMRGtarget_dir, exist_ok=True)
        shutil.copyfile(JMRGbackup_path, JMRGtarget_path)
        return True
    except Exception as JMRGe:
        print(f'Error al restaurar desde la bóveda: {JMRGe}')
        return False

def JMRGrestore_from_vault_backup(JMRGfile_path: str) -> bool:
    JMRGsuccess = JMRGrestore_file(JMRGfile_path)
    if JMRGsuccess:
        JMRGfile_name = os.path.basename(JMRGfile_path)
        try:
            JMRGuser = os.getlogin()
        except Exception:
            JMRGuser = 'Sistema'
        database.JMRGlog_event(JMRGtipo='INTENTO DE BORRADO - AUTORRESTAURADO', JMRGdetalle_archivo=f'Se restauró automáticamente {JMRGfile_name}', JMRGusuario=JMRGuser, JMRGestado='ALERTA')
    return JMRGsuccess

def JMRGremove_from_vault_backup(JMRGfile_path: str) -> bool:
    JMRGfile_name = os.path.basename(JMRGfile_path)
    JMRGbackup_path = os.path.join(JMRGVAULT_BACKUP_DIR, JMRGfile_name)
    if os.path.exists(JMRGbackup_path):
        try:
            os.remove(JMRGbackup_path)
            return True
        except Exception as JMRGe:
            print(f'Error limpiando backup: {JMRGe}')
    return False
