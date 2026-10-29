import os
import sys
import subprocess

def JMRGprotect_encrypted_file(JMRGfile_path: str) -> bool:
    if not os.path.exists(JMRGfile_path):
        return False
    try:
        if sys.platform == 'win32':
            JMRGcreation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            subprocess.run(['attrib', '+R', '+S', JMRGfile_path], check=False, capture_output=True, creationflags=JMRGcreation_flags)
            try:
                JMRGcurrent_user = os.getlogin()
            except Exception:
                JMRGcurrent_user = None
            JMRGtargets = ['Everyone', 'Todos']
            if JMRGcurrent_user:
                JMRGtargets.append(JMRGcurrent_user)
            for JMRGtarget in JMRGtargets:
                subprocess.run(['icacls', JMRGfile_path, '/deny', f'{JMRGtarget}:(DE,DEL,WDAC,WO)'], check=False, capture_output=True, creationflags=JMRGcreation_flags)
        else:
            os.chmod(JMRGfile_path, 292)
        return True
    except Exception:
        return False

def JMRGunprotect_file_for_app(JMRGfile_path: str) -> bool:
    if not os.path.exists(JMRGfile_path):
        return False
    try:
        if sys.platform == 'win32':
            JMRGcreation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            subprocess.run(['attrib', '-R', '-S', JMRGfile_path], check=False, capture_output=True, creationflags=JMRGcreation_flags)
            try:
                JMRGcurrent_user = os.getlogin()
            except Exception:
                JMRGcurrent_user = None
            JMRGtargets = ['Everyone', 'Todos']
            if JMRGcurrent_user:
                JMRGtargets.append(JMRGcurrent_user)
            for JMRGtarget in JMRGtargets:
                subprocess.run(['icacls', JMRGfile_path, '/remove:d', JMRGtarget], check=False, capture_output=True, creationflags=JMRGcreation_flags)
        else:
            os.chmod(JMRGfile_path, 438)
        return True
    except Exception:
        return False

def JMRGlock_folder_immunologically(JMRGfolder_path: str) -> bool:
    if not os.path.exists(JMRGfolder_path):
        return False
    try:
        if sys.platform == 'win32':
            JMRGcreation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            try:
                JMRGcurrent_user = os.getlogin()
            except Exception:
                JMRGcurrent_user = None
            JMRGtargets = ['Everyone', 'Todos']
            if JMRGcurrent_user:
                JMRGtargets.append(JMRGcurrent_user)
            for JMRGtarget in JMRGtargets:
                subprocess.run(['icacls', JMRGfolder_path, '/deny', f'{JMRGtarget}:(W,WD,AD,WEA)'], check=False, capture_output=True, creationflags=JMRGcreation_flags)
        else:
            os.chmod(JMRGfolder_path, 365)
        return True
    except Exception:
        return False

def JMRGunlock_folder_immunologically(JMRGfolder_path: str) -> bool:
    if not os.path.exists(JMRGfolder_path):
        return False
    try:
        if sys.platform == 'win32':
            JMRGcreation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            try:
                JMRGcurrent_user = os.getlogin()
            except Exception:
                JMRGcurrent_user = None
            JMRGtargets = ['Everyone', 'Todos']
            if JMRGcurrent_user:
                JMRGtargets.append(JMRGcurrent_user)
            for JMRGtarget in JMRGtargets:
                subprocess.run(['icacls', JMRGfolder_path, '/remove:d', JMRGtarget], check=False, capture_output=True, creationflags=JMRGcreation_flags)
        else:
            os.chmod(JMRGfolder_path, 511)
        return True
    except Exception:
        return False
