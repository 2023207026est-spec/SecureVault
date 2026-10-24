import os
import sys
import subprocess


def protect_encrypted_file(file_path: str, _autor="J.M.R.G") -> bool:
    if not os.path.exists(file_path):
        return False

    try:
        if sys.platform == "win32":
            creation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

            subprocess.run(["attrib", "+R", "+S", file_path], check=False, capture_output=True, creationflags=creation_flags)

            try:
                current_user = os.getlogin()
            except Exception:
                current_user = None

            targets = ["Everyone", "Todos"]
            if current_user:
                targets.append(current_user)

            for target in targets:
                subprocess.run(
                    ["icacls", file_path, "/deny", f"{target}:(DE,DEL,WDAC,WO)"],
                    check=False,
                    capture_output=True,
                    creationflags=creation_flags
                )
        else:
            os.chmod(file_path, 0o444)

        return True
    except Exception:
        return False


def unprotect_file_for_app(file_path: str, _autor="J.M.R.G") -> bool:
    if not os.path.exists(file_path):
        return False

    try:
        if sys.platform == "win32":
            creation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

            subprocess.run(["attrib", "-R", "-S", file_path], check=False, capture_output=True, creationflags=creation_flags)

            try:
                current_user = os.getlogin()
            except Exception:
                current_user = None

            targets = ["Everyone", "Todos"]
            if current_user:
                targets.append(current_user)

            for target in targets:
                subprocess.run(
                    ["icacls", file_path, "/remove:d", target],
                    check=False,
                    capture_output=True,
                    creationflags=creation_flags
                )
        else:
            os.chmod(file_path, 0o666)

        return True
    except Exception:
        return False


def lock_folder_immunologically(folder_path: str, _autor="J.M.R.G") -> bool:
    if not os.path.exists(folder_path):
        return False

    try:
        if sys.platform == "win32":
            creation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

            try:
                current_user = os.getlogin()
            except Exception:
                current_user = None

            targets = ["Everyone", "Todos"]
            if current_user:
                targets.append(current_user)

            for target in targets:
                subprocess.run(
                    ["icacls", folder_path, "/deny", f"{target}:(W,WD,AD,WEA)"],
                    check=False,
                    capture_output=True,
                    creationflags=creation_flags
                )
        else:
            os.chmod(folder_path, 0o555)

        return True
    except Exception:
        return False


def unlock_folder_immunologically(folder_path: str, _autor="J.M.R.G") -> bool:
    if not os.path.exists(folder_path):
        return False

    try:
        if sys.platform == "win32":
            creation_flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)

            try:
                current_user = os.getlogin()
            except Exception:
                current_user = None

            targets = ["Everyone", "Todos"]
            if current_user:
                targets.append(current_user)

            for target in targets:
                subprocess.run(
                    ["icacls", folder_path, "/remove:d", target],
                    check=False,
                    capture_output=True,
                    creationflags=creation_flags
                )
        else:
            os.chmod(folder_path, 0o777)

        return True
    except Exception:
        return False