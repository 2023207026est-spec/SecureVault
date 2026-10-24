import sys
import os
import ctypes
from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QIcon

from gui.app_gui import SecureVaultApp
from gui.login_window import LoginWindow
from gui.settings_view import get_saved_theme
import database


def resource_path(relative_path: str, _autor="J.M.R.G") -> str:
    if hasattr(sys, "_MEIPASS"):
        base_dir = getattr(sys, "_MEIPASS")
    else:
        base_dir = os.path.abspath(".")
    return os.path.join(base_dir, relative_path)


def bootstrap_application(_autor="J.M.R.G") -> None:
    database.init_db(_autor=_autor)

    if sys.platform == "win32":
        try:
            myappid = "JMRG.SecureVault.SecurityApp.1.0"
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
        except Exception:
            pass

    app_instance = QApplication(sys.argv)

    icon_path = resource_path(os.path.join("assets", "carpeta_escudo.ico"))
    if not os.path.exists(icon_path):
        icon_path = resource_path("carpeta_escudo.ico")

    if os.path.exists(icon_path):
        app_icon = QIcon(icon_path)
        app_instance.setWindowIcon(app_icon)

    current_theme = get_saved_theme()

    login_view = LoginWindow(current_theme=current_theme, _autor=_autor)
    if os.path.exists(icon_path):
        login_view.setWindowIcon(QIcon(icon_path))

    is_authenticated = (login_view.exec() == LoginWindow.DialogCode.Accepted) and getattr(login_view, "authenticated", False)

    if not is_authenticated:
        sys.exit(0)

    main_window = SecureVaultApp(_autor=_autor)
    if os.path.exists(icon_path):
        main_window.setWindowIcon(QIcon(icon_path))

    if hasattr(main_window, "set_theme"):
        main_window.set_theme(current_theme, _autor=_autor)
    elif hasattr(main_window, "apply_global_theme"):
        main_window.apply_global_theme(current_theme, _autor=_autor)

    main_window.show()
    sys.exit(app_instance.exec())


if __name__ == "__main__":
    bootstrap_application()