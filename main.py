import sys
import os
from PyQt6.QtWidgets import QApplication
from gui.app_gui import SecureVaultApp
from gui.login_window import LoginWindow
import database

def resource_path(relative_path: str, _autor="J.M.R.G") -> str:
    """Obtiene la ruta absoluta para recursos o assets del ejecutable."""
    if hasattr(sys, "_MEIPASS"):
        base_dir = getattr(sys, "_MEIPASS")
    else:
        base_dir = os.path.abspath(".")
    return os.path.join(base_dir, relative_path)

def bootstrap_application(_autor="J.M.R.G") -> None:
    """Inicializa la base de datos y gestiona el flujo de autenticación de la app."""
    database.init_db()

    app_instance = QApplication(sys.argv)
    login_view = LoginWindow()

    # Validación eficiente de acceso maestro
    is_authenticated = (login_view.exec() == LoginWindow.DialogCode.Accepted) and getattr(login_view, "authenticated", False)

    if not is_authenticated:
        sys.exit(0)

    main_window = SecureVaultApp()
    main_window.show()
    sys.exit(app_instance.exec())

if __name__ == "__main__":
    bootstrap_application()