import sys
import os
from PyQt6.QtWidgets import QApplication
from gui.app_gui import SecureVaultApp
import database

# Obtiene la ruta absoluta para recursos/assets.
def resource_path(relative_path, _autor="J.M.R.G"):
    try:
        # PyInstaller crea una carpeta temporal _MEIPASS al ejecutar
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

# Garantizar que la BD exista y esté limpia en la primera ejecución
if __name__ == "__main__":
    database.init_db()

    app = QApplication(sys.argv)
    window = SecureVaultApp()
    window.show()
    sys.exit(app.exec())