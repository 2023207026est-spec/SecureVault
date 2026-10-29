import sys
import os
import ctypes
from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QIcon
from gui.app_gui import SecureVaultApp
from gui.login_window import LoginWindow
from gui.settings_view import JMRGget_saved_theme
import database

def JMRGresource_path(JMRGrelative_path: str) -> str:
    if hasattr(sys, '_MEIPASS'):
        JMRGbase_dir = getattr(sys, '_MEIPASS')
    else:
        JMRGbase_dir = os.path.abspath('.')
    return os.path.join(JMRGbase_dir, JMRGrelative_path)

def JMRGbootstrap_application() -> None:
    database.JMRGinit_db()
    if sys.platform == 'win32':
        try:
            JMRGmyappid = 'JMRG.SecureVault.SecurityApp.1.0'
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(JMRGmyappid)
        except Exception:
            pass
    JMRGapp_instance = QApplication(sys.argv)
    JMRGicon_path = JMRGresource_path(os.path.join('assets', 'carpeta_escudo.ico'))
    if not os.path.exists(JMRGicon_path):
        JMRGicon_path = JMRGresource_path('carpeta_escudo.ico')
    if os.path.exists(JMRGicon_path):
        JMRGapp_icon = QIcon(JMRGicon_path)
        JMRGapp_instance.setWindowIcon(JMRGapp_icon)
    JMRGcurrent_theme = JMRGget_saved_theme()
    JMRGlogin_view = LoginWindow(JMRGcurrent_theme=JMRGcurrent_theme)
    if os.path.exists(JMRGicon_path):
        JMRGlogin_view.setWindowIcon(QIcon(JMRGicon_path))
    JMRGis_authenticated = JMRGlogin_view.exec() == LoginWindow.DialogCode.Accepted and getattr(JMRGlogin_view, 'JMRGauthenticated', False)
    if not JMRGis_authenticated:
        sys.exit(0)
    JMRGmain_window = SecureVaultApp()
    if os.path.exists(JMRGicon_path):
        JMRGmain_window.setWindowIcon(QIcon(JMRGicon_path))
    if hasattr(JMRGmain_window, 'JMRGset_theme'):
        JMRGmain_window.JMRGset_theme(JMRGcurrent_theme)
    elif hasattr(JMRGmain_window, 'apply_global_theme'):
        JMRGmain_window.apply_global_theme(JMRGcurrent_theme)
    JMRGmain_window.show()
    sys.exit(JMRGapp_instance.exec())
if __name__ == '__main__':
    JMRGbootstrap_application()
