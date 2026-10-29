import os
import time
import threading
import cv2

def JMRGget_evidence_dir():
    JMRGbase_dir = os.path.expanduser('~/.local/share')
    JMRGevidence_dir = os.path.join(JMRGbase_dir, 'SecurityPC', 'evidence')
    os.makedirs(JMRGevidence_dir, exist_ok=True)
    return JMRGevidence_dir

def JMRG_take_photo_worker(JMRGoutput_dir=None):
    try:
        if JMRGoutput_dir is None or JMRGoutput_dir == 'evidence':
            JMRGoutput_dir = JMRGget_evidence_dir()
        elif not os.path.exists(JMRGoutput_dir):
            os.makedirs(JMRGoutput_dir, exist_ok=True)
        JMRGcap = cv2.VideoCapture(0, cv2.CAP_DSHOW)
        if not JMRGcap.isOpened():
            JMRGcap = cv2.VideoCapture(0)
        if not JMRGcap.isOpened():
            print('[WEBCAM] No se pudo acceder a ninguna cámara web.')
            return
        for JMRG_ in range(2):
            JMRGcap.read()
        JMRGret, JMRGframe = JMRGcap.read()
        JMRGcap.release()
        if JMRGret and JMRGframe is not None:
            JMRGfilename = f'evidencia_{int(time.time())}.jpg'
            JMRGfilepath = os.path.join(JMRGoutput_dir, JMRGfilename)
            cv2.imwrite(JMRGfilepath, JMRGframe)
            print(f'[WEBCAM] Foto guardada exitosamente en: {JMRGfilepath}')
        else:
            print('[WEBCAM] Se abrió la cámara pero no se pudo capturar la imagen.')
    except Exception as JMRGe:
        print(f'[WEBCAM] Error al capturar foto: {JMRGe}')

def JMRGcapture_snapshot_async(JMRGoutput_dir=None):
    JMRGthread = threading.Thread(target=JMRG_take_photo_worker, args=(JMRGoutput_dir,), daemon=True)
    JMRGthread.start()
