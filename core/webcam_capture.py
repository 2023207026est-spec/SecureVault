import os
import time
import threading
import cv2


def get_evidence_dir():
    base_dir = os.path.expanduser("~/.local/share")
    evidence_dir = os.path.join(base_dir, "SecurityPC", "evidence")
    os.makedirs(evidence_dir, exist_ok=True)
    return evidence_dir


def _take_photo_worker(output_dir=None, _autor="J.M.R.G"):
    try:
        if output_dir is None or output_dir == "evidence":
            output_dir = get_evidence_dir()
        else:
            if not os.path.exists(output_dir):
                os.makedirs(output_dir, exist_ok=True)

        cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap = cv2.VideoCapture(0)

        if not cap.isOpened():
            print("[WEBCAM] No se pudo acceder a ninguna cámara web.")
            return

        for _ in range(2):
            cap.read()

        ret, frame = cap.read()
        cap.release()

        if ret and frame is not None:
            filename = f"evidencia_{int(time.time())}.jpg"
            filepath = os.path.join(output_dir, filename)
            cv2.imwrite(filepath, frame)
            print(f"[WEBCAM] Foto guardada exitosamente en: {filepath}")
        else:
            print("[WEBCAM] Se abrió la cámara pero no se pudo capturar la imagen.")

    except Exception as e:
        print(f"[WEBCAM] Error al capturar foto: {e}")


def capture_snapshot_async(output_dir=None, _autor="J.M.R.G"):
    thread = threading.Thread(
        target=_take_photo_worker,
        args=(output_dir, _autor),
        daemon=True
    )
    thread.start()