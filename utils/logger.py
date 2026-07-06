"""
Modul logging terpusat.
Format konsisten: [INFO], [SUCCESS], [WARNING], [ERROR]
Log ditampilkan di console dan disimpan ke file app.log
"""

import logging
from config import settings

SUCCESS_LEVEL = 25
logging.addLevelName(SUCCESS_LEVEL, "SUCCESS")


def _success(self, message, *args, **kwargs):
    if self.isEnabledFor(SUCCESS_LEVEL):
        self._log(SUCCESS_LEVEL, message, args, **kwargs)


logging.Logger.success = _success


def get_logger(name: str) -> logging.Logger:
    """
    Contoh penggunaan:
        logger = get_logger("CA")
        logger.info("Membuat Root CA...")
        logger.success("Root CA berhasil dibuat")
        logger.error("Gagal membuat Root CA")
    """
    logger = logging.getLogger(name)

    if not logger.handlers:
        logger.setLevel(settings.LOG_LEVEL)

        formatter = logging.Formatter(
            "[%(levelname)s] %(asctime)s - %(name)s - %(message)s",
            datefmt="%H:%M:%S"
        )

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

        settings.BASE_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(settings.LOG_FILE, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


class GuiLogHandler(logging.Handler):
    """
    Handler khusus agar log juga bisa ditampilkan langsung di widget
    Text/Listbox pada GUI Tkinter, melalui callback function.
    """

    def __init__(self, callback):
        super().__init__()
        self.callback = callback
        self.setFormatter(logging.Formatter("[%(levelname)s] %(asctime)s - %(message)s", datefmt="%H:%M:%S"))

    def emit(self, record):
        msg = self.format(record)
        try:
            self.callback(msg, record.levelname)
        except Exception:
            pass
