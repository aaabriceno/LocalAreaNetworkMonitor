import json
import threading
import time
from pathlib import Path


class AuditLogger:
    """Logger de auditoría append-only en formato JSON-lines, seguro entre hilos."""

    def __init__(self, path: str):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **fields) -> None:
        entrada = {"timestamp": time.time(), "event": event, **fields}
        line = json.dumps(entrada) + "\n"
        with self._lock:
            with self._path.open("a", encoding="utf-8") as f:
                f.write(line)
