import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Optional


@dataclass(frozen=True)
class BusMessage:
    """Mensaje inmutable publicado en el bus de eventos del motor."""
    topic: str
    payload: Any
    timestamp: float


EventHandler = Callable[[BusMessage], None]


class EventBus:
    """Bus de eventos thread-safe (Pub/Sub) para desacoplar núcleo y futuras UIs.

    Permite suscribirse a tópicos específicos (ej. 'device.joined', 'anomaly.detected')
    o al comodín '*' para recibir todo el flujo de observabilidad.
    """

    def __init__(self, max_history: int = 200):
        self._lock = threading.RLock()
        self._subscribers: dict[str, list[EventHandler]] = {}
        self._history: deque[BusMessage] = deque(maxlen=max_history)

    def subscribe(self, topic: str, handler: EventHandler) -> Callable[[], None]:
        """Registra un callback para un tópico y devuelve una función para desuscribir."""
        with self._lock:
            handlers = self._subscribers.setdefault(topic, [])
            if handler not in handlers:
                handlers.append(handler)

        def unsubscribe() -> None:
            with self._lock:
                topic_handlers = self._subscribers.get(topic)
                if topic_handlers and handler in topic_handlers:
                    topic_handlers.remove(handler)

        return unsubscribe

    def publish(
        self,
        topic: str,
        payload: Any,
        timestamp: Optional[float] = None,
    ) -> BusMessage:
        """Publica un evento y notifica a los suscriptores sin propagar fallos de UI."""
        msg = BusMessage(
            topic=topic,
            payload=payload,
            timestamp=time.time() if timestamp is None else timestamp,
        )
        with self._lock:
            self._history.append(msg)
            handlers = list(self._subscribers.get(topic, ())) + list(
                self._subscribers.get("*", ())
            )

        for handler in handlers:
            try:
                handler(msg)
            except Exception:
                # Un fallo en un consumidor visual no debe interrumpir el motor de red
                continue

        return msg

    def recent(self, limit: int = 50, topic: Optional[str] = None) -> list[BusMessage]:
        """Devuelve los mensajes recientes del buffer para hidratar nuevas vistas."""
        with self._lock:
            items = list(self._history)
        if topic is not None:
            items = [m for m in items if m.topic == topic]
        return items[-limit:] if limit > 0 else []
