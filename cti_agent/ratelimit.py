"""Controle de tokens de entrada por minuto (por provedor), para não estourar o limite de taxa da conta.

Antes de cada chamada, reserva uma estimativa de tokens numa janela deslizante de 60 s; se a reserva ultrapassar o
limite configurado, espera. Ao terminar, troca a estimativa pelo consumo real informado pela API.
"""
import threading
import time
from typing import Callable, Optional

from . import config

_lock = threading.Lock()
_events: dict = {}  # provedor -> lista de [timestamp, tokens]


def acquire(provider: str, estimate: int, on_wait: Optional[Callable[[str], None]] = None) -> Optional[list]:
    limit = config.TPM.get(provider, 0)
    if not limit:
        return None
    estimate = max(1, min(int(estimate), limit))
    warned = False
    while True:
        with _lock:
            now = time.time()
            ev = [e for e in _events.get(provider, []) if now - e[0] < 60]
            _events[provider] = ev
            used = sum(t for _, t in ev)
            if used + estimate <= limit or not ev:
                slot = [now, estimate]
                ev.append(slot)
                return slot
            wait = max(1.0, 60 - (now - min(e[0] for e in ev)) + 0.5)
        if on_wait and not warned:
            on_wait(f"Limite de {limit:,} tokens de entrada por minuto ({provider}) seria ultrapassado "
                    f"({used:,} usados no último minuto); aguardando ~{wait:.0f}s.".replace(",", "."))
            warned = True
        time.sleep(min(wait, 10))


def settle(slot: Optional[list], actual: int) -> None:
    """Registra o consumo real (no momento em que terminou, para contar no minuto seguinte)."""
    if slot is None:
        return
    with _lock:
        slot[0] = time.time()
        slot[1] = max(0, int(actual))


def usage_last_minute(provider: str) -> int:
    with _lock:
        now = time.time()
        return sum(t for ts, t in _events.get(provider, []) if now - ts < 60)
