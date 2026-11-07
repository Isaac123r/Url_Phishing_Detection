"""guard: simple defenses against denial-of-service attacks."""
import re
import threading

# Regular expression for validating domain name labels
_LABEL = re.compile(r"[a-z0-9-]{1,63}")

def host_ok_linear(host: str) -> bool:
    """True if host looks like a domain name (a.b.tld). Cost grows linearly with length."""
    if not host or len(host) > 253:
        return False
    labels = host.lower().split(".")
    if len(labels) < 2 or not labels[-1].isalpha() or len(labels[-1]) < 2:
        return False
    return all(_LABEL.fullmatch(label) for label in labels)

class InflightLimiter:
    """Caps how many model runs can be in progress at once.

    try_acquire() never waits: if every slot is busy it returns False and the caller
    answers 503 straight away, so excess work is refused instead of queued. A slot is
    only released when the work really finishes, even if the client already gave up,
    so a flood of slow requests can never pile up more running work than the cap.
    """

    def __init__(self, limit: int):
        self.limit = limit
        self._sem = threading.BoundedSemaphore(limit)

    def try_acquire(self) -> bool:
        return self._sem.acquire(blocking=False)

    def release(self) -> None:
        self._sem.release()