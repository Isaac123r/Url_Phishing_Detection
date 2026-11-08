"""
guard: defences against denial-of-service attacks.
"""
import ipaddress
import re
import threading
from urllib.parse import urlsplit

MAX_URL_LEN = 2048

_LABEL = re.compile(r"[a-z0-9-]{1,63}")

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")

_BACKTRACKING = re.compile(r"^([a-z0-9]+-?)+\.[a-z]{2,}$")


class BadUrl(ValueError):
    """The input is not a URL we are willing to run through the model."""


def host_ok_linear(host: str) -> bool:
    """True if host looks like a domain name (a.b.tld). Cost grows linearly with length."""
    if not host or len(host) > 253:
        return False
    labels = host.lower().split(".")
    if len(labels) < 2 or not labels[-1].isalpha() or len(labels[-1]) < 2:
        return False
    return all(_LABEL.fullmatch(label) for label in labels)


def host_ok_backtracking(host: str) -> bool:
    """DEMO ONLY - the vulnerable check the video attacks. Never used when defended."""
    return _BACKTRACKING.match(host.lower()) is not None


def check_url(raw: str) -> str:
    """Return the URL ready for the model (scheme added if missing), or raise BadUrl.
    Every step is linear in the input length, and the length is capped first."""
    url = raw.strip()
    if not url:
        raise BadUrl("Enter a URL.")
    if len(url) > MAX_URL_LEN:
        raise BadUrl(f"URL is too long (maximum {MAX_URL_LEN} characters).")
    if any(ch <= " " or ch == "\x7f" for ch in url):
        raise BadUrl("URL must not contain spaces or control characters.")
    to_parse = url if _SCHEME.match(url) else "http://" + url
    try:
        parts = urlsplit(to_parse)
        host = parts.hostname
        parts.port
    except ValueError:
        raise BadUrl("URL is malformed.") from None
    if parts.scheme not in ("http", "https") or not host:
        raise BadUrl("Only http and https URLs with a host name are accepted.")
    try:
        ipaddress.ip_address(host)
        return url
    except ValueError:
        pass
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise BadUrl("URL host name is not valid.") from None
    if not host_ok_linear(host):
        raise BadUrl("URL host name is not valid.")
    return url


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
