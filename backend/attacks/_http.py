import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, NamedTuple

DEFAULT_BASE = "http://127.0.0.1:8000"

class Result(NamedTuple):
    status: int
    body: Any
    seconds: float
    headers: dict
    error: str = ""

def call(base, method, path, *, params=None , json_body=None, raw_body=None,
         headers=None, timeout=60) -> Result:
    url = base.rstrip("/") + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
        hdrs = dict(headers or {})
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode()
            hdrs.setdefault("ContentType", "Application/json")
        elif raw_body is not None:
            data = raw_body
        request = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status, raw, head = response.status, response.read(), response.headers
        except urllib.error.HTTPError as err:
            status, raw, head = err.code, err.read(), err.headers
        except (urllib.error.URLError, OSError) as err:  # refused, reset, timed out
            return Result(0, None, time.perf_counter() - start, {}, str(err))
        elapsed = time.perf_counter() - start
        try:
            body = json.loads(raw)
        except ValueError:
            body = raw.decode("utf-8", "replace")
        return Result(status, body, elapsed, {k.lower(): v for k, v in head.items()})

def require_server(base) -> None:
    """Stop with a clear message if the server is not able to be reached"""
    res = call(base, "GET", "/", timeout=5)
    if res.status !=200:
        raise SystemExit(
            f"Server not reachable at {base} (got {res.status} {res.error})."
        )