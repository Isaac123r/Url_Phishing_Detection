""" 
Tests for guard.py: the defenses against denial-of-service attacks.
"""
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
from backend.guard import InflightLimiter, host_ok_linear


@pytest.mark.parametrize("host", ["example.com", "sub.example.co", "abcdefg.example.net", "x1.y2.example.org"])
def test_real_hosts_are_ok(host):
    assert host_ok_linear(host) is True


@pytest.mark.parametrize("host", ["", "nodots", "bad host.com", "a..com", "example.c", "example.123", "-" * 64 + ".com", ("a" * 63 + ".") * 4 + "com"])
def test_malformed_hosts_are_refused(host):
    assert host_ok_linear(host) is False 


def test_host_check_is_fast_on_a_backtracking_payload():
    """'aaaa...!.com' takes seconds with a nested-quantifier regex; here it must be instant."""
    start = time.perf_counter()
    assert host_ok_linear("a" * 25 + "!.com") is False
    assert host_ok_linear("a" * 5000 + ".com") is False
    assert time.perf_counter() - start < 0.05


def test_limiter_refuses_the_excess_without_waiting():
    limiter = InflightLimiter(2)
    assert limiter.try_acquire() and limiter.try_acquire()
    start = time.perf_counter()
    assert not limiter.try_acquire()
    assert time.perf_counter() - start < 0.05


def test_limiter_frees_a_slot_on_release():
    limiter = InflightLimiter(1)
    assert limiter.try_acquire()
    assert not limiter.try_acquire()
    limiter.release()
    assert limiter.try_acquire()


def test_releasing_more_than_acquired_is_an_error():
    with pytest.raises(ValueError):
        InflightLimiter(1).release()


def test_limiter_never_exceeds_its_cap_under_threads():
    limiter, running, peak, lock = InflightLimiter(3), [0], [0], threading.Lock()

    def worker():
        if not limiter.try_acquire():
            return
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        with lock:
            running[0] -= 1
        limiter.release()

    threads = [threading.Thread(target=worker) for _ in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert 1 <= peak[0] <= 3