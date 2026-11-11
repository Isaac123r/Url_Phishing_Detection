"""
DOS Flood Attack -many requests at once 
"""
import argparse
import statistics
import sys
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from _http import DEFAULT_BASE, call, require_server

def probe(base, stop, latencies):
    """Probe the server until stop() returns True, returning the latencies of successful requests."""
    while not stop.is_set():
        res = call(base, "GET", "/", timeout=30)
        latencies.append(res.seconds if res.status == 200 else float("inf"))
        time.sleep(0.01)  # avoid hammering the server too hard

def fmt(values):
    """Format a list of latencies as a string with min, median, max, and count."""
    if not values:
        return "no successful requests"
    return (f"min {min(values):.2f}," 
            f"median {statistics.median(values):.2f}," 
            f"max {max(values):.2f} sec ({len(values)} requests)")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=DEFAULT_BASE, help="Base URL of the server")
    parser.add_argument("--requests", type=int, default=60, help="Number of simultaneous requests")
    args = parser.parse_args()
    require_server(args.base)

    baseline = [call(args.base, "GET", "/", timeout=30).seconds for _ in range(5)]
    print (f"Normal user ping before the attack: {fmt(baseline)}")

    session = str(uuid.uuid4())

    def one(i):
        return call (args.base, "POST", "/predict",
                      json_body={"url": f"http://example.com/p{i}", "session_id": session})

    during, stop = [], threading.Event()
    pinger = threading.Thread(target=probe, args=(args.base, stop, during))
    pinger.start()
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.requests) as pool:
        results = list(pool.map(one, range(args.requests)))
    wall = time.perf_counter() - start
    stop.set()
    pinger.join(timeout=70)

    counts = Counter(r.status for r in results)
    print (f"Sent {args.requests} simultaneous POST /predict; all finished in {wall:.2f}s")
    for status, n in sorted(counts.items()):
        label = {200: "answered", 503: "refused (busy)", 0: "no response"}.get(status, "other")
        print(f"  HTTP {status}: {n}  ({label})")
    print(f"  answered requests took:  {fmt([r.seconds for r in results if r.status == 200])}")
    print(f"  refused requests took:  {fmt([r.seconds for r in results if r.status == 503])}")
    print(f"\nNormal user ping DURING the flood ({len(during)} pings): {fmt(during)}")

    refused = counts.get(503, 0)
    if refused:
        print(f"Result: Defended - {refused} of {args.requests} excess requests were refused "
                "with 503 instead of being queued")

        return 0
    print(f"Result: NOT Defended - nothing was refused; every request was accepted")
    if max(r.seconds for r in results) < 0.3:
        print("Responses were fast, so the server was not slowed. "
              "Start it with DEMO_INFERENCE_DELAY_MS=500 and try again.")
    return 1

if __name__ == "__main__":
    sys.exit(main())