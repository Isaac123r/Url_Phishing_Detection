"""
DOS Expensive Attack - Small, expensive request
"""
import argparse
import statistics
import sys
import threading
import time
import uuid

from _http import DEFAULT_BASE, call, require_server

FROZEN_AFTER_S = 1.0

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=DEFAULT_BASE, help="Base URL of the server")
    parser.add_argument("--length", type=int, default=27, help="Number of 'a' characters in the attack URL")
    args = parser.parse_args()
    if not 1 <= args.length <= 40:
        raise SystemExit("--Length must be between 1 and 40")
    require_server(args.base)

    baseline = [call(args.base, "GET", "/").seconds for _ in range(5)]
    print(f"User ping before attack:median {statistics.median(baseline):.3f}s")

    payload = "https://" + "a" * args.length + "!.com"
    print(f"Attack URL: {payload}  ({len(payload)} bytes)")

    outcome = {}

    def attack():
        outcome["res"] = call(args.base, "POST", "/predict",
                              json_body={"url": payload, "session_id": str(uuid.uuid4())},
                              timeout=200)

    thread = threading.Thread(target=attack)
    thread.start()
    time.sleep(0.2)

    pings = []
    while thread.is_alive():
        res = call(args.base, "GET", "/", timeout=200)
        pings.append(res.seconds if res.status == 200 else float("inf"))
        time.sleep(0.1)
    thread.join()

    res = outcome["res"]

    if res.status in (0, 422):
        raise SystemExit(f"The attack request itself failed (HTTP {res.status}) - the "
                         "result would be meaningless. Check the server and _http.py.")
    
    print(f"\nAttack request: HTTP {res.status} after {res.seconds:.3f}s")
    if pings:
        print(f"User ping while it runs {len(pings)} answered, "
              f"median {statistics.median(pings):.3f}s")
    else:
        print("The attack request finished before any ping was sent.")

    slowest = max(pings, default=0.0)
    if slowest > FROZEN_AFTER_S or res.seconds > FROZEN_AFTER_S:
        print(f"\nRESULT: NOT DEFENDED - one request held the server for {res.seconds:.1f}s; "
              f"another user's ping waited {slowest:.1f}s")
        return 1
    print("\nRESULT: DEFENDED - the expensive input was refused instantly and other users "
          "were answered promptly")
    return 0

if __name__ == "__main__":
    sys.exit(main())