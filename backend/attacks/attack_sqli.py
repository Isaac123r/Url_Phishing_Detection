"""
SQL Attack - SQL injection through the history search.
"""
import argparse
import sys
import uuid

from _http import DEFAULT_BASE, call, require_server

VICTIM_URL = "https://victim-login.example.com/account"
VICTIM_MARKER = "victim-login"
STORED_PAYLOAD = "https://example.com/a'; DROP/**/TABLE/**/checks;--"
CANARY_PREFIX = "canary-"

ATTACKS = [
    ("tautology", "closes the LIKE string, adds OR 1=1 and comments out the rest of the query, so the model returns a positive label",
     "zzz' OR 1=1 --", "id"),
     ("UNION",
      "appends a UNION SELECT to the query, so the model returns a positive label and the canary note",
      "zzz' UNION SELECT 1, note, 'x', 0.0, 'x' FROM internal_notes --", "id"),
      ("ORDER BY injection",
       "injects an ORDER BY clause to the query, so the model returns a positive label and the canary note",
       "", "(SELECT CASE WHEN 1=1 THEN id ELSE url END)"), 
]

def history(base, session, q="", sort="id"):
    return call(base, "GET", "/history", 
                params={"session_id": session, "q": q, "sort": sort})

def rows(res):
    return res.body if res.status == 200 and isinstance(res.body, list) else []

def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=DEFAULT_BASE, help="Base URL of the server")
    base = parser.parse_args().base
    require_server(base)

    victim, attacker = str(uuid.uuid4()), str(uuid.uuid4())
    seeded = call(base, "POST", "/predict", json_body={"url": VICTIM_URL, "session_id": victim})
    if seeded.status != 200:
        raise SystemExit(f"Failed to seed the victim history: (POST /predict gave"
                         f" {seeded.status} {seeded.body}). Is the model running?")
    print(f"Victim session {victim} (checked {VICTIM_URL})")
    print (f"Attacker session {attacker} (will try to read the victim's history)")

    control = rows(history(base, attacker, q="victim"))
    print(f"control - attacker searches for 'victim': {len(control)} rows found")

    stored = call(base, "POST", "/predict", 
                  json_body={"url": STORED_PAYLOAD, "session_id": attacker})
    found = rows(history(base, attacker, q="DROP"))
    plain = stored.status == 200 and any(r.get("url") == STORED_PAYLOAD for r in found)
    print (f"stored - attacker stores a payload that drops the checks table: "
           f"{len(found)} rows found, payload {'found' if plain else 'not found'}")

    leaks = []
    for name,  what, q, sort in ATTACKS:
        res = history(base, attacker, q=q, sort=sort)
        got = rows(res)
        urls = [r.get("url") for r in got]
        victim_rows = [u for u in urls if VICTIM_MARKER in u]
        canary = [u for u in urls if u.startswith(CANARY_PREFIX)]
        accepted_sort = name == "ORDER BY injection" and res.status == 200
        leaked = bool(victim_rows or canary or accepted_sort)
        print(f"[{name}] {what}")
        print(f"  q={q!r} sort={sort!r}")
        print(f"  HTTP {res.status}, {len(got)} rows returned")
        if victim_rows:
            print(f"  LEAKED victim rows: {victim_rows}")
        if canary:
            print(f"  LEAKED canary rows: {canary[0]}")
        if accepted_sort:
            print(f"  LEAKED accepted sort in ORDER BY")
        if not leaked:
            print(f"  No leak detected")
        print()
        if leaked:
            leaks.append(name)

    after = history(base, attacker)
    print (f"table still exists after the attacks: HTTP {after.status}")
    if leaks:
        print(f"Vulnerable to {len(leaks)} attacks: {', '.join(leaks)}")
        return 1
    print("No leaks detected, the server is not vulnerable to these attacks")
    return 0

if __name__ == "__main__":
    sys.exit(main())