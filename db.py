import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    url TEXT NOT NULL,
    label TEXT NOT NULL,
    confidence REAL NOT NULL,
    created TEXT NOT NULL
)
"""
SORT_COLUMNS = {"id", "url", "label", "confidence", "created"}
COLUMNS = "id, url, label, confidence, created"

class Check(BaseModel):
    """One stored check, as returned to the client. (created is text, as stored.)"""
    id: int
    url: str
    label: str
    confidence: float
    created: str

def escape_like(s: str) -> str:
    """Make % and _ in a search match themselves instead of acting as wildcards."""
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

class Database:
    """A new connection per call, so worker threads never share one."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute(SCHEMA)
            # A canary table gives an attack something to steal. If 'canary-...' ever appears
            # in a search response, SQL injection read a table search should never touch.
            # The value is random per database and never committed.
            conn.execute("CREATE TABLE IF NOT EXISTS internal_notes (note TEXT NOT NULL)")
            if conn.execute("SELECT COUNT(*) FROM internal_notes").fetchone()[0] == 0:
                conn.execute("INSERT INTO internal_notes (note) VALUES (?)",
                             ("canary-" + secrets.token_hex(8),))

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Commit on success, rollback on error, always close. (Without `with conn:` nothing is committed and every INSERT is silently lost.)"""
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def add(self, session: UUID, url: str, label: str, confidence: float) -> None:
        """Store one result. Parameterised: the URL is data, whatever characters it holds."""
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO checks (session_id, url, label, confidence, created)"
                " VALUES (?, ?, ?, ?, ?)",
                (str(session), url, label, confidence, datetime.now(timezone.utc).isoformat()),
            )

    def search(self, session: UUID, q: str, sort: str = "id", limit: int = 50) -> list[Check]:
        """Return this session's rows whose URL contains the search text.
        Parameterised: the search text is data, whatever characters it holds.
        The sort column is checked against an allow-list, so it cannot be injected.
        """
        if sort not in SORT_COLUMNS:
            raise ValueError(f"unknown sort column {sort!r}")
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT {COLUMNS} FROM checks WHERE session_id = ? "
                f"AND url LIKE ? ESCAPE '\\' ORDER BY {sort} DESC LIMIT ?",
                (str(session), f"%{escape_like(q)}%", limit),
            ).fetchall()
        return [Check(**row) for row in rows]

    def search_vulnerable(self, session: UUID, q: str, sort: str = "id", limit: int = 50) -> list[Check]:
        """VULNERABLE: q and sort are pasted into the SQL text (lecture slide 29).
        The session id is a validated UUID, but the injected text can still cancel the
        session filter and read every session's history, or other tables."""
        sql = (f"SELECT {COLUMNS} FROM checks WHERE session_id = '{session}' AND url LIKE '%{q}%'"
               f" ORDER BY {sort} LIMIT {limit}")
        with self.connect() as conn:
            rows = conn.execute(sql).fetchall()
        return [Check.model_validate(dict(r)) for r in rows]
