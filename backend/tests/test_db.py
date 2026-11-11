"""
Tests for db.py: the SQLite database & the history it protects.
"""

import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
from backend.db import Database


INJECTIONS = [
    "' OR '1'='1",
    "'; DROP TABLE checks; --",
    "x' UNION SELECT 1,2,3,4,5 --",
]

UNION = "zzz' UNION SELECT 1, note, 'x', 0.0, 'x' FROM internal_notes --"
OR_TRUE = "zzz' OR '1'='1' -- "


@pytest.fixture
def database(tmp_path):
    """A fresh database for each test."""
    return Database(tmp_path / "history.db")


def add(database, session, url):
    database.add(session, url, "legitimate", 0.8)


def urls(rows):
    return [row.url for row in rows]


def test_checks_survive_closing_the_connection(tmp_path):
    """Regression test: stored checks should survive reopening the database."""
    path = tmp_path / "history.db"
    me = uuid.uuid4()

    db = Database(path)
    add(db, me, "https://example.com/a")

    db = Database(path)

    assert urls(db.search(me, "example")) == [
        "https://example.com/a"
    ]


def test_canary_is_created_and_kept(tmp_path):
    """The internal canary should be created once and preserved."""
    path = tmp_path / "history.db"

    Database(path)
    db = Database(path)

    with db.connect() as conn:
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM internal_notes"
            ).fetchone()[0]
            == 1
        )


def test_checks_are_returned_newest_first(database):
    """History should return the newest stored check first."""
    me = uuid.uuid4()

    for name in ["a", "b", "c"]:
        add(database, me, f"https://{name}.example/")

    assert urls(database.search(me, "example")) == [
        "https://c.example/",
        "https://b.example/",
        "https://a.example/",
    ]


def test_injection_attempts_are_stored_as_plain_data(database):
    """SQL-looking URLs should be stored as ordinary data."""
    me = uuid.uuid4()

    for url in INJECTIONS:
        add(database, me, url)

    assert urls(database.search(me, "")) == INJECTIONS[::-1]


def test_injection_in_search_matches_nothing(database):
    """Injection strings used as search input should not bypass filtering."""
    me = uuid.uuid4()
    other = uuid.uuid4()

    add(database, me, "https://mesite.example.com/a")
    add(database, other, "https://othersite.example.com/b")

    for q in INJECTIONS + [UNION, OR_TRUE]:
        assert database.search(me, q) == []

    assert urls(database.search(me, "site")) == [
        "https://mesite.example.com/a"
    ]


def test_like_wildcards_match_literally(database):
    """LIKE wildcards should be escaped instead of acting as wildcards."""
    me = uuid.uuid4()

    add(database, me, "http://plain.example/a")

    assert database.search(me, "%") == []
    assert database.search(me, "_") == []


def test_sessions_only_see_their_own_rows(database):
    """One session must not be able to read another session's history."""
    me = uuid.uuid4()
    other = uuid.uuid4()

    add(database, me, "https://mine.example.com/a")

    assert urls(database.search(other, "")) == []


@pytest.mark.parametrize(
    "sort",
    [
        "id; DROP TABLE checks",
        "(SELECT 1)",
        "",
        "ID",
    ],
)
def test_unknown_sort_column_is_refused(database, sort):
    """Only allow-listed sort columns should be accepted."""
    with pytest.raises(ValueError):
        database.search(uuid.uuid4(), "", sort=sort)


def test_known_sort_columns_work(database):
    """All allowed sort columns should work normally."""
    me = uuid.uuid4()

    add(database, me, "https://example.com/a")

    for sort in ("id", "url", "label", "confidence", "created"):
        assert len(database.search(me, "", sort=sort)) == 1


def test_limit_caps_the_number_of_rows(database):
    """The database should respect the requested result limit."""
    me = uuid.uuid4()

    for i in range(5):
        add(database, me, f"https://example.com/{i}")

    assert len(database.search(me, "", limit=3)) == 3


# ------------------------------------------------------------------
# Vulnerable vs protected SQL injection demonstrations
# ------------------------------------------------------------------

def test_union_leaks_canary_without_defense(database):
    """
    The deliberately vulnerable search should demonstrate that
    UNION-based SQL injection can expose the internal canary.
    """
    me = uuid.uuid4()

    assert any(
        "canary-" in row.url
        for row in database.search_vulnerable(me, UNION)
    )


def test_union_leaks_nothing_with_defense(database):
    """
    The protected search should treat the UNION payload as plain data.
    """
    me = uuid.uuid4()

    assert not any(
        "canary-" in row.url
        for row in database.search(me, UNION)
    )


def test_or_true_reads_another_session_without_defense(database):
    """
    Demonstrate the deliberately vulnerable search using an OR-true payload.
    """
    me = uuid.uuid4()
    victim = uuid.uuid4()

    add(
        database,
        victim,
        "http://victim-private.example/inbox",
    )

    assert (
        "http://victim-private.example/inbox"
        in urls(database.search_vulnerable(me, OR_TRUE))
    )


def test_or_true_stays_inside_the_session_with_the_defence(database):
    """
    The protected search should prevent OR-true injection from
    accessing another session's history.
    """
    me = uuid.uuid4()
    victim = uuid.uuid4()

    add(
        database,
        victim,
        "http://victim-private.example/inbox",
    )

    assert database.search(me, OR_TRUE) == []


# ------------------------------------------------------------------
# Extra defence-in-depth tests
# ------------------------------------------------------------------

def test_stored_injection_is_harmless_when_searched_later(database):
    """
    Second-order injection: a hostile URL stored earlier
    must stay data when read back.
    """
    me = uuid.uuid4()

    add(database, me, UNION)

    assert [
        r.url for r in database.search(me, "UNION")
    ] == [UNION]

    assert not any(
        "canary-" in r.url
        for r in database.search(me, "")
    )


def test_search_connection_cannot_write(database):
    """Read-only database connections should not allow writes."""
    import sqlite3

    with pytest.raises(sqlite3.OperationalError):
        with database.connect(read_only=True) as conn:
            conn.execute("DROP TABLE checks")


def test_search_text_length_is_capped(database):
    """Very large history search values should be rejected."""
    with pytest.raises(ValueError):
        database.search(uuid.uuid4(), "a" * 101)


def test_limit_is_clamped(database):
    """Search result limits should remain inside safe bounds."""
    me = uuid.uuid4()

    for i in range(3):
        add(database, me, f"https://example.com/{i}")

    assert len(
        database.search(me, "", limit=10**9)
    ) == 3

    assert len(
        database.search(me, "", limit=-5)
    ) == 1


def test_old_rows_are_dropped_beyond_the_cap(tmp_path):
    """Old history should be removed when the database reaches its row cap."""
    small = Database(
        tmp_path / "small.db",
        max_rows=3,
    )

    me = uuid.uuid4()

    for i in range(10):
        add(
            small,
            me,
            f"https://example.com/{i}",
        )

    assert urls(small.search(me, "")) == [
        f"https://example.com/{i}"
        for i in (9, 8, 7)
    ]