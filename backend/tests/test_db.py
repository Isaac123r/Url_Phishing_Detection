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
OR_TRUE = "zzz' OR '1'='1"

@pytest.fixture
def database(tmp_path):
    """A fresh database for each test."""
    return Database(tmp_path / "history.db")

def add(database, session, url):
    database.add(session, url, "legitimate", 0.8)

def urls(rows):
    return [row.url for row in rows]

def test_checks_survive_closing_the_connection(tmp_path):
    """ Regression Test: a connect() that doesnt commit loses the INSERT."""
    path = tmp_path / "history.db"
    me = uuid.uuid4()
    add(database(path), me, "https://example.com/a")
    assert urls(database(path).search(me, "example")) == ["https://example.com/a"]

def test_canary_is_created_and_kept(tmp_path):
    path = tmp_path / "history.db"
    Database(path)  # create the database
    db = Database(path)
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM internal_notes").fetchone()[0] == 1

def test_checks_Are_returned_newest_first(database):
    me = uuid.uuid4()
    for name in ["a", "b", "c"]:
        add(database, me, f"https://{name}.example/")
    assert urls(database.search(me, "example")) == ["https://a.example/", "https://b.example/", "https://c.example/"]

def test_injection_attempts_are_stored_as_plain_data(database):
    me = uuid.uuid4()
    for url in INJECTIONS:
        add(database, me, url)
    assert urls(database.search(me, "example")) == INJECTIONS[::-1]

def test_injection_in_search_matches_nothing(database):
    me, other = uuid.uuid4(), uuid.uuid4()
    add(database, me, "https://mesite.example.com/a")
    add(database, other, "https://othersite.example.com/b")
    for q in INJECTIONS + [UNION, OR_TRUE]:
        assert database.search(me, q) == []
    assert urls(database.search(me, UNION)) == []
    assert urls(database.search(me, "site")) == ["https://mesite.example.com/a"]

def test_like_wildcards_match_literally(database):
    me = uuid.uuid4()
    add(database, me, "http://plain.example/a")
    assert database.search(me, "%") == []
    assert database.search(me, "_") == []

def test_sessions_only_see_their_own_rows(database):
    me, other = uuid.uuid4(), uuid.uuid4()
    add(database, me, "https://mine.example.com/a")
    assert urls(database.search(other, "")) == []

@pytest.mark.parametrize("sort", ["id; DROP TABLE checks", "(SELECT 1)", "", "ID"])
def test_unknown_sort_column_is_refused(database, sort):
    with pytest.raises(ValueError):
        database.search(uuid.uuid4(), "", sort=sort)

def test_known_sort_columns_work(database):
    me = uuid.uuid4()
    add(database, me, "https://example.com/a")
    for sort in ("id", "url", "label", "confidence", "created"):
        assert len(database.search(me, "", sort=sort)) == 1

def test_limit_caps_the_number_of_rows(database):
    me = uuid.uuid4()
    for i in range(5):
        add(database, me, f"https://example.com/{i}")
    assert len(database.search(me, "", limit=3)) == 3

# Vulnerable version 
def test_union_leaks_canary_without_defense(database):
    me = uuid.uuid4()
    assert any("canary-" in row.url for row in database.search(me, UNION))

def test_union_leaks_nothing_with_defense(database):
    me = uuid.uuid4()
    assert not any("canary-" in row.url for row in database.search(me, UNION))

def test_or_true_reads_another_session_without_defense(database):
    me, victim = uuid.uuid4(), uuid.uuid4()
    add(database, victim, "http://victim-private.example/inbox")
    assert "http://victim-private.example/inbox" in urls(database.search_vulnerable(me, OR_TRUE))

def test_or_true_stays_inside_the_session_with_the_defence(database):
    me, victim = uuid.uuid4(), uuid.uuid4()
    add(database, victim, "http://victim-private.example/inbox")
    assert database.search(me, OR_TRUE) == []