"""conftest's `snapshot_db` memoises the BUILD, never the database.

load.load_snapshot costs ~0.8s a call and every test that wants a census only
wants its result, so the build is cached for the session and each request gets
a byte-fresh copy of it. These three tests are the whole safety argument: a
test may dirty its copy freely, because the next one is not handed that copy.
"""
import os
import sqlite3

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "analysis_snapshot_d09")


def _seed_rows(db_path):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT count(*) FROM seed").fetchone()[0]
    finally:
        conn.close()


def test_a_test_may_empty_its_own_copy(snapshot_db):
    db_path = snapshot_db(FIXTURE)
    assert _seed_rows(db_path) > 0
    conn = sqlite3.connect(db_path)
    conn.execute("DELETE FROM seed")
    conn.commit()
    conn.close()
    assert _seed_rows(db_path) == 0


def test_the_next_test_is_handed_an_untouched_one(snapshot_db):
    # Runs after the test above, which emptied `seed` on its own copy.
    assert _seed_rows(snapshot_db(FIXTURE)) > 0


def test_two_requests_in_one_test_are_two_separate_files(snapshot_db):
    assert snapshot_db(FIXTURE) != snapshot_db(FIXTURE)
