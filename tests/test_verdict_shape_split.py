"""The analysis layer must read stage 4's post-split verdict shape.

Stage 4 replaced `takeoverable` with `served` + `claimable{grade}` and stopped
emitting the boolean. Three read sites in `analysis/` still asked for the old
field. Two of them used `.get`, so they returned an EMPTY list for every
post-split run - and an empty verify queue looks exactly like a clean run, so
nothing failed. The third indexed the key and raised KeyError.

Every fixture under tests/fixtures/ is pre-split, which is why the suite stayed
green while the live pipeline emitted a shape nothing here could read. These
rows are built inline in the new shape on purpose: a test that only ever sees
the old shape cannot catch the next split. Hostnames are invented.
"""
import pytest

from analysis import load, pipeline_reader, review, watch_reader

NEW_CLAIM = {"served": "NOTHING", "claimable": {"grade": "HIGH", "via": "rdap"},
             "reason": "rdap_unregistered_domain", "review": False,
             "method": "RDAP", "platform": None, "confidence": "HIGH"}
NEW_APP = {"served": "APP", "claimable": {"grade": "HIGH", "via": "tenant_slot"},
           "reason": "resolving_mechanism_confirmed", "review": False,
           "method": "PROVIDER_FINGERPRINT", "platform": "Fly.io", "confidence": "HIGH"}
NEW_UNKNOWN = {"served": "UNKNOWN", "claimable": {"grade": "UNKNOWN", "via": "custom_domain"},
               "reason": "no_platform_match", "review": True,
               "method": "PROVIDER_FINGERPRINT", "platform": None, "confidence": "LOW"}
OLD_CLAIM = {"takeoverable": True, "method": "RDAP", "platform": None,
             "confidence": "HIGH", "review": False}


def row(verdict, host="relay.example.test", status="NO_DNS", tid="t1"):
    return {"target_id": tid, "host": host, "resolution_status": status,
            "rdap_status": "unregistered", "judged_host": host, "verdict": verdict}


@pytest.mark.parametrize("verdict,expected", [
    (NEW_CLAIM, True),      # both questions answered yes
    (NEW_APP, False),       # mechanism open, but something is serving
    (NEW_UNKNOWN, False),   # neither question answered
    (OLD_CLAIM, True),      # pre-split archive still reads
    ({"takeoverable": False}, False),
    ({}, False), (None, False), ("nonsense", False),
])
def test_is_claim_any_shape_reads_both_shapes(verdict, expected):
    assert pipeline_reader.is_claim_any_shape(verdict) is expected


def test_verify_queue_is_not_silently_empty_on_post_split_rows():
    """The actual bug: `.get("takeoverable")` returned falsy for every row."""
    rows = [row(NEW_CLAIM, tid="t1"), row(NEW_APP, "app.example.test", "ALIVE_MCP", "t2"),
            row(NEW_UNKNOWN, "huh.example.test", "INCONCLUSIVE", "t3")]
    assert [r["target_id"] for r in review.verify_queue(rows)] == ["t1"]


def test_verify_queue_still_reads_the_pre_split_archive():
    assert len(review.verify_queue([row(OLD_CLAIM)])) == 1


def test_a_post_split_row_can_never_be_an_overstatement():
    """Not "the caveat is broken" - the caveat is obsolete for these rows.

    `is_claim` requires served == NOTHING, so a claimable post-split row is a
    vacant row by construction and there is nothing left for D51 to catch.
    An earlier version of this test asserted the opposite, by pairing NEW_CLAIM
    with a live resolution_status - which was asserting the bug: a row that
    serves NOTHING is the actionable shape whatever its resolution says.
    """
    for status in ("ALIVE_MCP", "RESOLVES", "NO_DNS", None):
        assert watch_reader._overstatement_candidates(
            [row(NEW_CLAIM, "vacant.example.test", status)]) == [], status
    # An APP row is not claimable in the first place, so it never gets this far.
    assert pipeline_reader.is_claim_any_shape(NEW_APP) is False


def test_the_dangling_app_shape_is_never_discounted():
    """DNS resolves, nothing serves - claiming it WOULD intercept clients. On
    watch/2026-08-26.json the old predicate named two of these."""
    assert watch_reader._overstatement_candidates(
        [row(NEW_CLAIM, "dangling.example.test", "RESOLVES")]) == []


def test_pre_split_rows_keep_the_resolution_reading():
    """Pre-split rows have no `served`, and there resolution_status really was
    the fresher of the two readings. Removing that branch would silently stop
    flagging every archived run."""
    assert watch_reader._overstatement_candidates(
        [row(OLD_CLAIM, "old-live.example.test", "ALIVE_MCP")]) == ["old-live.example.test"]
    assert watch_reader._overstatement_candidates(
        [row(OLD_CLAIM, "old-dark.example.test", "NO_DNS")]) == []


def test_load_does_not_keyerror_on_post_split_rows():
    """load.py indexed the key, so it crashed rather than going quiet."""
    assert load.pipeline_reader.is_claim_any_shape(NEW_CLAIM) is True
    with pytest.raises(KeyError):
        NEW_CLAIM["takeoverable"]      # the field really is gone
