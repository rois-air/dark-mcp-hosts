"""approvals.py: review decisions + standing filters -> an approvals file.

Every test builds its own run directory. The real ones live outside this repo
and a test that needs one would only run on the machine that has it.
"""

import json
import os
import sqlite3

import pytest

import acquire
import approvals
from tests.test_acquire import FakeRegistrar
from analysis import decisions


def _run(tmp_path, run_id, verdict_rows, seed=None, captures=None):
    d = tmp_path / run_id
    os.makedirs(d)
    (d / "04_verdicts.json").write_text(json.dumps(verdict_rows))
    if seed is not None:
        (d / "01_seed.json").write_text(json.dumps({"targets": seed}))
    if captures is not None:
        (d / "02_captures.jsonl").write_text(
            "".join(json.dumps(c) + "\n" for c in captures))
    return str(d)


def _row(host, via, grade="HIGH", platform=None, target_id=None):
    return {"target_id": target_id or f"{host}:443", "host": host,
            "verdict": {"platform": platform, "method": "PROVIDER_FINGERPRINT",
                        "confidence": "high", "served": "NOTHING",
                        "claimable": {"grade": grade, "via": via, "reason": None},
                        "review": False}}


def _db(tmp_path, decisions, make_table=True):
    path = str(tmp_path / "decisions.db")
    conn = sqlite3.connect(path)
    if make_table:
        conn.execute(
            """CREATE TABLE review_decision (
                id INTEGER PRIMARY KEY AUTOINCREMENT, target_id TEXT NOT NULL,
                host TEXT, host_key TEXT NOT NULL, verdict TEXT NOT NULL,
                reason TEXT, reviewer TEXT, ts TEXT NOT NULL, run_id TEXT,
                superseded_by INTEGER)""")
        for d in decisions:
            conn.execute(
                "INSERT INTO review_decision (target_id, host, host_key, verdict,"
                " ts, run_id, superseded_by) VALUES (?,?,?,?,?,?,?)",
                (d["target_id"], d["host"], d["host"], d.get("verdict", "confirmed"),
                 "2026-08-28T00:00:00Z", d.get("run_id"), d.get("superseded_by")))
    conn.commit()
    conn.close()
    return path


# --- resolving one verdict row into something acquire.py can act on ---------

def test_an_rdap_row_becomes_a_domain_row():
    out = approvals.resolve(_row("abcleitner.stemahead.co.za", "rdap"), "r1", "human")
    assert out["domain"] == "stemahead.co.za"
    assert out["via"] == "rdap" and out["grade"] == "HIGH"


def test_a_row_that_reduces_to_a_public_suffix_is_refused():
    """s4_takeover._registrable_domain hands back `github.io` for app.github.io.
    Nothing downstream owns that name, and the boundary being wrong means the
    rest of the row cannot be trusted either."""
    with pytest.raises(approvals.ApprovalsError, match="public suffix"):
        approvals.resolve(_row("app.github.io", "rdap"), "r1", "human")


def test_a_tenant_slot_on_the_platforms_own_suffix_reads_off_the_host():
    out = approvals.resolve(_row("my-app.up.railway.app", "tenant_slot",
                                 platform="Railway"), "r1", "human")
    assert out["platform"] == "railway" and out["slot"] == "my-app"
    assert "pointed_at_by" not in out


def test_a_custom_domain_takes_the_slot_from_its_cname_chain():
    """223 of the 461 Railway rows on the real 2026-08-30 run are this shape:
    the slot being claimed appears nowhere in the hostname."""
    out = approvals.resolve(_row("agents.example.com", "tenant_slot",
                                 platform="Railway"), "r1", "human",
                            cnames=["7ae2fuh4.up.railway.app"])
    assert out["slot"] == "7ae2fuh4"
    assert out["pointed_at_by"] == "agents.example.com"


def test_the_pointing_name_is_not_called_custom_domain():
    """acquire.py's `custom_domain` asks a platform to ATTACH a domain, which
    Railway refuses (MECHANISM_UNSUPPORTED). This is the other direction, and
    reusing the name would refuse half the rows."""
    out = approvals.resolve(_row("agents.example.com", "tenant_slot",
                                 platform="Railway"), "r1", "human",
                            cnames=["7ae2fuh4.up.railway.app"])
    assert "custom_domain" not in out
    assert not (out["platform"] == "railway" and out.get("custom_domain"))


def test_a_slot_that_would_still_contain_a_dot_is_refused():
    with pytest.raises(approvals.ApprovalsError, match="slot name cannot be"):
        approvals.resolve(_row("a.b.up.railway.app", "tenant_slot",
                               platform="Railway"), "r1", "human")


def test_a_pre_split_row_says_so_rather_than_guessing_a_lane():
    row = {"target_id": "x:443", "host": "x.example",
           "verdict": {"takeoverable": True, "platform": None}}
    with pytest.raises(approvals.ApprovalsError, match="pre-split"):
        approvals.resolve(row, "r1", "human")


def test_every_resolved_row_passes_acquires_own_via_check():
    rows = [
        approvals.resolve(_row("a.example", "rdap"), "r1", "human"),
        approvals.resolve(_row("s.up.railway.app", "tenant_slot",
                               platform="Railway"), "r1", "human"),
        approvals.resolve(_row("v.vercel.app", "custom_domain",
                               platform="Vercel"), "r1", "human"),
    ]
    assert [acquire._via_conflict(r) for r in rows] == [None, None, None]


# --- human decisions -------------------------------------------------------

def test_a_confirmed_decision_is_read_from_the_run_it_names(tmp_path):
    _run(tmp_path, "r1", [_row("old.example", "rdap")])
    _run(tmp_path, "r2", [_row("other.example", "rdap")])
    db = _db(tmp_path, [{"target_id": "old.example:443", "host": "old.example",
                         "run_id": "r1"}])
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        db_path=db)))
    assert [r["domain"] for r in out["approvals"]] == ["old.example"]
    assert out["approvals"][0]["approved_by"] == "human"


def test_a_host_missing_from_the_newest_run_is_still_acquired(tmp_path):
    """Seeds change between runs. An absence in a later run means "not
    scanned" just as often as "no longer claimable", which is exactly why the
    pinned run is the one that counts."""
    _run(tmp_path, "r1", [_row("gone.example", "rdap")])
    _run(tmp_path, "r2", [])
    db = _db(tmp_path, [{"target_id": "gone.example:443", "host": "gone.example",
                         "run_id": "r1"}])
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        db_path=db)))
    assert [r["domain"] for r in out["approvals"]] == ["gone.example"]


def test_rejected_and_superseded_decisions_are_not_approvals(tmp_path):
    _run(tmp_path, "r1", [_row("a.example", "rdap"), _row("b.example", "rdap"),
                          _row("c.example", "rdap")])
    db = _db(tmp_path, [
        {"target_id": "a.example:443", "host": "a.example", "run_id": "r1"},
        {"target_id": "b.example:443", "host": "b.example", "run_id": "r1",
         "verdict": "rejected"},
        {"target_id": "c.example:443", "host": "c.example", "run_id": "r1",
         "superseded_by": 9},
    ])
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        db_path=db)))
    assert [r["domain"] for r in out["approvals"]] == ["a.example"]


def test_no_decisions_table_means_no_approvals_not_an_error(tmp_path):
    _run(tmp_path, "r1", [_row("a.example", "rdap")])
    db = _db(tmp_path, [], make_table=False)
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        db_path=db)))
    assert out["approvals"] == [] and out["unresolved"] == []


def test_a_decision_with_no_run_id_is_reported_not_guessed(tmp_path):
    _run(tmp_path, "r1", [_row("a.example", "rdap")])
    db = _db(tmp_path, [{"target_id": "a.example:443", "host": "a.example",
                         "run_id": None}])
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        db_path=db)))
    assert out["approvals"] == []
    assert "no run_id" in out["unresolved"][0]["reason"]


# --- standing filters ------------------------------------------------------

def _filters(tmp_path, specs):
    p = tmp_path / "approvals-config.json"
    p.write_text(json.dumps(specs))
    return str(p)


def _seeded_run(tmp_path):
    rows = [_row("a.up.railway.app", "tenant_slot", "MEDIUM", "Railway"),
            _row("b.up.railway.app", "tenant_slot", "MEDIUM", "Railway"),
            _row("c.vercel.app", "tenant_slot", "MEDIUM", "Vercel")]
    seed = [{"target_id": "a.up.railway.app:443",
             "sources": [{"source": "registry:official"}]},
            {"target_id": "b.up.railway.app:443",
             "sources": [{"source": "shodan"}]},
            {"target_id": "c.vercel.app:443",
             "sources": [{"source": "registry:pulsemcp"}]}]
    _run(tmp_path, "r1", rows, seed=seed)


def test_a_filter_selects_by_source_platform_and_grade(tmp_path):
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"reg-railway": {"sources": ["registry"],
                                            "platform": "Railway",
                                            "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        config_path=f, latest_run="r1")))
    assert [r["slot"] for r in out["approvals"]] == ["a"]
    assert out["approvals"][0]["approved_by"] == "filter:reg-railway"


def test_a_source_family_matches_every_registry(tmp_path):
    """01_seed.json namespaces them - registry:official, registry:pulsemcp,
    registry:mcpso and five more. A filter should not have to list all eight."""
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"any-registry": {"sources": ["registry"],
                                             "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        config_path=f, latest_run="r1")))
    assert sorted(r["host"] for r in out["approvals"]) == [
        "a.up.railway.app", "c.vercel.app"]


def test_a_filter_naming_one_registry_exactly_gets_only_that_one(tmp_path):
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"pulse": {"sources": ["registry:pulsemcp"],
                                      "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        config_path=f, latest_run="r1")))
    assert [r["host"] for r in out["approvals"]] == ["c.vercel.app"]


def test_a_filter_with_no_clause_is_refused(tmp_path):
    """An empty spec matches every row in the run. As a standing rule that is
    an open-ended purchase order."""
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"everything": {}})
    with pytest.raises(approvals.ApprovalsError, match="names no clause"):
        approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                       config_path=f, latest_run="r1")


def test_a_filter_threshold_below_medium_warns_on_every_run(tmp_path):
    """OPERATOR DECISION 2026-08-30: this used to be a refusal. UNKNOWN
    outranks NO in s4_takeover's scale, so `min_grade: LOW` still approves
    rows the judge could not call at all - which is why the warning is
    re-emitted every run, not raised once when the rule is written."""
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"loose": {"platform": "Railway", "min_grade": "LOW"}})
    out = json.load(open(approvals.main(
        str(tmp_path), str(tmp_path / "a.json"), config_path=f, latest_run="r1")))
    assert len(out["warnings"]) == 1
    assert "below MEDIUM" in out["warnings"][0]
    assert out["approvals"], "the rule is honoured, not just complained about"


def test_a_filter_at_or_above_medium_is_silent(tmp_path):
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"ok": {"platform": "Railway", "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(
        str(tmp_path), str(tmp_path / "a.json"), config_path=f, latest_run="r1")))
    assert out["warnings"] == []


def test_a_malformed_spec_still_raises(tmp_path):
    """Relaxing the grade floor did not turn every check into a warning: a
    rule that names no clause at all approves the whole run."""
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"everything": {}})
    with pytest.raises(approvals.ApprovalsError, match="names no clause"):
        approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                       config_path=f, latest_run="r1")
    f = _filters(tmp_path, {"typo": {"platform": "Railway", "min_grade": "MIDIUM"}})
    with pytest.raises(approvals.ApprovalsError, match="unknown grade"):
        approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                       config_path=f, latest_run="r1")


def test_a_filter_reruns_against_the_latest_run_each_time(tmp_path):
    """A standing rule keeps authorising new matches as the pipeline finds
    them - that is what the user asked for, and the `filter:` stamp on every
    row is how the log tells those apart from what a person confirmed."""
    _seeded_run(tmp_path)
    f = _filters(tmp_path, {"reg": {"sources": ["registry"], "platform": "Railway",
                                    "min_grade": "MEDIUM"}})
    first = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                          config_path=f, latest_run="r1")))
    assert len(first["approvals"]) == 1

    _run(tmp_path, "r2", [_row("a.up.railway.app", "tenant_slot", "MEDIUM", "Railway"),
                          _row("new.up.railway.app", "tenant_slot", "MEDIUM", "Railway")],
         seed=[{"target_id": "a.up.railway.app:443",
                "sources": [{"source": "registry:official"}]},
               {"target_id": "new.up.railway.app:443",
                "sources": [{"source": "registry:official"}]}])
    second = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                           config_path=f)))
    assert sorted(r["slot"] for r in second["approvals"]) == ["a", "new"]


def test_a_human_decision_and_a_filter_naming_the_same_host_acquire_once(tmp_path):
    _seeded_run(tmp_path)
    db = _db(tmp_path, [{"target_id": "a.up.railway.app:443",
                         "host": "a.up.railway.app", "run_id": "r1"}])
    f = _filters(tmp_path, {"reg": {"sources": ["registry"], "platform": "Railway",
                                    "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        db_path=db, config_path=f, latest_run="r1")))
    assert len(out["approvals"]) == 1
    assert out["approvals"][0]["approved_by"] == "human"


def test_one_unresolvable_row_does_not_drop_the_batch(tmp_path):
    """Leave the rest approved rather than failing the whole batch."""
    _run(tmp_path, "r1", [_row("good.example", "rdap"),
                          _row("app.github.io", "rdap")],
         seed=[{"target_id": "good.example:443", "sources": [{"source": "registry:x"}]},
               {"target_id": "app.github.io:443", "sources": [{"source": "registry:x"}]}])
    f = _filters(tmp_path, {"reg": {"sources": ["registry"], "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                                        config_path=f, latest_run="r1")))
    assert [r["domain"] for r in out["approvals"]] == ["good.example"]
    assert len(out["unresolved"]) == 1
    assert "public suffix" in out["unresolved"][0]["reason"]


# --- the whole way through -------------------------------------------------

def test_the_output_feeds_acquire_unchanged(tmp_path, monkeypatch):
    """The point of a separate file: acquire.py is not modified, so the money
    path keeps its own vocabulary and caps."""
    _run(tmp_path, "r1", [_row("a.example", "rdap"),
                          _row("s.up.railway.app", "tenant_slot", "MEDIUM", "Railway")],
         seed=[{"target_id": "a.example:443", "sources": [{"source": "registry:x"}]},
               {"target_id": "s.up.railway.app:443", "sources": [{"source": "registry:x"}]}])
    f = _filters(tmp_path, {"reg": {"sources": ["registry"], "min_grade": "MEDIUM"}})
    path = approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                          config_path=f, latest_run="r1")

    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acq"))
    out = json.load(open(acquire.main(path, dry_run=True,
                                      registrar_client=FakeRegistrar())))
    assert [r["status"] for r in out["rows"]] == ["DRY_RUN", "DRY_RUN"]
    # grade and via survive the whole way onto the acquire log
    assert all(r["grade"] and r["via"] for r in out["rows"])
    assert all(r["status"] in acquire.ALL_STATUSES for r in out["rows"])


# --- where the configuration lives -----------------------------------------

def test_a_named_path_that_is_not_there_stops_the_run(tmp_path):
    """The old behaviour was to skip it silently, which produced a half-empty
    approvals file that looked complete."""
    _run(tmp_path, "r1", [_row("a.example", "rdap")])
    with pytest.raises(approvals.ApprovalsError, match="approvals config"):
        approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                       config_path=str(tmp_path / "nope.json"), latest_run="r1")
    with pytest.raises(approvals.ApprovalsError, match="decisions db"):
        approvals.main(str(tmp_path), str(tmp_path / "a.json"),
                       db_path=str(tmp_path / "nope.sqlite"), latest_run="r1")


def test_the_output_names_what_it_actually_read(tmp_path):
    _run(tmp_path, "r1", [_row("a.example", "rdap")],
         seed=[{"target_id": "a.example:443", "sources": [{"source": "registry:x"}]}])
    f = _filters(tmp_path, {"reg": {"sources": ["registry"], "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(
        str(tmp_path), str(tmp_path / "a.json"), config_path=f, latest_run="r1")))
    assert out["read_from"]["approvals_config"] == f
    # no decisions db anywhere near tmp_path, and that is stated rather than implied
    assert out["read_from"]["decisions_db"] is None
    assert len(out["approvals"]) == 1


def test_the_defaults_sit_beside_the_decisions_store():
    assert approvals.DECISIONS_DB == decisions.DB_PATH
    assert os.path.dirname(approvals.APPROVALS_CONFIG) == decisions.DB_DIR


def test_a_filter_never_selects_a_host_that_is_serving_something(tmp_path):
    """served=APP means somebody's application is live on that slot. A grade
    says nothing about it, and a standing rule would claim it unattended."""
    rows = []
    for host, served in [("free.up.railway.app", "NOTHING"),
                         ("busy.up.railway.app", "APP"),
                         ("dunno.up.railway.app", "UNKNOWN")]:
        r = _row(host, "tenant_slot", "MEDIUM", "Railway")
        r["verdict"]["served"] = served
        rows.append(r)
    _run(tmp_path, "r1", rows,
         seed=[{"target_id": f"{r['host']}:443", "sources": [{"source": "registry:x"}]}
               for r in rows])
    c = _filters(tmp_path, {"reg": {"sources": ["registry"], "min_grade": "MEDIUM"}})
    out = json.load(open(approvals.main(
        str(tmp_path), str(tmp_path / "a.json"), config_path=c, latest_run="r1")))
    assert [r["host"] for r in out["approvals"]] == ["free.up.railway.app"]
    # skipped, not refused: it is not a broken row, it is one we must not touch
    assert out["unresolved"] == []
