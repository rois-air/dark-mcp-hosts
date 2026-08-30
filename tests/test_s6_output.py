import csv
from datetime import datetime, timezone

from darkhosts import config
from darkhosts.stages import s6_output
from darkhosts.util_io import append_jsonl, read_stage, write_stage


def _state(host, port, status, mcp_state=None, protocol_version=None,
           protocol_version_source=None, modern_supported_versions=None):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": status, "evidence": {"reason": "test"},
        "mcp_state": mcp_state,
        "protocol_version": protocol_version,
        "protocol_version_source": protocol_version_source,
        "modern_supported_versions": modern_supported_versions,
    }


def _capture(ip, port, host, observed_at):
    return {
        "target_id": f"{host}:{port}",
        "ip": ip, "port": port, "host": host, "path": "/mcp", "method": "GET",
        "layer_reached": "http", "dns": {"status": "OK", "a": ["1.2.3.4"], "aaaa": [], "cname_chain": []},
        "http_status": 200, "headers": {}, "body_snippet": "", "tier": None,
        "error": None, "observed_at": observed_at,
    }


def _verdict(host, port, status, takeoverable, method="NONE", platform=None,
             confidence="low", rdap_status="INCONCLUSIVE"):
    """`takeoverable` is kept as the ARGUMENT name - it is what these fixtures
    are expressing - but the row now carries the two fields `is_claim` reads.
    NOTHING + HIGH is the claim; APP + NO is any settled negative."""
    return {
        "target_id": f"{host}:{port}", "host": host,
        "resolution_status": status,
        "judged_host": host,
        "rdap_status": rdap_status,
        "verdict": {
            "method": method,
            "served": "NOTHING" if takeoverable else "APP",
            "claimable": {"grade": "HIGH" if takeoverable else "NO",
                          "via": "rdap", "reason": None},
            "platform": platform, "confidence": confidence, "review": False,
        },
    }


def _llm(host, port, is_plausibly_mcp=True, priority="high", one_line_verdict="worth a look"):
    return {
        "target_id": f"{host}:{port}", "input_hash": "deadbeef",
        "llm": {
            "is_plausibly_mcp": is_plausibly_mcp,
            "relevance_reason": "leaked mcp-session-id header",
            "priority": priority,
            "one_line_verdict": one_line_verdict,
        },
    }


def _seed(host, port, observed_at, connect_ips=None, source="shodan"):
    return {
        "target_id": f"{host}:{port}", "authority": host, "port": port,
        "kind": "name", "connect_ips": connect_ips or [], "paths": [], "aliases": [],
        "sources": [{"source": source, "observed_at": observed_at,
                     "evidence": "medium: banner session-id leak", "query": None}],
        "meta": {}, "ssl": {},
    }


def _setup(tmp_path, state, captures=(), verdicts=(), llm_records=(), seed=(), seed_stats=None):
    state_path = tmp_path / "03_state.json"
    captures_path = tmp_path / "02_captures.jsonl"
    verdicts_path = tmp_path / "04_verdicts.json"
    llm_path = tmp_path / "05_llm.json"
    seed_path = tmp_path / "01_seed.json"
    seed_stats_path = tmp_path / "01_seed_stats.json"

    write_stage(str(state_path), state)
    for c in captures:
        append_jsonl(str(captures_path), c)
    write_stage(str(verdicts_path), list(verdicts))
    write_stage(str(llm_path), list(llm_records))
    write_stage(str(seed_path), list(seed))
    if seed_stats is not None:
        write_stage(str(seed_stats_path), seed_stats)

    return state_path, captures_path, verdicts_path, llm_path, seed_path, seed_stats_path


def _run(tmp_path, state_path, captures_path, verdicts_path, llm_path, seed_path,
          seed_stats_path, now_fn=None):
    output_path = tmp_path / "candidates.json"
    csv_path = tmp_path / "candidates.csv"
    result = s6_output.run(
        state_path=str(state_path), verdicts_path=str(verdicts_path),
        llm_path=str(llm_path), seed_path=str(seed_path),
        captures_path=str(captures_path), output_path=str(output_path),
        csv_path=str(csv_path), contact="you@example.org", now_fn=now_fn,
        seed_stats_path=str(seed_stats_path),
    )
    return output_path, csv_path, result


def test_output_has_run_header_with_funnel_and_one_record_per_target(tmp_path):
    state = [
        _state("ghost.example.com", 443, "NO_DNS"),
        _state("up.example.com", 443, "ALIVE_MCP"),
    ]
    captures = [
        _capture("10.0.0.1", 443, "ghost.example.com", "2026-01-01T00:00:00+00:00"),
        _capture("10.0.0.2", 443, "up.example.com", "2026-01-01T00:00:01+00:00"),
    ]
    verdicts = [_verdict("ghost.example.com", 443, "NO_DNS", True,
                         method="RDAP_UNREGISTERED", confidence="high")]
    llm_records = [_llm("ghost.example.com", 443), _llm("up.example.com", 443)]

    paths = _setup(tmp_path, state, captures, verdicts, llm_records)
    output_path, _csv_path, result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert on_disk == result
    header = on_disk["header"]
    assert header["funnel"]["targets_classified"] == 2
    assert header["funnel"]["dark_candidates"] == 1
    assert header["funnel"]["claims"] == 1
    assert len(on_disk["candidates"]) == 2


def test_funnel_reports_honeypots_dropped_from_seed_stats(tmp_path):
    state = [_state("up.example.com", 443, "ALIVE_MCP")]
    paths = _setup(tmp_path, state, seed_stats={"dropped_honeypots": 7})
    output_path, _csv_path, _result = _run(tmp_path, *paths)

    header = read_stage(str(output_path))["header"]
    assert header["funnel"]["honeypots_dropped"] == 7


def test_funnel_honeypots_dropped_defaults_to_zero_when_stats_file_missing(tmp_path):
    state = [_state("up.example.com", 443, "ALIVE_MCP")]
    paths = _setup(tmp_path, state)  # no seed_stats -> no 01_seed_stats.json written
    output_path, _csv_path, _result = _run(tmp_path, *paths)

    header = read_stage(str(output_path))["header"]
    assert header["funnel"]["honeypots_dropped"] == 0


def test_alive_mcp_target_is_tracked_not_dropped(tmp_path):
    state = [_state("up.example.com", 443, "ALIVE_MCP")]
    paths = _setup(tmp_path, state)
    output_path, _csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert len(on_disk["candidates"]) == 1
    candidate = on_disk["candidates"][0]
    assert candidate["resolution_status"] == "ALIVE_MCP"
    assert candidate["verdict"] is None


def test_csv_has_no_duplicate_targets_and_every_row_has_resolution_status(tmp_path):
    state = [
        _state("ghost.example.com", 443, "NO_DNS"),
        _state("up.example.com", 443, "ALIVE_MCP"),
        _state("dead.example.com", 443, "DEAD_A_RECORD"),
    ]
    verdicts = [
        _verdict("ghost.example.com", 443, "NO_DNS", True,
                  method="RDAP_UNREGISTERED", confidence="high"),
        _verdict("dead.example.com", 443, "DEAD_A_RECORD", False),
    ]
    paths = _setup(tmp_path, state, verdicts=verdicts)
    _output_path, csv_path, _result = _run(tmp_path, *paths)

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 3
    targets = [r["target"] for r in rows]
    assert len(targets) == len(set(targets))
    assert all(r["resolution_status"] for r in rows)


def test_dark_takeoverable_candidates_sort_first(tmp_path):
    state = [
        _state("up.example.com", 443, "ALIVE_MCP"),
        _state("dead.example.com", 443, "DEAD_A_RECORD"),
        _state("ghost.example.com", 443, "NO_DNS"),
    ]
    verdicts = [
        _verdict("dead.example.com", 443, "DEAD_A_RECORD", False),
        _verdict("ghost.example.com", 443, "NO_DNS", True,
                  method="RDAP_UNREGISTERED", confidence="high"),
    ]
    paths = _setup(tmp_path, state, verdicts=verdicts)
    output_path, _csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    first = on_disk["candidates"][0]
    assert first["target"] == "ghost.example.com:443"
    assert s6_output.is_claim(first["verdict"]) is True


def test_rdap_status_survives_into_json_and_csv_not_collapsed_to_inconclusive(tmp_path):
    state = [_state("dead.example.com", 443, "DEAD_A_RECORD")]
    verdicts = [_verdict("dead.example.com", 443, "DEAD_A_RECORD", False,
                          rdap_status="NOT_ASKED")]
    paths = _setup(tmp_path, state, verdicts=verdicts)
    output_path, csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    candidate = next(c for c in on_disk["candidates"] if c["target"] == "dead.example.com:443")
    assert candidate["rdap_status"] == "NOT_ASKED"

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    row = next(r for r in rows if r["target"] == "dead.example.com:443")
    assert row["rdap_status"] == "NOT_ASKED"


def test_ip_column_comes_from_seed_connect_ips(tmp_path):
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    seed = [_seed("ghost.example.com", 443, None, connect_ips=["10.0.0.1"])]
    paths = _setup(tmp_path, state, seed=seed)

    output_path, csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert on_disk["candidates"][0]["ip"] == "10.0.0.1"
    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["ip"] == "10.0.0.1"


def test_name_only_target_with_no_connect_ips_has_blank_ip(tmp_path):
    state = [_state("crtsh-only.example.net", 443, "NO_DNS")]
    seed = [_seed("crtsh-only.example.net", 443, None, connect_ips=[])]
    paths = _setup(tmp_path, state, seed=seed)

    output_path, csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert on_disk["candidates"][0]["ip"] == ""


def test_days_since_last_seen_uses_the_shodan_observation_timestamp(tmp_path):
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    seed = [_seed("ghost.example.com", 443, "2026-07-03T00:00:00+00:00")]
    paths = _setup(tmp_path, state, seed=seed)

    fixed_now = lambda: datetime(2026, 8, 2, tzinfo=timezone.utc)
    output_path, csv_path, _result = _run(tmp_path, *paths, now_fn=fixed_now)

    on_disk = read_stage(str(output_path))
    candidate = on_disk["candidates"][0]
    assert candidate["days_since_last_seen"] == 30

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["days_since_last_seen"] == "30"


def test_darkness_age_never_exceeds_the_seed_observation_window(tmp_path):
    state = [
        _state("ghost.example.com", 443, "NO_DNS"),
        _state("dead.example.com", 443, "DEAD_A_RECORD"),
    ]
    seed = [
        _seed("ghost.example.com", 443, "2026-07-03T00:00:00+00:00"),
        _seed("dead.example.com", 443, "2026-08-02T00:00:00+00:00"),
    ]
    paths = _setup(tmp_path, state, seed=seed)

    fixed_now = lambda: datetime(2026, 8, 2, tzinfo=timezone.utc)
    output_path, _csv_path, _result = _run(tmp_path, *paths, now_fn=fixed_now)

    on_disk = read_stage(str(output_path))
    window = on_disk["header"]["seed_observation_window"]
    # single-source (shodan-only) run - the per-source window equals the one
    # flat window previous code reported, just keyed by source name (T25).
    assert window == {
        "shodan": {
            "min_observed_at": "2026-07-03T00:00:00+00:00",
            "max_observed_at": "2026-08-02T00:00:00+00:00",
        },
    }
    ages = [c["days_since_last_seen"] for c in on_disk["candidates"]]
    # no candidate's darkness age can exceed how wide the seed's own
    # observation window is - the window bounds the honest claim.
    window_days = 30
    assert all(age <= window_days for age in ages)


def test_seed_observation_window_is_reported_per_source_on_a_mixed_seed(tmp_path):
    """T25: Shodan and Censys each have their own refresh cycle. A merged
    seed must report two windows, not one min/max spanning both - otherwise
    a mixed-seed reader mistakes one source's window for the other's bound."""
    state = [
        _state("shodan-only.example.com", 443, "NO_DNS"),
        _state("censys-only.example.net", 443, "NO_DNS"),
    ]
    seed = [
        _seed("shodan-only.example.com", 443, "2026-07-03T00:00:00+00:00", source="shodan"),
        _seed("censys-only.example.net", 443, "2026-08-15T00:00:00+00:00", source="censys"),
    ]
    paths = _setup(tmp_path, state, seed=seed)

    output_path, _csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    window = on_disk["header"]["seed_observation_window"]
    assert window == {
        "shodan": {
            "min_observed_at": "2026-07-03T00:00:00+00:00",
            "max_observed_at": "2026-07-03T00:00:00+00:00",
        },
        "censys": {
            "min_observed_at": "2026-08-15T00:00:00+00:00",
            "max_observed_at": "2026-08-15T00:00:00+00:00",
        },
    }


def test_no_seed_record_means_no_darkness_age_fabricated(tmp_path):
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    paths = _setup(tmp_path, state)

    output_path, csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert on_disk["candidates"][0]["days_since_last_seen"] is None
    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["days_since_last_seen"] == ""


def test_source_coverage_reports_targets_unique_and_mcp_positive_rate(tmp_path):
    state = [
        _state("shodan-only.example.com", 443, "ALIVE_MCP", mcp_state="MCP_OPEN"),
        _state("both.example.com", 443, "NO_DNS", mcp_state="UNREACHABLE"),
        _state("crtsh-only.example.net", 443, "NO_DNS", mcp_state="UNREACHABLE"),
    ]
    seed = [
        _seed("shodan-only.example.com", 443, None, source="shodan"),
        {**_seed("both.example.com", 443, None, source="shodan"),
         "sources": _seed("both.example.com", 443, None, source="shodan")["sources"]
         + _seed("both.example.com", 443, None, source="crtsh")["sources"]},
        _seed("crtsh-only.example.net", 443, None, source="crtsh"),
    ]
    paths = _setup(tmp_path, state, seed=seed)

    output_path, _csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    coverage = on_disk["header"]["source_coverage"]
    assert coverage["shodan"]["targets"] == 2
    assert coverage["shodan"]["unique"] == 1
    assert coverage["crtsh"]["targets"] == 2
    assert coverage["crtsh"]["unique"] == 1
    # 1 of shodan's 2 targets (shodan-only) is MCP-positive
    assert coverage["shodan"]["mcp_positive_rate"] == 0.5
    assert coverage["crtsh"]["mcp_positive_rate"] == 0.0


def test_protocol_version_reaches_the_final_output_and_run_header(tmp_path):
    """The version was measured at stage 2 and read at stage 3; it is only
    delivered if it survives the stage-6 join. Split by what it proves: a reply
    below the offer is that server's own ceiling, one at the offer is a floor."""
    state = [
        _state("old.example.com", 443, "ALIVE_MCP", "MCP_OPEN",
               protocol_version="2024-11-05", protocol_version_source="handshake"),
        _state("new.example.com", 443, "ALIVE_MCP", "MCP_OPEN",
               protocol_version=config.MCP_OFFER_VERSION,
               protocol_version_source="handshake"),
        _state("hdr.example.com", 443, "ALIVE_NOT_MCP", "MCP_ENDPOINT_PROBE_FAILED",
               protocol_version="2025-06-18", protocol_version_source="response_header"),
        _state("mute.example.com", 443, "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED"),
    ]
    paths = _setup(tmp_path, state)
    output_path, csv_path, _result = _run(tmp_path, *paths)

    written = read_stage(str(output_path))
    by_target = {c["target"]: c for c in written["candidates"]}
    assert by_target["old.example.com:443"]["protocol_version"] == "2024-11-05"
    assert by_target["old.example.com:443"]["protocol_version_source"] == "handshake"
    assert by_target["mute.example.com:443"]["protocol_version"] is None

    versions = written["header"]["protocol_versions"]
    assert versions["offered"] == config.MCP_OFFER_VERSION
    # a real fallback: this server cannot do what we offered
    assert versions["fallback_to_older"] == {"2024-11-05": 1, "2025-06-18": 1}
    # a floor only: "supports the newest", nothing more
    assert versions["at_or_above_offer"] == {config.MCP_OFFER_VERSION: 1}
    assert versions["unknown"] == 1
    assert written["header"]["config"]["mcp_offer_version"] == config.MCP_OFFER_VERSION

    with open(csv_path, newline="") as f:
        rows = {r["target"]: r for r in csv.DictReader(f)}
    assert rows["old.example.com:443"]["protocol_version"] == "2024-11-05"
    assert rows["hdr.example.com:443"]["protocol_version_source"] == "response_header"
    assert rows["mute.example.com:443"]["protocol_version"] == ""


def test_modern_discover_version_and_supported_list_reach_the_output(tmp_path):
    """T18. `discover` is a third protocol_version_source and must not be
    filtered by anything expecting only handshake/response_header. And
    modern_supported_versions - the LIST, which a single-string field cannot
    hold - was computed at stage 3 and dropped at the stage-6 join."""
    state = [
        _state("modern.example.com", 443, "ALIVE_MCP", "MCP_OPEN",
               protocol_version=config.MCP_LATEST_REVISION,
               protocol_version_source="discover",
               modern_supported_versions=[config.MCP_LATEST_REVISION]),
    ]
    paths = _setup(tmp_path, state)
    output_path, csv_path, _result = _run(tmp_path, *paths)

    cand = read_stage(str(output_path))["candidates"][0]
    assert cand["protocol_version"] == config.MCP_LATEST_REVISION
    assert cand["protocol_version_source"] == "discover"
    assert cand["modern_supported_versions"] == [config.MCP_LATEST_REVISION]

    with open(csv_path, newline="") as f:
        row = next(iter(csv.DictReader(f)))
    assert row["protocol_version_source"] == "discover"


def test_review_and_rdap_lifecycle_reach_the_csv(tmp_path):
    """The CSV is the file a human opens. `review` was written faithfully into
    the JSON and read by nothing, which for the 509 review rows the tenant-slot
    lane produces means recorded but not surfaced - and a domain in redemption
    is time-limited by definition, so a lifecycle nobody sees is a lifecycle
    that expires unnoticed."""
    v = _verdict("slot.vercel.app", 443, "RESOLVES", False,
                 method="PROVIDER_FINGERPRINT", platform="Vercel", confidence="high")
    v["verdict"]["review"] = True
    v["verdict"]["reason"] = "resolving_mechanism_confirmed"
    v["verdict"]["rdap_lifecycle"] = {
        "epp_statuses": ["redemption period"], "events": {},
        "pending_release": True, "pending_release_reasons": ["redemption_period"],
    }
    paths = _setup(tmp_path, [_state("slot.vercel.app", 443, "ALIVE")], verdicts=[v])
    output_path, csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    candidate = next(c for c in on_disk["candidates"] if c["target"] == "slot.vercel.app:443")
    assert candidate["verdict"]["reason"] == "resolving_mechanism_confirmed"

    with open(csv_path, newline="") as f:
        row = next(iter(csv.DictReader(f)))
    assert row["verdict_review"] == "True"
    assert row["verdict_reason"] == "resolving_mechanism_confirmed"
    assert row["rdap_pending_release"] == "True"
    assert row["rdap_pending_release_reasons"] == "redemption_period"


def _cand(mcp_state, resolution_status, dark_hosts, takeover_verdicts):
    """The four fields _contradictions actually reads."""
    return {
        "mcp_state": mcp_state,
        "resolution_status": resolution_status,
        "dark_hosts": dark_hosts,
        "takeover_verdicts": takeover_verdicts,
    }


def _v(host, **over):
    """`takeoverable=` is still accepted as the fixture's vocabulary, but it now
    sets the two fields `is_claim` actually reads - passing it as a bare key
    would be silently ignored, which is how these tests started passing empty."""
    claim = over.pop("takeoverable", True)
    verdict = {"served": "NOTHING" if claim else "APP",
               "claimable": {"grade": "HIGH" if claim else "NO",
                             "via": "rdap", "reason": None},
               "review": False, "confidence": "high"}
    verdict.update(over)
    return {"host": host, "verdict": verdict}


def test_contradiction_mcp_served_on_a_slot_called_claimable():
    # The shape stage 4's mcp_seen check now prevents. The guard is the
    # backstop for the next way it gets reintroduced.
    c = _cand("MCP_OPEN", "ALIVE_MCP", [], [_v("a.example")])
    assert s6_output._contradictions(c) == ["mcp_served_but_slot_claimable"]


def test_dark_name_on_a_live_target_is_not_a_contradiction():
    # The legitimate version: the target answered, but not on the judged name.
    c = _cand("MCP_OPEN", "ALIVE_MCP",
              [{"host": "dark.example", "reason": "DANGLING_CNAME"}],
              [_v("dark.example")])
    assert s6_output._contradictions(c) == []


def test_contradiction_takeoverable_row_also_flagged_for_review():
    c = _cand("ALIVE_NOT_MCP", "ALIVE_NOT_MCP",
              [{"host": "d.example", "reason": "NO_DNS"}],
              [_v("d.example", review=True)])
    assert s6_output._contradictions(c) == ["takeoverable_and_review"]


def test_contradiction_handshake_on_a_target_with_no_dns():
    c = _cand("MCP_OPEN", "NO_DNS", [], [])
    assert s6_output._contradictions(c) == ["mcp_served_but_target_dark"]


def test_unreached_mcp_evidence_on_a_dark_target_is_expected():
    # Positive evidence WITHOUT a reply legitimately coexists with darkness.
    c = _cand("MCP_PRESENT_UNREACHED", "NO_DNS", [], [])
    assert s6_output._contradictions(c) == []


# T30 (a): the waiting room. `takeover_verdicts` only holds takeoverable rows,
# so a row stage 4 sent to human review WITHOUT calling it takeoverable was
# invisible to the guard even though a served MCP state contradicts it the
# same way a claimable slot does.

def test_contradiction_mcp_served_but_review_only_row_not_takeoverable():
    c = _cand("MCP_AUTH_PROTECTED", "ALIVE_MCP", [], [])
    all_verdicts = [_v("a.example", takeoverable=False, review=True)]
    assert s6_output._contradictions(c, all_verdicts) == ["mcp_served_but_review_pending"]


def test_review_only_row_on_a_dark_name_is_not_a_contradiction():
    # The legitimate version: served, but not on the judged (dark) name.
    c = _cand("MCP_AUTH_PROTECTED", "ALIVE_MCP",
              [{"host": "dark.example", "reason": "DANGLING_CNAME"}], [])
    all_verdicts = [_v("dark.example", takeoverable=False, review=True)]
    assert s6_output._contradictions(c, all_verdicts) == []


def test_review_only_row_without_a_served_state_is_not_a_contradiction():
    c = _cand("ALIVE_NOT_MCP", "ALIVE_NOT_MCP", [], [])
    all_verdicts = [_v("a.example", takeoverable=False, review=True)]
    assert s6_output._contradictions(c, all_verdicts) == []


def test_takeoverable_review_row_does_not_also_trigger_the_review_pending_code():
    # Already covered by mcp_served_but_slot_claimable + takeoverable_and_review;
    # the new code targets the blind spot (not-takeoverable rows), not this one.
    c = _cand("MCP_OPEN", "ALIVE_MCP", [], [_v("a.example", review=True)])
    all_verdicts = [_v("a.example", review=True)]
    assert s6_output._contradictions(c, all_verdicts) == [
        "mcp_served_but_slot_claimable", "takeoverable_and_review"]


# T30 (b): sibling disagreement. Two rows for the SAME host that are each
# internally consistent and disagree only with each other - the T29 race
# shape (same domain, two ports/target_ids, two different RDAP answers).

def test_sibling_disagreement_flag_adds_the_code():
    c = _cand("ALIVE_NOT_MCP", "ALIVE_NOT_MCP", [], [])
    assert s6_output._contradictions(c, sibling_disagreement=True) == [
        "sibling_verdict_disagreement"]


def test_sibling_disagreements_flags_a_host_whose_rows_differ():
    rows = [
        {"target_id": "mail.example.com:443", "host": "mail.example.com",
         "rdap_status": "REGISTERED", "checked_at": "2026-08-22T00:00:00+00:00"},
        {"target_id": "mail.example.com:80", "host": "mail.example.com",
         "rdap_status": "INCONCLUSIVE", "checked_at": "2026-08-22T00:01:00+00:00"},
    ]
    assert s6_output._sibling_disagreements(rows) == {"mail.example.com"}


def test_sibling_disagreements_reports_a_host_exactly_once_even_with_three_rows():
    rows = [
        {"target_id": "a:443", "host": "a.example", "rdap_status": "REGISTERED"},
        {"target_id": "a:80", "host": "a.example", "rdap_status": "INCONCLUSIVE"},
        {"target_id": "a:8443", "host": "a.example", "rdap_status": "UNREGISTERED"},
    ]
    disagreeing = s6_output._sibling_disagreements(rows)
    assert disagreeing == {"a.example"}
    assert len(disagreeing) == 1


def test_sibling_disagreements_ignores_rows_that_only_differ_by_target_id_and_checked_at():
    rows = [
        {"target_id": "a:443", "host": "a.example", "rdap_status": "REGISTERED",
         "checked_at": "2026-08-22T00:00:00+00:00"},
        {"target_id": "a:80", "host": "a.example", "rdap_status": "REGISTERED",
         "checked_at": "2026-08-22T00:01:00+00:00"},
    ]
    assert s6_output._sibling_disagreements(rows) == set()


def test_sibling_disagreement_end_to_end_flags_both_sibling_candidates(tmp_path):
    """The measured T29 shape: the same host judged on two ports, disagreeing
    only on rdap_status. Both candidates that carry the row are flagged, and
    the candidates' verdict fields are untouched by the guard."""
    state = [
        _state("mail.coriafrican.com", 443, "NO_DNS"),
        _state("mail.coriafrican.com", 80, "NO_DNS"),
    ]
    v443 = _verdict("mail.coriafrican.com", 443, "NO_DNS", False,
                     rdap_status="REGISTERED")
    v80 = _verdict("mail.coriafrican.com", 80, "NO_DNS", False,
                    rdap_status="INCONCLUSIVE")
    paths = _setup(tmp_path, state, verdicts=[v443, v80])
    output_path, csv_path, result = _run(tmp_path, *paths)

    by_target = {c["target"]: c for c in result["candidates"]}
    c443 = by_target["mail.coriafrican.com:443"]
    c80 = by_target["mail.coriafrican.com:80"]
    assert c443["contradictions"] == ["sibling_verdict_disagreement"]
    assert c80["contradictions"] == ["sibling_verdict_disagreement"]
    # Reported, never repaired: each candidate's own verdict is byte-identical
    # to what building it without the guard would have produced.
    assert c443["verdict"] == v443["verdict"]
    assert c80["verdict"] == v80["verdict"]
    assert c443["rdap_status"] == "REGISTERED"
    assert c80["rdap_status"] == "INCONCLUSIVE"

    header = read_stage(str(output_path))["header"]
    assert header["contradictions"]["sibling_verdict_disagreement"] == 2

    with open(csv_path, newline="") as f:
        rows = {row["target"]: row for row in csv.DictReader(f)}
    assert rows["mail.coriafrican.com:443"]["contradictions"] == "sibling_verdict_disagreement"
    assert rows["mail.coriafrican.com:80"]["contradictions"] == "sibling_verdict_disagreement"
