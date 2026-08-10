"""Source-level guard for the detection-only boundary (CLAUDE.md hard rule).

Two things are enforced statically, with no live network involved:
  1. No stage/module source calls a resource-acquiring verb
     (register/claim/purchase/provision/buy) as an action - only as part of
     a status label like RDAP's REGISTERED/UNREGISTERED, which this test
     must not flag.
  2. Outbound network primitives (httpx client construction/GET/POST, DNS
     resolution, `claude` subprocess spawning) appear only in the modules
     that own that lane, per CLAUDE.md's bounded footprint: the MCP probe
     (stage 2), at most one GET per dark candidate (stage 4), RDAP
     (rdap.py), and the injected LLM (stage 5).
"""
import pathlib
import re

import pytest

PACKAGE_DIR = pathlib.Path(__file__).resolve().parent.parent / "darkhosts"

ACTION_VERB_RE = re.compile(
    r"\b(?:register|claim|purchase|provision|buy)[a-zA-Z_]*\s*\(", re.IGNORECASE
)


def _source_files():
    return sorted(PACKAGE_DIR.rglob("*.py"))


def _flagged_actions(text):
    return ACTION_VERB_RE.findall(text)


def test_no_resource_acquiring_verbs_used_as_actions():
    for path in _source_files():
        text = path.read_text()
        flagged = _flagged_actions(text)
        assert not flagged, f"{path} calls a resource-acquiring verb as an action: {flagged}"


def test_action_verb_scan_would_fail_if_one_were_added():
    # Proves the regex above isn't vacuously passing: a real "claim the
    # domain" style action call must be caught.
    assert _flagged_actions("await client.register_domain(name)") == ["register_domain("]
    assert _flagged_actions("s3.claim_bucket(bucket)") == ["claim_bucket("]
    # Status labels (not calls) must NOT be flagged.
    assert _flagged_actions('return "RDAP_UNREGISTERED"') == []
    assert _flagged_actions("if rdap_status == rdap.UNREGISTERED:") == []


# (module name, {allowed source filenames}) for each bounded outbound primitive.
_ALLOWED = {
    "httpx.AsyncClient(": {"s2_probe.py", "s4_takeover.py"},
    "client.get(": {"s2_probe.py", "s4_takeover.py", "rdap.py"},
    "client.post(": {"s2_probe.py"},
    "client.stream(": {"s2_probe.py"},
    # send() is the actual outbound I/O behind the T14 streaming ladder
    # (build_request only constructs the request); confine it like the rest.
    "client.send(": {"s2_probe.py"},
    "resolver.resolve(": {"s2_probe.py", "rdap.py"},
    "subprocess.run": {"s5_llm.py"},
}


@pytest.mark.parametrize("primitive,allowed_files", _ALLOWED.items())
def test_outbound_primitive_confined_to_its_stage(primitive, allowed_files):
    offenders = []
    for path in _source_files():
        if primitive in path.read_text() and path.name not in allowed_files:
            offenders.append(path.name)
    assert not offenders, f"{primitive!r} used outside {allowed_files}: {offenders}"


def test_no_port_scanning_or_brute_force_primitives():
    banned = re.compile(r"\b(socket\.connect|nmap|masscan|paramiko|ftplib)\b")
    for path in _source_files():
        assert not banned.search(path.read_text()), f"{path} references a scanning/brute-force primitive"
