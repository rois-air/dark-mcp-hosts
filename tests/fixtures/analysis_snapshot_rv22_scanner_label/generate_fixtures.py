"""Generator for RV22's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d76_open_definition/generate_fixtures.py's
own precedent).

RV22 asked whether a name that reached this census only as a scanner's
reverse-DNS label can be told apart from one someone actually published,
using frozen evidence only. The candidate signal (derivations.
scanner_ptr_label_candidates) cross-references two facts already sitting on
one seed record: Shodan's own `meta.shodan_ptr` flag (that record's whole
`hostnames` list came from reverse DNS) against the SAME record's TLS
certificate subject CN (what the server operator actually configured it to
answer as). This fixture reproduces the real worked example DASHBOARD.md
already documents - coppertruth.net / mcp.bovo.com.tr, both seeded on
193.38.34.174 - plus four controls that pin down exactly how narrow and how
gated the signal has to be:

  coppertruth.net      ptr=true, authority != CN, an alias IS the CN  -> FLAGGED
  mcp.bovo.com.tr       ptr=true, authority == CN                      -> not flagged
  ptr-but-matches.example  ptr=true, authority == CN, no alias at all  -> not flagged
  censys-mismatch.example  authority != CN, but NO ptr evidence at all -> not flagged
                            (this is the shape a naive "shares a
                            certificate with someone else" rule would
                            wrongly flag - kept apart deliberately)
  weak-mismatch.example ptr=true, authority != CN, but NO alias == CN  -> not flagged
                            (mismatch alone is not enough evidence)

Plus one kind='ip' target with no alias at all, reproducing the measured
invariant behind RV22's own finding: `s4_takeover._provenance`'s
SCANNER_PTR_LABEL branch requires kind=='ip' AND a non-IP alias, and no
frozen snapshot has ever produced one - see DASHBOARD.md's RV22 section.

Single arm ('shodan'), deterministic - no randomness/timestamps. No
SHA256SUMS file: absence renders as `not_verifiable`, never an error
(analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_rv22_scanner_label",
    "taken_at": "2026-08-24",
    "why": "Synthetic fixture for RV22's scanner-attached-name-vs-published "
           "signal - reproduces the coppertruth.net/mcp.bovo.com.tr worked "
           "example plus four controls pinning down the signal's gating.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: RV22 scanner-ptr-label candidate signal",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 6,
        "source_counts": {"shodan": 6},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-02T12:43:11.000000",
    "evidence": "medium: banner session-id leak", "query": None,
}


def _cert(cn):
    return {"cert": {"subject": {"CN": cn}}} if cn else None


def _name_target(authority, connect_ips, aliases, shodan_ptr, cert_cn):
    meta = {"shodan_ptr": shodan_ptr} if shodan_ptr is not None else {}
    return {
        "target_id": f"{authority}:443", "authority": authority, "port": 443,
        "kind": "name", "connect_ips": connect_ips, "paths": [],
        "aliases": aliases, "sources": [_SOURCE], "meta": meta,
        "ssl": _cert(cert_cn),
    }


def _ip_target(ip):
    return {
        "target_id": f"{ip}:443", "authority": ip, "port": 443, "kind": "ip",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {"shodan_ptr": True}, "ssl": None,
    }


SEED = [
    # the real worked example (DASHBOARD.md's RV20/RV22 sections)
    _name_target("coppertruth.net", ["193.38.34.174"], ["mcp.bovo.com.tr"],
                 True, "mcp.bovo.com.tr"),
    _name_target("mcp.bovo.com.tr", ["193.38.34.174"], ["coppertruth.net"],
                 True, "mcp.bovo.com.tr"),
    # control: ptr=true but authority already IS the cert CN
    _name_target("ptr-but-matches.example", ["198.51.100.9"], [],
                 True, "ptr-but-matches.example"),
    # control: authority != CN, but no ptr evidence at all (two real names
    # sharing a load balancer's default cert looks the same on paper)
    _name_target("censys-mismatch.example", ["198.51.100.10"], [],
                 None, "unrelated-default-cert.example"),
    # control: ptr=true, mismatch, but no alias backs up the "real" name
    _name_target("weak-mismatch.example", ["198.51.100.11"], [],
                 True, "totally-different.example"),
    # kind='ip' target with no alias - the unreachable SCANNER_PTR_LABEL shape
    _ip_target("198.51.100.12"),
]

_STATE_DEFAULTS = {
    "cors_scope": None, "dark_hosts": [], "evidence": {"reason": "fixture"},
    "framework": None, "modern_supported_versions": None,
    "oauth_implied_host": None, "oauth_implied_path": None,
    "oauth_resource_metadata": None, "protocol_version": None,
    "protocol_version_offered": None, "protocol_version_source": None,
}


def _state(host, resolution_status="ALIVE_NOT_MCP", mcp_state="NOT_MCP_UNVERIFIED"):
    return {
        "target_id": f"{host}:443", "host": host, "port": 443,
        "resolution_status": resolution_status, "liveness": "HTTP_OK",
        "mcp_state": mcp_state, **_STATE_DEFAULTS,
    }


STATE = [
    _state("coppertruth.net"),
    _state("mcp.bovo.com.tr"),
    _state("ptr-but-matches.example"),
    _state("censys-mismatch.example"),
    _state("weak-mismatch.example"),
]

VERDICTS = []


def main():
    with open(os.path.join(HERE, "MANIFEST.json"), "w") as f:
        json.dump(MANIFEST, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "01_seed.json"), "w") as f:
        json.dump(SEED, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "03_state.json"), "w") as f:
        json.dump(STATE, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "04_verdicts.json"), "w") as f:
        json.dump(VERDICTS, f, indent=2, sort_keys=True)
        f.write("\n")
    open(os.path.join(HERE, "02_captures.jsonl"), "w").close()


if __name__ == "__main__":
    main()
