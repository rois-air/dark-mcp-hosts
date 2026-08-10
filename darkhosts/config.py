"""Static configuration for the recon pipeline. No network calls here."""
import math
import os
import pathlib

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = str(BASE_DIR / "data")
OUT_DIR = str(BASE_DIR / "out")
# --dry-run writes every stage's output here instead of DATA_DIR/OUT_DIR, so a
# dry-run can never read or clobber the live pipeline cache (the frozen census
# lives in DATA_DIR). Persisted between runs for inspection; wiped fresh at the
# start of each dry-run.
DRYRUN_DIR = str(BASE_DIR / "dryrun")

STAGE_FILES = {
    "01": os.path.join(DATA_DIR, "01_seed.json"),
    "02": os.path.join(DATA_DIR, "02_captures.jsonl"),
    "03": os.path.join(DATA_DIR, "03_state.json"),
    "04": os.path.join(DATA_DIR, "04_verdicts.json"),
    "05": os.path.join(DATA_DIR, "05_llm.json"),
    "06": os.path.join(OUT_DIR, "candidates.json"),
}

# T20: a sidecar next to 01_seed.json - stage 1 has already dropped
# honeypot-tagged records by the time its own output is written, so the
# dropped count has nowhere to live in the (list-shaped) seed file itself.
# Optional input: stage 6 reads it if present, defaults to 0 otherwise.
SEED_STATS_FILE = os.path.join(DATA_DIR, "01_seed_stats.json")

# The scan identifies itself as non-malicious research but does NOT broadcast
# the contact address: embedding it would spray a personal/team email across
# thousands of third-party server logs. --contact is still required (below) and
# used for the operator record + RDAP, just never put on the wire in the UA.
USER_AGENT_TEMPLATE = "mcp-research-scan/1.0 (+non-malicious security research)"

# No default contact address and no module-level USER_AGENT: a placeholder
# default would let a stage run without --contact ever being supplied.
# --contact remains mandatory even though it no longer appears in the UA.


def user_agent_for(contact: str) -> str:
    # contact is still validated (the CLI precondition depends on it) but is
    # intentionally NOT interpolated into the returned header.
    if not contact or "@" not in contact:
        raise ValueError(f"contact must be a reachable address, got {contact!r}")
    return USER_AGENT_TEMPLATE


def shodan_download_credit_cost(result_count: int) -> int:
    """T20: `shodan download` bills ceil(results/100) query credits - always
    run `shodan count` (or GET /shodan/host/count) and size the request with
    --limit against this BEFORE downloading, never after."""
    return math.ceil(result_count / 100) if result_count > 0 else 0


# Global egress cap. Politeness to any single victim is enforced by PER_HOST_DELAY
# + one-request-per-host-at-a-time, NOT by this number; since a census spreads load
# across thousands of distinct hosts, the global cap can be high without hammering
# anyone. Keep it >= PROBE_CONCURRENCY so the bucket isn't the bottleneck.
HTTP_RATE_LIMIT = 40  # requests/sec, global throttle
# Distinct targets probed concurrently. Each target still walks its own host
# sequentially with PER_HOST_DELAY, so no single host sees concurrent requests.
PROBE_CONCURRENCY = 25
PER_HOST_DELAY = 1.0  # seconds, minimum gap between requests to the same host
# Concurrent `claude` subprocesses in the LLM stage. Each is a heavyweight CLI
# process, so keep this modest; the calls are blocking I/O parallelised by threads.
LLM_CONCURRENCY = 1
HTTP_TIMEOUT = 10  # seconds
RETRY_MAX = 5
# Cap for the response body kept on each capture. Stage 2 truncates the body to
# this length when writing body_snippet; stage 3's MCPTEXT scan reads only this
# far. Single source of truth so the two never silently disagree (a longer
# snippet from T14's streaming SSE read would otherwise be scanned only to 2048).
BODY_SNIPPET_MAX = 2048
# T14: a streamed reply (SSE or plain) is read up to this many bytes and for at
# most this long before the connection is closed - bounds a server that holds a
# stream open indefinitely to a fixed evidence-gathering cost instead of a raised
# ReadTimeout that discards everything already read. body_snippet above still
# caps at BODY_SNIPPET_MAX; this budget only bounds how far the probe reads on
# the wire to find (or give up on) a matching reply.
SSE_READ_DEADLINE = 5.0  # seconds
SSE_BYTE_BUDGET = 65536  # 64 KiB
MCP_SCANNER_PATH = os.environ.get("MCP_SCANNER_PATH", "/data/dev/MCP-Scanner")
# The protocol revision offered in `initialize` params. Ours, not MCP-Scanner's
# (whose MCP_PROTOCOL_VERSION is frozen at 2025-03-26) - the offer is a
# measurement decision, so it lives here.
#
# An initialize reply is a NEGOTIATION, not a capability read. Both reference
# SDKs implement `SUPPORTED.includes(offered) ? offered : LATEST` verbatim
# (@modelcontextprotocol/sdk 1.29.0 server/index.js:277), so offering an OLD
# version only ever reads that old version back, no matter what the server can
# actually do. Measured against live Express/TS-SDK 1.29.0 and FastMCP 3.4.6
# testbeds (mcp-fingerprints P9-P14): both answered 2025-11-25 to an offer they
# did not recognise, and 2025-03-26 to an offer of 2025-03-26. The old frozen
# offer is why the census read 80x 2025-03-26 - it measured our own client.
#
# So offer the NEWEST revision that still has an initialize method: any lower
# value in the reply is then the server's own ceiling, i.e. a real fallback
# measurement. Backwards compatibility is explicitly not a goal - the probe
# never holds a session, it only reads the number, and a server that rejects
# the offer outright answers with a JSON-RPC error, which is still endpoint
# proof (and may carry its own supported-version list).
MCP_OFFER_VERSION = "2025-11-25"
# Newest published revision overall. NOT offerable in an initialize request:
# 2026-07-28 removed initialize, protocol-level sessions and the GET/SSE stream,
# so the modern probe above is what detects it - and it is the version that
# probe legitimately offers in its server/discover envelope.
MCP_LATEST_REVISION = "2026-07-28"
# T18: the modern probe (era-aware ladder for the 2026-07-28 protocol revision).
#
# STILL OFF, but no longer for lack of validation. The probe HAS now been
# lab-validated end to end against a real implementation of the revision:
# mcp-research/experiments/mcp-fingerprints/testmcp-2026/ (python-sdk v2,
# `mcp` 2.0.0, LATEST_PROTOCOL_VERSION == "2026-07-28", 127.0.0.1:8444 only),
# reproducible via that directory's ../validate_modern_probe.py. Measured
# there: `server/discover` with MCP_LATEST_REVISION and a complete _meta
# envelope returns 200 with resultType/supportedVersions/serverInfo, and an
# unsupported version returns 400 + -32022 with error.data.supported - both
# now recognised by _probe_modern and by s3_classify.
#
# What remains a JUDGMENT call, and therefore a human's to make: flipping this
# True changes what we send to real third-party hosts. Two known live-fire
# consequences, both measured in the lab: (1) the modern probe deliberately
# omits the Origin header, because a server with DNS-rebinding protection and
# no allow-list answers 403 "Invalid Origin header" before any protocol logic
# - the legacy POST/GET probes still send Origin and still eat that 403; (2) a
# non-modern server's answer to the modern probe is itself new endpoint
# evidence, so enabling this can move a target from MCP_PRESENT_UNREACHED to
# MCP_ENDPOINT_PROBE_FAILED on genuinely new grounds. Gates both whether
# s2_probe ever sends the probe and whether s3_classify's fixtures matter.
MODERN_PROBE_ENABLED = False
# T15: 85 (target, host) pairs in the census answer only redirects, 70 of them
# pointing at a hostname never probed - httpx defaults to NOT following, which
# silently drops that evidence. Bounded low: a probe is not a browser.
MAX_REDIRECTS = 3
# T17: stage 2b's well-known-fetch pilot is capped to the highest-prior queue
# (dual CORS-expose signal, then a bare 401 with no challenge header) rather
# than the full unlocated backlog - a deliberate first slice, re-run for the
# rest once the pilot's yield is reviewed.
WELLKNOWN_PILOT_LIMIT = 69
# At most the primer document + the bare well-known path per target - never a
# full crawl of the discovery surface.
MAX_WELLKNOWN_REQUESTS_PER_TARGET = 2
