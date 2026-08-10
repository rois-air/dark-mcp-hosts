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

USER_AGENT_TEMPLATE = (
    "dark-mcp-hosts/1.0 (+security research; contact: {contact})"
)

# No default contact address and no module-level USER_AGENT: a placeholder
# default would let a stage identify this research with an address nobody
# reads. --contact is the only way to build a User-Agent.


def user_agent_for(contact: str) -> str:
    if not contact or "@" not in contact:
        raise ValueError(f"contact must be a reachable address, got {contact!r}")
    return USER_AGENT_TEMPLATE.format(contact=contact)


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
# T18: the modern probe (era-aware ladder for the 2026-07-28 protocol revision)
# was derived from spec text alone and has never been validated against a live
# implementation of that revision - keep it OFF until a lab test against a
# reference SDK is actually run and this flag is hand-flipped true. Gates both
# whether s2_probe ever sends it and whether s3_classify's fixtures matter.
MODERN_PROBE_ENABLED = False
# Deliberately outside any real MCP-Protocol-Version calendar value, so a
# compliant modern-era server MUST reject with 400 + UnsupportedProtocolVersionError
# before it ever dispatches the method - a pure existence probe.
MODERN_PROBE_IMPOSSIBLE_VERSION = "2099-12-31"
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
