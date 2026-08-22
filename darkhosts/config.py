"""Static configuration for the recon pipeline. No network calls here."""
import math
import os
import pathlib

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent
# DARKHOSTS_RUN_DIR redirects every stage file and the stage-6 output somewhere
# else, so a LIVE partial run (a smoke test over a handful of harvested names)
# cannot clobber the frozen census in data/. --dry-run has DRYRUN_DIR for the
# offline case; this is the same protection for a run that really does probe.
_RUN_DIR = os.environ.get("DARKHOSTS_RUN_DIR")
DATA_DIR = _RUN_DIR or str(BASE_DIR / "data")
OUT_DIR = _RUN_DIR or str(BASE_DIR / "out")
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
# Path walks in flight at once. A walk is sequential with PER_HOST_DELAY between
# its own requests, but that alone does NOT bound what one host sees: a target is
# an (authority, port) pair, and the Censys seed cross-multiplies names by
# services, so thousands of targets can share one machine (measured:
# 46.62.235.178 backs 2,000 of the 18,838). s2_probe's _HostGate therefore takes
# a per-server lock and a per-address lane BEFORE this semaphore - 25 slots can
# never be 25 concurrent requests to the same box, and a target queued on a busy
# address does not sit on a slot while it waits.
PROBE_CONCURRENCY = 25
# Requests allowed in flight against ONE address. The lock above is keyed on the
# address alone, which is right when an address is a machine and wrong when it is
# a shared SNI frontend: measured on the web-property arm, 142.250.75.147 backs
# 1,855 distinct hostnames and 188.114.96.7 backs 1,295, so 40% of that run
# serialises behind four addresses that are not four servers. Splitting the lock
# to (address, authority) and capping the address with a semaphore of this width
# keeps "one request at a time per SERVER" exact while letting a frontend carry
# several names at once.
# 1 == today's behaviour exactly (a 1-permit semaphore serialises what the old
# single lock serialised), so this ships dark. Raise it only deliberately: names
# behind one CDN may share a hidden origin, so W is the amplification ceiling.
LANE_WIDTH = 1
PER_HOST_DELAY = 1.0  # seconds, minimum gap between requests to the same host
# Concurrent `claude` subprocesses in the LLM stage. Each is a heavyweight CLI
# process, so keep this modest; the calls are blocking I/O parallelised by threads.
LLM_CONCURRENCY = 1
HTTP_TIMEOUT = 10  # seconds

# RDAP fans out over hundreds of registries but NOT evenly: on this census
# .com is 39.9% of all registrable domains and every one of those hits a single
# Verisign endpoint. HTTP_RATE_LIMIT is a global cap and cannot see that, so a
# second, much lower cap applies per endpoint. 2/s puts the .com lane at ~73
# minutes for a full de-gated pass, which is fine for a nightly job and stays
# far inside polite for the server actually receiving it.
RDAP_RATE_PER_REGISTRY = 2  # requests/sec, per registry endpoint

# Pinned, so the census cannot silently inherit whatever nameserver the machine's
# network hands it. A resolver that synthesises A records instead of answering
# NXDOMAIN (ISP "search help", captive portals, some corporate DNS) makes every
# dark name look alive: the dark lane empties, the run completes cleanly, and
# "nothing is dark" becomes indistinguishable from "the resolver lied". Both
# defaults are unfiltered and answer NXDOMAIN honestly.
#
# Deliberately NOT Quad9 or any filtering resolver: those return NXDOMAIN for
# domains on a threat list, which would turn a blocklisted-but-registered MCP
# host into a dark name and can reach RDAP_UNREGISTERED. Given the population
# this tool scans, that is not a hypothetical.
#
# DARKHOSTS_DNS_NAMESERVERS="" falls back to /etc/resolv.conf for anyone who
# needs split-horizon; the NXDOMAIN floor check below still applies.
DNS_NAMESERVERS = [s.strip() for s in os.environ.get(
    "DARKHOSTS_DNS_NAMESERVERS", "1.1.1.1,8.8.8.8").split(",") if s.strip()]

# Below this many resolved names, "zero NXDOMAIN" is unremarkable and we stay
# quiet. Measured base rate is 2.2% (484 of 22,506 host observations across both
# 2026-08-22 arms), so P(zero | 500 names) is about 0.978**500 = 1.4e-5.
NXDOMAIN_FLOOR_SAMPLE = 500

# De-gate stage 4's platform lane: also judge names that STILL RESOLVE but whose
# CNAME target matches a known platform. That is the classic subdomain takeover,
# which host_dark_reason (NO_DNS / DANGLING_CNAME only) cannot see at all -
# platforms.json carries a `confirmation: body` mode for 26 of 63 entries that
# the gate could never reach. Measured cost: 243 GETs, and each one goes to the
# PLATFORM's hostname, never the customer domain, so this adds no exposure to a
# third-party victim. This lane is mechanism A: the name reached the platform by
# CNAME, so stage 4 judges it on `claim_custom_domain`.
DEGATE_PLATFORM_LANE = True

# The THIRD population: names that ARE the tenant (foo.workers.dev, no CNAME).
# 1,600 names, 1,038 MCP-positive. This lane is mechanism B - nobody has to
# attach a foreign name, the attacker just re-registers the slot - so stage 4
# judges it on `claim_tenant_slot`, and most of platforms.json is `null` there,
# which means most of these names come out as review rather than as a verdict.
# Off by default because checking one means a GET to a host that is currently
# ALIVE - a change in kind from "at most one GET per dark candidate", not just
# in volume. Turn on deliberately, not by drifting.
DEGATE_DIRECT_TENANTS = False

# One GET to the NAME UNDER TEST for a resolving name whose CNAME points at a
# body-confirmable platform we also believe is claimable this way
# (`claim_custom_domain: true`). 243 names: Vercel 155, Heroku 49,
# GitHub Pages 27, Azure App Service 11, ngrok 1 - of which Azure App Service is
# now `claim_custom_domain: false` (Azure binds a custom hostname only to the
# app the record already points at) and is no longer fetched. The other 2,122
# names on vendored patterns are `confirmation: manual` and never were.
#
# This is a deliberate widening of the footprint, authorised for this research.
# A dark candidate's GET lands on a platform ingress because nothing is running;
# these hosts ARE running and serving somebody's users. What buys the widening is
# that no smaller request answers the question: the CNAME target is a shared
# ingress (cname.vercel-dns.com fronts every Vercel custom domain) and says the
# same thing about claimed and abandoned names alike. Only the name's own Host
# header makes the platform answer about that name. Assuming otherwise published
# 128 live sites as takeoverable.
#
# Still one GET, GET / only, no retries, global rate limit, sequential judging.
DEGATE_LIVE_HOST_GET = True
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
# T18: there is deliberately NO MODERN_PROBE_ENABLED gate any more - the
# modern-era probe always runs, first, on every path. It was gated while it
# existed only on paper; it has since been validated end to end against a real
# implementation of the revision (mcp-research/experiments/mcp-fingerprints/
# testmcp-2026: python-sdk v2, `mcp` 2.0.0, LATEST_PROTOCOL_VERSION ==
# "2026-07-28", bound to 127.0.0.1 only). Without it the census is structurally
# blind to the current revision, which removed the initialize handshake the
# whole legacy ladder is built on. See _probe_modern for the request itself.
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
