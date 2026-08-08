"""Stage 2b: targeted attribution pass over the unlocated / OAuth queues (T17).

The seed's CORS banner says "this deployment speaks MCP somewhere", never
"this URL is the endpoint" - two harvests already sit in 02_captures.jsonl at
zero extra cost, and one cheap request can turn a server into its own proof.
Runs only over specific queues built from the existing census, never the
whole thing.

Every outbound request here goes through s2_probe.py's own primitives
(probe_wellknown / _probe_post) - this module constructs no httpx client and
calls no send/get/post of its own, so the CLAUDE.md footprint bound (probe +
one dark-candidate GET) still holds: this is the MCP probe locating the
endpoint the first walk missed, not a new lane.

Explicitly NOT implemented, per T17's own measurement: an OPTIONS preflight
sweep (identical Allow-Methods/Expose-Headers/Allow-Headers on proof and
non-proof paths for 802/1,005 measurable targets), body-path-hint discovery
(~5 genuine hints out of 366 "hints", the rest are our own probe path echoed
back), or any robots.txt/sitemap fetch (no such mechanism exists).
"""
import asyncio
import collections
from urllib.parse import urlsplit

from .. import config
from ..mcp_scanner_bridge import load as _load_mcp_scanner
from ..util_io import append_jsonl, read_jsonl
from ..util_net import TokenBucket
from .s2_probe import _capture_record, _probe_post, _scheme_for_port, probe_wellknown
from .s3_classify import PROOF, RM_RE, capture_evidence, parse_rfc9728, target_id_for_capture

_NO_DNS = {"status": "N/A", "a": [], "aaaa": [], "cname_chain": []}

# T17: an RFC 9728 well-known document lives at either of these two paths -
# the primer (server-declared, e.g. .../mcp) first, the bare path second.
WELLKNOWN_SUFFIXES = (
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-protected-resource",
)


def group_by_target(captures):
    grouped = collections.defaultdict(list)
    for c in captures:
        grouped[target_id_for_capture(c)].append(c)
    return grouped


def _headers_lower(c):
    return {k.lower(): (v or "") for k, v in (c.get("headers") or {}).items()}


def harvest_hints(grouped):
    """Zero-request cross-target harvest: every resource_metadata value seen
    on any capture's WWW-Authenticate header, keyed by the target that
    LEAKED it (not necessarily the target it names). Same-target self-
    attribution is s2_probe's own _harvest_oauth_path (T15, mid-walk,
    ignores any host but the emitting target's own); this is the cross-
    target case T15 deliberately deferred - a name-only source, or a
    different host on the same platform, can leak another target's
    endpoint."""
    hints = []
    for target_id, captures in grouped.items():
        for c in captures:
            if c.get("layer_reached") != "http":
                continue
            m = RM_RE.search(_headers_lower(c).get("www-authenticate", ""))
            if not m:
                continue
            url = m.group(1)
            implied = parse_rfc9728(url)
            implied_host, implied_path = implied if implied else (None, None)
            hints.append((target_id, url, implied_host, implied_path))
    return hints


def harvest_stats(hints):
    """The zero-request counts T17 asks be reported: targets leaking >=1
    resource_metadata value, how many distinct URLs/hostnames those values
    name, and how many carry an exact (non-root) endpoint path via the RFC
    9728 suffix rather than just the bare marker (which implies '/')."""
    by_target = collections.defaultdict(set)
    for target_id, url, _, _ in hints:
        by_target[target_id].add(url)
    urls = {url for _, url, _, _ in hints}
    hostnames = {h for _, url, _, _ in hints if (h := urlsplit(url).hostname)}
    path_suffixed_urls = {url for _, url, _, path in hints if path and path != "/"}
    return {
        "targets_with_resource_metadata": len(by_target),
        "distinct_urls": len(urls),
        "distinct_hostnames": len(hostnames),
        "path_suffixed_urls": len(path_suffixed_urls),
    }


def _probed_pairs_and_hosts(grouped):
    """Every (host, path) this census already has an HTTP-layer capture
    for, plus every host tried at all (regardless of path) - the two facts
    that separate 'never tried this hostname' from 'tried this hostname,
    never at this path'."""
    pairs = set()
    hosts_tried = set()
    for captures in grouped.values():
        for c in captures:
            host = c.get("host")
            if not host:
                continue
            hosts_tried.add(host)
            if c.get("layer_reached") == "http":
                pairs.add((host, c.get("path")))
    return pairs, hosts_tried


def build_attribution_queue(grouped):
    """RFC 9728-implied (host, path) pairs this census has never proved
    (T17 req 3): a POST-initialize candidate for each, tagged 'untried_host'
    (the hostname was never probed at all) or 'untried_path' (probed, just
    not at this exact path)."""
    hints = harvest_hints(grouped)
    probed_pairs, hosts_tried = _probed_pairs_and_hosts(grouped)
    seen = set()
    queue = []
    for _, _, host, path in hints:
        if not host or not path:
            continue
        key = (host, path)
        if key in seen or key in probed_pairs:
            continue
        seen.add(key)
        kind = "untried_host" if host not in hosts_tried else "untried_path"
        queue.append({"host": host, "path": path, "kind": kind})
    return sorted(queue, key=lambda q: (q["host"], q["path"]))


def _is_unlocated(captures):
    return not any(capture_evidence(c) & PROOF for c in captures)


def _dual_cors_signal(captures):
    """T17: an Access-Control-Expose-Headers (or -Allow-Headers) naming BOTH
    mcp-session-id AND www-authenticate - measured on 286 targets, none of
    them ultimately NOT_MCP. The single strongest attribution signal an
    unlocated target can carry."""
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        lowered = _headers_lower(c)
        for key in ("access-control-expose-headers", "access-control-allow-headers"):
            value = lowered.get(key, "").lower()
            if "mcp-session-id" in value and "www-authenticate" in value:
                return True
    return False


def _bare_401_no_challenge(captures):
    """A 401 with no WWW-Authenticate at all is no longer safe to read as
    negative (2026-11-25 relaxed the header from MUST to one-of) - only the
    well-known fetch resolves it (T17 req + AC4)."""
    return any(
        c.get("http_status") == 401 and not _headers_lower(c).get("www-authenticate")
        for c in captures
    )


def path_specific_challenge_path(captures):
    """T17 req 2: a WWW-Authenticate challenge answered on exactly one of a
    target's probed paths names that path as the endpoint outright, zero
    requests - 509 of 862 targets with a WWW-Authenticate emit it on
    exactly one path. Emitted on every path instead (global auth
    middleware - Metabase, phoenix-mcp; 199 of the 862) carries no locating
    information at all, so this returns None and the resource_metadata
    suffix must be used instead."""
    http_caps = [c for c in captures if c.get("layer_reached") == "http"]
    all_paths = {c.get("path") for c in http_caps}
    challenged = {c.get("path") for c in http_caps if _headers_lower(c).get("www-authenticate")}
    if len(challenged) == 1 and len(all_paths) > 1:
        return next(iter(challenged))
    return None


def build_wellknown_queue(grouped, limit=None):
    """T17 req 4: rank unlocated targets by attribution-signal strength -
    the dual CORS-expose signal outranks a bare unchallenged 401 - and cap
    to the pilot cohort (default config.WELLKNOWN_PILOT_LIMIT) so the
    highest-prior queue is covered before any of the remaining backlog.
    Deterministic tie-break by target_id so the pilot is reproducible. A
    target whose challenge already names its own path (req 2) is skipped -
    it is already self-located for free, no fetch needed."""
    limit = config.WELLKNOWN_PILOT_LIMIT if limit is None else limit
    scored = []
    for target_id, captures in grouped.items():
        if not _is_unlocated(captures):
            continue
        if path_specific_challenge_path(captures):
            continue
        dual = _dual_cors_signal(captures)
        bare401 = _bare_401_no_challenge(captures)
        if not (dual or bare401):
            continue
        host = next((c["host"] for c in captures if c.get("host")), None)
        if not host:
            continue
        scored.append((0 if dual else 1, target_id, host))
    scored.sort()
    return [{"target_id": t, "host": h} for _, t, h in scored[:limit]]


async def _fetch_wellknown_for(target_id, host, port, client, user_agent, bucket,
                                sleep_fn, output_path, existing_pairs, insecure_client):
    """At most config.MAX_WELLKNOWN_REQUESTS_PER_TARGET GETs, stopping early
    once a non-error reply is seen - the point is to locate the document,
    not to probe both paths unconditionally."""
    scheme = _scheme_for_port(port)
    made = 0
    for suffix in WELLKNOWN_SUFFIXES[:config.MAX_WELLKNOWN_REQUESTS_PER_TARGET]:
        if (host, suffix) in existing_pairs:
            continue
        if made:
            await sleep_fn(config.PER_HOST_DELAY)
        url = f"{scheme}://{host}:{port}{suffix}"
        result = await probe_wellknown(client, url, user_agent, bucket,
                                       host_header=host, sni=host,
                                       insecure_client=insecure_client)
        made += 1
        record = _capture_record(target_id, None, port, host, suffix, "GET",
                                 result["layer_reached"], _NO_DNS,
                                 result["http_status"], result["headers"],
                                 result["body_snippet"], result["tier"],
                                 result["error"], result["cert_valid"])
        append_jsonl(output_path, record)
        existing_pairs.add((host, suffix))
        if result["layer_reached"] == "http" and result["http_status"] and result["http_status"] < 400:
            break
    return made


async def _probe_attribution_pair(item, client, user_agent, mcp_scanner, bucket,
                                  output_path, existing_pairs):
    """One POST initialize at an RFC 9728-implied (host, path) this census
    never proved. Port 443: every hint comes from a TLS-banner-seeded
    census, and RFC 9728 implies a path, never a scheme/port."""
    host, path = item["host"], item["path"]
    port = 443
    scheme = _scheme_for_port(port)
    url = f"{scheme}://{host}:{port}{path}"
    result = await _probe_post(client, url, user_agent, mcp_scanner, host, bucket,
                               host_header=host, sni=host)
    record = _capture_record(f"{host}:{port}", None, port, host, path, "POST",
                             result["layer_reached"], _NO_DNS,
                             result["http_status"], result["headers"],
                             result["body_snippet"], result["tier"],
                             result["error"], result["cert_valid"])
    append_jsonl(output_path, record)
    existing_pairs.add((host, path))
    return record


def run(input_path=None, output_path=None, contact=None, client=None, sleep_fn=None,
        insecure_client=None, pilot_limit=None):
    """Read the existing census, harvest offline, then issue the small,
    capped set of new requests the harvest justifies. `client` is REQUIRED
    (never constructed here) - this module owns no httpx client of its own,
    so the outbound-primitive confinement in test_detection_only needs no
    exception for a second file; every real request runs through
    s2_probe.py's own, already-throttled/contact-UA'd primitives."""
    if not contact:
        raise ValueError(
            "stage 2b issues attribution requests and requires --contact; none was given"
        )
    if client is None:
        raise ValueError("stage 2b requires an injected HTTP client (owns none of its own)")

    input_path = input_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["02"]
    sleep_fn = sleep_fn or asyncio.sleep
    user_agent = config.user_agent_for(contact)
    mcp_scanner = _load_mcp_scanner()

    captures = read_jsonl(input_path)
    grouped = group_by_target(captures)
    existing_pairs, _ = _probed_pairs_and_hosts(grouped)

    attribution_queue = build_attribution_queue(grouped)
    wellknown_queue = build_wellknown_queue(grouped, limit=pilot_limit)
    bucket = TokenBucket(config.HTTP_RATE_LIMIT)

    async def _main():
        attribution_made = 0
        for item in attribution_queue:
            if (item["host"], item["path"]) in existing_pairs:
                continue
            await _probe_attribution_pair(item, client, user_agent, mcp_scanner, bucket,
                                          output_path, existing_pairs)
            attribution_made += 1
            await sleep_fn(config.PER_HOST_DELAY)

        wellknown_made = 0
        for item in wellknown_queue:
            wellknown_made += await _fetch_wellknown_for(
                item["target_id"], item["host"], 443, client, user_agent, bucket,
                sleep_fn, output_path, existing_pairs, insecure_client)
            await sleep_fn(config.PER_HOST_DELAY)

        return attribution_made, wellknown_made

    attribution_made, wellknown_made = asyncio.run(_main())
    return {
        "attribution_queue_size": len(attribution_queue),
        "attribution_requests_made": attribution_made,
        "wellknown_queue_size": len(wellknown_queue),
        "wellknown_requests_made": wellknown_made,
    }
