"""T19: second-vantage re-probe - separate "blocks our ASN" from "actually down".

Pure analysis over capture-shaped records (see s2_probe._capture_record) - it
adds NO new outbound primitive, on purpose: a second vantage is a second
vantage *by definition*, so this repo's own single egress can never produce
one no matter what code runs here. The real re-probe is an operator re-running
the already-sanctioned `s2_probe.run(reprobe_failures=True, contact=...)` from
a genuinely different network/ASN at a different time of day - same
--contact, same throttle, nothing bypassed - then handing the resulting
captures to `summarize_second_vantage` below.

A dead host never reaches an HTTP response at all - it fails at the tcp/tls
layer with `error` set (ConnectTimeout/ConnectError), and that is preserved
verbatim, never reattributed to a WAF. A WAF/CDN edge answers with a real,
fingerprintable HTTP response instead; which exact signature it carries
decides whether it is an outright block (Cloudflare) or a routing/attribution
problem (ALB/CloudFront/Vercel) that belongs in T17's queue, never in a
liveness result either way.
"""
import random

MIN_SAMPLE_SIZE = 100

RECOVERED = "RECOVERED"
INDETERMINATE_WAF = "INDETERMINATE_WAF"
CDN_ROUTING_403 = "CDN_ROUTING_403"
NETWORK_UNREACHABLE = "NETWORK_UNREACHABLE"


def _headers_lower(capture):
    return {k.lower(): (v or "") for k, v in (capture.get("headers") or {}).items()}


def classify_second_vantage_capture(capture):
    """One capture from a second-vantage re-probe -> RECOVERED /
    INDETERMINATE_WAF / CDN_ROUTING_403 / NETWORK_UNREACHABLE. Never mutates
    `capture` - the original `error`/`layer_reached` stay on the record for
    whoever reads it next."""
    if capture.get("layer_reached") != "http":
        return NETWORK_UNREACHABLE

    status = capture.get("http_status")
    headers = _headers_lower(capture)
    body = (capture.get("body_snippet") or "").lower()
    server = headers.get("server", "").lower()

    if status == 403 and "cf-ray" in headers:
        return INDETERMINATE_WAF
    if "just a moment" in body:
        return INDETERMINATE_WAF
    if status == 403 and "awselb" in server:
        return CDN_ROUTING_403
    if status == 403 and "cloudfront" in server:
        return CDN_ROUTING_403
    if status == 429 and "vercel" in server:
        return CDN_ROUTING_403

    return RECOVERED


def sample_targets(unreachable_target_ids, sample_size=MIN_SAMPLE_SIZE, seed=0):
    """A random, reproducible sample of at least MIN_SAMPLE_SIZE target ids to
    hand an operator for a second-vantage re-probe - a handful of recoveries
    out of ten proves nothing, so the floor is enforced, not just suggested."""
    if sample_size < MIN_SAMPLE_SIZE:
        raise ValueError(f"sample_size must be >= {MIN_SAMPLE_SIZE}, got {sample_size}")
    pool = list(unreachable_target_ids)
    if len(pool) <= sample_size:
        return pool
    return random.Random(seed).sample(pool, sample_size)


def summarize_second_vantage(captures_by_target_id):
    """captures_by_target_id: {target_id: capture} - one representative
    second-vantage capture per sampled target. Returns the recovery rate as
    the instrument's own error bar (never a liveness finding by itself) plus
    the attribution queue CDN/ALB routing 403s feed into T17 - never counted
    as recovered nor as dead."""
    outcomes = {RECOVERED: [], INDETERMINATE_WAF: [], CDN_ROUTING_403: [], NETWORK_UNREACHABLE: []}
    for target_id, capture in captures_by_target_id.items():
        outcomes[classify_second_vantage_capture(capture)].append(target_id)

    sample_size = len(captures_by_target_id)
    recovered = len(outcomes[RECOVERED])
    return {
        "sample_size": sample_size,
        "recovered": recovered,
        "recovery_rate": recovered / sample_size if sample_size else 0.0,
        "indeterminate_waf": len(outcomes[INDETERMINATE_WAF]),
        "cdn_routing_403": len(outcomes[CDN_ROUTING_403]),
        "network_unreachable": len(outcomes[NETWORK_UNREACHABLE]),
        "attribution_queue": sorted(outcomes[CDN_ROUTING_403]),
    }
