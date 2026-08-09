"""Generator for T19's committed second-vantage demonstration fixture -
offline, run by hand (mirrors T16/T20/T22/T23's own generate_*.py precedent).

No real second-vantage re-probe exists anywhere reachable in this
environment (same REFERENCE-FIRST gap T23 hit for CT data): this dev sandbox
has exactly one network egress, and a second vantage is a second vantage by
definition, so nothing run here could ever produce one. This fixture is a
synthetic-but-scale-matched (>=100, the story's own floor) set of capture-
shaped records exercising every signature the story cites - Cloudflare
cf-ray, a "Just a moment..." challenge body, awselb/CloudFront 403s, a
Vercel 429, and both network-layer error names - so the T19 classifier and
its FINDINGS.md demonstration numbers are backed by something real (this
committed, regeneratable JSON), not hand-typed integers.

Deterministic (a plain counter, no randomness/uuid) so the committed JSON is
reproducible byte-for-byte from this script. Target ids are synthetic
("synthetic-NNN") on purpose - no real hostname or IP belongs in a committed
fixture (see t21_reference/README.md's own rule).
"""
import json
import os

HERE = os.path.dirname(__file__)

# 40 recovered + 30 WAF + 20 CDN-routing + 30 network-unreachable = 120,
# comfortably over the story's 100-target floor.
N_RECOVERED = 40
N_WAF_CF_RAY = 15
N_WAF_CHALLENGE_BODY = 15
N_CDN_AWSELB = 7
N_CDN_CLOUDFRONT = 7
N_CDN_VERCEL_429 = 6
N_NET_CONNECT_TIMEOUT = 15
N_NET_CONNECT_ERROR = 15


def _target_id(prefix, i):
    return f"synthetic-{prefix}-{i:03d}"


def build_captures():
    captures = {}
    i = 0

    for _ in range(N_RECOVERED):
        i += 1
        captures[_target_id("recovered", i)] = {
            "layer_reached": "http", "http_status": 200,
            "headers": {"Server": "nginx"}, "body_snippet": "ok", "error": None,
        }

    for _ in range(N_WAF_CF_RAY):
        i += 1
        captures[_target_id("waf-cfray", i)] = {
            "layer_reached": "http", "http_status": 403,
            "headers": {"Server": "cloudflare", "CF-RAY": f"{i:016x}-LAX"},
            "body_snippet": "Attention Required! | Cloudflare", "error": None,
        }

    for _ in range(N_WAF_CHALLENGE_BODY):
        i += 1
        captures[_target_id("waf-challenge", i)] = {
            "layer_reached": "http", "http_status": 403,
            "headers": {"Server": "cloudflare"},
            "body_snippet": "Just a moment...please wait while we verify your browser",
            "error": None,
        }

    for _ in range(N_CDN_AWSELB):
        i += 1
        captures[_target_id("cdn-awselb", i)] = {
            "layer_reached": "http", "http_status": 403,
            "headers": {"Server": "awselb/2.0"}, "body_snippet": "", "error": None,
        }

    for _ in range(N_CDN_CLOUDFRONT):
        i += 1
        captures[_target_id("cdn-cloudfront", i)] = {
            "layer_reached": "http", "http_status": 403,
            "headers": {"Server": "CloudFront"}, "body_snippet": "", "error": None,
        }

    for _ in range(N_CDN_VERCEL_429):
        i += 1
        captures[_target_id("cdn-vercel", i)] = {
            "layer_reached": "http", "http_status": 429,
            "headers": {"Server": "Vercel"}, "body_snippet": "", "error": None,
        }

    for _ in range(N_NET_CONNECT_TIMEOUT):
        i += 1
        captures[_target_id("net-timeout", i)] = {
            "layer_reached": "tcp", "http_status": None,
            "headers": {}, "body_snippet": None, "error": "ConnectTimeout",
        }

    for _ in range(N_NET_CONNECT_ERROR):
        i += 1
        captures[_target_id("net-connecterror", i)] = {
            "layer_reached": "tcp", "http_status": None,
            "headers": {}, "body_snippet": None, "error": "ConnectError",
        }

    return captures


def main():
    with open(os.path.join(HERE, "reprobe_sample.json"), "w") as f:
        json.dump(build_captures(), f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
