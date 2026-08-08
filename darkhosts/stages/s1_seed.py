"""Stage 1: normalize a shodan-download NDJSON export into seed records.

Reads gzipped or plain NDJSON (one Shodan banner dict per line), streaming
line by line, and dedupes by (ip, port). Keeps what stage 2 needs (hostnames,
the ssl/cert subtree) plus a `meta` dict of context fields (org/isp/asn/cloud/
tags/product/...) that are already present on every raw line for free - used
downstream for hosting-composition and maintenance-neglect analysis, never
for a new network call. `observed_at` is Shodan's own observation timestamp
(the "darkness clock" input), not the time this stage happens to run.
"""
import gzip
import json
import logging

from .. import config
from ..util_io import write_stage

logger = logging.getLogger(__name__)

HONEYPOT_TAG = "honeypot"
EOL_TAG = "eol-product"


def _open_lines(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt")
    return open(path)


def _meta(rec):
    http = rec.get("http") or {}
    tags = rec.get("tags") or []
    return {
        "timestamp": rec.get("timestamp"),
        "org": rec.get("org"),
        "isp": rec.get("isp"),
        "asn": rec.get("asn"),
        "cloud": rec.get("cloud"),
        "tags": tags,
        "domains": rec.get("domains") or [],
        "product": rec.get("product"),
        "http_server": http.get("server"),
        "http_headers_hash": http.get("headers_hash"),
        "http_title": http.get("title"),
        "shodan_ptr": (rec.get("_shodan") or {}).get("ptr"),
        "eol_product": EOL_TAG in tags,
    }


def _is_honeypot(rec):
    return any(HONEYPOT_TAG in t for t in (rec.get("tags") or []))


def run(input_path, output_path=None, drop_honeypots=True):
    output_path = output_path or config.STAGE_FILES["01"]

    seen = {}
    dropped_keys = set()
    lines_read = 0
    malformed = 0
    dropped_honeypots = 0

    with _open_lines(input_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            lines_read += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue

            ip = rec.get("ip_str") or rec.get("ip")
            port = rec.get("port")
            if ip is None or port is None:
                malformed += 1
                continue

            key = (str(ip), port)
            if key in dropped_keys:
                continue

            timestamp = rec.get("timestamp")
            if key in seen:
                existing = seen[key]
                if timestamp and (not existing["observed_at"] or timestamp > existing["observed_at"]):
                    existing["observed_at"] = timestamp
                continue

            if drop_honeypots and _is_honeypot(rec):
                dropped_keys.add(key)
                dropped_honeypots += 1
                continue

            seen[key] = {
                "ip": str(ip),
                "port": port,
                "hostnames": rec.get("hostnames") or [],
                "ssl": rec.get("ssl") or {},
                "baseline_evidence": "medium: banner session-id leak",
                "observed_at": timestamp,
                "meta": _meta(rec),
            }

    records = list(seen.values())
    logger.info(
        "stage 1 seed: %d lines read -> %d unique targets (%d malformed skipped, "
        "%d honeypot-tagged dropped)",
        lines_read, len(records), malformed, dropped_honeypots,
    )
    if lines_read and not records:
        logger.warning(
            "stage 1 seed: 0 unique targets from %d lines read - "
            "check the export isn't empty or entirely malformed",
            lines_read,
        )

    write_stage(output_path, records)
    return records
