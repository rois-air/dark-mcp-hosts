"""Stage 1: normalize a shodan-download NDJSON export into seed records.

Reads gzipped or plain NDJSON (one Shodan banner dict per line), streaming
line by line, and dedupes by (ip, port). Keeps only what stage 2 needs:
hostnames and the ssl/cert subtree the MCP-Scanner graders read straight off
the raw Shodan shape.
"""
import gzip
import json
import logging

from .. import config
from ..util_io import write_stage

logger = logging.getLogger(__name__)


def _open_lines(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt")
    return open(path)


def run(input_path, output_path=None):
    output_path = output_path or config.STAGE_FILES["01"]

    seen = {}
    lines_read = 0
    malformed = 0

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
            if key in seen:
                continue
            seen[key] = {
                "ip": str(ip),
                "port": port,
                "hostnames": rec.get("hostnames") or [],
                "ssl": rec.get("ssl") or {},
                "baseline_evidence": "medium: banner session-id leak",
            }

    records = list(seen.values())
    logger.info(
        "stage 1 seed: %d lines read -> %d unique targets (%d malformed skipped)",
        lines_read, len(records), malformed,
    )
    if lines_read and not records:
        logger.warning(
            "stage 1 seed: 0 unique targets from %d lines read - "
            "check the export isn't empty or entirely malformed",
            lines_read,
        )

    write_stage(output_path, records)
    return records
