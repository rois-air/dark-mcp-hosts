"""Stage 1: normalize one or more seed sources into target records, re-keyed
on (authority, port) instead of (ip, port) - see darkhosts.adapters for why.

Every source is offline: "fetch it yourself, hand s1 the file" (a Shodan
download export, a `censys search --streaming` NDJSON pull,
dark-mcp-domains' cached crt.sh output, a saved registry page). Fans out then merges: each adapter emits one raw target per usable
name (or one ip-target when a record has none), and merging by target_id
here is what collapses a name seen by two sources - or fanned out from
several raw Shodan lines - into one record with a unioned sources list.
"""
import logging
import os

from .. import adapters, config
from ..util_io import write_stage

logger = logging.getLogger(__name__)


def run(input_path=None, output_path=None, drop_honeypots=True,
        crtsh_path=None, registry_path=None, censys_path=None, stats_path=None,
        censys_web_paths=None, registry_scrape_path=None):
    output_path = output_path or config.STAGE_FILES["01"]
    # Sibling of output_path by default (not unconditionally config.SEED_STATS_FILE):
    # an explicit output_path (as every test passes) must not silently also write
    # into the real data/ directory.
    stats_path = stats_path or os.path.join(os.path.dirname(output_path), "01_seed_stats.json")

    merged = {}
    stats = {"dropped_honeypots": 0}

    def _add_all(raw_targets):
        for target in raw_targets:
            key = target["target_id"]
            merged[key] = (
                adapters.merge_targets(merged[key], target) if key in merged else target
            )

    sources_run = []
    if input_path:
        _add_all(adapters.shodan_export(input_path, drop_honeypots=drop_honeypots, stats=stats))
        sources_run.append("shodan")
    if censys_path:
        _add_all(adapters.censys_export(censys_path, drop_honeypots=drop_honeypots,
                                        stats=stats))
        sources_run.append("censys")
    if censys_web_paths:
        _add_all(adapters.censys_web_names(censys_web_paths))
        sources_run.append("censys_web")
    if crtsh_path:
        _add_all(adapters.crtsh_domains(crtsh_path))
        sources_run.append("crtsh")
    if registry_path:
        _add_all(adapters.mcp_registry(registry_path))
        sources_run.append("registry")
    if registry_scrape_path:
        _add_all(adapters.registry_scrape(registry_scrape_path))
        sources_run.append("registry_scrape")

    records = sorted(merged.values(), key=lambda t: t["target_id"])
    logger.info(
        "stage 1 seed: %d unique targets from source(s) %s",
        len(records), sources_run or "(none)",
    )
    if sources_run and not records:
        logger.warning(
            "stage 1 seed: 0 unique targets from source(s) %s - "
            "check the export(s) aren't empty or entirely malformed",
            sources_run,
        )

    write_stage(output_path, records)
    write_stage(stats_path, stats)
    return records
