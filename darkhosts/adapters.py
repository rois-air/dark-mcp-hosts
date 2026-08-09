"""T16: multi-source seed adapters, re-keyed on (authority, port) instead of
(ip, port).

(ip, port) is the wrong identity: one name can appear on many IPs (a moved
deployment, a load balancer) and one IP can carry many names, so grouping by
IP either double-counts or masks a dead name behind a live sibling vhost. A
"target" from here on is one authority (a name, or a bare IP when no usable
name exists) at one port; connect_ips just records where a name-target has
historically been reachable.

Three plain adapter functions, one per source, dispatched from the ADAPTERS
dict literal below - no plugin registry, no ABC, no entry_points, no
pydantic. Every adapter takes a local file path: stage 1 stays fully offline
("fetch it yourself, hand s1 the file"), which is what keeps
LIVE_STAGES_NEEDING_CONTACT at {2, 4} and the no-network-at-import guard
green even with three sources feeding it.

Do NOT pre-resolve names to reverse-map them onto seed IPs here: for a PaaS
tenant the IP is shared and carries no attribution information, and stage 2
already resolves + records DNS at probe time - a duplicate resolution here
would just be wasted, uncached network.
"""
import gzip
import ipaddress
import json
import logging
import re
from urllib.parse import urlsplit

from . import mcp_scanner_bridge

logger = logging.getLogger(__name__)

HONEYPOT_TAG = "honeypot"
EOL_TAG = "eol-product"

# crt.sh has no header-scoped filter either; this is the sibling project's own
# query, recorded here only as source provenance for T16's merged sources list.
# T23: this exact %mcp% infix pattern is now a documented dead end for the
# PaaS tier (see FINDINGS.md) - crt.sh's current backend indexes a hostname
# as one whole FTS lexeme, so an infix match like this can't even run against
# it anymore. Kept here unmodified as historical provenance only; this
# project never re-issues it and never builds on it. The only crt.sh queries
# this project's own code runs are the two narrow, EXACT-cluster ones below.
CRTSH_QUERY = "https://crt.sh/?identity=%25mcp%25&output=json"
REGISTRY_QUERY = "https://registry.modelcontextprotocol.io/v0/servers?version=latest"

# T23: the only two CT queries that pay for the PaaS tier - both a fixed
# prefix/suffix cluster, never a general infix scan. 52 of 56 real PaaS MCP
# hostnames from the registry have zero CT certs at all (a shared wildcard
# cert never puts the tenant name in a public log), so there is no PaaS CT
# pipeline to build; these two clusters are the freebies that remain. Like
# crtsh_domains, neither is fetched live from here - "fetch it yourself, hand
# s1 the file".
FLYDEV_CLUSTER_QUERY = "https://crt.sh/?q=svc.mcp-%25.fly.dev&output=json"
FLYDEV_CLUSTER_SAMPLE_NOTE = (
    "266 names found in a 60,000-cert sample of >=200,000 certificates (2026-08 measurement)"
)
PAGES_DEV_QUERY = "https://crt.sh/?q=%25mcp%25.pages.dev&output=json"

_FLYDEV_CLUSTER_RE = re.compile(r"^svc\.mcp-[0-9a-f-]+\.fly\.dev$", re.I)
_PAGES_DEV_RE = re.compile(r"^[a-z0-9.-]*mcp[a-z0-9.-]*\.pages\.dev$", re.I)

# Measured 2026-08-07 (see prd.json T16): 886 of the registry's 8,037 distinct
# remote hostnames sit on one of these platform-subdomain suffixes, versus
# ZERO in the Shodan seed. up.railway.app (not bare railway.app) is
# deliberate - that's Railway's actual tenant-subdomain pattern.
PAAS_SUFFIXES = (
    ".vercel.app", ".herokuapp.com", ".fly.dev", ".up.railway.app",
    ".onrender.com", ".workers.dev", ".netlify.app", ".run.app",
    ".trycloudflare.com", ".azurewebsites.net", ".pages.dev",
    ".replit.app", ".hf.space", ".azurecontainerapps.io", ".modal.run",
)

# A tunnel hostname's identity is deliberately short-lived - NXDOMAIN or a
# refused connect on one is normal operation, not abandonment, so it must
# never feed a takeover verdict.
_EPHEMERAL_MARKERS = ("trycloudflare.com", "ngrok")

# Kept local (not imported from MCP-Scanner's private _HOST_JUNK/
# _CLOUD_PTR_SUFFIXES) so this project's seed identity doesn't depend on a
# sibling project's underscored internals - these are the same values,
# hand-copied once.
_HOST_JUNK = {"localhost", "sni-support-required-for-valid-ssl"}
_CLOUD_PTR_SUFFIXES = (
    ".amazonaws.com", ".googleusercontent.com", ".vultrusercontent.com",
    ".cloudapp.azure.com", ".cloud.digitalocean.com", ".your-server.de",
    ".clients.your-server.de", ".bc.googleusercontent.com",
)


def is_ip_literal(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_ephemeral_tunnel(hostname):
    """Cloudflare quick tunnels and ngrok endpoints: real MCP traffic can sit
    behind one, but the hostname itself is a rotating lease, not a domain
    anyone owns or lets lapse - excluded from darkness/takeover verdicts."""
    h = (hostname or "").lower()
    return any(marker in h for marker in _EPHEMERAL_MARKERS)


def paas_suffix(hostname):
    h = (hostname or "").lower()
    for suffix in PAAS_SUFFIXES:
        if h.endswith(suffix):
            return suffix.lstrip(".")
    return None


def _dedup(seq):
    seen = set()
    out = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def make_target(authority, port, kind, connect_ips=None, paths=None, aliases=None,
                 source=None, observed_at=None, evidence=None, query=None,
                 meta=None, ssl=None):
    return {
        "target_id": f"{authority}:{port}",
        "authority": authority,
        "port": port,
        "kind": kind,
        "connect_ips": list(connect_ips or []),
        "paths": list(paths or []),
        "aliases": list(aliases or []),
        "sources": [{"source": source, "observed_at": observed_at,
                     "evidence": evidence, "query": query}],
        "meta": dict(meta or {}),
        "ssl": ssl,
    }


def merge_targets(a, b):
    """Union sources/connect_ips/aliases/paths; keep the first non-empty ssl;
    shallow-update meta without overwriting a non-null value already there -
    so whichever source saw a field first keeps deciding it."""
    meta = dict(a.get("meta") or {})
    for key, value in (b.get("meta") or {}).items():
        if not meta.get(key) and value not in (None, [], {}):
            meta[key] = value
    return {
        "target_id": a["target_id"],
        "authority": a["authority"],
        "port": a["port"],
        "kind": a["kind"],
        "connect_ips": _dedup(a.get("connect_ips", []) + b.get("connect_ips", [])),
        "paths": _dedup(a.get("paths", []) + b.get("paths", [])),
        "aliases": _dedup(a.get("aliases", []) + b.get("aliases", [])),
        "sources": a.get("sources", []) + b.get("sources", []),
        "meta": meta,
        "ssl": a.get("ssl") or b.get("ssl"),
    }


# ---- Shodan -----------------------------------------------------------

def _open_lines(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt")
    return open(path)


def _is_honeypot(rec):
    return any(HONEYPOT_TAG in t for t in (rec.get("tags") or []))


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


def _usable_names(shodan_like):
    """Every real, distinct vhost name for one Shodan record: hostnames plus
    TLS cert SAN/CN names (MCP-Scanner's cert_names, already handling
    Shodan's backslash-escaped SAN blob), uncapped - MAX_HOSTS_PER_IP caps
    how many names get PROBED per IP, not how many are real. Junk (localhost,
    wildcards, template braces), IP literals, and cloud-PTR-generic names
    (they belong to the platform, not the deployer, and are never a
    registrable-domain takeover - see s4_takeover's own suffix list) are
    excluded so each survivor is a name someone could plausibly buy or claim.
    """
    mcp_scanner = mcp_scanner_bridge.load()
    names, seen = [], set()
    candidates = list(shodan_like.get("hostnames") or []) + mcp_scanner.cert_names(shodan_like)
    for raw in candidates:
        name = (raw or "").strip().lower().rstrip(".")
        if not name or "." not in name or "*" in name or "{" in name:
            continue
        if is_ip_literal(name) or name in _HOST_JUNK:
            continue
        if name.endswith(_CLOUD_PTR_SUFFIXES):
            continue
        if name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def shodan_export(path, drop_honeypots=True, stats=None):
    """Fan a Shodan record with N usable names into N name-targets, each
    carrying that record's IP in connect_ips; a record with no usable name
    becomes one ip-target. Duplicate (ip, port) lines dedupe to the first
    occurrence (tracking the latest timestamp seen) before fan-out, same as
    T02's original dedup - multiple raw sightings of one target must not
    multiply into duplicate name-targets before s1's merge even runs.

    T20: honeypot-tagged records are free to filter (the tag is already in
    the download - no reason to pay for a Membership plan just for it) but
    the drop was previously silent past this function's own log line. `stats`
    is an optional out-param dict this fills in with `dropped_honeypots` so a
    caller (s1_seed) can carry the count into the run header.
    """
    seen = {}
    order = []
    lines_read = 0
    malformed = 0
    dropped_honeypots = 0

    with _open_lines(path) as f:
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
                existing = seen[key]
                ts = rec.get("timestamp")
                if ts and (not existing.get("timestamp") or ts > existing["timestamp"]):
                    existing["timestamp"] = ts
                continue

            if drop_honeypots and _is_honeypot(rec):
                dropped_honeypots += 1
                continue

            rec["ip_str"] = str(ip)
            seen[key] = rec
            order.append(key)

    targets = []
    for key in order:
        rec = seen[key]
        ip, port = key
        meta = _meta(rec)
        ssl = rec.get("ssl") or {}
        observed_at = rec.get("timestamp")
        evidence = "medium: banner session-id leak"
        names = _usable_names(rec)

        if not names:
            targets.append(make_target(
                authority=ip, port=port, kind="ip",
                source="shodan", observed_at=observed_at,
                evidence=evidence, query=None, meta=meta, ssl=ssl,
            ))
            continue

        for name in names:
            aliases = [n for n in names if n != name]
            targets.append(make_target(
                authority=name, port=port, kind="name",
                connect_ips=[ip], aliases=aliases,
                source="shodan", observed_at=observed_at,
                evidence=evidence, query=None, meta=meta, ssl=ssl,
            ))

    logger.info(
        "shodan_export: %d lines read -> %d unique (ip,port) -> %d fanned-out "
        "targets (%d malformed skipped, %d honeypot-tagged dropped)",
        lines_read, len(order), len(targets), malformed, dropped_honeypots,
    )
    if stats is not None:
        stats["dropped_honeypots"] = dropped_honeypots
    return targets


# ---- crt.sh (sibling project's cache, never fetched from here) --------

def crtsh_domains(path):
    """Read dark-mcp-domains' own cached stage-2 output
    ({"domains": [...]})  as a plain file path - this project never calls
    crt.sh itself (one owner per source). crt.sh has no IP or port
    information, so every target is name-only (empty connect_ips); stage 2
    lets httpx resolve it directly.
    """
    with open(path) as f:
        data = json.load(f)
    domains = data.get("domains") if isinstance(data, dict) else data

    targets = []
    for raw in domains or []:
        name = (raw or "").strip().lower().rstrip(".")
        if not name or "." not in name or "*" in name or "{" in name:
            continue
        if is_ip_literal(name):
            continue
        targets.append(make_target(
            authority=name, port=443, kind="name",
            source="crtsh", observed_at=None,
            evidence="certificate transparency name match", query=CRTSH_QUERY,
        ))
    return targets


def _ct_names(path):
    """Every distinct hostname in a locally-saved crt.sh JSON result - crt.sh's
    own output shape is a list of {"name_value": "...", ...} cert rows (one
    row per certificate, so a name can repeat across renewals; name_value can
    also carry several SANs newline-separated)."""
    with open(path) as f:
        data = json.load(f)
    names = set()
    for row in data or []:
        raw = row.get("name_value", "") if isinstance(row, dict) else (row or "")
        for name in raw.split("\n"):
            name = name.strip().lower().rstrip(".")
            if name:
                names.add(name)
    return names


def flydev_mcp_cluster(path):
    """T23's first permitted CT query: the svc.mcp-<uuid>.fly.dev cluster -
    an exact prefix/suffix cluster, never an infix scan. Report the count
    alongside FLYDEV_CLUSTER_SAMPLE_NOTE wherever this is surfaced (FINDINGS.md,
    a run header) - it is a sample, never presented as a full census."""
    names = sorted(n for n in _ct_names(path) if _FLYDEV_CLUSTER_RE.match(n))
    logger.info("flydev_mcp_cluster: %d names (%s)", len(names), FLYDEV_CLUSTER_SAMPLE_NOTE)
    return [
        make_target(
            authority=name, port=443, kind="name",
            source="crtsh_flydev_cluster", observed_at=None,
            evidence="certificate transparency: fly.dev mcp cluster",
            query=FLYDEV_CLUSTER_QUERY,
            meta={"paas_suffix": "fly.dev", "ct_sample_bound": FLYDEV_CLUSTER_SAMPLE_NOTE},
        )
        for name in names
    ]


def pages_dev_mcp(path):
    """T23's second and last permitted CT query: *mcp*.pages.dev. Cloudflare
    Pages is the one PaaS tier that CT can actually see (a per-project
    Let's Encrypt/Sectigo cert, project name in the SAN) - still a low-yield
    freebie (6 real registry endpoints), never a strategy to build on."""
    names = sorted(n for n in _ct_names(path) if _PAGES_DEV_RE.match(n))
    logger.info("pages_dev_mcp: %d names", len(names))
    return [
        make_target(
            authority=name, port=443, kind="name",
            source="crtsh_pages_dev", observed_at=None,
            evidence="certificate transparency: pages.dev mcp match",
            query=PAGES_DEV_QUERY,
            meta={"paas_suffix": "pages.dev"},
        )
        for name in names
    ]


# ---- Official MCP registry --------------------------------------------

_REMOTE_TYPES = {"streamable-http", "sse"}


def mcp_registry(path):
    """Read a locally-saved registry.modelcontextprotocol.io page (or a JSON
    list of pages, already assembled in metadata.nextCursor order) and emit
    one target per distinct remote URL. Discards packages[] (the stdio/local
    tier - no network endpoint to census) and any remote whose type isn't a
    network transport. Dedupes by URL, not by servers[] entry count: one
    service published at three versions with an unchanged remote URL is one
    target, not three - metadata.count is a PAGE count, never a corpus total.
    """
    with open(path) as f:
        data = json.load(f)
    pages = data if isinstance(data, list) else [data]

    targets = []
    seen_urls = set()
    for page in pages:
        for entry in page.get("servers", []) or []:
            server = entry.get("server") or entry
            for remote in server.get("remotes") or []:
                if remote.get("type") not in _REMOTE_TYPES:
                    continue
                url = remote.get("url")
                if not url or url in seen_urls or "{" in url:
                    continue
                seen_urls.add(url)

                parsed = urlsplit(url)
                hostname = (parsed.hostname or "").lower().rstrip(".")
                if not hostname or is_ip_literal(hostname):
                    continue
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                path_part = parsed.path or "/"

                targets.append(make_target(
                    authority=hostname, port=port, kind="name",
                    paths=[path_part],
                    source="registry", observed_at=None,
                    evidence="mcp registry remote endpoint", query=REGISTRY_QUERY,
                    meta={
                        "paas_suffix": paas_suffix(hostname),
                        "remote_type": remote.get("type"),
                        "ephemeral_tunnel": is_ephemeral_tunnel(hostname),
                    },
                ))
    return targets


ADAPTERS = {
    "shodan_export": shodan_export,
    "crtsh_domains": crtsh_domains,
    "mcp_registry": mcp_registry,
    "flydev_mcp_cluster": flydev_mcp_cluster,
    "pages_dev_mcp": pages_dev_mcp,
}
