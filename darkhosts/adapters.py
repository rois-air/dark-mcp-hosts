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
REGISTRY_SCRAPE_QUERY = "air/tools/registry_scrape.py --source all"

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
from .platforms import PROVIDER_SUFFIXES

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

# AWS's generic reverse-DNS / infrastructure forms ONLY -- deliberately NOT a
# blanket ".amazonaws.com". In <apiid>.execute-api.<region>.amazonaws.com and
# <bucket>.s3.amazonaws.com the leading label is the DEPLOYER's identifier, so
# those are per-tenant slots and precisely the mechanism-B shape stage 4 exists
# to find; dropping them at seed time made them invisible to the whole
# pipeline. s4_takeover imports this tuple rather than restating it, because
# the two lists silently drifted once already.
AWS_GENERIC_SUFFIXES = (
    ".compute.amazonaws.com",
    ".compute-1.amazonaws.com",
    ".compute.amazonaws.com.cn",
    ".elb.amazonaws.com",
)
_CLOUD_PTR_SUFFIXES = AWS_GENERIC_SUFFIXES + (
    ".googleusercontent.com", ".vultrusercontent.com",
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


# A name under one of these IS a tenant slot: the "registrable domain" that a
# last-two-labels heuristic derives from it is the PLATFORM's own name, not the
# deployer's, so RDAP has nothing useful to say about it. ts.net is here for the
# same reason the PaaS suffixes are - it is a public suffix, not a domain
# anyone lets lapse.
# Suffixes whose domain belongs to a PROVIDER, not to whoever deployed under it.
# Derived from platforms.json (see platforms.PROVIDER_SUFFIXES) plus the few
# providers we know own a suffix but have no takeover entry yet. Keeping the
# extras explicit is the point: a name under one of these still has a tenant
# slot somebody could claim, so it must reach review rather than be silently
# dropped for want of a platforms.json row.
_UNVENDORED_PROVIDER_SUFFIXES = (
    ".trycloudflare.com",   # ephemeral tunnels; filtered before the judge anyway
)
PUBLIC_SUFFIXES = tuple(sorted(
    set(PAAS_SUFFIXES) | set(PROVIDER_SUFFIXES) | set(_UNVENDORED_PROVIDER_SUFFIXES)))


def provider_owned_suffix(hostname):
    """The longest provider-owned suffix `hostname` sits UNDER, or None.

    Tests the hostname itself rather than a registrable-domain reduction of it.
    The reduction is a last-two-labels heuristic, so myapp.up.railway.app came
    back as railway.app - which is not a suffix we hold - and every multi-label
    provider suffix (.up.railway.app, .blob.core.windows.net) silently failed
    the check it was written to pass.

    Longest wins so a name under a more specific suffix is attributed to it.
    """
    h = "." + (hostname or "").strip(".").lower()
    best = None
    for suffix in PUBLIC_SUFFIXES:
        if h.endswith(suffix) and h != suffix:
            if best is None or len(suffix) > len(best):
                best = suffix
    return best.lstrip(".") if best else None


def is_public_suffix(domain):
    """True when `domain` is itself a provider-owned suffix (workers.dev),
    rather than a registrable name under one (foo.workers.dev).

    Prefer provider_owned_suffix() for "is this name a tenant slot" - this one
    only answers the exact-equality question and cannot see multi-label suffixes
    through a last-two-labels reduction.
    """
    return ("." + (domain or "").strip(".").lower()) in PUBLIC_SUFFIXES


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


_HOSTNAME_CHARS = re.compile(r"[a-z0-9._-]+")


def filter_usable_names(candidates):
    """The one name filter, shared by every adapter (T24 factored it out of
    `_usable_names` so the Censys adapter could not fork a second copy of the
    suffix lists). Takes raw name candidates from whatever source, returns the
    distinct, order-preserving survivors: junk (localhost, wildcards, template
    braces), IP literals and cloud-PTR-generic names (they belong to the
    platform, not the deployer, and are never a registrable-domain takeover -
    see s4_takeover's own suffix list) are dropped, so each survivor is a name
    someone could plausibly buy or claim.
    """
    names, seen = [], set()
    for raw in candidates:
        name = (raw or "").strip().lower().rstrip(".")
        # Any character a hostname cannot hold means this is a placeholder, not
        # a name: wildcards (*.foo), template braces ({tenant}.foo), and the
        # angle-bracket form the registry survey carries HTML-escaped
        # (&lt;device&gt;.&lt;tailnet&gt;.ts.net). One char class, not three tests.
        if not name or "." not in name or not _HOSTNAME_CHARS.fullmatch(name):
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


def _usable_names(shodan_like):
    """Every real, distinct vhost name for one Shodan record: hostnames plus
    TLS cert SAN/CN names (MCP-Scanner's cert_names, already handling
    Shodan's backslash-escaped SAN blob), uncapped - MAX_HOSTS_PER_IP caps
    how many names get PROBED per IP, not how many are real.
    """
    mcp_scanner = mcp_scanner_bridge.load()
    return filter_usable_names(
        list(shodan_like.get("hostnames") or []) + mcp_scanner.cert_names(shodan_like)
    )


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


# ---- Censys -----------------------------------------------------------

# Provenance for sources[].query: the response-level union query the seed
# export comes from, recorded verbatim. Every term is a RESPONSE condition -
# a header key/value or a body term. There is deliberately no bare path term:
# measured, one selects ~112,000 hosts with zero response-level MCP evidence,
# so a path only ever carries meaning nested inside a response condition.
# Like every other adapter, this is never issued from here - "fetch it
# yourself, hand s1 the file".
CENSYS_QUERY = (
    'host.services.endpoints.http.headers: (key: "Mcp-Session-Id") or '
    'host.services.endpoints.http.headers: (key: "Mcp-Protocol-Version") or '
    'host.services.endpoints.http.headers: '
    '(key: "Access-Control-Expose-Headers" and value: "mcp-session-id") or '
    'host.services.endpoints.http.headers: '
    '(key: "Access-Control-Allow-Headers" and value: "mcp-session-id") or '
    'host.services.endpoints.http.body: "mcp-session-id" or '
    'host.services.endpoints.http.body: "modelcontextprotocol"'
)

# Censys's OWN native MCP classification of an endpoint. It 401s "Not
# entitled" as a search selector on our tier, so it is read out of returned
# records and never built into a query.
CENSYS_MCP_ENDPOINT_TYPE = "MCP"

_CENSYS_MCP_HEADERS = ("mcp-session-id", "mcp-protocol-version")
_CENSYS_CORS_HEADERS = ("access-control-expose-headers", "access-control-allow-headers")
_CENSYS_BODY_TERMS = ("mcp-session-id", "modelcontextprotocol")


def _censys_header_values(headers, name):
    """`endpoint.http.headers` is a MAP, not a list, and its keys preserve the
    casing the server sent - one real record carried both `Content-Length` and
    `content-length`, and others send underscore-cased keys like
    `x_content_type_options`. So: case-insensitive, and `_` and `-` are the
    same separator. Values are `{"headers": [...]}`."""
    want = name.lower()
    values = []
    for key, value in (headers or {}).items():
        if (key or "").lower().replace("_", "-") != want:
            continue
        if isinstance(value, dict):
            values.extend(value.get("headers") or [])
        elif isinstance(value, list):
            values.extend(value)
        elif value is not None:
            values.append(value)
    return [v for v in values if v]


def _censys_endpoint_evidence(endpoint):
    """Response-level MCP evidence on ONE endpoint, strongest first. `http` is
    OPTIONAL on every endpoint: all 601 MCP-classified endpoints in the real
    pull are metadata-only (no `http` sub-object at all), so assuming one is
    there would KeyError-or-skip exactly the endpoints Censys already
    identified as MCP. The path is never evidence."""
    kinds = []
    if endpoint.get("endpoint_type") == CENSYS_MCP_ENDPOINT_TYPE:
        kinds.append("censys endpoint_type=MCP")
    http = endpoint.get("http") or {}
    headers = http.get("headers") or {}
    for name in _CENSYS_MCP_HEADERS:
        if _censys_header_values(headers, name):
            kinds.append(f"{name} response header")
    for name in _CENSYS_CORS_HEADERS:
        values = _censys_header_values(headers, name)
        if any("mcp-session-id" in (v or "").lower() for v in values):
            kinds.append(f"cors {name} names mcp-session-id")
    body = (http.get("body") or "").lower()
    for term in _CENSYS_BODY_TERMS:
        if term in body:
            kinds.append(f"{term} in response body")
    return kinds


def _censys_service_evidence(service):
    return _dedup([
        kind
        for endpoint in (service.get("endpoints") or [])
        if isinstance(endpoint, dict)
        for kind in _censys_endpoint_evidence(endpoint)
    ])


def _censys_evidence_line(kinds):
    if not kinds:
        # Trusting Censys's own attribution is right; claiming evidence that
        # isn't in the record is not. 489 of the 500 real hosts carrying
        # matched_services have no MCP header/body left in the returned
        # record - the query matched something Censys did not hand back.
        return "medium: censys matched_services (no mcp header/body evidence in the returned record)"
    if any(k.startswith("censys endpoint_type") for k in kinds):
        grade = "high"
    elif any(k.endswith("response header") for k in kinds):
        grade = "medium"
    else:
        grade = "low"
    return f"{grade}: " + "; ".join(kinds)


def _censys_service_matches(service, matched_entry):
    """A matched_services entry is {port, protocol, transport_protocol} - and
    11 of 575 real entries carry no port, so an absent field is a wildcard,
    not a mismatch."""
    for field in ("port", "protocol", "transport_protocol"):
        wanted = matched_entry.get(field)
        if wanted is not None and service.get(field) != wanted:
            return False
    return True


def _censys_selected_services(host):
    """WHICH service(s) of a host actually matched - never a fan-out over all
    of them (one verified host had 28 services and 1 match).

    `matched_services` is Censys's own attribution and wins whenever it is
    there. It often isn't: it is present on 500 of the 4,239 hosts in the real
    union pull (and on 100% of two smaller paged pulls), i.e. it comes and
    goes with how the pull was run. Selecting nothing for the other 3,739
    would throw away 88% of the seed, so the fallback is the same
    RESPONSE-level evidence the query itself is built from - never the path.
    Measured, that fallback covers 4,234 of 4,239 hosts and picks exactly one
    service for 3,719 of them.
    """
    services = [s for s in (host.get("services") or []) if isinstance(s, dict)]
    matched = [m for m in (host.get("matched_services") or []) if isinstance(m, dict)]
    if matched:
        picked = [s for s in services
                  if any(_censys_service_matches(s, m) for m in matched)]
        if picked:
            return picked, "matched_services"
    return [s for s in services if _censys_service_evidence(s)], "response_evidence"


def _censys_names(host, service):
    """Name sources in order: endpoint.hostname (skipped when it is just the
    IP - measured, it is the IP on every endpoint of all 4,239 real hosts),
    then the host's DNS names, then the service's own cert names. Cert names
    are read DIRECTLY: mcp_scanner.cert_names() exists to decode Shodan's
    backslash-escaped ASN.1 SAN blob and gets nothing from a Censys record.
    The filtering is still the shared one."""
    ip = host.get("ip")
    candidates = []
    for endpoint in service.get("endpoints") or []:
        if not isinstance(endpoint, dict):
            continue
        hostname = endpoint.get("hostname")
        if hostname and hostname != ip and hostname != endpoint.get("ip"):
            candidates.append(hostname)
    candidates += list((host.get("dns") or {}).get("names") or [])
    candidates += list((service.get("cert") or {}).get("names") or [])
    return filter_usable_names(candidates)


def _censys_evidenced_paths(service):
    """Where Censys saw MCP on this service, for stage 2 to knock on. Only
    paths of endpoints that carry their OWN response-level evidence - so a
    path is a probe hint here, never the thing that made this a target.

    "/" used to be dropped here on the grounds that "stage 2 probes that
    anyway". That was true while seed paths and PRIMARY_PATHS shared one queue
    with one break-on-first-hit; T33 split them, so seed paths are now walked
    exhaustively while the defaults short-circuit. Root is PRIMARY_PATHS[2],
    which means an earlier guess hitting first skips it - and root is where
    Censys reports MCP evidence 4,743 times against 504 at "/mcp", so the
    single most-evidenced path was the one being demoted to a guess. Keeping
    it costs at most one request on a target that would have skipped root, and
    nothing at all on one that would have reached it.

    An empty path is still dropped: it is not a probeable path, and treating
    it as root would launder a malformed record into a request.
    """
    return _dedup([
        endpoint.get("path")
        for endpoint in (service.get("endpoints") or [])
        if isinstance(endpoint, dict) and endpoint.get("path") not in (None, "")
        and _censys_endpoint_evidence(endpoint)
    ])


def _censys_host_tags(host):
    """Every label on the host, lowercased. Censys's label vocabulary is
    SCREAMING_CASE (AI, DATABASE, HONEYPOT) where Shodan's tags are lowercase,
    and the case fold is all that is done to them - no Censys-specific
    honeypot rule is added here, because the vocabulary is otherwise
    unverified (measured: 2 HONEYPOT labels in 4,239 hosts)."""
    return _dedup([
        (label.get("value") or "").lower()
        for service in (host.get("services") or []) if isinstance(service, dict)
        for label in (service.get("labels") or []) if isinstance(label, dict)
    ])


def _censys_product(service):
    for entry in service.get("software") or []:
        if isinstance(entry, dict) and entry.get("product"):
            return entry["product"]
    return None


def _censys_http_server(service):
    for endpoint in service.get("endpoints") or []:
        if not isinstance(endpoint, dict):
            continue
        values = _censys_header_values((endpoint.get("http") or {}).get("headers"), "server")
        if values:
            return values[0]
    return None


def _censys_meta(host, service, matched_via):
    """Key names deliberately match `_meta()`'s (org, isp, asn, tags,
    http_server, ...): `merge_targets` shallow-merges meta across sources, so
    a Censys-flavoured alias for the same field would silently double up.
    Anything with no Shodan counterpart is censys_-prefixed."""
    autonomous = host.get("autonomous_system") or {}
    whois = host.get("whois") or {}
    endpoint_types = _dedup([
        endpoint.get("endpoint_type")
        for endpoint in (service.get("endpoints") or [])
        if isinstance(endpoint, dict) and endpoint.get("endpoint_type")
    ])
    asn = autonomous.get("asn")
    return {
        "timestamp": service.get("scan_time"),
        "org": autonomous.get("name") or (whois.get("organization") or {}).get("name"),
        "isp": (whois.get("network") or {}).get("name") or autonomous.get("description"),
        # "AS64500", not 64500: `_meta` puts Shodan's own AS-prefixed string
        # under this key and merge_targets merges the two into one field.
        "asn": f"AS{asn}" if asn is not None else None,
        "tags": [label.get("value") for label in (service.get("labels") or [])
                 if isinstance(label, dict) and label.get("value")],
        "product": _censys_product(service),
        "http_server": _censys_http_server(service),
        "censys_country_code": (host.get("location") or {}).get("country_code"),
        "censys_operating_system": (host.get("operating_system") or {}).get("product"),
        "censys_service_count": host.get("service_count"),
        "censys_endpoint_types": endpoint_types,
        "censys_mcp_endpoint": CENSYS_MCP_ENDPOINT_TYPE in endpoint_types,
        "censys_matched_via": matched_via,
    }


def censys_export(path, drop_honeypots=True, stats=None):
    """Read NDJSON from `censys search --streaming` (plain, never gzipped -
    `_open_lines` handles both) and fan each host's MATCHED services out into
    targets, one per usable name, exactly like `shodan_export` does per record;
    a service with no usable name becomes one ip-target.

    The extra loop level versus Shodan is real: a Censys line is one HOST with
    a nested services[] array, not one service. Which of those services is a
    target is decided by `_censys_selected_services`, never by fanning out
    over all of them.

    `ssl` is deliberately left unset. Censys's per-service `cert` is a large
    fully-parsed object (extensions, zlint, CT entries) in a different shape
    from Shodan's, and the only consumer is s5's LLM narration ("cert"); the
    names in it already ride on the target as authority/aliases.
    """
    targets = []
    lines_read = malformed = dropped_honeypots = hosts_used = portless = 0

    with _open_lines(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            lines_read += 1
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue

            host = record.get("host") if isinstance(record, dict) else None
            if not isinstance(host, dict) or not host.get("ip"):
                malformed += 1
                continue
            ip = str(host["ip"])

            if drop_honeypots and _is_honeypot({"tags": _censys_host_tags(host)}):
                dropped_honeypots += 1
                continue

            services, matched_via = _censys_selected_services(host)
            if services:
                hosts_used += 1
            for service in services:
                port = service.get("port")
                if port is None:
                    portless += 1
                    continue
                meta = _censys_meta(host, service, matched_via)
                evidence = _censys_evidence_line(_censys_service_evidence(service))
                observed_at = service.get("scan_time")
                paths = _censys_evidenced_paths(service)
                names = _censys_names(host, service)

                if not names:
                    targets.append(make_target(
                        authority=ip, port=port, kind="ip", paths=paths,
                        source="censys", observed_at=observed_at,
                        evidence=evidence, query=CENSYS_QUERY, meta=meta,
                    ))
                    continue

                for name in names:
                    targets.append(make_target(
                        authority=name, port=port, kind="name",
                        connect_ips=[ip], paths=paths,
                        aliases=[n for n in names if n != name],
                        source="censys", observed_at=observed_at,
                        evidence=evidence, query=CENSYS_QUERY, meta=meta,
                    ))

    logger.info(
        "censys_export: %d lines read -> %d hosts with a matched service -> %d "
        "fanned-out targets (%d malformed skipped, %d honeypot-labelled dropped, "
        "%d matched services had no port)",
        lines_read, hosts_used, len(targets), malformed, dropped_honeypots, portless,
    )
    if stats is not None:
        # Additive, not assignment: shodan_export sets this key first when both
        # sources run, and the run header reports one honeypot count.
        stats["dropped_honeypots"] = stats.get("dropped_honeypots", 0) + dropped_honeypots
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


CENSYS_WEB_QUERY = CENSYS_QUERY.replace("host.services.", "web.")

# Ports to seed a harvested web name on. vocab-port.json (2026-08-14) measured
# 443=20,416 80=2,433 8443=4 1807=1 9443=1 across the whole web arm, so these
# two carry 99.97% and the rest are not worth a probe each.
CENSYS_WEB_PORTS = (443, 80)


def censys_web_names(path):
    """Read `censys aggregate ... web.hostname` bucket JSON - a list of
    {"key": hostname, "count": n} - and seed each name on 443 and 80.

    Why an adapter rather than reusing censys_export: a web property is keyed by
    hostname+port and carries NO ip field, so censys_export's `host.ip`
    requirement can never be met. And why not crtsh_domains, which already has
    the right name-only shape: it would stamp source="crtsh" and "certificate
    transparency name match" on names that came from a Censys HTTP scan, and
    that provenance is reported in FINDINGS.

    Accepts one path or several - the harvest writes one file per leaf, and the
    leaves are disjoint by construction, so concatenating them needs no dedup
    (s1 merges by target_id regardless).

    ponytail: both ports for every name, ~2 targets each. Which port a name
    answers on is exactly what the aggregate dropped, and stage 2 fails a closed
    port cheaply; asking Censys per name would double the credits.
    """
    paths = [path] if isinstance(path, str) else list(path)
    targets = []
    for p in paths:
        with open(p) as f:
            data = json.load(f)
        buckets = data if isinstance(data, list) else (data.get("buckets") or [])
        for bucket in buckets:
            raw = bucket.get("key") if isinstance(bucket, dict) else bucket
            name = (raw or "").strip().lower().rstrip(".")
            if not name or "." not in name or "*" in name or "{" in name:
                continue
            if is_ip_literal(name):
                continue
            for port in CENSYS_WEB_PORTS:
                targets.append(make_target(
                    authority=name, port=port, kind="name",
                    source="censys_web", observed_at=None,
                    evidence="censys web property matched an MCP header or body marker",
                    query=CENSYS_WEB_QUERY,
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


def registry_scrape(path):
    """Read air/tools/registry_scrape.py's JSONL - one
    {"hostname","url","source","server_name"} per line, already deduped by
    (hostname, source) across eight registries/directories - and emit one
    target per row. Same shape as mcp_registry, different provenance: that one
    reads the official registry's own API pages, this one the multi-registry
    survey, so the per-row `source` (official/pulsemcp/smithery/glama/mcpso/
    mcpservers/docker/awesome) is kept as `registry:<name>` and merge_targets
    unions them - a host in four registries stays one target with four sources.
    """
    targets = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            url = row.get("url") or ""
            parsed = urlsplit(url)
            names = filter_usable_names([parsed.hostname or row.get("hostname")])
            if not names:
                continue
            hostname = names[0]
            targets.append(make_target(
                authority=hostname, port=parsed.port or (80 if parsed.scheme == "http" else 443),
                kind="name", paths=[parsed.path or "/"],
                source="registry:%s" % (row.get("source") or "unknown"), observed_at=None,
                evidence="registry survey: %s" % (row.get("server_name") or hostname),
                query=REGISTRY_SCRAPE_QUERY,
                meta={
                    "paas_suffix": paas_suffix(hostname),
                    "ephemeral_tunnel": is_ephemeral_tunnel(hostname),
                },
            ))
    return targets


ADAPTERS = {
    "registry_scrape": registry_scrape,
    "shodan_export": shodan_export,
    "censys_export": censys_export,
    "crtsh_domains": crtsh_domains,
    "censys_web_names": censys_web_names,
    "mcp_registry": mcp_registry,
    "flydev_mcp_cluster": flydev_mcp_cluster,
    "pages_dev_mcp": pages_dev_mcp,
}
