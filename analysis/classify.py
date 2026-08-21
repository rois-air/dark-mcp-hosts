"""Domain-shape and hosting-shape classification. Vendored data only - no
file reads outside this repo.

D01's `load.py` calls `domain_class`/`hosting_class` at load time to
populate columns on the `state` table. This replaces the two one-shot
scripts (`hosting.py`, `censys_seed.py`, deleted in D01): `hosting.py` read a
DOMAIN-TAKEOVER zone list (`/data/dev/air/experiments/paas-cert-shape/data/
final.json` - canny.io, uservoice.com, tumblr.com, ...) as if it were an
app-hosting list. That file carries none of zeabur.app / icontainer.run /
koyeb.app / deno.dev / glitch.me / streamlit.app / appspot.com, so five-sixths
of the real PaaS tenants fell through to CUSTOM_DOMAIN - the direct cause of
the published "12 tenant names / 0 open" figure that was really 60 / 4.

The suffix/regex lists below and their ordering are ported unchanged from
the corrected `hosting.py` (its `zones` set minus the mis-imported
`final.json`, `GENERIC`, `HOSTING`) - this is the reference this module
reproduces exactly, verified against snapshots/2026-08-13-shodan-censys-18085:
domain_class by distinct name over MCP-present targets sums to
CUSTOM_DOMAIN 9859 / IP_LITERAL 972 / PROVIDER_RDNS 456 / DYNAMIC_DNS 62 /
PAAS_TENANT 60, and hosting_class by distinct (ip, port) service sums to
HYPERSCALER 1044 / VPS 933 / ISP_SELFHOST 277 / PAAS 2.
"""
import re

from darkhosts.adapters import PAAS_SUFFIXES, is_ip_literal

# PaaS tenant-subdomain suffixes beyond adapters.PAAS_SUFFIXES (registry-measured,
# T16) - the rest of the corrected app-hosting set hosting.py had assembled
# by hand. railway.app is the bare apex (adapters only carries the
# up.railway.app tenant pattern); the others are additional platforms
# adapters.py never needed for seed identity.
_EXTRA_PAAS_SUFFIXES = (
    ".railway.app", ".repl.co", ".zeabur.app", ".icontainer.run", ".koyeb.app",
    ".deno.dev", ".glitch.me", ".streamlit.app", ".appspot.com", ".firebaseapp.com",
    ".web.app", ".cloudfront.net", ".elasticbeanstalk.com", ".val.run", ".vercel.sh",
    ".northflank.app", ".clever-cloud.com", ".scalingo.io", ".cyclic.app",
    ".adaptable.app", ".qoddi.app", ".encr.app",
)
PAAS_ZONES = {s.lstrip(".") for s in (*PAAS_SUFFIXES, *_EXTRA_PAAS_SUFFIXES)}

# Infra-assigned rDNS/host names: a machine, not a platform tenant.
PROVIDER_RDNS_SUFFIXES = (
    ".compute.amazonaws.com", ".compute-1.amazonaws.com", ".elb.amazonaws.com",
    ".compute.amazonaws.com.cn", ".awsglobalaccelerator.com", ".googleusercontent.com",
    ".linodeusercontent.com", ".vultrusercontent.com", ".your-server.de",
    ".compute.hwclouds-dns.com", ".nip.io", ".sslip.io", ".bc.googleusercontent.com",
    ".secureserver.net", ".contaboserver.net", ".ip.linodeusercontent.com",
    ".clients.your-server.de", ".static.ovh.net", ".ovh.net", ".hostwindsdns.com",
    ".amazonaws.com", ".cloudapp.azure.com", ".oraclevcn.com",
)
# Free dynamic DNS - a home/lab box publishing itself, not a platform tenant.
DYNAMIC_DNS_SUFFIXES = (
    ".duckdns.org", ".no-ip.org", ".no-ip.com", ".ddns.net", ".dyndns.org",
    ".freeddns.org", ".myftp.org", ".hopto.org", ".zapto.org", ".sytes.net",
    ".serveo.net", ".mooo.com", ".chickenkiller.com",
)


# The five domain_class values, in the exact order domain_class() below
# tests them - D32: the Targets filter dropdown ships this constant tuple
# instead of a `SELECT DISTINCT domain_class` scan over the full union (the
# CASE expression re-evaluated per row is what made that scan cost 9.7s).
DOMAIN_CLASSES = ("IP_LITERAL", "DYNAMIC_DNS", "PAAS_TENANT", "PROVIDER_RDNS", "CUSTOM_DOMAIN")


def domain_class(authority):
    """CUSTOM_DOMAIN / IP_LITERAL / PROVIDER_RDNS / DYNAMIC_DNS / PAAS_TENANT
    from the authority string alone - needs nothing a web-arm row lacks."""
    a = (authority or "").lower().rstrip(".")
    if is_ip_literal(a):
        return "IP_LITERAL"
    if any(a.endswith(suffix) for suffix in DYNAMIC_DNS_SUFFIXES):
        return "DYNAMIC_DNS"
    if any(a.endswith("." + zone) for zone in PAAS_ZONES):
        return "PAAS_TENANT"
    if any(a.endswith(suffix) for suffix in PROVIDER_RDNS_SUFFIXES):
        return "PROVIDER_RDNS"
    return "CUSTOM_DOMAIN"


def paas_zone(authority):
    """The PAAS_ZONES entry `authority` matches (the same suffix test
    domain_class uses), or None - lets a caller break a PAAS_TENANT count down
    by tenant platform (vercel.app, railway.app, ...) instead of the single
    PAAS_TENANT label, since the platform is the actual finding."""
    a = (authority or "").lower().rstrip(".")
    matches = [zone for zone in PAAS_ZONES if a.endswith("." + zone)]
    return max(matches, key=len) if matches else None


# D06: zones the PAAS_TENANT-by-zone card always renders a row for, hit or
# not - a zone absent from the table reads as "not checked", the same trap a
# null arm falls into. Union of the RUN doc's zero-recorded pure-shared-
# frontend zones and the per-tenant-addressable ones already seen nonzero.
ZONE_WATCHLIST = {
    "workers.dev", "onrender.com", "netlify.app", "vercel.app", "pages.dev",
    "deno.dev", "hf.space", "modal.run", "replit.app", "streamlit.app", "glitch.me",
    "fly.dev", "up.railway.app", "herokuapp.com", "koyeb.app", "zeabur.app",
    "icontainer.run", "elasticbeanstalk.com", "azurecontainerapps.io",
    "azurewebsites.net", "cloudfront.net", "run.app",
}

# Hosting class from ASN org/isp. Ordered: first match wins.
_HOSTING = [
    ("PAAS", r"vercel|cloudflare|fastly|render\b|fly\.io|heroku|salesforce|netlify|"
             r"railway|replit|hugging|modal|deno|supabase|planetscale|glitch|render inc"),
    ("HYPERSCALER", r"amazon|aws|google|microsoft|azure|alibaba|aliyun|tencent|"
                    r"oracle|ibm cloud|yandex.?cloud|huawei|baidu|akamai connected"),
    ("VPS", r"hetzner|ovh|digitalocean|contabo|vultr|constant company|linode|netcup|"
            r"ionos|scaleway|leaseweb|hostinger|a2 ?hosting|aruba|time4vps|scalaxy|"
            r"transip|godaddy|namecheap|dreamhost|liquid ?web|upcloud|serverius|"
            r"hostwinds|racknerd|buyvm|frantech|choopa|psychz|colocrossing|"
            r"oneprovider|worldstream|servers\.com|melbicom|greencloud|virmach|"
            r"canhost|genesys informatica|pfweb|hostglobal|hosting|datacamp|m247|"
            r"zenlayer|clouvider|hivelocity|latitude\.sh|packet|equinix|vitroconnect|"
            r"servperso|nforce|combahton|myloc|plusserver|first ?colo|velia|"
            r"evoxt|webnx|interserver|reliablesite|performive|gcore|"
            r"digital energy|stark industries|aeza|selectel|timeweb|reg\.ru|"
            r"beget|firstvds|ihor|vdsina|servers australia|binarylane|vpsserver|"
            r"globaltelehost|gthost|hostdime|cognetcloud|privatesystems|colocall|"
            r"cloud lab|tmsoft|inios|serverion|xhost|host4geeks|netcologne gmbh|"
            r"alexhost|mivocloud|flokinet|inetgroup|delis|heficed|servermania"),
]
_HOSTING_RE = [(name, re.compile(pattern, re.I)) for name, pattern in _HOSTING]


def hosting_class(org, isp):
    """HYPERSCALER / VPS / ISP_SELFHOST / PAAS from seed meta.org / meta.isp.
    None (not-computable) when both are empty - an arm with no `meta` (the
    08-16 web arm) must never render as a measured ISP_SELFHOST/UNKNOWN bar."""
    blob = f"{org or ''} {isp or ''}"
    if not blob.strip():
        return None
    for name, rx in _HOSTING_RE:
        if rx.search(blob):
            return name
    return "ISP_SELFHOST"
