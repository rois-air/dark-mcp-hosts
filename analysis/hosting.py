"""Domain-shape and hosting-shape breakdown of the 2026-08-13 census."""
import json, re, sys
from collections import Counter, defaultdict

SNAP = '/data/dev/dark-mcp-hosts/snapshots/2026-08-13-shodan-censys-18085'
IP_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')

# PaaS tenant-subdomain zones.
#
# paas-cert-shape/data/final.json is a DOMAIN-TAKEOVER zone list (canny.io,
# uservoice.com, tumblr.com...), NOT an app-hosting list. Seeding from it plus
# adapters.PAAS_SUFFIXES undercounted tenants 5x: zeabur.app, icontainer.run,
# koyeb.app, deno.dev, glitch.me, streamlit.app and appspot.com are in neither,
# so 48 real tenant names classified as CUSTOM_DOMAIN and the published figure
# read "12 names, 0 open" instead of "60 names, 4 open". The explicit list below
# is what actually carries this classification.
zones = {z['zone'] for z in json.load(
    open('/data/dev/air/experiments/paas-cert-shape/data/final.json'))}
zones |= {s.lstrip('.') for s in (
    ".vercel.app .herokuapp.com .fly.dev .up.railway.app .railway.app .onrender.com "
    ".workers.dev .netlify.app .run.app .trycloudflare.com .azurewebsites.net "
    ".pages.dev .replit.app .repl.co .hf.space .azurecontainerapps.io .modal.run "
    ".zeabur.app .icontainer.run .koyeb.app .deno.dev .glitch.me .streamlit.app "
    ".appspot.com .firebaseapp.com .web.app .cloudfront.net .elasticbeanstalk.com "
    ".val.run .vercel.sh .northflank.app .clever-cloud.com .scalingo.io "
    ".cyclic.app .adaptable.app .qoddi.app .encr.app").split()}

# Infra-assigned rDNS/host names: a machine, not a platform tenant.
GENERIC = (".compute.amazonaws.com", ".compute-1.amazonaws.com", ".elb.amazonaws.com",
           ".compute.amazonaws.com.cn", ".awsglobalaccelerator.com", ".googleusercontent.com",
           ".linodeusercontent.com", ".vultrusercontent.com", ".your-server.de",
           ".compute.hwclouds-dns.com", ".nip.io", ".sslip.io", ".bc.googleusercontent.com",
           ".secureserver.net", ".contaboserver.net", ".ip.linodeusercontent.com",
           ".clients.your-server.de", ".static.ovh.net", ".ovh.net", ".hostwindsdns.com",
           ".amazonaws.com", ".cloudapp.azure.com", ".oraclevcn.com", ".ip-*.eu")
TUNNEL = ("trycloudflare.com", "ngrok", ".loca.lt", ".serveo.net", ".tunnelmole",
          ".cfargotunnel.com", ".devtunnels.ms", ".pinggy.link", ".telebit.io")
# Free dynamic DNS - a home/lab box publishing itself, not a platform tenant.
DYNDNS = (".duckdns.org", ".no-ip.org", ".no-ip.com", ".ddns.net", ".dyndns.org",
          ".freeddns.org", ".myftp.org", ".hopto.org", ".zapto.org", ".sytes.net",
          ".serveo.net", ".mooo.com", ".chickenkiller.com")


def domain_class(auth):
    a = auth.lower().rstrip('.')
    if IP_RE.match(a):
        return 'IP_LITERAL'
    if any(t in a for t in TUNNEL):
        return 'TUNNEL'
    if any(a.endswith(d) for d in DYNDNS):
        return 'DYNAMIC_DNS'
    for z in zones:
        if a.endswith('.' + z):
            return 'PAAS_TENANT'
    if any(a.endswith(g) for g in GENERIC if '*' not in g):
        return 'PROVIDER_RDNS'
    return 'CUSTOM_DOMAIN'


# Hosting class from ASN org. Ordered: first match wins.
HOSTING = [
    ('PAAS', r'vercel|cloudflare|fastly|render\b|fly\.io|heroku|salesforce|netlify|'
             r'railway|replit|hugging|modal|deno|supabase|planetscale|glitch|render inc'),
    ('HYPERSCALER', r'amazon|aws|google|microsoft|azure|alibaba|aliyun|tencent|'
                    r'oracle|ibm cloud|yandex.?cloud|huawei|baidu|akamai connected'),
    ('VPS', r'hetzner|ovh|digitalocean|contabo|vultr|constant company|linode|netcup|'
            r'ionos|scaleway|leaseweb|hostinger|a2 ?hosting|aruba|time4vps|scalaxy|'
            r'transip|godaddy|namecheap|dreamhost|liquid ?web|upcloud|serverius|'
            r'hostwinds|racknerd|buyvm|frantech|choopa|psychz|colocrossing|'
            r'oneprovider|worldstream|servers\.com|melbicom|greencloud|virmach|'
            r'canhost|genesys informatica|pfweb|hostglobal|hosting|datacamp|m247|'
            r'zenlayer|clouvider|hivelocity|latitude\.sh|packet|equinix|vitroconnect|'
            r'servperso|nforce|combahton|myloc|plusserver|first ?colo|velia|'
            r'evoxt|webnx|interserver|reliablesite|performive|gcore|'
            r'digital energy|stark industries|aeza|selectel|timeweb|reg\.ru|'
            r'beget|firstvds|ihor|vdsina|servers australia|binarylane|vpsserver|'
            r'globaltelehost|gthost|hostdime|cognetcloud|privatesystems|colocall|'
            r'cloud lab|tmsoft|inios|serverion|xhost|host4geeks|netcologne gmbh|'
            r'alexhost|mivocloud|flokinet|inetgroup|delis|heficed|servermania'),
]
HOSTING_RE = [(name, re.compile(pat, re.I)) for name, pat in HOSTING]


def hosting_class(org, isp):
    blob = f"{org or ''} {isp or ''}"
    if not blob.strip():
        return 'UNKNOWN'
    for name, rx in HOSTING_RE:
        if rx.search(blob):
            return name
    return 'ISP_SELFHOST'


st = json.load(open(f'{SNAP}/03_state.json'))
seed = json.load(open(f'{SNAP}/01_seed.json'))
tg = {t['target_id']: t for t in (seed if isinstance(seed, list) else seed['targets'])}

MCP_STATES = ['MCP_OPEN', 'MCP_AUTH_PROTECTED', 'MCP_PRESENT_UNREACHED',
              'MCP_ENDPOINT_PROBE_FAILED', 'MCP_OPEN_UNCONFIRMED', 'MCP_PRESENT_DISABLED']

rows = []
for r in st:
    if r.get('mcp_state') not in MCP_STATES:
        continue
    t = tg.get(r['target_id']) or {}
    m = t.get('meta') or {}
    ip = (t.get('connect_ips') or [None])[0]
    rows.append(dict(state=r['mcp_state'], auth=r['host'], port=r['port'], ip=ip,
                     dom=domain_class(r['host']),
                     host=hosting_class(m.get('org'), m.get('isp')),
                     org=m.get('org')))

print(f"MCP-present targets: {len(rows)}")


def table(rows, key, dedup=None, title=''):
    if dedup:
        seen, uniq = set(), []
        for r in rows:
            k = dedup(r)
            if k in seen:
                continue
            seen.add(k)
            uniq.append(r)
        rows = uniq
    tot = Counter(r[key] for r in rows)
    by_state = defaultdict(Counter)
    for r in rows:
        by_state[r[key]][r['state']] += 1
    n = sum(tot.values())
    print(f"\n== {title} (n={n})")
    hdr = ['OPEN', 'AUTH', 'UNREACHED', 'PROBE_FAIL', 'UNCONF', 'DISABLED']
    keys = MCP_STATES
    print(f"{'':16} {'total':>7} {'%':>5} " + ' '.join(f'{h:>10}' for h in hdr))
    for k, c in tot.most_common():
        cells = ' '.join(f'{by_state[k][s]:>10}' for s in keys)
        print(f"{k:16} {c:>7} {100*c/n:>4.0f}% {cells}")


table(rows, 'dom', title='Domain shape - by TARGET (name x port, inflated)')
table(rows, 'dom', dedup=lambda r: r['auth'], title='Domain shape - by DISTINCT NAME')
table(rows, 'host', dedup=lambda r: (r['ip'], r['port']),
      title='Hosting - by DISTINCT (ip, port) SERVICE')
table(rows, 'host', dedup=lambda r: r['ip'], title='Hosting - by DISTINCT IP')

# cross: domain shape x hosting, deduped by name
seen, uniq = set(), []
for r in rows:
    if r['auth'] in seen:
        continue
    seen.add(r['auth'])
    uniq.append(r)
cross = defaultdict(Counter)
for r in uniq:
    cross[r['dom']][r['host']] += 1
print("\n== Domain shape x hosting (distinct names)")
cols = ['VPS', 'HYPERSCALER', 'PAAS', 'ISP_SELFHOST', 'UNKNOWN']
print(f"{'':16} " + ' '.join(f'{c:>12}' for c in cols))
for d, c in sorted(cross.items(), key=lambda kv: -sum(kv[1].values())):
    print(f"{d:16} " + ' '.join(f'{c[x]:>12}' for x in cols))

# who is unclassified
unk = Counter(r['org'] for r in uniq if r['host'] in ('ISP_SELFHOST', 'UNKNOWN'))
print("\n== top OTHER_ISP/UNKNOWN orgs (distinct names)")
for o, n in unk.most_common(15):
    print(f"  {n:5} {o}")
