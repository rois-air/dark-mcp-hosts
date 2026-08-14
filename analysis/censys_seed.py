"""Same domain/hosting breakdown, scoped to the CENSYS seed arm.

Unlike hosting.py this is seed-scoped, not outcome-scoped: every Censys target
is counted regardless of what the probe found, so the shape here is a property
of the seed itself.
"""
import json
from collections import Counter, defaultdict

import hosting as H   # reuse domain_class / hosting_class / MCP_STATES

SNAP = H.SNAP
st = {r['target_id']: r for r in json.load(open(f'{SNAP}/03_state.json'))}
seed = json.load(open(f'{SNAP}/01_seed.json'))
targets = seed if isinstance(seed, list) else seed['targets']


def arms(t):
    return {s.get('source') for s in (t.get('sources') or [])}


rows = []
for t in targets:
    a = arms(t)
    m = t.get('meta') or {}
    r = st.get(t['target_id']) or {}
    rows.append(dict(
        arm=('both' if a == {'censys', 'shodan'} else next(iter(a), '?')),
        auth=t['authority'], port=t['port'],
        ip=(t.get('connect_ips') or [None])[0],
        dom=H.domain_class(t['authority']),
        host=H.hosting_class(m.get('org'), m.get('isp')),
        org=m.get('org'),
        typed=bool(m.get('censys_mcp_endpoint')),
        state=r.get('mcp_state'),
        mcp=r.get('mcp_state') in H.MCP_STATES,
        tier=(t.get('sources') or [{}])[0].get('evidence', '').split(':')[0],
    ))

cen = [r for r in rows if r['arm'] in ('censys', 'both')]
sho = [r for r in rows if r['arm'] in ('shodan', 'both')]
print(f"seed arms: censys={len([r for r in rows if r['arm']=='censys'])} "
      f"shodan={len([r for r in rows if r['arm']=='shodan'])} "
      f"both={len([r for r in rows if r['arm']=='both'])}")


def dedup(rows, key):
    seen, out = set(), []
    for r in rows:
        k = key(r)
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    return out


def table(rows, key, title, extra=None):
    n = len(rows)
    tot = Counter(r[key] for r in rows)
    mcp = Counter(r[key] for r in rows if r['mcp'])
    opn = Counter(r[key] for r in rows if r['state'] == 'MCP_OPEN')
    print(f"\n== {title} (n={n})")
    print(f"{'':16} {'count':>7} {'%':>5} {'MCP+':>7} {'MCP+%':>6} "
          f"{'OPEN':>7} {'OPEN%':>6}")
    for k, c in tot.most_common():
        print(f"{k:16} {c:>7} {100*c/n:>4.0f}% {mcp[k]:>7} {100*mcp[k]/c:>5.0f}% "
              f"{opn[k]:>7} {100*opn[k]/c:>5.0f}%")


for label, rs in (('CENSYS arm', cen), ('SHODAN arm', sho)):
    print(f"\n{'='*70}\n{label}")
    table(rs, 'dom', f'{label} - domain shape, by TARGET')
    table(dedup(rs, lambda r: r['auth']), 'dom', f'{label} - domain shape, by NAME')
    table(dedup(rs, lambda r: (r['ip'], r['port'])), 'host',
          f'{label} - hosting, by (ip,port) SERVICE')

# Censys-only extras
print(f"\n{'='*70}\nCENSYS-ONLY DIMENSIONS")
c_names = dedup(cen, lambda r: r['auth'])
print(f"\n== typed endpoint_type=MCP, by target (n={len(cen)})")
for k in (True, False):
    sub = [r for r in cen if r['typed'] is k]
    o = sum(1 for r in sub if r['state'] == 'MCP_OPEN')
    m = sum(1 for r in sub if r['mcp'])
    print(f"  typed={str(k):5} {len(sub):6}  MCP+ {m:6} ({100*m/max(len(sub),1):3.0f}%)"
          f"  OPEN {o:6} ({100*o/max(len(sub),1):3.0f}%)")

print(f"\n== evidence tier, by target")
for t, c in Counter(r['tier'] for r in cen).most_common():
    sub = [r for r in cen if r['tier'] == t]
    o = sum(1 for r in sub if r['state'] == 'MCP_OPEN')
    print(f"  {t:8} {c:6}  OPEN {o:6} ({100*o/c:3.0f}%)")

print(f"\n== hosting x domain shape, CENSYS distinct names (n={len(c_names)})")
cross = defaultdict(Counter)
for r in c_names:
    cross[r['dom']][r['host']] += 1
cols = ['VPS', 'HYPERSCALER', 'PAAS', 'ISP_SELFHOST']
print(f"{'':16} " + ' '.join(f'{c:>13}' for c in cols))
for d, c in sorted(cross.items(), key=lambda kv: -sum(kv[1].values())):
    print(f"{d:16} " + ' '.join(f'{c[x]:>13}' for x in cols))

print("\n== top orgs, CENSYS distinct (ip,port) services")
for o, n in Counter(r['org'] for r in dedup(cen, lambda r: (r['ip'], r['port']))
                    ).most_common(15):
    print(f"  {n:5} {o}")
