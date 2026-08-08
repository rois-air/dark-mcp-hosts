"""FINAL: proposed taxonomy + every count cited in the report. Offline only."""
import json, collections, re
from urllib.parse import urlsplit
CAP="/data/dev/dark-mcp-hosts/data/02_captures.jsonl"
caps=[json.loads(l) for l in open(CAP)]
tg=collections.defaultdict(list)
for c in caps: tg[(c["ip"],c["port"])].append(c)
old={(r["ip"],r["port"]):r["resolution_status"] for r in json.load(open("/data/dev/dark-mcp-hosts/data/03_state.json"))}
def lh(c): return {k.lower():(v or "") for k,v in (c.get("headers") or {}).items()}
def T(c): return (c["ip"],c["port"])
REDIR={301,302,303,307,308}
def docs(b):
    out=[]
    for l in (b or "").splitlines():
        l=l.strip()
        if l.startswith("data:"):
            try:
                d=json.loads(l[5:].strip())
                if isinstance(d,dict): out.append(d)
            except Exception: pass
    if not out:
        try:
            d=json.loads(b or "")
            if isinstance(d,dict): out.append(d)
        except Exception: pass
    return out
AUTH=re.compile(r'unauthor|auth\w*\s+required|missing.*(token|credential|api key|authorization)|invalid.*token|no authorization|bearer token|api key|autentica|oauth|forbidden',re.I)
DISABLED=re.compile(r'mcp server is not enabled|ai features are not enabled|mcp (is )?disabled',re.I)
MCPTEXT=re.compile(r'(session\s*id\s*(required|missing)|missing session id|session header required|server not initialized|'
                   r'mcp[- ]session[- ]id|stateless mode|use post\s*/?\s*mcp|streamable http|'
                   r'sse (transport|streams?) (uses|not supported)|notifications/initialized|protocolversion|jsonrpc)',re.I)
RM=re.compile(r'resource_metadata\s*=\s*"?([^",\s]+)',re.I)
WAF=re.compile(r'cloudflare|attention required|access denied|akamai|incapsula|request blocked|imperva|mod_security|sucuri',re.I)
CK=("access-control-expose-headers","access-control-allow-headers")
CT=("mcp-session-id","mcp-protocol-version")

def ev(c):
    E=set()
    if c["layer_reached"]!="http":
        E.add({"tls":"TLS_ONLY","tcp":"CONNFAIL"}.get(c["layer_reached"],"DNSONLY")); return E
    L=lh(c); b=c["body_snippet"] or ""; s=c["http_status"]
    if "mcp-session-id" in L: E.add("SESSION_HDR")
    if "mcp-protocol-version" in L: E.add("PROTO_HDR")
    if any(t in L.get(k,"").lower() for k in CK for t in CT): E.add("CORS")
    for d in docs(b):
        if d.get("jsonrpc")=="2.0":
            E.add("JSONRPC")
            r=d.get("result")
            if isinstance(r,dict) and ("serverInfo" in r or "protocolVersion" in r): E.add("HANDSHAKE")
            er=d.get("error")
            if isinstance(er,dict):
                if AUTH.search(str(er.get("message") or "")+json.dumps(er.get("data") or "")): E.add("JSONRPC_AUTH")
                else: E.add("JSONRPC_ERR")
    wa=L.get("www-authenticate","")
    if wa:
        E.add("WWWAUTH")
        if wa.lower().startswith("bearer"):
            E.add("BEARER")
            if RM.search(wa): E.add("RFC9728")
            if re.search(r'\bmcp\b',wa,re.I): E.add("BEARER_MCP")
    if DISABLED.search(b): E.add("DISABLED")
    if MCPTEXT.search(b[:2048]): E.add("MCPTEXT")
    if s in REDIR: E.add("REDIR")
    if s==429 or (s in (403,503) and WAF.search(b)): E.add("WAF")
    return E

TE=collections.defaultdict(list)
for c in caps: TE[T(c)].append((c,ev(c)))
PROOF={"HANDSHAKE","SESSION_HDR","PROTO_HDR","JSONRPC","MCPTEXT","DISABLED"}

def mcp_state(t):
    ce=TE[t]; U=set()
    for _,e in ce: U|=e
    http=[(c,e) for c,e in ce if c["layer_reached"]=="http"]
    if "HANDSHAKE" in U: return "MCP_OPEN"
    if any("SESSION_HDR" in e and c["http_status"] and 200<=c["http_status"]<300 for c,e in ce): return "MCP_OPEN_UNCONFIRMED"
    if "DISABLED" in U: return "MCP_PRESENT_DISABLED"
    if any(("RFC9728" in e or "BEARER_MCP" in e or "JSONRPC_AUTH" in e or ("BEARER" in e and e & PROOF))
           and c["http_status"] in (401,403) for c,e in ce): return "MCP_AUTH_PROTECTED"
    if any(e & PROOF for c,e in ce): return "MCP_ENDPOINT_PROBE_FAILED"
    if any("RFC9728" in e for c,e in ce): return "MCP_AUTH_PROTECTED"
    if "CORS" in U: return "MCP_PRESENT_UNREACHED"
    if http:
        if all("REDIR" in e for c,e in http): return "INDETERMINATE_REDIRECT"
        if any("WAF" in e for c,e in http): return "INDETERMINATE_WAF"
        return "NOT_MCP_UNVERIFIED"
    if "TLS_ONLY" in U: return "INDETERMINATE_TLS"
    return "UNREACHABLE"

def liveness(t):
    ce=TE[t]
    if any(c["layer_reached"]=="http" for c,_ in ce): return "HTTP_OK"
    if any(c["layer_reached"]=="tls" for c,_ in ce): return "TLS_ONLY"
    hd={}
    for c,_ in ce:
        if c.get("host"): hd.setdefault(c["host"], c["dns"])
    if hd and all(d["status"] in ("NXDOMAIN","NO_RECORDS") for d in hd.values()): return "NO_DNS"
    if any(d["cname_chain"] and d["status"]!="OK" for d in hd.values()): return "DANGLING_CNAME"
    if any(d["status"]=="OK" or d["status"]=="LITERAL" for d in hd.values()): return "DEAD_A_RECORD"
    return "DNS_INCONCLUSIVE"

S={t:mcp_state(t) for t in tg}; L={t:liveness(t) for t in tg}
ORDER=["MCP_OPEN","MCP_OPEN_UNCONFIRMED","MCP_AUTH_PROTECTED","MCP_PRESENT_DISABLED","MCP_ENDPOINT_PROBE_FAILED",
       "MCP_PRESENT_UNREACHED","NOT_MCP_UNVERIFIED","INDETERMINATE_REDIRECT","INDETERMINATE_WAF","INDETERMINATE_TLS","UNREACHABLE"]
cnt=collections.Counter(S.values())
print("=== PROPOSED mcp_state (n=%d targets) ==="%len(tg))
tot=0
for k in ORDER: print(f"  {cnt.get(k,0):5d}  {k}"); tot+=cnt.get(k,0)
print(f"  {tot:5d}  TOTAL  (unlisted: {set(cnt)-set(ORDER)})")
print("\n=== liveness axis ===")
for k,n in collections.Counter(L.values()).most_common(): print(f"  {n:5d}  {k}")
print("\n=== mcp_state x OLD ===")
for k,n in sorted(collections.Counter((S[t],old[t]) for t in tg).items(), key=lambda x:-x[1]):
    print(f"  {n:5d}  {k[0]:28s} <- {k[1]}")
print("\n=== AUTH_PROTECTED sub-evidence ===")
ap=[t for t in tg if S[t]=="MCP_AUTH_PROTECTED"]
sub=lambda tag: sum(1 for t in ap if any(tag in e for _,e in TE[t]))
print(f"  {len(ap):5d} total")
print(f"  {sub('RFC9728'):5d} RFC9728 resource_metadata present (spec-conformant MCP OAuth)")
print(f"  {sub('JSONRPC_AUTH'):5d} JSON-RPC auth error envelope")
print(f"  {sub('BEARER_MCP'):5d} WWW-Authenticate Bearer whose realm/params name 'mcp'")
print(f"  {sum(1 for t in ap if not any('RFC9728' in e or 'JSONRPC_AUTH' in e for _,e in TE[t])):5d} neither (bearer-realm-mcp only)")
print("\n=== PROBE_FAILED sub-reason (targets, first match wins) ===")
pf=[t for t in tg if S[t]=="MCP_ENDPOINT_PROBE_FAILED"]
R=[("session-id required on init POST", r'session\s*id\s*(required|missing)|missing session id|no valid session id|session header required|invalid or missing session'),
   ("GET unsupported / stateless (405)", r'method not allowed|stateless mode|use post|get (is )?not allowed|sse streams not supported'),
   ("server not initialized", r'server not initialized'),
   ("Invalid Host / bad origin", r'invalid host|bad origin|cross-site request blocked'),
   ("404 with an MCP hint", r'not found\. use|hint'),
   ("body truncated at 2048B", r'protocolVersion')]
seen=set(); 
for name,rx in R:
    rr=re.compile(rx,re.I); hit=set()
    for t in pf:
        if t in seen: continue
        if any(rr.search(c["body_snippet"] or "") for c,_ in TE[t]): hit.add(t)
    seen|=hit; print(f"  {len(hit):5d} {name}")
print(f"  {len(set(pf)-seen):5d} other")
print("\n=== PRESENT_UNREACHED evidence quality ===")
pu=[t for t in tg if S[t]=="MCP_PRESENT_UNREACHED"]
print(f"  {len(pu):5d} total")
print(f"  {sum(1 for t in pu if any('CORS' in e and c['http_status']==404 for c,e in TE[t])):5d} CORS token rides a 404 (global emitter -> banner does NOT locate endpoint)")
print(f"  {sum(1 for t in pu if len({c['path'] for c,e in TE[t] if 'CORS' in e})>=6):5d} CORS token on >=6 distinct paths")
print(f"  {sum(1 for t in pu if len({c['path'] for c,e in TE[t] if 'CORS' in e})==1):5d} CORS token on exactly 1 path (path-scoped -> DOES locate)")
json.dump({f"{k[0]}|{k[1]}":[S[k],L[k]] for k in tg}, open("/tmp/claude-1000/-data-dev-air/2846e778-9f43-406b-ac9d-516fd80bcc77/scratchpad/final_states_renamed.json","w"))
