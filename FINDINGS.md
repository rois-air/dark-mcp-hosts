# Findings — dark MCP hosts from the Shodan `mcp-session-id` TLS census

**Scope:** 2,298 hosts from `shodan download 'port:443 "mcp-session-id" -http.html:"mcp-session-id"'`
(the CORS/`Access-Control-Expose-Headers` banner-leak population).
**Derived:** 2026-08-09, from `data/02_captures.jsonl` at **58,450 lines** (re-derivation
of the funnel below is committed at `tests/fixtures/t21_reference/funnel.json`, regenerated
from `tests/fixtures/t21_reference/derive_findings.py`). **Tool:** dark-mcp-hosts, T01-T17
landed. Supersedes the 2026-08-03 revision of this document, whose funnel (582/1,076/572/68)
was computed against a 38,717-line capture file and the pre-T16 `(ip, port)` target identity.
**Boundary:** detection only. Nothing was registered, claimed, purchased, or provisioned. Active
footprint was the MCP fingerprint probe + at most one GET per dark candidate + passive RDAP, all
throttled with an identifying contact User-Agent.

---

## Headline: the exposure result, not the takeover result

**1,201 of 2,528 currently-tracked targets show real MCP evidence** (any `MCP_OPEN`,
`MCP_OPEN_UNCONFIRMED`, `MCP_PRESENT_DISABLED`, `MCP_AUTH_PROTECTED`,
`MCP_ENDPOINT_PROBE_FAILED`, or `MCP_PRESENT_UNREACHED` state under the T12 taxonomy) —
this is the population the seed's CORS-banner signal was always a proxy for, and the T22
measurement below shows the seed banner alone undercounts it by ~28%. Of those:

- **78 completed a genuine, unauthenticated MCP handshake** (`MCP_OPEN`) and 4 more carry a
  session header with no parseable result (`MCP_OPEN_UNCONFIRMED`).
- **645 are auth-protected MCP servers** (`MCP_AUTH_PROTECTED` — a 401/403 with RFC 9728
  `resource_metadata`, an MCP-scoped Bearer challenge, or a JSON-RPC auth error) — these are
  spec-correct deployments the old binary classifier filed as `ALIVE_NOT_MCP` (a false
  negative) or, in 423 other cases under the old classifier, filed `ALIVE_MCP` off a bare
  401/403 refusal with no handshake at all (a false positive) — the reason T12 replaced that
  binary with this taxonomy in the first place.
- **313 show only the CORS `mcp-session-id`/`mcp-protocol-version` token with no endpoint
  proof anywhere** (`MCP_PRESENT_UNREACHED`) — "this deployment speaks MCP somewhere," not
  "this URL is the endpoint." 144 more (`MCP_ENDPOINT_PROBE_FAILED`) proved an endpoint but
  got no auth challenge and no handshake — the probe found the door but nothing answered
  through it. 17 (`MCP_PRESENT_DISABLED`) are an MCP server the operator has explicitly
  turned off.

**Only afterward: 1 confirmed takeoverable candidate, out of 746 currently-dark targets.**
See "The takeover lane" below for the mechanism and why the count moved from the prior
revision's "0."

## The funnel (T12 taxonomy, target_id-keyed per T16)

Re-keying on `target_id` (T16) rather than `(ip, port)` (T12's frozen golden, pre-T16) splits
vhosts that used to collapse onto one IP into separate targets, so this total — **2,528** — is
not directly comparable to the 2,298-target T12/T22 baselines cited elsewhere in this project.

| `mcp_state` | Count |
|---|---|
| MCP_OPEN (real handshake) | 78 |
| MCP_OPEN_UNCONFIRMED | 4 |
| MCP_PRESENT_DISABLED | 17 |
| MCP_AUTH_PROTECTED | 645 |
| MCP_ENDPOINT_PROBE_FAILED | 144 |
| MCP_PRESENT_UNREACHED (CORS-only) | 313 |
| NOT_MCP_UNVERIFIED | 489 |
| INDETERMINATE_REDIRECT | 52 |
| INDETERMINATE_WAF | 20 |
| INDETERMINATE_TLS | 19 |
| UNREACHABLE | 747 |
| **Total** | **2,528** |

| `liveness` | Count |
|---|---|
| HTTP_OK | 1,762 |
| DEAD_A_RECORD | 546 |
| NO_DNS | 200 |
| TLS_ONLY | 19 |
| DNS_INCONCLUSIVE | 1 |
| **Total** | **2,528** |

The old binary `resolution_status` field (kept one release per T12) over the same data:
ALIVE_MCP 450 · ALIVE_NOT_MCP 1,331 · DEAD_A_RECORD 546 · NO_DNS 199 · DANGLING_CNAME 1 ·
INCONCLUSIVE 1 — **dark subset (old definition): 746**. Read every DEAD_A_RECORD/UNREACHABLE
number above against the second-vantage error bar in "Instrument error bar" below — one probe is
one moment, and that section is what turns "dark" from a claim into a bounded measurement.

## The takeover lane — mechanism, not just the count

The takeover lane needs a **registrable name** to check against RDAP/provider fingerprints; a
bare IP or an AWS/Azure/GCP auto-generated PTR name has nothing to register. Classifying the
2,298 seed records' own Shodan `hostnames`/`domains` fields (method + full breakdown:
`tests/fixtures/t21_reference/README.md` — this is a re-derivation, not a byte-exact replay of
an earlier session's script, and lands close to but not identical to previously-cited figures):

- **1,264 carry a real, customer-registered domain** (the takeover-checkable population).
- **764 carry only an AWS/cloud reverse-DNS PTR name** (`ec2-*`/`ip-*`) — nothing to register.
- **163 carry only a generic cloud-provider domain** (e.g. bare `amazonaws.com`) — same, nothing
  registrable.
- **107 carry no name at all** — IP-only records.

Of the 746 currently-dark targets, `data/04_verdicts.json` holds **724** takeover verdicts —
a gap against the fresh 746 this revision's re-derivation found, because that file predates
some of T14-T17's later probe growth and has not been re-run since; treat the 22-target gap as
unjudged, not as "not takeoverable," and re-run stage 4 before treating this as final.

**Data hygiene note, carried forward from the 2026-08-03 revision:** one of those 724 verdicts
(`takeoverable: true`, Amazon S3) is the previously-documented dry-run-into-real-`data/`
contamination artifact (`203.0.113.20` / a `.example` hostname — both IETF-reserved, neither a
real target). The prior revision reported this "purged and re-derived → 0"; it is still present
in `data/04_verdicts.json` on this checkout, so that purge evidently did not stick. Excluded
here by construction (`tests/fixtures/t21_reference/derive_findings.py`); **flagged as an open
data-hygiene gap**, not silently re-fixed as part of this documentation story.

**Excluding that artifact, exactly 1 real target verdicts as takeoverable**: a dangling Azure
Cloud Service DNS label (`*.cloudapp.azure.com`, `confirmation: target_nxdomain`, confidence
medium) that currently resolves NXDOMAIN, on the same IP as a near-identical hostname that is
still live and serving MCP today. This is exactly the exposure category this tool exists to
surface (CLAUDE.md: "assesses whether the domain is acquirable / vulnerable to takeover, so
affected parties can be notified") — the record is intentionally **not named in this file or in
any committed test fixture** (see `t21_reference/README.md` for why); it is in
`out/candidates.json` for the follow-up disclosure step, which is outside this tool's scope.
No RDAP-lane verdict fired `RDAP_UNREGISTERED` across the judged set — every dark domain that
RDAP could resolve a status for came back **REGISTERED or INCONCLUSIVE**, never confirmed
unregistered.

## The PaaS blind spot — measured, still zero for the tenant-URL tier

**Zero of the 2,298 seed records carry a hostname/domain on any of the seven named
consumer-PaaS tenant-URL suffixes** — `*.vercel.app`, `*.herokuapp.com`, `*.fly.dev`,
`*.railway.app`, `*.onrender.com`, `*.workers.dev`, `*.netlify.app` — across `hostnames`,
`domains`, cert subject, and org. This confirms the prior revision's claim still holds on the
current data. **Nuance the prior revision didn't have:** Shodan's crawler is not architecturally
blind to vhosts — **430 of 2,298 records were crawled with an explicit `_shodan.options.hostname`
option** (verified directly against the raw export, exact match), and the current capture file
already contains 10 `*.azurecontainerapps.io` hostnames (a *first-party* PaaS extension, distinct
from the *tenant-URL* tier above). The gap is specifically the shared-wildcard tenant-subdomain
tier those seven suffixes represent, not vhost-awareness in general — consistent with T23's
finding (next section) that Certificate Transparency can't reach that tier either (a platform's
tenant hostnames never appear in any public CT log because only the wildcard cert gets logged).

## Certificate Transparency dead end for PaaS (T23) — measured, not assumed

**Do not build a CT enumeration pipeline for the PaaS tier.** This is a measured dead end, not an
unsolved problem: 56 real PaaS-hosted MCP endpoint hostnames from the official MCP registry were
looked up by exact name on crt.sh's Postgres replica (never the web frontend — see below) and
**52 of 56 have zero certificates in Certificate Transparency, ever. CT recall on this population
is 7%.** The 4 exceptions are all Cloudflare Pages. Positive controls confirm the method itself
works fine when a name *is* in CT: `server.smithery.ai` (40 certs), `mcp.pipeboard.co` (38),
`mcp.senzing.com` (12).

**Mechanism:** a platform serving `tenant.platform.tld` under one shared wildcard certificate
submits only `*.platform.tld` to a CT log — the tenant name itself is never written to any public
log, so enumerating it from CT is information-theoretically impossible, not merely hard. Vercel
documents this directly ("Vercel uses a wildcard certificate issued for `.vercel.app` to handle
all deployment URLs"); Heroku and Railway document theirs too. Netlify has **54 certificates in
all of CT ever**; Google Cloud Run has **2,837** and hosts millions of services — both numbers
that only make sense under a shared-wildcard model.

**Cloudflare Pages is the one viable CT surface** for this tier — a per-project Let's Encrypt/
Sectigo certificate with the project name in the SAN — but low-yield (only 6 Pages-hosted MCP
endpoints in the registry). Take it as a freebie; it is not a strategy. **Custom domains pointed
at a PaaS DO get per-hostname certs and are CT-visible** (6 of 8 controls present) — a production
MCP server on Vercel with a custom domain is already discoverable and already indistinguishable
from a self-hosted one. What the census misses is specifically the platform-subdomain tier:
hobby, preview, demo, abandoned deployments.

**The two CT queries that pay** — spent once, then stopped, per this story's own constraint:

- The `svc.mcp-<uuid>.fly.dev` cluster: **266 names** in a 60,000-cert sample of >=200,000
  (plausibly several times 133 deployments). Parsed by `adapters.flydev_mcp_cluster`
  (`tests/fixtures/t23_reference/`).
- `*mcp*.pages.dev`: **44 names**. Parsed by `adapters.pages_dev_mcp`.

Neither query is re-issued live from this codebase (same "fetch it yourself, hand s1 the file"
pattern as every other adapter) — no crt.sh SQL or HTTP call lives in this repo.

**crt.sh's schema changed underneath this whole approach**: the `certificate_identity` table is
retired ("superseded by a Full Text Search index on the `certificate` table"). Any SQL against it
now fails outright. The replacement is `certificate_and_identities`, or FTS on the base table plus
`LATERAL x509_altnames(certificate)`. There is no name index, so there is no suffix btree to
exploit, and `statement_timeout` is server-capped at ~100s regardless of what a client sets.
**An infix `%mcp%` search is impossible on this backend, not merely slow**: certwatch's FTS
indexes a hostname as one whole lexeme, so there is no `'mcp'` token to match —
`to_tsquery('certwatch', 'vercel.app & mcp')` returns 0 rows by construction. Any plan that
assumed a `%mcp%` CT slice (including this project's own pre-T23 `CRTSH_QUERY` constant, kept
only as historical provenance — see `adapters.py`) is void on the current backend. Prefer the
Postgres replica over the JSON endpoint: crt.sh's web frontend returned HTTP 502 for every
request during measurement, including its own homepage, from two independent clients.

**Bounded crt.sh suffix samples are biased toward the *oldest* certificates** — `LIMIT N` over a
GIN index scan takes the first N in insertion order, not a random or recency-ordered sample.
Apparent "platform migrated to wildcards in year X" patterns are scan-order artefacts (a
`pages.dev` sample showed nothing after 2021 in one pull, yet the platform has modern LE E8 /
Sectigo DV E36 certs today). The clean date-sliced check is unavailable to a guest account
(`permission denied for table certificate_2026`). Practical consequence: enumerating
`%.herokuapp.com` or `%.onrender.com` today returns thousands of names dominated by 6–13-year-old
deployments — near-pure noise for software that didn't exist before late 2024.

**Concrete tenant names under `fly.dev` / `herokuapp.com` / `onrender.com` do NOT imply
enumerability**: those suffixes are on the Public Suffix List, so a tenant controlling HTTP on the
hostname can satisfy an HTTP-01 challenge and self-issue their own certificate. Any name visible
this way is a self-selected minority who bothered with their own TLS — roughly the opposite of the
abandoned-server population this tool exists to find. All 12 real Fly/Heroku/Render MCP endpoints
from the registry returned 0 CT certs.

Finally: this project cannot outsource PaaS enumeration to Shodan either. Shodan will not add a
name to its DNS database on request ("If I monitor a specific hostname that isn't yet in DNS DB
will it get added? No"), and `POST /shodan/scan` accepts IPs/CIDRs only. "Supply the names
ourselves" can only ever mean *this* project probes them (stage 2, throttled, identified) — never
that Shodan probes them on our behalf.

## Wildcard vs per-subdomain, per platform (T26) — the census T23 asserted but never ran

T23 concluded CT is a dead end for the PaaS tier *because* platforms serve tenants under one
shared wildcard. That mechanism is real but it is **not uniform**, and the previous revision
generalised it from 56 registry hostnames and a handful of named platforms. Measured directly
across **all 76 zones in `darkhosts/platforms.json` (63 platforms): 28 serve a shared
`*.<zone>`, 35 issue a cert per subdomain, 12 are delegation targets where the question does
not apply, and 1 is inconclusive.** So CT enumerability is a **per-platform property**, not a
tier-wide verdict, and "Cloudflare Pages is the one viable CT surface" understates it — 35
zones put tenant names in CT.

**The wildcard set (28)** — one cert covers every tenant, so tenant names are
information-theoretically absent from CT, exactly per T23's mechanism:
`vercel.app`, `netlify.app`, `herokuapp.com`, `pages.dev`, `workers.dev`, `web.app`,
`firebaseapp.com`, `onrender.com`, `azurewebsites.net`, `cloudfront.net`, `s3.amazonaws.com`,
`storage.googleapis.com`, `blob.core.windows.net`, `surge.sh`, `gitlab.io`, `bitbucket.io`,
`statuspage.io`, `zendesk.com`, `wordpress.com`, `tumblr.com`, `webflow.io`, `intercom.help`,
`hs-sites.com`, `helpscoutdocs.com`, `trydiscourse.com`, `tilda.ws`, `hatenablog.com`,
`ngrok-free.app`.

**Three results that break the binary framing:**

- **Vercel and Cloudflare Pages are neither.** `myapp.vercel.app` is served under `*.vercel.app`,
  but deeper names get **per-app wildcards** `*.myapp.vercel.app` — 5,399 distinct such names vs
  59 exact leaves (the depth-resolved figures below; an earlier undifferentiated pass over a
  separate 800-cert sample put these at 5,317/67). `pages.dev` behaves the same way (1,667 / 1,667).
  The app name therefore *is* CT-visible for any deployment with a branch/preview subdomain, even
  though the tenant URL itself is wildcard-covered. T23's `*mcp*.pages.dev` query (44 names) was
  incidentally exploiting this; it generalises to `vercel.app`.
- **23 zones do both** — a live `*.<zone>` exists in CT *and* per-subdomain certs are what gets
  served. `azureedge.net` is the clean example: `*.azureedge.net` is current, yet the handshake
  returns `acs-mirror.azureedge.net`. CT presence alone would have mislabelled all 23.
- **`azurecontainerapps.io` has no platform CT presence at all** — relevant because the capture
  file already contains 10 such hostnames. Zero currently-valid certs mention the zone. Its only
  CT names are **tenant self-issued** (`nginx-proxy-manager-app.happystone-daa86d96.eastus2.…`,
  `caddy-ingress.wittyforest-c57a7521.eastus2.…` — tenants running their own reverse proxy and
  ACME), and every one has expired (newest `notAfter` 2026-04-21). This is T23's Public-Suffix-List
  self-issue confound observed directly on a first-party Azure suffix.

**Consequence for this project:** a `cert_shape` field on `platforms.json` would let the takeover
stage stop treating CT as uniformly useless. For the 35 per-subdomain zones, CT enumerates tenant
names; for the 28 wildcard zones it cannot, and no amount of query effort changes that.

### Per-platform vs per-app wildcard — opposite results, and a wildcard/exact split hides it

A cert whose SAN is `*.<zone>` and one whose SAN is `*.<tenant>.<zone>` are both "wildcards" and
are **opposite** on the two axes this project cares about:

| | per-platform `*.zone` | per-app `*.tenant.zone` |
| --- | --- | --- |
| tenant name written to CT | **no** — never | **yes** — it is the SAN's own parent label |
| certificates in play | one, shared by every tenant | one per tenant |
| reach of a single private key | every tenant on the platform | that one tenant |
| CT enumerable? | impossible (T23's mechanism) | **yes** |

So a per-app wildcard is an **enumeration surface**, not a dead end. Counting it as "a wildcard"
reproduces exactly the error T23 made at platform granularity. The depth-resolved census
(`*.zone` vs `*.t.zone` vs `t.zone`, over currently-valid certs) for every zone that has any
wildcard below the apex:

| zone | served to tenant | `*.zone` | per-app `*.t.zone` | tenant exact | deeper wild | deeper exact |
| --- | --- | :-: | --: | --: | --: | --: |
| `vercel.app` | `*.vercel.app` | — | 5399 | 59 | 0 | 0 |
| `pages.dev` | `*.pages.dev` | yes | 1667 | 1667 | 0 | 0 |
| `cloudapp.net` | CT only | — | 45 | 1081 | 0 | 0 |
| `azurewebsites.net` | `*.azure-mobile.net` | yes | 15 | 658 | 168 | 36 |
| `ngrok.io` | `*.eu.ngrok.io` | yes | 11 | 17 | 0 | 258 |
| `cloudfront.net` | `*.cloudfront.net` | yes | 1 | 355 | 0 | 0 |
| `ghost.io` | `assets.ghost.io` | yes | 1 | 3 | 0 | 3 |
| `trafficmanager.net` | `aaon-parts-prod-tm.trafficmanager.net` | — | 1 | 648 | 10 | 20 |
| `azurehdinsight.net` | CT only | — | 0 | 2398 | 799 | 0 |
| `cloudapp.azure.com` | CT only | — | 0 | 0 | 191 | 691 |
| `storage.googleapis.com` | `*.appspot.com.storage.googleapis.com` | yes | 0 | 0 | 1 | 0 |
| `surge.sh` | `*.surge.sh` | yes | 0 | 206 | 0 | 7 |

**`vercel.app` is the extreme case: 5,399 per-app wildcards against 59 exact leaves.** Every one
of those 5,399 names is a deployment identifier published to CT — while the tenant URL itself is
served under `*.vercel.app` and is invisible. Both statements are true of the same platform, which
is why "Vercel uses a wildcard, therefore CT is useless for Vercel" does not follow. **Cloudflare
Pages pairs them**: each project gets `project.pages.dev` *and* `*.project.pages.dev` in one cert
(1,667 of each), so the project name is doubly logged.

**Correction to the first pass of this section:** wildcard names below the apex were reported as
per-app wildcards without resolving depth. For **`azurehdinsight.net` (799), `cloudapp.azure.com`
(191), `azurewebsites.net` (168), `trafficmanager.net` (10) and `storage.googleapis.com` (1)** they
are **deeper** wildcards — `*.apps.<cluster>.azurehdinsight.net`, `*.<vmss>.<region>.cloudapp.azure.com`
— scoped *below* an already-published tenant/cluster label, not per-tenant certs. The tenant label
is still CT-visible in every one of those cases (it is the parent), so enumerability is unaffected;
what changes is at which level the cert is scoped. True per-app wildcards exist on 8 zones:
`vercel.app`, `pages.dev`, `cloudapp.net`, `azurewebsites.net`, `ngrok.io`, `cloudfront.net`,
`ghost.io`, `trafficmanager.net`.

Two reading notes on that table. `vercel.app` shows no `*.vercel.app` row even though the handshake
serves exactly that cert — a shared wildcard is a handful of certs among millions of per-app ones,
so an 800-cert sample misses it; **absence of a `*.zone` row is not evidence against a platform
wildcard**, only the handshake settles that. And `pages.dev` counts come from the JSON endpoint
(the replica times out on that zone), so they are oldest-first floors.

A `cert_shape` field should therefore carry **three** values, not two — `platform-wildcard`,
`per-app-wildcard`, `tenant-exact` — and zones like `vercel.app` and `pages.dev` hold two of them
at once, at different depths.

### Method — and why the CT query alone was not enough

Two independent signals, because neither is sufficient:

1. **What CT holds** — a shape census of currently-valid certs per zone, classifying every SAN into
   apex / `*.<zone>` / per-subdomain-exact / per-subdomain-wildcard.
2. **What the platform actually serves** — one TLS handshake per zone against a hostname the census
   proved has a current cert, reading the SANs off the presented leaf. CT says which certs *exist*;
   the handshake says which one a deployment *gets*. This is the decisive signal, and it is what
   settled the 3 zones CT refused to answer.

The working suffix query. T23 reported "no name index, so no suffix btree to exploit" — that is
half right: there is no btree, but **`identities()` indexes every name reversed** (a `surge.sh`
cert carries the lexeme `hs.egrus`), so an exact-suffix lookup *is* indexed via the reversed zone:

**This widens T23's dead end; it does not contradict it.** The two sections are about different
query *shapes*, and both hold: T23's void result is the **infix** `%mcp%` scan, which is impossible
because a hostname is one whole FTS lexeme — there is no `mcp` token to match, and reversal does
not create one (`reverse('mcp.example.com')` is still a single lexeme). What is newly available is
the **exact-suffix** lookup below, which needs only the zone, not a substring of the label. So
`adapters.py`'s `%mcp%` deprecation note stands as written; the enumerable surface is
"all names under a known zone", never "all names containing a known substring".

```sql
WITH h AS (
  SELECT c.certificate FROM certificate c
  WHERE identities(c.certificate) @@ to_tsquery('ppa.lecrev')   -- reverse('vercel.app')
    AND coalesce(x509_notafter(c.certificate), 'infinity') > now()
  LIMIT 800
), n AS (
  SELECT lower(x) AS name, h.certificate
  FROM h, x509_altnames(h.certificate, 2) AS x
)
SELECT CASE WHEN name = 'vercel.app'   THEN 'apex'
            WHEN name = '*.vercel.app' THEN 'apex-wildcard'
            WHEN name LIKE '*.%'       THEN 'sub-wildcard'
            ELSE 'sub-exact' END AS kind,
       count(DISTINCT name), max(x509_notbefore(certificate))::date, min(name)
FROM n
WHERE name = 'vercel.app' OR name LIKE '%.vercel.app'
GROUP BY 1;
```

`identities()` also indexes each **parent suffix** (`surge.sh` yields both `surge.sh` and `sh`),
which is why the zone lexeme matches subdomains and why classification must re-read the SAN list
rather than trust the index. Wildcards are indexed with the `*.` **stripped**, so `*.vercel.app`
and `vercel.app` are the same lexeme — the index cannot distinguish a wildcard cert from an apex
cert, and no query can ask "does `*.<zone>` exist" directly. That is the gap the handshake fills.

### Traps that produce confidently wrong tables

- **`to_tsquery` silently strips a trailing dot.** `to_tsquery('hs.egrus.:*')` normalises to
  `'hs.egrus':*`, so the natural "subdomains only" negation `zone & !zone.:*` becomes `A & !A` and
  returns **0 rows for every zone** — a clean-looking table of false "no wildcard" results. Verify
  any tsquery with `SELECT to_tsquery('…')::text` before trusting a zero.
- **A crt.sh HTTP 404 does not mean "no such certificate."** `?q=*.vercel.app` returned 404
  (0 certs) while the handshake on a `.vercel.app` host serves `*.vercel.app`. 404 is
  indistinguishable from an internal failure here; never read absence from the JSON endpoint.
- **Reversal is easy to get wrong by hand** — one dropped character in `reverse('azurecontainer
  apps.io')` turned 64 matching certs into 0. Compute it (`zone[::-1]`), never type it.
- **T23's oldest-first bias is confirmed** and is why every count here is over *currently-valid*
  certs only. Note the partition key is `notAfter`, so a bounded sample skews toward
  soonest-expiring certs; counts are floors, not totals.

### What is not established

- **A per-subdomain name in CT does not prove the platform issued it.** Tenants on
  PSL suffixes can self-issue (the `azurecontainerapps.io` case above). The handshake distinguishes
  these where a live tenant host exists; for the 5 CT-only zones (`fly.dev`, `cloudapp.net`,
  `cloudapp.azure.com`, `azurehdinsight.net`, `blob.core.windows.net`) it does not, so their
  per-subdomain counts may be self-selected tenants rather than platform behaviour. **This directly
  qualifies T23's 266-name `svc.mcp-<uuid>.fly.dev` cluster** — `fly.dev` is CT-only here, so those
  names remain consistent with self-issuance.
- **3 zones have no CT shape data at all**: `herokuapp.com`, `s3.amazonaws.com`, `workers.dev`.
  crt.sh returned 502/503/504 for these from *both* the Postgres replica and the JSON endpoint;
  their wildcard verdicts rest on the handshake alone. Contra T23's "prefer the replica, the
  frontend 502s for everything": both interfaces work most of the time and both fail on the
  largest zones — the replica additionally drops long-lived sessions (`client_idle_timeout`) and
  throws `canceling statement due to conflict with recovery`, so per-zone connections with retries
  are mandatory.
- **20 of 76 zones hit the 800-cert sample cap**, so their `sub-exact`/`sub-wild` figures are
  lower bounds. The wildcard yes/no from a served cert is exact regardless.

### Detection-only boundary

Consistent with this repo's rule, and **no code from this work lives in the pipeline** — same
"fetch it yourself" pattern as every other CT adapter. The footprint was: crt.sh queries (JSON
endpoint under a contact-bearing User-Agent, plus the guest Postgres replica), and **one TLS
handshake per zone, reading the served certificate — no HTTP request issued, nothing sent**.
`herokuapp.com`'s cert was read via an **unregistered** label on its wildcard DNS
(`probe-nonexistent-…​.herokuapp.com`): the router answers TLS for any label, so the cert is
readable **without registering, claiming, or provisioning anything**.

### Full result

`*.zone in CT` = a currently-valid `*.<zone>` seen in the census. `sub-exact` / `sub-wild` =
distinct per-subdomain names, exact vs wildcard — `sub-wild` mixes per-app `*.t.zone` with
deeper `*.x.t.zone`, resolved by depth in the table above; `[CAP]` marks a zone at the 800-cert
sample cap, where those two are floors. `evidence` = the host whose served cert decided the row.

| zone | platform(s) | verdict | `*.zone` in CT | sub-exact | sub-wild | evidence |
| --- | --- | --- | :-: | --: | --: | --- |
| `azurewebsites.net` | Azure App Service | wildcard | yes | 694 | 183 | 9mobile-prod.azurewebsites.net [CAP] |
| `bitbucket.io` | Bitbucket | wildcard | yes | 0 | 0 | bitbucket.io |
| `blob.core.windows.net` | Azure Blob Storage | wildcard (CT only) | yes | 0 | 0 | CT only [CAP] |
| `cloudfront.net` | Amazon CloudFront | wildcard | yes | 355 | 1 | d10132uyy0pd38.cloudfront.net [CAP] |
| `firebaseapp.com` | Firebase | wildcard | yes | 0 | 0 | firebaseapp.com |
| `gitlab.io` | GitLab Pages | wildcard | yes | 0 | 0 | gitlab.io |
| `hatenablog.com` | Hatena Blog | wildcard | yes | 0 | 0 | hatenablog.com |
| `helpscoutdocs.com` | Help Scout | wildcard | yes | 1 | 0 | imtoken-zh.helpscoutdocs.com |
| `herokuapp.com` | Heroku | wildcard | — | 0 | 0 | probe-nonexistent-7f3k2q.herokuapp.com |
| `hs-sites.com` | HubSpot | wildcard | yes | 0 | 0 | hs-sites.com |
| `intercom.help` | Intercom | wildcard | yes | 0 | 0 | intercom.help |
| `netlify.app` | Netlify | wildcard | yes | 1 | 0 | do24ng.netlify.app |
| `ngrok-free.app` | ngrok | wildcard | yes | 75 | 0 | 0041-1-237-74-72.ngrok-free.app |
| `onrender.com` | Render | wildcard | yes | 108 | 0 | onrender.com [CAP] |
| `pages.dev` | Cloudflare Pages | wildcard | yes | 1667 | 1667 | pages.dev [CAP] |
| `s3.amazonaws.com` | Amazon S3 | wildcard | — | 0 | 0 | s3.amazonaws.com |
| `statuspage.io` | Statuspage | wildcard | yes | 0 | 0 | statuspage.io |
| `storage.googleapis.com` | Google Cloud Storage | wildcard | yes | 0 | 1 | appspot.com.storage.googleapis.com [CAP] |
| `surge.sh` | Surge | wildcard | yes | 215 | 0 | 1713785032-staging.surge.sh |
| `tilda.ws` | Tilda | wildcard | yes | 0 | 0 | tilda.ws |
| `trydiscourse.com` | Discourse | wildcard | yes | 0 | 0 | trydiscourse.com |
| `tumblr.com` | Tumblr | wildcard | yes | 3 | 0 | advertise.tumblr.com |
| `vercel.app` | Vercel | wildcard | — | 67 | 5317 | 0520reactassignmentshabnam0517.vercel.app [CAP] |
| `web.app` | Firebase | wildcard | yes | 0 | 0 | web.app [CAP] |
| `webflow.io` | Webflow | wildcard | yes | 0 | 0 | webflow.io |
| `wordpress.com` | WordPress | wildcard | yes | 0 | 0 | wordpress.com [CAP] |
| `workers.dev` | Cloudflare Workers | wildcard | — | 0 | 0 | workers.dev |
| `zendesk.com` | Zendesk | wildcard | yes | 4370 | 0 | 009.zendesk.com [CAP] |
| `agilecrm.com` | Agile CRM | per-subdomain | yes | 7 | 0 | cname.agilecrm.com |
| `animaapp.io` | Anima | per-subdomain | yes | 1 | 0 | dns.animaapp.io |
| `azure-api.net` | Azure API Management | per-subdomain | — | 1 | 0 | yash-apim-v2.azure-api.net [CAP] |
| `azureedge.net` | Azure CDN | per-subdomain | yes | 1 | 0 | acs-mirror.azureedge.net |
| `azurehdinsight.net` | Azure HDInsight | per-subdomain (CT only) | — | 2398 | 799 | CT only [CAP] |
| `canny.io` | Canny | per-subdomain | yes | 8 | 0 | blog2.canny.io |
| `cargocollective.com` | Cargo Collective | per-subdomain | yes | 2 | 0 | subdomain.1.cargocollective.com |
| `cloudapp.azure.com` | Azure VM | per-subdomain (CT only) | — | 691 | 191 | CT only [CAP] |
| `cloudapp.net` | Azure Cloud Service | per-subdomain (CT only) | — | 1081 | 45 | CT only [CAP] |
| `createsend.com` | Campaign Monitor | per-subdomain | yes | 3 | 0 | billing.createsend.com |
| `duckdns.org` | DuckDNS | per-subdomain | — | 137 | 0 | 0132.duckdns.org |
| `elasticbeanstalk.com` | AWS Elastic Beanstalk | per-subdomain | — | 129 | 0 | 1908constructionsafety.ap-east-1.elasticbeanstalk.com [CAP] |
| `elb.amazonaws.com` | AWS Elastic Load Balancer | per-subdomain | — | 490 | 0 | 060dh-773578334.ap-east-1.elb.amazonaws.com [CAP] |
| `fastly.net` | Fastly | per-subdomain | — | 2 | 0 | time.fastly.net |
| `fly.dev` | Fly.io | per-subdomain (CT only) | — | 219 | 0 | CT only [CAP] |
| `ghost.io` | Ghost | per-subdomain | yes | 6 | 1 | assets.ghost.io |
| `github.io` | GitHub Pages | per-subdomain | yes | 13 | 0 | customer-health.github.io |
| `helpjuice.com` | Helpjuice | per-subdomain | yes | 4 | 0 | exploring.helpjuice.com |
| `helprace.com` | Helprace | per-subdomain | yes | 3 | 0 | pay.helprace.com |
| `hubspot.net` | HubSpot | per-subdomain | yes | 10 | 0 | 32411g11.secure0016.hubspot.net |
| `myjetbrains.com` | YouTrack | per-subdomain | yes | 1 | 0 | service.myjetbrains.com |
| `myshopify.com` | Shopify | per-subdomain | yes | 25 | 0 | 8ranges.myshopify.com |
| `netlify.com` | Netlify | per-subdomain | yes | 9 | 0 | answers.netlify.com |
| `ngrok.io` | ngrok | per-subdomain | yes | 275 | 11 | 08089b0f6ff7dfebb212.f6d444dfe5fb97aac1a9.ngrok.io [CAP] |
| `pantheonsite.io` | Pantheon | per-subdomain | — | 649 | 0 | analytics-gblsorg.pantheonsite.io [CAP] |
| `readme.io` | ReadMe | per-subdomain | yes | 24 | 0 | auth.readme.io |
| `readthedocs.io` | Read the Docs | per-subdomain | yes | 10 | 0 | anndata.readthedocs.io |
| `servicebus.windows.net` | Azure Service Bus | per-subdomain | yes | 1 | 0 | g49-prod-bl3-008-sb.servicebus.windows.net |
| `squarespace.com` | Squarespace | per-subdomain | yes | 35 | 0 | 5help.squarespace.com |
| `surveysparrow.com` | SurveySparrow | per-subdomain | yes | 22 | 0 | affiliate.surveysparrow.com |
| `trafficmanager.net` | Azure Traffic Manager | per-subdomain | — | 657 | 11 | aaon-parts-prod-tm.trafficmanager.net [CAP] |
| `unbouncepages.com` | Unbounce | per-subdomain | — | 2 | 0 | proxy.unbouncepages.com |
| `uptimerobot.com` | UptimeRobot | per-subdomain | yes | 39 | 0 | app.uptimerobot.com |
| `uservoice.com` | UserVoice | per-subdomain | yes | 11 | 0 | apollo.uservoice.com |
| `youtrack.cloud` | YouTrack | per-subdomain | yes | 2 | 0 | georestrictions.youtrack.cloud |
| `custom.intercom.help` | Intercom | n/a (delegation target) | — | 0 | 0 | custom.intercom.help |
| `domains.tumblr.com` | Tumblr | n/a (delegation target) | — | 0 | 0 | domains.tumblr.com |
| `ext-cust.squarespace.com` | Squarespace | n/a (delegation target) | — | 0 | 0 | ext-cust.squarespace.com |
| `fastlylb.net` | Fastly | n/a (delegation target) | — | 0 | 0 | CT only |
| `furyns.com` | Fury | n/a (delegation target) | — | 0 | 0 | furyns.com |
| `herokudns.com` | Heroku | n/a (delegation target) | — | 0 | 0 | CT only |
| `herokussl.com` | Heroku | n/a (delegation target) | — | 0 | 0 | CT only |
| `proxy.webflow.com` | Webflow | n/a (delegation target) | — | 0 | 0 | proxy.webflow.com |
| `read.uberflip.com` | Uberflip | n/a (delegation target) | — | 0 | 0 | read.uberflip.com |
| `strikinglydns.com` | Strikingly | n/a (delegation target) | — | 0 | 0 | CT only |
| `vercel-dns.com` | Vercel | n/a (delegation target) | yes | 0 | 0 | vercel-dns.com |
| `wixdns.net` | Wix | n/a (delegation target) | yes | 89 | 0 | 103.wixdns.net |
| `azurecontainerapps.io` | Azure Container Apps | inconclusive (apex cert only) | — | 0 | 0 | azurecontainerapps.io |

## Bounding the darkness claim

The Shodan seed spans **2026-07-03 to 2026-08-02** (verified against the raw export's own
`timestamp` field — exact match to the prior revision's claim). This document is derived
2026-08-09, one week past the window's close. **Nothing in this dataset can be claimed dark for
longer than that window is wide** — roughly 30 days — no matter how dead a host looks today.

Of the 723 currently-dark, non-contaminated targets with a matched seed timestamp: the most
recent Shodan sighting is **0 days** before the window's end (i.e. some "dark" targets were
still alive in Shodan's own data on the very day the window closes), **151 were seen alive
within 1 day of the window's end, and 195 within 2 days** — a meaningfully large slice of
"dark" that may just be normal churn or instrument noise rather than abandonment, which is
exactly what a second-vantage re-probe (T19) is designed to separate out.

## Instrument error bar

- **144** targets proved an MCP endpoint but got no auth challenge and no handshake
  (`MCP_ENDPOINT_PROBE_FAILED`) — the probe's own soft-failure mode, not a fact about the host.
- **91** targets are `INDETERMINATE_*` (52 redirect-only, 20 WAF-blocked, 19 TLS-only-no-HTTP) —
  genuinely unclassifiable from this vantage point, not evidence either way.
- **Second-vantage re-probe (T19) — mechanism landed, the real number is still not yet
  measured.** `darkhosts/second_vantage.py` classifies a second-vantage re-probe capture into
  `RECOVERED` / `INDETERMINATE_WAF` / `CDN_ROUTING_403` / `NETWORK_UNREACHABLE`, so a
  fingerprintable edge block (Cloudflare `CF-RAY` on a 403, or a `"Just a moment..."` challenge
  body) is never counted as `DEAD_A_RECORD`/`UNREACHABLE`, and a CDN/ALB routing 403 (`awselb/2.0`
  or `CloudFront` on a 403, or a Vercel 429) is never counted as a WAF block or a liveness result
  either — it feeds T17's attribution queue instead. No genuine second network vantage exists
  reachable from this dev sandbox (one egress, same as every other stage here), so this cannot be
  a live measurement; run against the **120-target synthetic demonstration fixture**
  (`tests/fixtures/t19_reference/`, method + regeneration in its README) it reports: **40/120
  (33.3%) recovered**, 30 `INDETERMINATE_WAF`, 20 `CDN_ROUTING_403` (the attribution-queue slice,
  not a dead-host count), 30 `NETWORK_UNREACHABLE` — a demonstration of the report shape this
  document commits to, not a claim about any of the real DEAD_A_RECORD/UNREACHABLE targets above.
  The real cross-ASN recovery rate stays **not yet measured** until an operator re-runs
  `s2_probe.run(reprobe_failures=True, contact=...)` from a genuinely different ASN at a different
  time of day (same `--contact`, same throttle — nothing weakened just because the vantage moved)
  and feeds the resulting captures to `summarize_second_vantage` — do not read the
  DEAD_A_RECORD/UNREACHABLE counts above as a clean abandonment signal until that real run happens
  and this line is updated with it.

## The LLM judgment layer

Unchanged from the prior revision's finding: the LLM stage (Claude CLI, sonnet — narrator over
the deterministic facts, never a decider) produces sensible per-record verdicts but is not
viable at batch scale on a team-subscription account (concurrent/sequential calls both hit the
team rate limit under sustained load). Since the deterministic exposure/takeover facts above
don't depend on it, the LLM layer remains enrichment, not the headline.

## CORS/Origin blind spot (T22) — measured, not assumed

The seed query (`shodan download 'port:443 "mcp-session-id" -http.html:"mcp-session-id"'`)
selects for a banner that leaked the string `mcp-session-id` on a passive, no-Origin, root-path
crawl — not for "exposed MCP server." A `1.3%-observed / 25%-assumed` figure for how much MCP
exposure that banner-only read misses had been circulating as an argument. It is retired here in
favor of a measured number (full breakdown, method, and sources:
`tests/fixtures/t22_reference/README.md`):

- Of the 2,298 seed targets, **712** show real MCP endpoint proof (`tier=="high"` — a genuine
  `mcp-session-id`/`mcp-protocol-version` response header, or a JSON-RPC envelope) once stage 2
  actively probes with an Origin header at `/mcp` and friends. Only **78** of those already carried
  that same proof in Shodan's own passive banner.
- **Delta: 649 targets (28.24%)** — MCP evidence the seed query could never have produced on its
  own, this dataset's actual measured size of the blind spot.
- By seed-banner stack: Express 218/686 (31.8%), nginx 189/514 (36.8%), no-Server-header 404/1559
  (25.9%), Google Frontend 15/60 (25.0%), cloudflare 0/3, **uvicorn 0/31 (0.0%)**.
- The uvicorn number is the surprise: the CORS-gate theory (Starlette early-returns without an
  Origin header, so a Python/FastMCP host's medium-tier CORS hint never reaches a no-Origin crawl)
  is real and separately confirmed by the CORS-token-only counts in the same reference (uvicorn
  8/31 carry the hint vs. Express 685/686) — but it turns out not to be what gates the *high*-tier
  signal for this population. Every uvicorn target stage 2 proves alive already had a real
  `Mcp-Session-Id` header directly in Shodan's own root-path banner, on an apparently unconditional
  code path that CORS/Origin never touches. The blind spot this dataset actually has is concentrated
  in nginx-fronted and Express stacks, not the Python stacks the theory anticipated.

**This is large enough to require flagging every population claim in this document as
measured-with-caveats rather than restated verbatim from an earlier run**: this measurement
demonstrates that a banner-only (no active probe) read of this population would undercount MCP
exposure by ~28%, unevenly by stack. The funnel counts above already come from the active
stage-2 captures (not a banner-only read), so this section's own numbers are not directly
folded into "The funnel" — read it as context for how much *more* exposure exists beyond what
even this active-probe funnel captures the moment the underlying stacks/CORS behavior shift.

## Shodan query hardening and pre-purchase sizing (T20)

**The signal is a CORS-header leak, not "the host issued an MCP session."** The seed
query selects on `Access-Control-Expose-Headers`/`Access-Control-Allow-Headers` naming
`mcp-session-id` — of the 2,298 seed records, only **67 carry a literal `Mcp-Session-Id`
response header** themselves (re-derived exactly against the raw export; method and
full numbers: `tests/fixtures/t20_reference/README.md`). Treating this as "hosts that
issued a session" overstates what the query actually found by roughly 30x.

- `-http.html:"mcp-session-id"` is kept, but it is a no-op on this export (0 of 2,298
  records carry the string in `http.html`) — cheap insurance against a header-scoped
  filter Shodan doesn't actually have (`http.header`/`http.response_headers` don't
  exist as query fields), not the source of the seed's cleanliness.
- `product`, `http.server`, and `http.headers_hash` must never anchor a query: null for
  100%, ~68%, and ~41% of the seed respectively — each would silently drop most of the
  population.
- A `jsonrpc` keyword search is not even a superset of the CORS signal: only 152 of
  2,298 records mention it anywhere in the record.
- Honeypots are free to filter offline (the `tags` field already carries the label —
  see T13's `drop_honeypots`) rather than a reason to buy a paid Shodan plan for the
  `filter:` operator. Stage 1 already drops them by default and now surfaces the count
  in the run header's `funnel.honeypots_dropped` field (previously only a log line).
  43 of the 2,298 raw TLS-export (`port:443`) records are honeypot-tagged — so even
  this export is not honeypot-free — and a 1,000-record sample of the non-TLS `port:80`
  sibling export is 987 honeypot-tagged: dropping `port:443` from any future query
  would import that fleet wholesale.
- Before running any new query: get the count first (`shodan count` / `GET
  /shodan/host/count`) and pass `--limit`. `shodan download` bills
  `ceil(results/100)` query credits (`config.shodan_download_credit_cost`) — this
  seed's 2,298 records cost ~23 of a Membership's 100/month; an 80,000-result pull
  would cost ~800.

## Censys — secondhand context, not independently verified

Censys has independently published an MCP census (reported figures: 12,520 services / 8,758 IPs
at 2026-04-28, later reported 21,000+) that is useful context for what a 2,298-host,
single-signal seed does and does not cover. This is marked **secondhand** deliberately: the
source page returns HTTP 403 to automated fetches, so these figures have not been read directly
from Censys's own publication, only cited from secondary reporting. Do not treat them as
verified until someone reads the source page by hand.

## Caveats before acting on anything here

- **DEAD_A_RECORD needs a second look** from a different network at a different time — one probe
  is one moment. T19's classifier (`darkhosts/second_vantage.py`) now exists and is tested, but the
  real cross-ASN percentage is still not yet measured — see "Instrument error bar" above.
- **RDAP `inconclusive` is not `available`** — dark hosts on TLDs without RDAP need a manual
  WHOIS check before anyone treats "not confirmed registered" as "unregistered."
- `observed_at` on each record is when evidence was **observed**, not when the file was written.
- **The observable darkness window is capped by Shodan's own refresh cycle** — 2026-07-03 to
  2026-08-02 for this seed. A target's darkness age can never truthfully exceed that window's
  width (~30 days), no matter how dead a host looks on the day this document was derived.
- The MCP-positive-but-live population (1,201 targets) is a **tracking** list, not a disclosure
  list — they are serving normally.
- `data/04_verdicts.json` still contains one known test-fixture contamination record
  (`203.0.113.20`/`.example`) despite a prior revision reporting it purged — see "The takeover
  lane" above. Worth its own cleanup story so this stops needing a footnote every revision.

## Reproduce

```
python -m darkhosts --contact you@example.org --seed mcp-hits-tls.json.gz
```

Each stage reads/writes one file under `data/`; delete a stage's output (or `--from-stage N`) to
re-run. Re-interpretation (classify/takeover/LLM) needs no network — it runs off `02_captures.jsonl`.
This document's own numbers are regenerated with
`python tests/fixtures/t21_reference/derive_findings.py > tests/fixtures/t21_reference/funnel.json`
(see that directory's README for exact provenance and why some earlier-cited figures don't
byte-match here).
