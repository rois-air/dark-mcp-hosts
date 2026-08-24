# dark-mcp-hosts — project conventions (read by the Ralph loop)

A **detection-only** reconnaissance pipeline. Seeds from a Shodan `shodan download`
export of hosts whose TLS banner leaked `mcp-session-id`, actively probes each with the
MCP fingerprint logic, decides which have gone **dark** (once served MCP, now absent),
and — for the dark subset only — assesses whether the domain is acquirable / vulnerable
to takeover, so affected parties can be notified. An LLM stage adds a judgment layer
(is this plausibly a real MCP server? priority? one-line verdict) on top of the
deterministic facts. It never adjudicates the facts themselves.

Sibling projects for reference (NOT runtime dependencies):
- `/data/dev/dark-mcp-domains` (`mcprecon`) — the crt.sh-seeded sibling; its stage-per-file
  structure and `fingerprints.json` platform DB are the template we mirror.
- `/data/dev/MCP-Scanner` — its **pure fingerprint graders** are imported by stage 2.

## Test command

```
pytest
```

All tests must pass before a story is signalled ready. **Tests are offline** — every
acceptance criterion is verified against recorded fixtures under `tests/fixtures/`. A test
that makes a live network call, spawns `claude`, or sleeps on real time is a DEFECT: inject
the resolver / HTTP client / LLM function / clock and assert against fixtures. There is a
`tests/test_no_network_at_import.py` guard — keep it green.

## Dry-run / inspecting output

```
python -m darkhosts --contact you@example.org --dry-run
```

`--dry-run` runs the whole pipeline against `tests/fixtures/` and writes
`out/candidates.json` + `.csv` without contacting any host, resolver, RDAP server, or
`claude`. Inspect the CSV as a first-time reader: no duplicated targets, every row has a
resolution status, a takeover verdict (dark rows only), and — where present — an LLM
verdict; live rows are tracked, not dropped.

## Hard rules (do not violate to make a test pass)

- **The pipeline never acquires.** No module under `darkhosts/` registers, claims,
  purchases, or provisions any domain, bucket, app, or provider resource — not even in a
  test to "confirm" a finding. The entire active footprint of `darkhosts/` is: the MCP
  probe (stage 2) + at most one HTTP GET per dark candidate (stage 4). No brute forcing,
  no port scanning, no exploitation, no auth attempts. `tests/test_detection_only.py`
  proves this by scanning `darkhosts/` for resource-acquiring verbs used as actions.
  Root-level `acquire.py` is the **only** file in the whole tree permitted to spend money
  or create provider resources — driven only by an approvals file, defaulting to
  `--dry-run` — and the same test file enforces that too, by scanning everywhere else.
  See `ACQUIRE.md`.
- **Always identifiable.** Every outbound request carries a User-Agent naming this as
  non-malicious security research. `config.user_agent_for(contact)` is the only way to build
  one and it still rejects any contact without an `@`, but it deliberately does **not**
  interpolate that address into the header — embedding it would spray a personal/team email
  across thousands of third-party server logs. `--contact` remains required for every stage
  that opens an outbound connection (operator record + RDAP); it just never goes on the wire.
  Do not "restore" the contact to the UA to make an older test pass.
- **The LLM is a narrator, never a decider.** Dark-state, resolution status, RDAP result,
  and platform fingerprint are deterministic and auditable. The LLM stage may add
  `is_plausibly_mcp` / `relevance_reason` / `priority` / `one_line_verdict` only.
- **Throttle; never concentrate load on one host.** Global rate limit + at most one
  concurrent request per host. Inherit MCP-Scanner's per-host delay in the probe.
- **Cache is sacred.** Never re-probe / re-resolve / re-call the LLM when a cached
  intermediate covers the record. Re-interpretation must be possible with zero network.
- **Secrets stay out of git.** `data/`, `out/`, `*.jsonl` captures, and any `.env` are
  gitignored. Config references env-var names; never commit a key or the seed export.
- One story per iteration; the orchestrator handles all git.

## Layout

```
dark-mcp-hosts/
├── README.md                 # front door: detection-only boundary, how to run
├── requirements.txt          # httpx, dnspython (+ stdlib). claude CLI is external.
├── darkhosts/
│   ├── __main__.py, cli.py   # --contact (required), --from-stage/--only-stage/--force/--dry-run
│   ├── config.py             # paths, rate limits, UA builder, MCP_SCANNER_PATH
│   ├── platforms.json        # takeover fingerprint DB (seeded from mcprecon)
│   ├── platforms.py          # match_cname / body_matches
│   ├── rdap.py               # RDAP registered / unregistered / inconclusive
│   ├── util_net.py, util_io.py
│   └── stages/
│       ├── s1_seed.py        # shodan-download .json.gz  -> data/01_seed.json
│       ├── s2_probe.py       # imports MCP-Scanner graders -> data/02_captures.jsonl
│       ├── s3_classify.py    # pure -> data/03_state.json
│       ├── s4_takeover.py    # dark subset -> data/04_verdicts.json
│       ├── s5_llm.py         # dark ∪ ALIVE_MCP, injected verdict_fn -> data/05_llm.json
│       └── s6_output.py      # -> out/candidates.json + .csv
├── data/                     # stage intermediates (gitignored)
├── out/                      # final output (gitignored)
└── tests/  fixtures/         # recorded responses; no live calls
```
