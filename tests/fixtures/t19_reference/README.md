# T19 reference fixture — second-vantage re-probe demonstration

## What this is, and what it is not

**Not a live measurement.** No genuine second-vantage re-probe of this
project's real dark targets exists anywhere reachable in this environment —
the same gap T23 hit for Certificate Transparency data. This dev sandbox has
exactly one network egress; a "second vantage" is, by definition, a second
ASN/network at a different time of day, which no code run from inside this
repo can ever produce on its own (see `darkhosts/second_vantage.py`'s module
docstring for why the real re-probe has to be an operator action, not
pipeline code).

**Is a mechanism demonstration.** `generate_reprobe_fixture.py` builds 120
synthetic, capture-shaped records (the same shape `s2_probe._capture_record`
already produces) exercising every signature `prd.json`'s T19 story cites:

| category | count | signature |
|---|---|---|
| `RECOVERED` | 40 | plain `200` — the second vantage reached the host |
| `INDETERMINATE_WAF` | 15 | `403` + `CF-RAY` header (Cloudflare) |
| `INDETERMINATE_WAF` | 15 | `403` + `"Just a moment..."` challenge body |
| `CDN_ROUTING_403` | 7 | `403` + `Server: awselb/2.0` |
| `CDN_ROUTING_403` | 7 | `403` + `Server: CloudFront` |
| `CDN_ROUTING_403` | 6 | `429` + `Server: Vercel` |
| `NETWORK_UNREACHABLE` | 15 | `error: "ConnectTimeout"` |
| `NETWORK_UNREACHABLE` | 15 | `error: "ConnectError"` |

120 total, over the story's own 100-target floor (`second_vantage.MIN_SAMPLE_SIZE`).

`summary.json` is `darkhosts.second_vantage.summarize_second_vantage()` run
directly over `reprobe_sample.json` — regenerate both with:

```
python tests/fixtures/t19_reference/generate_reprobe_fixture.py
python -c "
import json
from darkhosts.second_vantage import summarize_second_vantage
d = json.load(open('tests/fixtures/t19_reference/reprobe_sample.json'))
json.dump(summarize_second_vantage(d), open('tests/fixtures/t19_reference/summary.json', 'w'), indent=2, sort_keys=True)
"
```

Target ids are synthetic (`synthetic-<category>-NNN`) — no real hostname or
IP belongs in a committed fixture (the same rule `t21_reference/README.md`
already states).

## Getting the real number

Re-run the already-sanctioned `s2_probe.run(reprobe_failures=True,
contact=...)` from a genuinely different network/ASN, at a different time of
day than the original census, with the *same* `--contact` — nothing about
the UA or the throttle changes just because the vantage did. Group the
resulting captures by `target_id`, keep one representative capture per
sampled target, and hand that `{target_id: capture}` dict to
`summarize_second_vantage`. Until an operator actually does that, the real
cross-ASN recovery rate stays **not yet measured** — `FINDINGS.md`'s T19
section reports the numbers above labeled explicitly as this fixture's
demonstration, never as a live result.
