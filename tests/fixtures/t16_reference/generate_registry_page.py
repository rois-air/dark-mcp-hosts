"""Builds registry_page.json: a SYNTHETIC registry.modelcontextprotocol.io
page, not a live crawl. prd.json's T16 acceptance criteria are explicit that
the real crawl's 8,037-hostname / 886-PaaS figures are "recorded-2026-08-07
context from a LIVE registry crawl" that must never be re-derived or
equality-asserted in a test (offline rule; the corpus grows daily) - only
the parser PROPERTIES (hostname dedup, PaaS classification, template-brace
filtering) are hard assertions, and this project has no committed or
locally-cached real crawl to draw a frozen page from (checked: nothing under
this repo, dark-mcp-domains, MCP-Scanner or /data/dev/air mentions
modelcontextprotocol.io/v0/servers).

So this fixture exercises those properties at the story-cited scale instead
of the story-cited hostnames: gateway.pipeworx.io gets exactly the "1,311
URL rows" the story names (prd.json T16, "MEASURED 2026-08-07" bullet), one
per distinct path, to prove the merge-by-target_id dedup holds at that
literal scale rather than the 20-row scale the pre-existing hand-written
tests covered. server.smithery.ai (216, also story-cited) is added for the
same reason. One tenant hostname is generated per PAAS_SUFFIXES entry (see
darkhosts/adapters.py) to exercise the classification, plus a handful of
plain custom hostnames and three template-placeholder URLs (must be
filtered to zero).

Deterministic and re-runnable: `python generate_registry_page.py` overwrites
registry_page.json from this file alone, no network, no random.
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parents[3]))
from darkhosts.adapters import PAAS_SUFFIXES  # noqa: E402 - one tenant per real suffix, never hand-duplicated

PIPEWORX_ROWS = 1311
SMITHERY_ROWS = 216

CUSTOM_HOSTNAMES = (
    "custom0.example.org", "custom1.example.net", "custom2.example.com",
    "custom3.acme.io", "custom4.foobar.dev",
)

TEMPLATE_PLACEHOLDER_URLS = (
    "https://esrp-mcp-server-{env}.azurewebsites.net/mcp",
    "https://{host}/mcp",
    "https://service-{id}.example.com/mcp",
)


def _server(name, version, remotes=None, packages=None):
    server = {"name": name, "version": version}
    if remotes is not None:
        server["remotes"] = remotes
    if packages is not None:
        server["packages"] = packages
    return {"server": server}


def build():
    servers = []

    for i in range(PIPEWORX_ROWS):
        servers.append(_server(
            "gateway-svc", "1.0.0",
            remotes=[{"type": "streamable-http",
                      "url": f"https://gateway.pipeworx.io/svc{i}/mcp"}],
        ))

    for i in range(SMITHERY_ROWS):
        servers.append(_server(
            "smithery-tool", "1.0.0",
            remotes=[{"type": "streamable-http",
                      "url": f"https://server.smithery.ai/tool{i}"}],
        ))

    for n, suffix in enumerate(PAAS_SUFFIXES):
        servers.append(_server(
            f"tenant{n}-svc", "1.0.0",
            remotes=[{"type": "streamable-http",
                      "url": f"https://tenant{n}{suffix}/mcp"}],
        ))

    for n, host in enumerate(CUSTOM_HOSTNAMES):
        servers.append(_server(
            f"custom{n}-svc", "1.0.0",
            remotes=[{"type": "sse", "url": f"https://{host}/sse"}],
        ))

    for n, url in enumerate(TEMPLATE_PLACEHOLDER_URLS):
        servers.append(_server(
            f"placeholder{n}-svc", "1.0.0",
            remotes=[{"type": "streamable-http", "url": url}],
        ))

    # stdio-only tier: no remotes at all, or a remote type this project
    # doesn't census - both must be discarded, never a target.
    servers.append(_server("stdio-only-svc", "1.0.0",
                            packages=[{"registry_name": "npm", "name": "stdio-only-svc"}]))
    servers.append(_server("stdio-remote-type-svc", "1.0.0",
                            remotes=[{"type": "stdio", "url": "stdio://local"}]))

    return {
        "servers": servers,
        "metadata": {"count": len(servers), "nextCursor": None},
    }


if __name__ == "__main__":
    out = pathlib.Path(__file__).parent / "registry_page.json"
    out.write_text(json.dumps(build(), indent=None))
    print(f"wrote {out} ({out.stat().st_size} bytes)")
