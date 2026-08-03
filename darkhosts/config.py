"""Static configuration for the recon pipeline. No network calls here."""
import os
import pathlib

BASE_DIR = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = str(BASE_DIR / "data")
OUT_DIR = str(BASE_DIR / "out")

STAGE_FILES = {
    "01": os.path.join(DATA_DIR, "01_seed.json"),
    "02": os.path.join(DATA_DIR, "02_captures.jsonl"),
    "03": os.path.join(DATA_DIR, "03_state.json"),
    "04": os.path.join(DATA_DIR, "04_verdicts.json"),
    "05": os.path.join(DATA_DIR, "05_llm.json"),
    "06": os.path.join(OUT_DIR, "candidates.json"),
}

USER_AGENT_TEMPLATE = (
    "dark-mcp-hosts/1.0 (+security research; contact: {contact})"
)

# No default contact address and no module-level USER_AGENT: a placeholder
# default would let a stage identify this research with an address nobody
# reads. --contact is the only way to build a User-Agent.


def user_agent_for(contact: str) -> str:
    if not contact or "@" not in contact:
        raise ValueError(f"contact must be a reachable address, got {contact!r}")
    return USER_AGENT_TEMPLATE.format(contact=contact)


HTTP_RATE_LIMIT = 2  # requests/sec, global throttle
PER_HOST_DELAY = 1.0  # seconds, minimum gap between requests to the same host
HTTP_TIMEOUT = 10  # seconds
RETRY_MAX = 5
MCP_SCANNER_PATH = os.environ.get("MCP_SCANNER_PATH", "/data/dev/MCP-Scanner")
