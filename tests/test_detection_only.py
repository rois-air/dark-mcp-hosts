"""Source-level guard for the detection-only boundary (CLAUDE.md hard rule).

Two things are enforced statically, with no live network involved:
  1. No stage/module source calls a resource-acquiring verb
     (register/claim/purchase/provision/buy) as an action - only as part of
     a status label like RDAP's REGISTERED/UNREGISTERED, which this test
     must not flag.
  2. Outbound network primitives (httpx client construction/GET/POST, DNS
     resolution, `claude` subprocess spawning) appear only in the modules
     that own that lane, per CLAUDE.md's bounded footprint: the MCP probe
     (stage 2), at most one GET per dark candidate (stage 4), RDAP
     (rdap.py), the injected LLM (stage 5), and the analysis chat panel's
     `claude` subprocess (D15/D16 - this layer's one permitted exception to
     "no network path", per DASHBOARD.md).

D34: this used to scan only darkhosts/, so the entire analysis/ layer - a
second package added after this guard was written - was never read by it.
Both packages are scanned from the ONE source list below, so a future
package needs no separate guard file to be covered.
"""
import ast
import pathlib
import subprocess
import re

import pytest

REPO_DIR = pathlib.Path(__file__).resolve().parent.parent
SOURCE_DIRS = (REPO_DIR / "darkhosts", REPO_DIR / "analysis")

ACTION_VERB_RE = re.compile(
    r"\b(?:register|claim|purchase|provision|buy)[a-zA-Z_]*\s*\(", re.IGNORECASE
)


def _source_files():
    files = []
    for package_dir in SOURCE_DIRS:
        files.extend(package_dir.rglob("*.py"))
    return sorted(f for f in files if "__pycache__" not in f.parts)


def _flagged_actions(text):
    return ACTION_VERB_RE.findall(text)


def test_no_resource_acquiring_verbs_used_as_actions():
    for path in _source_files():
        text = path.read_text()
        flagged = _flagged_actions(text)
        assert not flagged, f"{path} calls a resource-acquiring verb as an action: {flagged}"


# Any address whose domain is not an RFC 2606 placeholder. --contact is a
# precondition that config.user_agent_for deliberately never transmits, so a
# real address in the tree is pure leak: it identifies the operator to anyone
# reading the repo while buying nothing.
REAL_ADDRESS_RE = re.compile(
    r"\b[\w.+-]+@(?!example\.(?:com|org|net)\b)(?!\w+\.example\b)[\w.-]+\.[a-z]{2,}\b",
    re.IGNORECASE)


def test_no_real_contact_address_anywhere_in_the_tree():
    """The operator's address kept reappearing in docstrings, --contact examples
    and reference fixtures. Reviewing for it by eye failed repeatedly; this is
    the check that does not get tired. Placeholders (@example.org, .example)
    stay legal so tests and docs can still show the shape.
    """
    # -z / NUL-terminated: plain whitespace-splitting drops any tracked
    # filename containing a space (a filename can never contain a NUL byte,
    # so this is the one separator that's always unambiguous).
    tracked = [pathlib.Path(REPO_DIR / p) for p in subprocess.run(
        ["git", "-C", str(REPO_DIR), "ls-files", "-z"],
        capture_output=True, text=True, check=True).stdout.split("\0") if p]
    leaks = {}
    for path in tracked:
        if not path.is_file() or path.suffix in (".png", ".gz"):
            continue
        try:
            found = REAL_ADDRESS_RE.findall(path.read_text())
        except UnicodeDecodeError:
            continue
        if found:
            leaks[str(path.relative_to(REPO_DIR))] = sorted(set(found))
    assert not leaks, f"real contact address(es) committed: {leaks}"


def test_real_address_guard_is_case_insensitive_both_ways():
    # D57: the TLD class was `[a-z]{2,}` with no IGNORECASE, so an
    # all-uppercase real address slipped through unflagged, while the
    # placeholder exclusion (`example\.(?:com|org|net)`) was itself
    # case-sensitive, so a placeholder with a capitalised domain was
    # falsely flagged. Built from parts so no literal address (real or
    # placeholder) is ever a substring of this tracked file.
    user, real_domain, tld = "operator", "realcompany", "com"
    real_upper = f"{user}@{real_domain}.{tld}".upper()
    assert REAL_ADDRESS_RE.findall(real_upper), "an all-uppercase real address must still be flagged"

    placeholder = "someone@" + "Example" + ".org"
    assert not REAL_ADDRESS_RE.findall(placeholder), (
        "a placeholder domain with a capitalised first letter must not be flagged"
    )


def test_git_ls_files_dash_z_does_not_drop_a_filename_with_a_space(tmp_path, monkeypatch):
    # D57: `.stdout.split()` (whitespace) silently dropped any tracked
    # filename containing a space; `-z` NUL-terminates instead, which a
    # filename can never contain.
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    spaced = repo / "a file with spaces.txt"
    spaced.write_text("nothing sensitive here\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        capture_output=True, text=True, check=True,
    ).stdout.split("\0")
    assert "a file with spaces.txt" in listed


def test_action_verb_scan_would_fail_if_one_were_added():
    # Proves the regex above isn't vacuously passing: a real "claim the
    # domain" style action call must be caught.
    assert _flagged_actions("await client.register_domain(name)") == ["register_domain("]
    assert _flagged_actions("s3.claim_bucket(bucket)") == ["claim_bucket("]
    # Status labels (not calls) must NOT be flagged.
    assert _flagged_actions('return "RDAP_UNREGISTERED"') == []
    assert _flagged_actions("if rdap_status == rdap.UNREGISTERED:") == []


# (module name, {allowed source filenames}) for each bounded outbound primitive.
_ALLOWED = {
    "httpx.AsyncClient(": {"s2_probe.py", "s4_takeover.py"},
    # recheck.py: R10's one reviewer-triggered GET, sync (this console has
    # no event loop) - deliberately httpx.Client(), not AsyncClient().
    "client.get(": {"s2_probe.py", "s4_takeover.py", "rdap.py", "recheck.py"},
    "client.post(": {"s2_probe.py"},
    "client.stream(": {"s2_probe.py"},
    # send() is the actual outbound I/O behind the T14 streaming ladder
    # (build_request only constructs the request); confine it like the rest.
    "client.send(": {"s2_probe.py"},
    "resolver.resolve(": {"s2_probe.py", "rdap.py"},
    # chat.py: the analysis layer's one permitted exception - the `claude`
    # subprocess behind D15/D16's chat panel, never a socket of its own.
    "subprocess.run": {"s5_llm.py", "chat.py"},
}


def _primitive_offenders(primitive, allowed_files, files):
    return [path.name for path in files
            if primitive in path.read_text() and path.name not in allowed_files]


@pytest.mark.parametrize("primitive,allowed_files", _ALLOWED.items())
def test_outbound_primitive_confined_to_its_stage(primitive, allowed_files):
    offenders = _primitive_offenders(primitive, allowed_files, _source_files())
    assert not offenders, f"{primitive!r} used outside {allowed_files}: {offenders}"


ACQUIRE_FILE = "acquire.py"


def _tree_python_files():
    """Every tracked .py file outside darkhosts/ (covered above) and tests/
    (whose own source deliberately contains verb-shaped strings as negative
    controls, see test_action_verb_scan_would_fail_if_one_were_added)."""
    tracked = subprocess.run(
        ["git", "-C", str(REPO_DIR), "ls-files", "*.py"],
        capture_output=True, text=True, check=True).stdout.split()
    return [REPO_DIR / p for p in tracked
            if not p.startswith("darkhosts/") and not p.startswith("tests/")]


def _flagged_outside_acquire(filename, text):
    """A resource-acquiring verb call is allowed in exactly one file in the
    whole tree: root-level acquire.py, the only module CLAUDE.md permits to
    spend money or create provider resources."""
    if filename == ACQUIRE_FILE:
        return []
    return _flagged_actions(text)


def test_only_acquire_py_may_call_resource_acquiring_verbs():
    for path in _tree_python_files():
        offenders = _flagged_outside_acquire(path.name, path.read_text())
        assert not offenders, f"{path} acquires outside acquire.py: {offenders}"


def test_tree_scan_would_fail_outside_acquire_py_but_pass_inside_it():
    # Proves the tree-wide check isn't vacuously passing: the same call that
    # must be caught anywhere else in the tree is explicitly allowed once the
    # filename is acquire.py.
    text = "await namecheap.register_domain(domain)"
    assert _flagged_outside_acquire("watch.py", text) == ["register_domain("]
    assert _flagged_outside_acquire("freeze.py", text) == ["register_domain("]
    assert _flagged_outside_acquire("acquire.py", text) == []


# D43: `_ALLOWED` above is a literal-substring scan of seven fixed strings -
# proven, by injection, to pass a bare `import httpx`, `httpx.get(...)`,
# `requests.get(...)`, `urllib.request.urlopen(...)` and
# `socket.create_connection(...)` clean, because none of those five shapes
# contains any of the seven substrings. This is an AST check instead: any
# import of a network-capable module outside the files that own that lane,
# plus any call whose dotted func name resolves to one of those modules -
# so a bare import with no primitive call, and a call with no matching
# import (the injected-shape case, aliasing or otherwise), are both caught.
# `urllib.request` is the one entry keyed to a submodule, not a bare module
# name - `urllib.parse` (string parsing only, used throughout this repo) is
# not network-capable and must never be flagged.
#
# Calls are checked against a STRICTER allowed set than bare imports:
# darkhosts/cli.py imports both `httpx` and `dns.resolver` legitimately, but
# only to construct typed doubles for its own in-process `--dry-run` harness
# (`httpx.ConnectError(...)`, `httpx.URL(...)`, `dns.resolver.NXDOMAIN()`,
# `dns.resolver.NoAnswer()`) - never a call that could touch a socket. It is
# allowed to IMPORT these modules; it is not allowed to CALL the actual
# outbound-capable members (AsyncClient/get/post/stream/send/resolve) any
# more than any other unguarded module is.
# D55: round-4 adversarial pass added http.client/asyncio/smtplib/telnetlib/
# pycurl/os/subprocess. `asyncio` and `os` are legitimate imports everywhere
# in this repo (Lock/Semaphore/sleep/gather/run, path/environ handling) -
# only their specific socket/shell-spawning MEMBERS are outbound-capable, so
# they are banned as CALLS only, never as bare imports (see
# _BANNED_CALL_MODULES/_NETWORK_CALL_ATTRS below). `subprocess` is banned as
# both - its two legitimate callers (s5_llm.py, chat.py) already have a
# named exception, same shape as httpx/dns above.
_BANNED_IMPORT_MODULES = {
    "httpx": {"s2_probe.py", "s4_takeover.py", "cli.py", "recheck.py"},
    "requests": set(),
    "aiohttp": set(),
    "urllib.request": set(),
    "socket": set(),
    # util_net.py joined on the rebase onto main: bf35df7 moved resolver
    # construction there (`make_resolver`). It is import-lane only - building a
    # Resolver binds no socket - and the CALL lane below deliberately still
    # withholds `dns.resolve` from it, so the shared helper can hand out a
    # resolver without becoming a place that quietly performs lookups.
    "dns": {"s2_probe.py", "s4_takeover.py", "rdap.py", "cli.py", "util_net.py"},
    "http.client": set(),
    "smtplib": set(),
    "telnetlib": set(),
    "pycurl": set(),
    "subprocess": {"s5_llm.py", "chat.py"},
}
_BANNED_CALL_MODULES = {
    "httpx": {"s2_probe.py", "s4_takeover.py", "recheck.py"},
    "requests": set(),
    "aiohttp": set(),
    "urllib.request": set(),
    "socket": set(),
    "dns": {"s2_probe.py", "s4_takeover.py", "rdap.py"},
    "http.client": set(),
    "asyncio": set(),
    "smtplib": set(),
    "telnetlib": set(),
    "pycurl": set(),
    "os": set(),
    "subprocess": {"s5_llm.py", "chat.py"},
}

# A call is only outbound-capable if it names one of these members - this is
# what keeps `httpx.ConnectError(...)` / `httpx.URL(...)` / `dns.resolver.
# NXDOMAIN()` (cli.py's dry-run doubles: exceptions and data types, not
# sockets) from being flagged as a call, while still catching every real
# outbound primitive module-qualified the way the round-2 audit's five
# shapes were.
_NETWORK_CALL_ATTRS = {
    "httpx": {"AsyncClient", "Client", "get", "post", "put", "delete", "request", "stream", "send"},
    "requests": {"get", "post", "put", "delete", "request", "Session"},
    "aiohttp": {"ClientSession", "request"},
    "urllib.request": {"urlopen", "Request"},
    "socket": {"create_connection", "socket", "connect"},
    "dns": {"resolve"},
    "http.client": {"HTTPConnection", "HTTPSConnection"},
    "asyncio": {"open_connection", "start_server", "open_unix_connection", "start_unix_server"},
    "smtplib": {"SMTP", "SMTP_SSL", "LMTP"},
    "telnetlib": {"Telnet"},
    "pycurl": {"Curl"},
    "os": {"system", "popen"},
    "subprocess": {"run", "Popen", "check_output", "call", "check_call"},
}

# D55: four bypasses no import/call table above can see, because none of
# them names a banned module at the call site at all - they reach an
# already-imported module (or the interpreter itself) dynamically. Flagged
# everywhere, unconditionally: nothing in this repo has a legitimate reason
# to dynamic-import, exec/eval, or reach into `sys.modules`.
_DYNAMIC_BYPASS_BARE_NAMES = {"__import__", "exec", "eval"}


def _dynamic_bypass_violations(tree, bindings):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                if func.id in _DYNAMIC_BYPASS_BARE_NAMES:
                    found.add(func.id)
                    continue
                resolved = bindings.get(func.id)
                if resolved == "importlib.import_module":
                    found.add("importlib.import_module")
                continue
            dotted = _dotted_name(func)
            if not dotted:
                continue
            root, _, rest = dotted.partition(".")
            resolved = bindings.get(root)
            if not resolved:
                continue
            full = f"{resolved}.{rest}" if rest else resolved
            if full == "importlib.import_module" or full.endswith(".import_module") and resolved.split(".")[0] == "importlib":
                found.add("importlib.import_module")
        elif isinstance(node, ast.Subscript):
            dotted = _dotted_name(node.value)
            if not dotted:
                continue
            root, _, rest = dotted.partition(".")
            resolved = bindings.get(root, root)
            full = f"{resolved}.{rest}" if rest else resolved
            if full == "sys.modules":
                found.add("sys.modules")
    return found


def _banned_root(dotted, table):
    for banned in table:
        if dotted == banned or dotted.startswith(banned + "."):
            return banned
    return None


def _dotted_name(node):
    """The full dotted chain of a Name/Attribute expression, e.g. the `func`
    of `urllib.request.urlopen(...)` -> "urllib.request.urlopen". None if
    the chain doesn't bottom out in a plain Name (e.g. `foo()().bar`)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _local_import_bindings(tree):
    """{local_name: dotted_module} for every import in this AST, resolving
    `import x.y as z` / `from x import y as z` alike to the module they
    actually bind - e.g. `import dns.resolver` -> {"dns": "dns.resolver"},
    `from urllib import request` -> {"request": "urllib.request"}."""
    bindings = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bindings[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                bindings[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return bindings


def _network_import_violations(bindings):
    return {banned for dotted in bindings.values() if (banned := _banned_root(dotted, _BANNED_IMPORT_MODULES))}


def _network_call_violations(tree, bindings):
    """Call-site violations, resolved through the file's OWN import bindings
    - never a bare name match. Without this, a local variable that happens
    to be named `dns` or `socket` (analysis/load.py has exactly a `dns`
    dict, from the seed's own `dns` field) would false-positive on
    `dns.get(...)`, which is dict access, not a network call."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            dotted = _dotted_name(node.func)
            if not dotted:
                continue
            root, _, rest = dotted.partition(".")
            resolved = bindings.get(root)
            if not resolved:
                continue
            full = f"{resolved}.{rest}" if rest else resolved
            banned = _banned_root(full, _BANNED_CALL_MODULES)
            if banned and full.rsplit(".", 1)[-1] in _NETWORK_CALL_ATTRS[banned]:
                found.add(banned)
    return found


def _network_module_violations(path, text):
    """{banned module name} actually used in `text` and not allowed for a
    file named `path.name` - the union of import-level, call-level and
    dynamic-bypass use, all resolved through this file's own import
    bindings so a same-named local variable can never be mistaken for the
    module. Imports and calls are checked against separate allowed-file
    tables (see above); a dynamic bypass (D55: import_module/__import__/
    exec/eval/sys.modules) has no allowed file at all - nothing in this
    repo legitimately needs one."""
    tree = ast.parse(text, filename=str(path))
    bindings = _local_import_bindings(tree)
    import_violations = {
        b for b in _network_import_violations(bindings) if path.name not in _BANNED_IMPORT_MODULES[b]
    }
    call_violations = {
        b for b in _network_call_violations(tree, bindings) if path.name not in _BANNED_CALL_MODULES[b]
    }
    dynamic_violations = _dynamic_bypass_violations(tree, bindings)
    return import_violations | call_violations | dynamic_violations


def test_no_banned_network_module_use_outside_its_lane():
    for path in _source_files():
        violations = _network_module_violations(path, path.read_text())
        assert not violations, f"{path} uses banned network module(s) {violations} outside its allowed files"


def test_urllib_parse_is_never_flagged():
    # Proof the "urllib.request" entry is keyed to the submodule, not the
    # bare "urllib" package - urllib.parse (pure string parsing) is used
    # throughout this repo and must never trip the guard.
    tree = ast.parse(
        "from urllib.parse import urlsplit, urlencode\nurlsplit('http://x')\n"
    )
    bindings = _local_import_bindings(tree)
    assert not (_network_import_violations(bindings) | _network_call_violations(tree, bindings))


def test_a_same_named_local_variable_is_never_mistaken_for_the_module():
    # analysis/load.py has exactly this shape (`dns = row.get("dns") or
    # {}`); this is the case that made a bare dotted-name match on `dns.*`
    # unusable and forced resolution through actual import bindings.
    tree = ast.parse('dns = {"status": "ok"}\nx = dns.get("status")\n')
    bindings = _local_import_bindings(tree)
    assert not (_network_import_violations(bindings) | _network_call_violations(tree, bindings))


@pytest.mark.parametrize("shape", [
    "import httpx\n",
    "import httpx\nhttpx.get('http://x')\n",
    "import requests\nrequests.get('http://x')\n",
    "import urllib.request\nurllib.request.urlopen('http://x')\n",
    "import socket\nsocket.create_connection(('h', 80))\n",
])
def test_ast_scan_would_fail_for_each_of_the_five_injected_shapes(shape, tmp_path):
    # Round-2 audit: all five of these passed the old substring scan clean.
    # Each is injected into a throwaway file (never real source, so this
    # test can never itself commit a violation) named like an unguarded
    # analysis module, mirroring `test_outbound_primitive_scan_would_fail_
    # for_a_rogue_analysis_module`'s own established pattern. The call
    # shapes carry their own accompanying import (the shape a real
    # violation would actually take - call resolution is import-bindings-
    # aware, precisely so a same-named local variable is never flagged;
    # see the two tests above).
    rogue = tmp_path / "funnel.py"
    rogue.write_text(shape)
    violations = _network_module_violations(rogue, rogue.read_text())
    assert violations, f"{shape!r} was not caught"


# D55: round-4 adversarial pass - eleven shapes, verified by calling the
# scan's own helper, that all passed the round-3 guard clean. Each is its
# own parametrised case (never real source - see the five-shape test above
# for why a throwaway file is used) so a regression names the exact shape
# that stopped being caught.
@pytest.mark.parametrize("shape", [
    "import importlib\nimportlib.import_module('httpx')\n",
    "__import__('httpx')\n",
    "from importlib import import_module\ngetattr(import_module('httpx'), 'get')\n",
    "import http.client\nhttp.client.HTTPSConnection('x')\n",
    "import asyncio\nasyncio.open_connection('h', 80)\n",
    "import smtplib\n",
    "import telnetlib\n",
    "import os\nos.system('curl http://x')\n",
    "import subprocess\nsubprocess.Popen(['claude', '-p', 'x'])\n",
    "import subprocess\nsubprocess.check_output(['claude'])\n",
    "import sys\nsys.modules['httpx']\n",
])
def test_ast_scan_would_fail_for_each_of_the_eleven_round4_shapes(shape, tmp_path):
    rogue = tmp_path / "funnel.py"
    rogue.write_text(shape)
    violations = _network_module_violations(rogue, rogue.read_text())
    assert violations, f"{shape!r} was not caught"


def test_no_port_scanning_or_brute_force_primitives():
    banned = re.compile(r"\b(socket\.connect|nmap|masscan|paramiko|ftplib)\b")
    for path in _source_files():
        assert not banned.search(path.read_text()), f"{path} references a scanning/brute-force primitive"


def test_no_gitignored_file_is_tracked():
    """`git add -A` once staged TAKEOVERABLE.md - 18 real vulnerable third-party
    hosts - into a commit, caught only by eye before push. The gitignore was
    correct; git simply does not apply it to a path already in the index.

    Generalised on purpose: not a list of findings filenames, but the invariant
    that no tracked path is ignored. Adding a path to .gitignore is how this
    repo says "must not travel with the code", and this is the check that the
    saying took effect.
    """
    tracked = subprocess.run(["git", "-C", str(REPO_DIR), "ls-files", "-z"],
                             capture_output=True, check=True).stdout
    ignored = subprocess.run(
        ["git", "-C", str(REPO_DIR), "check-ignore", "--no-index", "--stdin", "-z"],
        input=tracked, capture_output=True)
    # check-ignore exits 1 when nothing matched, which is the passing case.
    offenders = [p for p in ignored.stdout.decode().split("\0") if p]
    assert not offenders, f"gitignored but tracked: {offenders}"


# D34: before this story, PACKAGE_DIR pointed only at darkhosts/, so the
# entire analysis/ layer - including six modules (classify, targets, diff,
# retractions, funnel, runs) with no import guard of any kind - was never
# read by any of the scans above. These two tests prove the fix isn't
# vacuous, without ever writing a real violation into tracked source.
def test_source_files_now_covers_both_packages():
    names = {f.name for f in _source_files()}
    assert "s2_probe.py" in names  # darkhosts - always was covered
    for previously_unguarded in (
        "classify.py", "targets.py", "diff.py", "retractions.py", "funnel.py", "runs.py",
    ):
        assert previously_unguarded in names, (
            f"{previously_unguarded} not scanned - analysis/ is missing from SOURCE_DIRS"
        )


def test_outbound_primitive_scan_would_fail_for_a_rogue_analysis_module(tmp_path):
    # Simulates "an httpx import lands in an analysis module" (acceptance
    # criterion 1) and "a network call lands in one of the six previously
    # unguarded modules" (criterion 2) - via a throwaway file, never real
    # source, since this test must never itself commit a violation.
    rogue = tmp_path / "funnel.py"
    rogue.write_text("client = httpx.AsyncClient()\n")
    offenders = _primitive_offenders("httpx.AsyncClient(", allowed_files=set(), files=[rogue])
    assert offenders == ["funnel.py"]


# R12 AC2/AC3: the review console (analysis/review.py, recheck.py,
# decisions.py, ...) is covered by the SAME scan as everything else in
# analysis/, because SOURCE_DIRS is walked with rglob rather than named
# module-by-module - a file added later needs nobody to remember to list
# it. These two tests prove that discovery, and the guard's ability to
# actually fail, on a module whose name appears NOWHERE else in this file
# (so passing can't be an artefact of some other hardcoded allow-list
# happening to already mention it).
def test_source_discovery_covers_a_newly_added_console_module_with_no_hardcoded_name(tmp_path, monkeypatch):
    novel_name = "zzz_r12_never_named_elsewhere.py"
    novel = tmp_path / novel_name
    novel.write_text("x = 1\n")
    monkeypatch.setattr(
        "tests.test_detection_only.SOURCE_DIRS", SOURCE_DIRS + (tmp_path,)
    )
    names = {f.name for f in _source_files()}
    assert novel_name in names, "a file added to a scanned package was not discovered"


def test_guard_actually_fails_on_a_provisioning_call_in_a_newly_discovered_console_module(tmp_path, monkeypatch):
    novel = tmp_path / "zzz_r12_console_module_with_a_provisioning_call.py"
    novel.write_text("await client.register_domain(host)\n")
    monkeypatch.setattr(
        "tests.test_detection_only.SOURCE_DIRS", SOURCE_DIRS + (tmp_path,)
    )
    flagged = {
        path.name: found
        for path in _source_files()
        if (found := _flagged_actions(path.read_text()))
    }
    assert novel.name in flagged, (
        "the action-verb guard passed vacuously - it never even flagged a "
        "planted violation in a module it just discovered"
    )
