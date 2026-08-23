"""Provider fingerprint database (can-i-take-over-xyz style) used to
identify hosting platforms and confirm claimable subdomain-takeover targets.

Vendored in platforms.json (seeded from mcprecon/fingerprints.json) for
reproducibility and offline tests - this means it goes stale. To refresh:
pull the current platform list from https://github.com/EdOverflow/can-i-take-over-xyz,
re-derive the fields below per platform, and replace platforms.json in place.
The loader and the match_cname/match_body API do not need to change.

TWO MECHANISMS, NOT ONE
-----------------------
There are two independent ways to end up serving somebody else's hostname on a
hosting platform, and a platform can be exposed to either, both, or neither.
platforms.json answers them separately because the answers genuinely differ -
Render and Cloudflare Pages are false on the first and true on the second.

`claim_custom_domain` - MECHANISM A, claim the custom domain.
    mcp.law.ai CNAMEs to the platform. An attacker adds mcp.law.ai as a custom
    domain to THEIR OWN, differently-named resource and the platform starts
    serving it. True when the CNAME is the platform's only check; false when
    something the attacker cannot produce stands in the way - a TXT/ACME
    challenge, a certificate covering the name, an "already in use by another
    account" refusal, or a validation rule of the form "the record must point
    at YOUR resource" (which an attacker with a different resource name fails).
    Also false where the platform has no custom-domain feature at all, since
    then there is no way to attach a foreign name to your own resource.

`claim_tenant_slot` - MECHANISM B, claim the tenant slot.
    The name IS myapp.platform.tld, or CNAMEs to it. The tenant deleted their
    project, freeing `myapp` in the platform's namespace; an attacker registers
    that name and inherits the hostname. True when deleted names go back in the
    pool; false when the platform reserves them permanently, or when the
    hostname embeds something the attacker cannot request - a random hash, an
    account subdomain, a project number.

Both are tri-state. `null` means UNKNOWN: no vendor documentation or other
authoritative source settled it. Unknown is an open question, so stage 4 routes
it to review - never to silence, and never to takeoverable. Every non-null
value carries `claim_evidence` naming the source it came from; every null says
why in `caveat`.

`confirmation` is a THIRD, orthogonal question: not "is this exploitable" but
"can we tell without a human", since a CNAME suffix match alone only proves
"points at this platform" - a live app on the same platform CNAMEs to the same
suffix:
  body            - the platform serves a recognisable unclaimed-resource page
  target_nxdomain - the target itself stops resolving when unclaimed; there is
                    no body to match (Azure family, Elastic Beanstalk, Discourse)
  manual          - nothing here can confirm it automatically
  not_claimable   - no automatic confirmation is wanted; the entry is kept for
                    the platform label only (stage 4 wants `platform` populated
                    whether claimable or not).
"""
import fnmatch
import json
import os

_DB_PATH = os.path.join(os.path.dirname(__file__), "platforms.json")

with open(_DB_PATH, encoding="utf-8") as _f:
    PLATFORMS = json.load(_f)


# Every literal suffix a platform owns, derived from the SAME cname_patterns
# match_cname uses, so the two can never drift. Patterns with an interior
# wildcard (elb.*.amazonaws.com) have no single literal suffix and are skipped;
# match_cname still matches them, this set just cannot express them.
#
# This exists because a second, hand-maintained list of 15 PaaS suffixes was
# being used to answer "does this domain belong to a provider" - a question this
# file already had the data for. It covered 15 of the 76 literal suffixes here.
PROVIDER_SUFFIXES = frozenset(
    "." + _pat.lstrip("*").lstrip(".")
    for _p in PLATFORMS for _pat in _p["cname_patterns"]
    if "*" not in _pat.lstrip("*.")
)


def match_cname(target):
    """Return the platform entry whose cname_patterns match target, or None."""
    for platform in PLATFORMS:
        if any(fnmatch.fnmatch(target, pattern) for pattern in platform["cname_patterns"]):
            return platform
    return None


def body_matches(text, platform):
    """Does THIS platform's fingerprint appear in text?

    The judge only ever needs this question, and match_body answers a harder one
    ("which platform is this?") whose answer depends on file order. A fingerprint
    generic enough to match unrelated pages - Unbounce shipped the stock Apache
    404, Fury the Next.js default - then SHADOWS a correct entry further down the
    file, and the judge reads the mismatch as "some other platform is serving
    this name", i.e. a confident clean negative. Asking directly cannot shadow.
    """
    fingerprint = platform.get("body_fingerprint")
    return bool(fingerprint) and fingerprint in (text or "")


def match_body(text):
    """Return (platform entry, matched snippet) for the first platform whose
    body_fingerprint appears in text, or (None, None) if nothing matches.

    Entries with body_fingerprint None have no reliable signature (the platform
    is only takeable once the name is released, or the signal is the target
    failing to resolve at all) and are skipped here - they can still be matched
    by CNAME via match_cname.
    """
    for platform in PLATFORMS:
        fingerprint = platform["body_fingerprint"]
        if fingerprint and fingerprint in text:
            return platform, fingerprint
    return None, None


def auto_confirmable(platform):
    """Whether a CNAME match on this platform can become a finding with no
    human in the loop: `body` and `target_nxdomain` can, `manual` and
    `not_claimable` cannot.

    This is all the retired `vulnerable` boolean ever held - it equalled
    `confirmation in {body, target_nxdomain}` for all 73 entries, so it was a
    denormalised copy of `confirmation` and never an independent claim about
    exploitability. Named here so the dark lane, whose behaviour is unchanged,
    says what it actually keys off.
    """
    return platform["confirmation"] in ("body", "target_nxdomain")
