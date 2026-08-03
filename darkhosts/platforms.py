"""Provider fingerprint database (can-i-take-over-xyz style) used to
identify hosting platforms and confirm claimable subdomain-takeover targets.

Vendored in platforms.json (seeded from mcprecon/fingerprints.json) for
reproducibility and offline tests - this means it goes stale. To refresh:
pull the current platform list from https://github.com/EdOverflow/can-i-take-over-xyz,
re-derive cname_patterns/body_fingerprint/confirmation/vulnerable/caveat per
platform, and replace platforms.json in place. The loader and the
match_cname/match_body API do not need to change.

`confirmation` says what turns a CNAME suffix match into a real finding, since a
suffix match alone only proves "points at this platform" - a live app on the
same platform CNAMEs to the same suffix:
  body            - the platform serves a recognisable unclaimed-resource page
  target_nxdomain - the target itself stops resolving when unclaimed; there is
                    no body to match (Azure family, Elastic Beanstalk, Discourse)
  manual          - takeable only once the name is released on the platform, so
                    nothing here can confirm it automatically
  not_claimable   - the platform verifies domain ownership, so a suffix match is
                    a false positive for takeover. Kept for the platform label
                    only (stage 4 wants `platform` populated whether claimable
                    or not).
"""
import fnmatch
import json
import os

_DB_PATH = os.path.join(os.path.dirname(__file__), "platforms.json")

with open(_DB_PATH, encoding="utf-8") as _f:
    PLATFORMS = json.load(_f)


def match_cname(target):
    """Return the platform entry whose cname_patterns match target, or None."""
    for platform in PLATFORMS:
        if any(fnmatch.fnmatch(target, pattern) for pattern in platform["cname_patterns"]):
            return platform
    return None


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
