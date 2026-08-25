"""Provider fingerprint database (can-i-take-over-xyz style) used to
identify hosting platforms and confirm claimable subdomain-takeover targets.

Vendored in platforms.json (seeded from mcprecon/fingerprints.json) for
reproducibility and offline tests - this means it goes stale. To refresh:
pull the current platform list from https://github.com/EdOverflow/can-i-take-over-xyz,
re-derive the fields below per platform, and replace platforms.json in place.
The loader and the match_cname/body_matches API do not need to change.

FIVE FIELDS. TWO ARE ALWAYS THERE, THREE ARE OPTIONAL.
-----------------------------------------------------
Rewritten 2026-08-25. The schema used to carry nine fields and stage 4 computed
a grade from five of them, which meant no reader could see a platform's answer
by reading its entry. Now the entry STATES the answer and the caveat says why.
The grade is read, never assembled.

THE TWO GRADED FIELDS - "could somebody else take this name?"

Both are one of HIGH / MEDIUM / LOW / NO / UNKNOWN, and both describe the
WORLD, never our tooling. Whether we happen to be able to demonstrate a claim
is a separate question, asked at publish time - see auto_confirmable below.
Grading a genuinely claimable slot down because we lack a fingerprint would be
a statement about us wearing the costume of a statement about the platform.

`claim_custom_domain` - MECHANISM A, claim the custom domain.
    mcp.law.ai CNAMEs to the platform. An attacker adds mcp.law.ai as a custom
    domain to THEIR OWN, differently-named resource and the platform starts
    serving it. HIGH when the CNAME is the platform's only check. NO when
    something the attacker cannot produce stands in the way - a TXT/ACME
    challenge, a certificate covering the name, an "already in use by another
    account" refusal, or a rule of the form "the record must point at YOUR
    resource". Also NO where the platform has no custom-domain feature at all.

`claim_tenant_slot` - MECHANISM B, claim the tenant slot.
    The name IS myapp.platform.tld, or CNAMEs to it. The tenant deleted their
    project, freeing `myapp`; an attacker takes that name and inherits the
    hostname. HIGH when deleted names go back in the pool and the whole name is
    requestable. NO when the platform retires them, or the hostname embeds
    something unrequestable. Between those:
      MEDIUM  plausible but not shown - the docs are silent on release while the
              namespace is visibly shared and first-come (Cloudflare Workers,
              Fly.io before its staff quote, Railway), or the mechanism is
              documented true but our observable cannot confirm THIS instance
              (Vercel: the 404 does not separate a free slot from a team-held
              one).
      LOW     the slot IS an account, not a resource inside one - a GitHub
              username, a Cloudflare account subdomain, a Modal workspace.
              Claiming it means registering an account, a different and much
              weaker claim.

Both routes are scored independently and the HIGHEST grade wins; the verdict
records which one won in `claimable.via`. A NO on one route says nothing about
the other, and letting it speak for both is how a real finding gets silenced.

UNKNOWN is the null contract: no vendor documentation or other authoritative
source settled it. Absence of research is never a negative. Every graded answer
carries `claim_evidence` naming its source; every UNKNOWN says in `caveat` what
was searched and came up empty, so nobody re-runs the same dead end.

THE THREE OPTIONAL FIELDS

`body_fingerprint` (33 entries) - a string the platform serves on its own
    unclaimed-resource page. Needed because a CNAME suffix match alone only
    proves "points at this platform": a live app on the same platform CNAMEs to
    the same suffix. Absent means we hold nothing to match, and a MISSING
    fingerprint is never read as a clean negative - a guessed one is worse than
    none, which is why Netlify's was removed rather than replaced.

`target_nxdomain` (10 entries) - the CNAME target itself stops resolving when
    the resource is gone, so there is no body to match and DNS settles it on
    its own (Azure family, Elastic Beanstalk, Discourse).

`slot_generated_pattern` (1 entry) - a regex over the SLOT hostname: the name
    itself when it IS the slot, or the FINAL CNAME TARGET when a custom domain
    points at one. A match forces mechanism B to NO regardless of the graded
    value, because the platform generated part of that hostname and an attacker
    cannot request it back.

    This is the ONLY rule stage 4 still computes, and it earns that because no
    per-platform value can express it - one entry has to give two different
    answers depending on the name. Azure App Service is the case:
      workofarttattoo-qulab-mcp.azurewebsites.net              -> HIGH
      bookrails-api-dncnephzd9eqhsa6.centralus-01.azure...net  -> NO
    Both were published as findings until this field existed; the second was a
    false positive, and the caveat describing the hash shape had been sitting in
    the entry as prose that nothing read.

    NOT the same field as `tenant_slot_exception_pattern`, and pointing the
    OPPOSITE way: that one fires only when the value is already NO and reopens
    it to UNKNOWN. This one closes a route the value opens. No entry should
    carry both.

WHAT WAS REMOVED, AND WHY IT IS NOT COMING BACK

`confirmation` held four strings doing three different jobs. `body` restated
`body_fingerprint is not None` and had already drifted from it on 6 entries;
`manual` restated its absence; `not_claimable` was a second opinion on
claimability that CONTRADICTED the graded fields - Google Cloud Storage carried
`not_claimable` beside a documented, seconds-long, genuinely claimable release
window, and Fly.io's was derived purely from certificate-validation docs while
its app-name namespace stood wide open, turning 10 dark fly.dev names into false
clean negatives. Only `target_nxdomain` said something nothing else held, so
that survives as a boolean.

`body_confirms_tenant_slot` and `slot_scope` were grade modifiers. Their effect
is now written into the grade itself (MEDIUM and LOW respectively) with the
reasoning in the caveat, where a reader finds it.
"""
import fnmatch
import json
import os
import re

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


def mechanism_value(platform, mechanism, host):
    """platform[mechanism], except where the entry records a HOST-SHAPE exception.

    A mechanism is normally a property of the platform, so one value serves every
    name on it. Heroku broke that: `false` is right for the whole platform except
    predictable-URL Review Apps, which Heroku's own changelog exempts from the
    random identifier and which its docs call out as a takeover exposure. One
    tri-state cannot say "false, but not for names shaped like this".

    A match reopens the question to UNKNOWN rather than asserting true, so the
    name reaches a human instead of a report. That is deliberate: the exception
    is documented, but the exact name format is not published by the vendor.
    """
    value = platform[mechanism]
    pattern = platform.get("tenant_slot_exception_pattern")
    # `value == "NO"`, not `value is False`. When the mechanisms became graded
    # strings this guard silently stopped firing - the same inert-predicate bug
    # the field itself was added to fix, reintroduced by the schema change.
    # Heroku's Review Apps were reaching the judge as a documented negative
    # again, which is exactly what this exists to prevent.
    if (mechanism == "claim_tenant_slot" and value == "NO" and pattern
            and re.search(pattern, (host or "").lower())):
        return None
    return value


def body_matches(text, platform):
    """Does THIS platform's fingerprint appear in text?

    The judge only ever needs this question. The retired match_body answered a
    harder one ("which platform is this?") whose answer depended on file order:
    a fingerprint generic enough to match unrelated pages - Unbounce shipped the
    stock Apache 404, Fury the Next.js default - SHADOWED a correct entry further
    down the file, and the judge read the mismatch as "some other platform is
    serving this name", i.e. a confident clean negative. Asking about ONE
    platform cannot shadow, so the harder question is no longer asked anywhere.

    An entry with body_fingerprint None has no reliable signature (the platform
    is only takeable once the name is released, or the signal is the target
    failing to resolve at all), so it never matches here - only by CNAME.
    """
    fingerprint = platform.get("body_fingerprint")
    return bool(fingerprint) and fingerprint in (text or "")


def auto_confirmable(platform):
    """Whether a match on this platform can become a finding with no human in
    the loop: we hold a body fingerprint to match, or a dead CNAME target
    settles it.

    Derived, not stored. The retired `confirmation` field held this as one of
    four strings, and two of its values were doing another field's job:
    `body` merely restated `body_fingerprint is not None` (and had already
    drifted from it on 6 entries), while `not_claimable` was a second, sometimes
    CONTRADICTING opinion about claimability - Google Cloud Storage carried
    `not_claimable` alongside a documented, claimable tenant slot. What is left
    is the real question, and it is deliberately kept OUT of the grade:
    `claim_*` says whether someone could take the name, this says whether we can
    show it. Folding the second into the first would have graded a genuinely
    claimable slot down for a shortcoming of ours rather than of the world.
    """
    return bool(platform.get("body_fingerprint") or platform.get("target_nxdomain"))
