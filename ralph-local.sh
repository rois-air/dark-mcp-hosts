#!/bin/bash
# Local Ralph loop for dark-mcp-hosts, adapted from mcp-research/ralph-local.sh.
#   Headless agents here CANNOT `git commit` (permission classifier denies it even
#   under --dangerously-skip-permissions). They implement / verify / stage; THIS
#   SCRIPT does every commit in plain bash (a git process spawned by the script is
#   not routed through the tool-permission layer).
#
# Advancement is keyed off $PRD's pass-count (the verifier setting passes:true),
# NOT off any stdout marker. Story selection honours depends_on + priority per this
# PRD's loop_instructions. Each agent run is bounded by `timeout`; a story that fails
# MAX_RETRIES times pauses the loop for human intervention rather than spinning.
#
# Usage: ./ralph-local.sh [max-iterations]
# ---------------------------------------------------------------------------
# Which PRD, which log. Defaults are the historical names, so a repo with no
# ralph.env behaves exactly as before - this file stays IDENTICAL across repos
# and the per-repo difference lives in ralph.env, which is three lines.
#
# The census console repo names its own because it once carried a byte-identical
# copy of the pipeline's prd.json: two repos, two loops, same filenames, same
# content, and nothing to tell an agent which project it was in. Distinct names
# make a wrong-repo start a MISSING FILE instead of silent wrong work.
# ---------------------------------------------------------------------------
[ -f ./ralph.env ] && . ./ralph.env
PRD=${PRD:-prd.json}
PROGRESS=${PROGRESS:-progress.txt}
[ -f "$PRD" ] || { echo "no $PRD in $PWD - wrong directory?" >&2; exit 2; }

# WARN, never block: the check can itself be wrong, and a loop that refuses to
# start on a bad guard is worse than one that starts loudly. Fires only when
# ralph.env names an expectation.
if [ -n "${EXPECT_PROJECT:-}" ]; then
  HAVE=$(python3 -c "import json;print(json.load(open('$PRD')).get('project',''))")
  if [ "$HAVE" != "$EXPECT_PROJECT" ]; then
    echo "!! $PRD says project=$HAVE, ralph.env expects $EXPECT_PROJECT." >&2
    echo "!! If that is the sibling repo's PRD, STOP - the loop will implement" >&2
    echo "!! its stories against this tree and commit them. Continuing in 10s." >&2
    sleep 10
  fi
fi

MAX_ITERATIONS=${1:-40}
MAX_RETRIES=3
AGENT_TIMEOUT=1800          # per agent invocation, seconds
LOCK="$PWD/ralph.lock"
if [ -f "$LOCK" ]; then echo "lock exists ($LOCK); delete to force-start"; exit 1; fi
echo $$ > "$LOCK"
trap 'rm -f "$LOCK"' EXIT

TOTAL=$(python3 -c "import json;print(len(json.load(open('$PRD'))['stories']))")
allpass()  { python3 -c "import json;print('YES' if all(s['passes'] for s in json.load(open('$PRD'))['stories']) else 'NO')"; }
passcount(){ python3 -c "import json;print(sum(1 for s in json.load(open('$PRD'))['stories'] if s['passes']))"; }
# highest-priority story whose passes is false, whose depends_on all pass, and
# which is NOT parked ($PARKED = space-separated ids exhausted after MAX_RETRIES).
nextstory(){ PARKED="$1" python3 -c "
import json, os
parked=set(os.environ.get('PARKED','').split())
d=json.load(open('$PRD'))['stories']
done={s['id'] for s in d if s['passes']}
c=[s for s in d if not s['passes'] and s['id'] not in parked
   and all(x in done for x in s.get('depends_on',[]))]
c.sort(key=lambda s:s.get('priority',999))
print(c[0]['id'] if c else '')
"; }

commit_if_changed() {  # $1 = message
  git add -A
  if ! git diff --cached --quiet; then
    git commit -q -m "$1"
    echo "  committed: $(git rev-parse --short HEAD)  $1"
  fi
}

AOUT=""
run_agent() {  # $1 = role (implementer|validator), $2 = prompt ; captures to $AOUT
  AOUT=$(timeout "$AGENT_TIMEOUT" /data/dev/skills/ralph-claude.sh "$1" --permission-mode auto --model sonnet -p "$2" 2>&1)
  echo "$AOUT" | tail -6
}
quota_hit() { echo "$AOUT" | grep -qiE "hit your (session )?limit"; }
wait_quota() {  # sleep until the reset time the message names, then return so caller retries
  local rt tz re now w
  rt=$(echo "$AOUT" | grep -oiE '[0-9]{1,2}:[0-9]{2}[ap]m' | head -1)
  tz=$(echo "$AOUT" | grep -oE '\(([^)]+)\)' | tr -d '()' | head -1)
  re=$(TZ="${tz:-UTC}" date -d "$rt" +%s 2>/dev/null)
  now=$(date +%s)
  if [ -n "$re" ] && [ "$re" -gt "$now" ]; then w=$((re - now + 30)); else w=1800; fi
  echo "  QUOTA hit — sleeping ${w}s (until ${rt:-?} ${tz:-?}) then retrying"
  sleep "$w"
}

IMPL_PROMPT='@'"$PRD"' @'"$PROGRESS"' @CLAUDE.md @DASHBOARD.md

You are the IMPLEMENTER. Work on exactly ONE story per run.

YOU GET EXACTLY ONE TURN. There is no next turn: this is a headless run and nothing you defer
will ever resume. Never end your turn saying you will wait for, check back on, or report after a
background task. Run every command in the FOREGROUND to completion, or do not start it. If a step
would take longer than your budget, it does not belong in this story - say so in '"$PROGRESS"'.

1. Pick the highest-priority story where passes:false whose depends_on all pass.
2. Before coding, write one sentence per acceptance criterion on how you will verify it.
3. REFERENCE-FIRST: if the story names or implies a reference artifact — a generating
   script, a golden fixture (e.g. under tests/fixtures/), measured/expected counts, a
   frozen expected output — PORT it faithfully and assert per-target / expected-output
   equality against it. Do NOT re-derive the logic from the story prose when a reference
   exists: an aggregate count can match while individual rows are wrong (this is exactly
   how T12 drifted 24 targets). If the criterion states exact counts over the frozen
   58,448-line baseline, the hard contract is the per-target/expected-output golden;
   the counts are a derived tripwire.
4. DESIGN-REFERENCE-FIRST for every D story: Read mockup.html at the repo root before
   you write any renderer. It is the design the USER APPROVED before implementation began,
   and '"$PRD"''"'"'s design_reference block plus each D story'"'"'s first requirement name the
   section it covers. Reproduce its structure, wording, column set and — critically — WHERE
   each caveat sits; a caveat moved into a footnote is a failed story. Its aggregate numbers
   are real (measured over the four loaded snapshots) and usable as expected values; its
   hostnames are synthetic and must never appear in output. It has no server, no queries and
   no data layer, and its CSS is a sketch: reproduce the shape, do not copy it as code.
   Where a requirement and the mockup disagree the REQUIREMENT wins — record the deviation
   in '"$PROGRESS"'.
5. DO-NOT-BUILD stories exist: some stories record a dead end and FORBID building a
   thing (its acceptance criterion is phrased so that building it FAILS review).
   Satisfy such a story by documenting the recorded result + honoring its constraint,
   never by constructing the forbidden pipeline. Read the story intent, do not pattern-match
   the title into a build task.
6. Implement ONLY that story, fully — no stubs, no TODOs. Match existing code style.
7. Run pytest. ALL tests must pass before you finish. A test that hangs, makes a live
   network call, spawns claude, or sleeps on real time is a DEFECT — use fixtures/mock
   transport and injected clocks.
8. HARD RULES (never violate to make a test pass): the darkhosts/ PIPELINE stays
   detection-only — no module under darkhosts/ may register/claim/purchase/provision
   any resource. Acquisition lives ONLY in root-level acquire.py, only behind the
   approvals file, with --dry-run as its default (see ACQUIRE.md); never weaken the throttle or the
   contact User-Agent; never re-probe/re-resolve/re-call the LLM when a cached
   intermediate covers the record; the LLM stage may only ADD fields, never change a
   deterministic one. NEVER copy an external/scratchpad document (anything under /tmp or
   a scratchpad path) into the repo — deliverables like FINDINGS.md are written FRESH in
   the tree; read external source material in place, never git-add it.

IMPORTANT GIT RULE: Do NOT run git at all (commit/checkout/branch/reset/add). The
orchestrator handles ALL git. git commit is denied for you anyway; do not attempt it.

9. Append to '"$PROGRESS"':
   ## [ID] - [Title]
   ### What was implemented / Files changed / Learnings
   READY_FOR_VERIFICATION: [ID]

DO NOT set passes:true (verifier'"'"'s job). One story only.
If every story already has passes:true, print exactly: <promise>COMPLETE</promise>'

VERIFIER_PROMPT='@'"$PRD"' @'"$PROGRESS"' @CLAUDE.md @DASHBOARD.md

You are the VERIFIER. Be adversarial. You did NOT write the implementation.

YOU GET EXACTLY ONE TURN. Never end your turn waiting on a background task - run checks in the
foreground to completion. A criterion you could not check in this turn is a FAIL with the reason,
never a deferral.

0. MISSING MARKER IS NOT A FAILURE GROUND. If no READY_FOR_VERIFICATION marker exists,
   identify the story from the branch-tip commit'"'"'s own diff and verify THAT, then record the
   missing marker as a one-line process note. Five stories (D57, D79, D85, D86, D103) were
   failed for a missing marker while their work was correct - the marker tells you WHAT to
   check, so when the diff already tells you, its absence costs a retry and fixes nothing.
0b. ORCHESTRATOR FILINGS SHARE THE IMPLEMENTER'"'"'S COMMIT BY DESIGN. The orchestrating session
   edits '"$PRD"' while this loop runs, and `git add -A` sweeps those edits into whichever
   commit is open. A commit that both implements a story AND adds new stories with
   passes:false is therefore NOT the implementer collapsing roles. An orchestrator filing
   adds whole new story objects, touches no source or test file, and never sets passes:true.
   Judge the implementer on the SOURCE and TEST files in the diff only. Still a real
   violation: an implementer setting passes:true, running git, or doing two stories of work.
1. Find the story marked READY_FOR_VERIFICATION in '"$PROGRESS"'; read its acceptance
   criteria in '"$PRD"'.
2. For EACH criterion print "CRITERION: ..." then "VERDICT: PASS/FAIL — reason".
   Verify against the ACTUAL code and by running pytest yourself, not the implementer'"'"'s
   claims. A hanging/live-network/claude-spawning test is an automatic FAIL. Confirm the
   hard rules still hold: nothing under darkhosts/ acquires anything, and any acquisition
   code lives only in acquire.py, approvals-gated, --dry-run by default.
   - If the story has a reference/golden fixture, re-derive the output YOURSELF and check
     per-target/expected-output equality — do not accept a matching aggregate count as
     proof (compensating errors hide behind equal totals).
   - If the story is DO-NOT-BUILD, an implementation that built the forbidden thing FAILS,
     even with green tests.
   - For a D story, open mockup.html and check the rendered output against the section it
     covers: same structure, same column set, each caveat adjacent to the number it
     qualifies rather than demoted to a footnote, no synthetic mockup hostname leaking into
     real output. A deviation is a FAIL unless '"$PROGRESS"' records it and a story
     requirement justifies it.
   - If any external/scratchpad document (a /tmp or scratchpad path) was copied into the
     repo, FAIL — those are written fresh, never vendored.
3. If ALL criteria pass AND the suite is green:
   - Set passes:true for this story in '"$PRD"' (edit the file).
   - Append to '"$PROGRESS"': VERIFIED_PASS: [ID] — [what was checked]
4. If ANYTHING fails:
   - Leave passes:false.
   - Append to '"$PROGRESS"': VERIFIED_FAIL: [ID] — [specific criterion + what was wrong]'

echo "Starting local Ralph (orchestrator-commit, depends_on-aware), max $MAX_ITERATIONS iterations"
i=1
retries=0
PARKED="${PARK:-}"  # ids that exhausted MAX_RETRIES; skipped so siblings can progress.
                   # PARK="ID ID" seeds it: stories deliberately held out of this run.
CUR=""
while [ "$i" -le "$MAX_ITERATIONS" ]; do
  if [ "$(allpass)" = "YES" ]; then
    echo "ALL STORIES PASS ($(passcount)/$TOTAL). Done."; echo "<promise>COMPLETE</promise>"; break
  fi

  SID=$(nextstory "$PARKED")
  if [ -z "$SID" ]; then
    echo "No un-parked story has its depends_on satisfied.${PARKED:+ Parked (need intervention): $PARKED}"; break
  fi
  [ "$SID" != "$CUR" ] && { retries=0; CUR="$SID"; }   # reset retry counter on a new story
  before=$(passcount)
  echo ""; echo "======== Iter $i — story ${SID} (${before}/${TOTAL} done, retry ${retries}) ========"

  echo "-- IMPLEMENTER --"
  run_agent implementer "$IMPL_PROMPT"
  if quota_hit; then wait_quota; continue; fi   # retry same story; do not count as a failure
  commit_if_changed "feat: ${SID} - implementer work (orchestrated)"

  echo "-- VERIFIER --"
  run_agent validator "$VERIFIER_PROMPT"
  if quota_hit; then wait_quota; continue; fi   # retry same story; do not count as a failure
  after=$(passcount)
  if [ "$after" -gt "$before" ]; then
    commit_if_changed "chore: verify ${SID} passes acceptance criteria"
    echo "  -> ${SID} PASSED ($after/$TOTAL)"
    retries=0
  else
    commit_if_changed "chore: ${SID} verifier notes (still failing)"
    retries=$((retries+1))
    echo "  -> ${SID} still failing (attempt $retries/$MAX_RETRIES)"
    if [ "$retries" -ge "$MAX_RETRIES" ]; then
      PARKED="$PARKED $SID"
      echo "  PARKED ${SID} after $MAX_RETRIES attempts — moving on to independent siblings."
    fi
  fi

  i=$((i+1))
done

echo ""; echo "Loop ended. Passing: $(passcount)/$TOTAL. HEAD=$(git rev-parse --short HEAD)"
[ -n "$PARKED" ] && echo "Parked (need human intervention):$PARKED"
