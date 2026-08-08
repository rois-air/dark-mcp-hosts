#!/bin/bash
# Local Ralph loop for dark-mcp-hosts, adapted from mcp-research/ralph-local.sh.
#   Headless agents here CANNOT `git commit` (permission classifier denies it even
#   under --dangerously-skip-permissions). They implement / verify / stage; THIS
#   SCRIPT does every commit in plain bash (a git process spawned by the script is
#   not routed through the tool-permission layer).
#
# Advancement is keyed off prd.json's pass-count (the verifier setting passes:true),
# NOT off any stdout marker. Story selection honours depends_on + priority per this
# PRD's loop_instructions. Each agent run is bounded by `timeout`; a story that fails
# MAX_RETRIES times pauses the loop for human intervention rather than spinning.
#
# Usage: ./ralph-local.sh [max-iterations]
MAX_ITERATIONS=${1:-40}
MAX_RETRIES=3
AGENT_TIMEOUT=1800          # per agent invocation, seconds
LOCK="$PWD/ralph.lock"
if [ -f "$LOCK" ]; then echo "lock exists ($LOCK); delete to force-start"; exit 1; fi
echo $$ > "$LOCK"
trap 'rm -f "$LOCK"' EXIT

TOTAL=$(python3 -c "import json;print(len(json.load(open('prd.json'))['stories']))")
allpass()  { python3 -c "import json;print('YES' if all(s['passes'] for s in json.load(open('prd.json'))['stories']) else 'NO')"; }
passcount(){ python3 -c "import json;print(sum(1 for s in json.load(open('prd.json'))['stories'] if s['passes']))"; }
# highest-priority story whose passes is false, whose depends_on all pass, and
# which is NOT parked ($PARKED = space-separated ids exhausted after MAX_RETRIES).
nextstory(){ PARKED="$1" python3 -c "
import json, os
parked=set(os.environ.get('PARKED','').split())
d=json.load(open('prd.json'))['stories']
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

IMPL_PROMPT='@prd.json @progress.txt @CLAUDE.md

You are the IMPLEMENTER. Work on exactly ONE story per run.

1. Pick the highest-priority story where passes:false whose depends_on all pass.
2. Before coding, write one sentence per acceptance criterion on how you will verify it.
3. Implement ONLY that story, fully — no stubs, no TODOs. Match existing code style.
4. Run pytest. ALL tests must pass before you finish. A test that hangs, makes a live
   network call, spawns claude, or sleeps on real time is a DEFECT — use fixtures/mock
   transport and injected clocks.
5. HARD RULES (never violate to make a test pass): detection-only footprint — never
   register/claim/purchase/provision any resource; never weaken the throttle or the
   contact User-Agent; never re-probe/re-resolve/re-call the LLM when a cached
   intermediate covers the record; the LLM stage may only ADD fields, never change a
   deterministic one.

IMPORTANT GIT RULE: Do NOT run git at all (commit/checkout/branch/reset/add). The
orchestrator handles ALL git. git commit is denied for you anyway; do not attempt it.

6. Append to progress.txt:
   ## [ID] - [Title]
   ### What was implemented / Files changed / Learnings
   READY_FOR_VERIFICATION: [ID]

DO NOT set passes:true (verifier'"'"'s job). One story only.
If every story already has passes:true, print exactly: <promise>COMPLETE</promise>'

VERIFIER_PROMPT='@prd.json @progress.txt @CLAUDE.md

You are the VERIFIER. Be adversarial. You did NOT write the implementation.

1. Find the story marked READY_FOR_VERIFICATION in progress.txt; read its acceptance
   criteria in prd.json.
2. For EACH criterion print "CRITERION: ..." then "VERDICT: PASS/FAIL — reason".
   Verify against the ACTUAL code and by running pytest yourself, not the implementer'"'"'s
   claims. A hanging/live-network/claude-spawning test is an automatic FAIL. Confirm the
   detection-only hard rules still hold.
3. If ALL criteria pass AND the suite is green:
   - Set passes:true for this story in prd.json (edit the file).
   - Append to progress.txt: VERIFIED_PASS: [ID] — [what was checked]
4. If ANYTHING fails:
   - Leave passes:false.
   - Append to progress.txt: VERIFIED_FAIL: [ID] — [specific criterion + what was wrong]'

echo "Starting local Ralph (orchestrator-commit, depends_on-aware), max $MAX_ITERATIONS iterations"
i=1
retries=0
PARKED=""          # ids that exhausted MAX_RETRIES; skipped so siblings can progress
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
