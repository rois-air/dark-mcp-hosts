#!/bin/bash
# Keeps the console loop alive past ralph-local.sh's per-run iteration cap.
# Waits for the lock to clear, then starts a fresh run, until no story is left
# or a stop file appears. ponytail: a while-loop, not a supervisor.
cd /data/dev/dark-mcp-hosts-console || exit 1
for round in 1 2 3 4 5; do
  while [ -f ralph.lock ]; do sleep 60; done
  [ -f STOP_RELAUNCH ] && { echo "stop file present; not relaunching"; exit 0; }
  left=$(python3 -c "
import json
s=json.load(open('prd.json'))['stories']
print(sum(1 for x in s if x['id'].startswith('R') and not x.get('passes')))")
  [ "$left" = "0" ] && { echo "all R stories pass; done"; exit 0; }
  echo "=== relaunch round $round: $left R stories left ==="
  ./ralph-local.sh 25 >> ralph.log 2>&1
done
