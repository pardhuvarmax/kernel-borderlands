#!/bin/bash
# Run the Tetragon detection configuration (T1) alone on the comparison clone (kbvm-compare); see CLONE_RUNBOOK.md.
# usage: tetragon_run.sh <repeats> [extra tool_runner.py args]
# Tetragon runs observe-only: the five drafts in comparison/tetragon/ (compare.py validate rejects any action), events
# exported with `tetra getevents -o json`, CPU and RSS sampled every 5 s, Prometheus metrics saved at the end if served.
# Refuses to start if any KB service or Falco is active (each tool runs alone). Stops Tetragon afterwards.
# Expects ~/kb-lab/{comparison,attack-lab} on the clone.
set -u
REP=$1; shift 1
OUT=$HOME/kb-lab/runs/T1-$(date +%Y%m%dT%H%M%S); mkdir -p "$OUT"
for u in kb-sensor kbd kbopd kb-checker; do
  systemctl is-active --quiet $u && { echo "ABORT: $u active"; exit 3; }
done
pgrep -x falco >/dev/null && { echo "ABORT: falco running"; exit 3; }
sudo rm -f /var/tmp/tetragon-events.jsonl
{ uname -r; tetra version 2>&1 | head -2; sha256sum "$HOME"/kb-lab/comparison/tetragon/*.yaml; } > "$OUT/versions.txt"
sudo systemctl start tetragon
for i in $(seq 1 40); do sudo tetra status 2>&1 | grep -q running && break; sleep 1; done
sudo tetra status > "$OUT/tetra_status.txt" 2>&1
for f in "$HOME"/kb-lab/comparison/tetragon/*.yaml; do sudo tetra tracingpolicy add "$f" >> "$OUT/policies.log" 2>&1; done
sudo tetra tracingpolicy list >> "$OUT/policies.log" 2>&1
grep -q "enabled" "$OUT/policies.log" || { echo "ABORT: no policy loaded"; exit 4; }
sudo nohup tetra getevents -o json > /var/tmp/tetragon-events.jsonl 2> "$OUT/getevents.err" &
sleep 3
( while pgrep -x tetragon >/dev/null; do echo "$(date +%s) $(ps -C tetragon -o %cpu=,rss= | head -1)"; sleep 5; done ) > "$OUT/tetragon_ps.txt" 2>&1 &
cd "$HOME/kb-lab/attack-lab" || exit 5
python3 comparison/tool_runner.py --ack-isolated --scenarios all --repeats "$REP" --seed 1 --out "$OUT/corpus" \
  --label "T1 tetragon" "$@" > "$OUT/runner.log" 2>&1
sleep 5
curl -s --max-time 5 localhost:2112/metrics > "$OUT/tetragon_metrics.txt" 2>/dev/null || echo "no metrics endpoint" > "$OUT/tetragon_metrics.txt"
sudo pkill -f "tetra getevents"; sleep 2
sudo cp /var/tmp/tetragon-events.jsonl "$OUT/tetragon-events.jsonl"; sudo chown "$USER" "$OUT/tetragon-events.jsonl"
sudo systemctl stop tetragon
echo done > "$OUT/DONE"
