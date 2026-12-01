#!/bin/bash
# Run one Falco detection configuration alone on the comparison clone (kbvm-compare); see CLONE_RUNBOOK.md.
# usage: falco_run.sh <F0|F1> <repeats> [extra tool_runner.py args]
#   F0 = stock rules only; F1 = stock rules + comparison/falco_kblab_rules.yaml.
# Falco runs detect-only (modern eBPF, JSON to a file), metrics every 30 s, CPU and RSS sampled every 5 s.
# Refuses to start if any KB service or Tetragon is active (each tool runs alone).
# Expects ~/kb-lab/{comparison,attack-lab} on the clone (the kit and the lab scripts copied there).
set -u
ID=$1; REP=$2; shift 2
OUT=$HOME/kb-lab/runs/$ID-$(date +%Y%m%dT%H%M%S); mkdir -p "$OUT"
STOCK=/opt/falco/etc/falco/falco_rules.yaml
RULES=(-r $STOCK)
[ "$ID" = F1 ] && RULES+=(-r "$HOME/kb-lab/comparison/falco_kblab_rules.yaml")
for u in kb-sensor kbd kbopd kb-checker tetragon; do
  systemctl is-active --quiet $u && { echo "ABORT: $u active"; exit 3; }
done
sudo rm -f /var/tmp/falco-alerts.jsonl
{ uname -r; /opt/falco/usr/bin/falco --version | head -1
  sha256sum $STOCK "$HOME/kb-lab/comparison/falco_kblab_rules.yaml"; echo "rules: ${RULES[*]}"; } > "$OUT/versions.txt"
# The shipped falco.yaml points at /etc/falco and does not load the container plugin the stock rules require, so both
# are given on the command line (the config file is left unedited).
sudo nohup /opt/falco/usr/bin/falco -c /opt/falco/etc/falco/falco.yaml -o engine.kind=modern_ebpf "${RULES[@]}" \
  -o json_output=true -o file_output.enabled=true -o file_output.keep_alive=false -o file_output.filename=/var/tmp/falco-alerts.jsonl \
  -o "load_plugins[0]=container" -o "plugins[0].library_path=/opt/falco/usr/share/falco/plugins/libcontainer.so" \
  -o stdout_output.enabled=false -o metrics.enabled=true -o metrics.interval=30s -o metrics.output_rule=true \
  -o metrics.kernel_event_counters_enabled=true > "$OUT/falco.log" 2>&1 &
for i in $(seq 1 60); do
  grep -q "Opening 'syscall' source" "$OUT/falco.log" 2>/dev/null && break
  grep -qiE "error|exiting" "$OUT/falco.log" && { tail "$OUT/falco.log"; exit 4; }
  sleep 1
done
sleep 3
( while pgrep -x falco >/dev/null; do echo "$(date +%s) $(ps -C falco -o %cpu=,rss= | head -1)"; sleep 5; done ) > "$OUT/falco_ps.txt" 2>&1 &
cd "$HOME/kb-lab/attack-lab" || exit 5
python3 comparison/tool_runner.py --ack-isolated --scenarios all --repeats "$REP" --seed 1 --out "$OUT/corpus" \
  --label "$ID falco" "$@" > "$OUT/runner.log" 2>&1
sleep 5
sudo pkill -x falco; sleep 3
sudo cp /var/tmp/falco-alerts.jsonl "$OUT/falco-alerts.jsonl"; sudo chown "$USER" "$OUT/falco-alerts.jsonl"
echo done > "$OUT/DONE"
