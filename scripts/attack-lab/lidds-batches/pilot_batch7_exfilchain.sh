#!/bin/bash
# Exfil-chain alert, tuning-set measurement (docs/development/exfil-chain-detection-design.md section 7). Clone
# kbvm-pilot only: locally built kbd (drop-in), kbd observe-only, exfil_chain enabled with include_loopback.
# Config B (first): no known_destinations (no label leak). Config A (second): the benign lab hosts 127.0.0.3/.5 vouched.
# Same 21 tuning scenarios x10, seed 1, as the frozen baseline (batch6-tuning). Held-out scenarios are NOT run.
set -u
export PATH="$HOME/kbfix:$PATH"
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch7-exfilchain"
mkdir -p "$OUT"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi
SC="credential_access,exfil_staging,exfil_small_real,exfil_bulk_real,c2_beacon_real,network_c2,memory_exploit,privilege_escalation,evasion_slow,benign_admin,benign_admin_privileged,benign_backup_bulk,benign_backup_etc,benign_backup_remote,benign_compile,benign_credential_audit,benign_database,benign_heartbeat_real,benign_idle,benign_telemetry_small,benign_web"

use_policy() {   # use_policy <A|B>: install the policy, reload, and verify kbd loaded what we expect
  sudo -n install -m 0640 -o root -g root "/usr/local/lib/kb-pilot/policy-$1.yaml" /usr/local/lib/kb-pilot/policy-active.yaml
  sudo -n systemctl restart kbd; sleep 8
  sudo -n systemctl start kb-sensor; sleep 6
  local want=0; [ "$1" = "A" ] && want=1
  local got; got=$(sudo -n journalctl -u kbd --since "-40s" --no-pager -o cat | grep -c "loaded 2 known destination")
  echo "[$(date +%T)] policy $1 active (kbd $(systemctl is-active kbd) sensor $(systemctl is-active kb-sensor); known-destination load lines=$got want=$want)" >> "$OUT/driver.log"
  if [ "$1" = "A" ] && [ "$got" -lt 1 ]; then echo "ABORT: policy A did not load its known destinations" >> "$OUT/driver.log"; exit 1; fi
  if [ "$(systemctl is-active kbd)" != "active" ] || [ "$(systemctl is-active kb-sensor)" != "active" ]; then echo "ABORT: services not active" >> "$OUT/driver.log"; exit 1; fi
}

for CFG in B A; do
  use_policy "$CFG"
  echo "[$(date +%T)] START config $CFG" >> "$OUT/driver.log"
  ( cd "$LAB" && python3 runner.py --ack-isolated --scenarios "$SC" --repeats 10 --seed 1 --out "$OUT/corpus-$CFG" ) > "$OUT/run-$CFG.log" 2>&1
  echo "[$(date +%T)] END config $CFG rc=$? oom_kills_since_boot=$(sudo -n dmesg | grep -c 'Out of memory')" >> "$OUT/driver.log"
done
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
