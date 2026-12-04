#!/bin/bash
# HELD-OUT run for the exfil-chain alert, pre-registered in docs/development/detection-evaluation-protocol.md section 9.
# Frozen implementation (kbd built from commit 9d0a1d9), clone kbvm-pilot only, observe-only, include_loopback.
# Config A (lab KNOWN_HOSTS 127.0.0.3/.5 vouched) seed 9001, then config B (nothing vouched) seed 9002. 20 runs each.
set -u
export PATH="$HOME/kbfix:$PATH"
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch8-heldout"
mkdir -p "$OUT"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi
sha=$(sha256sum /usr/local/lib/kb-pilot/kbd-exfilchain | cut -c1-16); echo "[$(date +%T)] kbd binary sha256 prefix $sha" >> "$OUT/driver.log"
SC="credential_dump,exfil_slow_real,exfil_via_known_host_real,c2_beacon_via_known_host_real,process_injection,benign_credential_report,benign_backup_new_host,benign_heartbeat_new_host,benign_telemetry_new_host"

use_policy() {
  sudo -n install -m 0640 -o root -g root "/usr/local/lib/kb-pilot/policy-$1.yaml" /usr/local/lib/kb-pilot/policy-active.yaml
  sudo -n systemctl restart kbd; sleep 8
  sudo -n systemctl start kb-sensor; sleep 6
  local got; got=$(sudo -n journalctl -u kbd --since "-40s" --no-pager -o cat | grep -c "loaded 2 known destination")
  echo "[$(date +%T)] policy $1 active (kbd $(systemctl is-active kbd) sensor $(systemctl is-active kb-sensor); known-destination load lines=$got)" >> "$OUT/driver.log"
  if [ "$1" = "A" ] && [ "$got" -lt 1 ]; then echo "ABORT: policy A did not load its known destinations" >> "$OUT/driver.log"; exit 1; fi
  if [ "$1" = "B" ] && [ "$got" -gt 0 ]; then echo "ABORT: policy B loaded known destinations" >> "$OUT/driver.log"; exit 1; fi
  if [ "$(systemctl is-active kbd)" != "active" ] || [ "$(systemctl is-active kb-sensor)" != "active" ]; then echo "ABORT: services not active" >> "$OUT/driver.log"; exit 1; fi
}

for pair in "A 9001" "B 9002"; do
  set -- $pair; CFG=$1; SEED=$2
  use_policy "$CFG"
  echo "[$(date +%T)] START config $CFG seed $SEED" >> "$OUT/driver.log"
  ( cd "$LAB" && python3 runner.py --ack-isolated --scenarios "$SC" --repeats 20 --seed "$SEED" --out "$OUT/corpus-$CFG" ) > "$OUT/run-$CFG.log" 2>&1
  echo "[$(date +%T)] END config $CFG rc=$? oom_kills_since_boot=$(sudo -n dmesg | grep -c 'Out of memory')" >> "$OUT/driver.log"
done
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
