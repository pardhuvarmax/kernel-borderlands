#!/bin/bash
# Tuning-set collection per docs/development/detection-evaluation-protocol.md section 2 (tuning scenarios only):
# 9 attack + 12 benign scenarios, 10 repeats each, seed 1 (tuning seeds are < 9000). Clone kbvm-pilot, isolated,
# kbd observe-only, sensor KB_SENSOR_EXIT_STATE=all + KB_BYTES_SENT=1. The held-out scenarios are NOT run here.
set -u
export PATH="$HOME/kbfix:$PATH"
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch6-tuning"
mkdir -p "$OUT"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi
SC="credential_access,exfil_staging,exfil_small_real,exfil_bulk_real,c2_beacon_real,network_c2,memory_exploit,privilege_escalation,evasion_slow,benign_admin,benign_admin_privileged,benign_backup_bulk,benign_backup_etc,benign_backup_remote,benign_compile,benign_credential_audit,benign_database,benign_heartbeat_real,benign_idle,benign_telemetry_small,benign_web"
echo "[$(date +%T)] START tuning 21 scenarios x10 seed=1" >> "$OUT/driver.log"
( cd "$LAB" && python3 runner.py --ack-isolated --scenarios "$SC" --repeats 10 --seed 1 --out "$OUT/corpus" ) > "$OUT/tuning.log" 2>&1
echo "[$(date +%T)] END tuning rc=$? oom_kills_since_boot=$(sudo -n dmesg | grep -c 'Out of memory')" >> "$OUT/driver.log"
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
