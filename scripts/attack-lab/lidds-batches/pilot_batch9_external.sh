#!/bin/bash
# EXTERNAL run (LID-DS real exploits), pre-registered in docs/development/detection-evaluation-protocol.md section 10.
# Frozen: kbd built from 4330cb9 (kbd-exfilchain), observe-only, policy-active.yaml (kbvm policy + exfil_chain enabled),
# sensor EXIT_STATE=all BYTES_SENT=1. LID-DS as shipped (tty=True). Seed 31. Clone kbvm-ext only, isolated.
set -u
export PATH="$HOME/kbfix:$PATH"
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps:/usr/lib/kb/aads"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch9-external"
PY="$HOME/LID-DS/venv37/bin/python3"
DEF="sudo -n {python} main.py {normal} {seconds} {exploit}"
mkdir -p "$OUT"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi
if [ "$(systemctl is-active kbd)" != "active" ] || [ "$(systemctl is-active kb-sensor)" != "active" ]; then echo "ABORT: kbd/sensor not active" > "$OUT/driver.log"; exit 1; fi
if ! systemctl show kbd -p Environment --value | grep -q KB_OBSERVE_ONLY=1; then echo "ABORT: kbd not observe-only" > "$OUT/driver.log"; exit 1; fi
{
 echo "[$(date +%T)] START external run seed 31"
 echo "kbd sha256 $(sudo -n sha256sum /usr/local/lib/kb-pilot/kbd-exfilchain | cut -c1-64)"
 echo "sensor sha256 $(sudo -n sha256sum /usr/bin/kbd_sensor | cut -c1-64)"
 echo "policy sha256 $(sudo -n sha256sum /usr/local/lib/kb-pilot/policy-active.yaml | cut -c1-64)"
 echo "kbd env: $(systemctl show kbd -p Environment --value)"
 echo "sensor env: $(systemctl show kb-sensor -p Environment --value)"
 echo "kernel $(uname -r)  free: $(df --output=avail -BG / | tail -1 | tr -dc 0-9) GB"
} >> "$OUT/driver.log"
sudo -n journalctl -u kb-sensor --since "-1min" --no-pager > /dev/null 2>&1
START_TS=$(date +%s)

run() {   # run <name> <scenarios> <repeats> <modes> <timeout-s> <cmd-template>
  local name="$1" scen="$2" reps="$3" modes="$4" tmo="$5" tmpl="$6"
  local free_gb; free_gb=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  if [ "${free_gb:-0}" -lt 12 ]; then echo "[$(date +%T)] SKIP $name: only ${free_gb} GB free" >> "$OUT/driver.log"; return; fi
  echo "[$(date +%T)] START $name ($scen) repeats=$reps modes=$modes free=${free_gb}GB" >> "$OUT/driver.log"
  ( cd "$LAB" && python3 lidds_runner.py --lidds "$HOME/LID-DS" --ack-isolated --scenarios "$scen" \
      --repeats "$reps" --modes "$modes" --seed 31 --timeout "$tmo" --gap 15 --python "$PY" \
      --cmd-template "$tmpl" --out "$OUT/$name" ) > "$OUT/$name.log" 2>&1
  echo "[$(date +%T)] END $name rc=$? oom_kills_since_boot=$(sudo -n dmesg | grep -c 'Out of memory')" >> "$OUT/driver.log"
  sudo -n pkill -x sysdig 2>/dev/null
  sudo -n docker network prune -f > /dev/null 2>&1
  sleep 5
}

run default6 "CVE-2017-7529,CVE-2018-3760,CVE-2019-5418,CVE-2020-9484,EPS_CWE-434,ZipSlip" 5 normal,exploit 420 "$DEF"
run mysql    CVE-2012-2122      5 normal,exploit 420 "$DEF n 0"
run couchdb  CVE-2017-12635_6   5 normal,exploit 420 "$DEF 1"
run dvwa-normal "PHP_CWE-434,CWE-89-SQL-injection" 5 normal 300 "$DEF"
run dvwa-exploit-120s "PHP_CWE-434,CWE-89-SQL-injection" 5 exploit 300 "sudo -n {python} main.py {normal} 120 {exploit}"
run juice    Juice-Shop         5 normal,exploit 420 "$DEF SQLInjectionCred"
sudo -n journalctl -u kb-sensor --since "@$START_TS" --until now -o short-unix --no-pager > "$OUT/sensor.journal" 2>/dev/null
sudo -n journalctl -u kbd --since "@$START_TS" --until now -o short-unix --no-pager > "$OUT/kbd.journal" 2>/dev/null
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
