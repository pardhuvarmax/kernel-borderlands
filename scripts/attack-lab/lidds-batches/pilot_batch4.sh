#!/bin/bash
# Pilot batch 4 on the throwaway clone kbvm-pilot (isolated host-only, kbd observe-only, sensor
# KB_SENSOR_EXIT_STATE=all + KB_BYTES_SENT=1, 12 GB RAM): 5 repeats of normal + exploit for the 11 scenarios
# that produced a valid attack in the pilot. CVE-2020-13942 and CVE-2020-23839 are left out (their exploit
# does not complete yet). Each group is its own corpus directory (four scenarios take extra main.py arguments;
# the DVWA exploit runs use a fixed 120 s recording so the exploit starts after DVWA has initialised).
# Progress: $OUT/driver.log ("ALL DONE" last). Aborts a group if free disk drops under 12 GB.
set -u
export PATH="$HOME/kbfix:$PATH"                  # kbctl with the raised receive limit (audit export)
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch4"
PY="$HOME/LID-DS/venv37/bin/python3"
DEF="sudo -n {python} main.py {normal} {seconds} {exploit}"
mkdir -p "$OUT"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi

run() {   # run <name> <scenarios> <repeats> <modes> <timeout-s> <cmd-template>
  local name="$1" scen="$2" reps="$3" modes="$4" tmo="$5" tmpl="$6"
  local free_gb; free_gb=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  if [ "${free_gb:-0}" -lt 12 ]; then echo "[$(date +%T)] SKIP $name: only ${free_gb} GB free" >> "$OUT/driver.log"; return; fi
  echo "[$(date +%T)] START $name ($scen) repeats=$reps modes=$modes free=${free_gb}GB" >> "$OUT/driver.log"
  ( cd "$LAB" && python3 lidds_runner.py --lidds "$HOME/LID-DS" --ack-isolated --scenarios "$scen" \
      --repeats "$reps" --modes "$modes" --seed 11 --timeout "$tmo" --gap 15 --python "$PY" \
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
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
