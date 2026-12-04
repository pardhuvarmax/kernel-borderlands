#!/bin/bash
# JIT scoping evaluation, pre-registered in docs/development/detection-evaluation-protocol.md section 11 (frozen at the commit
# that added this script). Clone kbvm-jit only, isolated, kbd observe-only. ON then OFF (same seed 4101), then the as-shipped
# tty arm ON only (seed 4102). jitpolicy.yaml is the ONLY difference between ON and OFF.
set -u
export PATH="$HOME/kbfix:$PATH"
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps:/usr/lib/kb/aads"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch10-jit"
PY="$HOME/LID-DS/venv37/bin/python3"
JIT=/usr/local/lib/kb-pilot/jitpolicy.yaml
mkdir -p "$OUT"
NOTTY="sudo -n env KB_LIDDS_NO_TTY=1 {python} main.py {normal} {seconds} {exploit}"
TTY="sudo -n {python} main.py {normal} {seconds} {exploit}"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi
if ! systemctl show kbd -p Environment --value | grep -q KB_OBSERVE_ONLY=1; then echo "ABORT: kbd not observe-only" > "$OUT/driver.log"; exit 1; fi
{
 echo "[$(date +%T)] START jit evaluation"
 echo "kbd sha256 $(sudo -n sha256sum /usr/local/lib/kb-pilot/kbd-jit | cut -c1-64)"
 echo "sensor sha256 $(sudo -n sha256sum /usr/local/lib/kb-pilot/kbd_sensor-jit | cut -c1-64)"
 echo "policy sha256 $(sudo -n sha256sum /etc/kb/policy.yaml | cut -c1-64)"
 echo "kbd env: $(systemctl show kbd -p Environment --value)"; echo "sensor env: $(systemctl show kb-sensor -p Environment --value)"
 echo "kernel $(uname -r)  free: $(df --output=avail -BG / | tail -1 | tr -dc 0-9) GB"
} >> "$OUT/driver.log"

use_jit() {   # use_jit ON|OFF
  if [ "$1" = ON ]; then
    printf 'runtimes:\n  - path: /usr/local/openjdk-8/bin/java\n  - path: /usr/bin/java\n  - path: /usr/local/bin/ruby\n  - path: /usr/bin/nodejs\n' | sudo -n tee $JIT > /dev/null
  else
    printf 'runtimes: []\n' | sudo -n tee $JIT > /dev/null
  fi
  sudo -n systemctl restart kbd; sleep 8; sudo -n systemctl restart kb-sensor; sleep 12
  local want="4 declared"; [ "$1" = OFF ] && want="0 declared"
  if ! sudo -n journalctl -u kb-sensor --since "-40s" --no-pager | grep -q "\[JIT\] $want"; then echo "ABORT: sensor did not register '$want' for $1" >> "$OUT/driver.log"; exit 1; fi
  if [ "$(systemctl is-active kbd)" != "active" ] || [ "$(systemctl is-active kb-sensor)" != "active" ]; then echo "ABORT: services not active" >> "$OUT/driver.log"; exit 1; fi
  echo "[$(date +%T)] jitpolicy $1 active: $(sudo -n journalctl -u kb-sensor --since "-40s" --no-pager | grep "\[JIT\] $want" | tail -1 | sed 's/^.*\] \[JIT\]/[JIT]/' | cut -c1-60)" >> "$OUT/driver.log"
}
lidds() {   # lidds <corpus-name> <scenarios> <modes> <timeout> <template> <seed>
  local name="$1" scen="$2" modes="$3" tmo="$4" tmpl="$5" seed="$6"
  local free_gb; free_gb=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  if [ "${free_gb:-0}" -lt 12 ]; then echo "[$(date +%T)] SKIP $name: only ${free_gb} GB free" >> "$OUT/driver.log"; return; fi
  echo "[$(date +%T)] START $name ($scen) modes=$modes seed=$seed free=${free_gb}GB" >> "$OUT/driver.log"
  ( cd "$LAB" && python3 lidds_runner.py --lidds "$HOME/LID-DS" --ack-isolated --scenarios "$scen" --repeats 5 --modes "$modes" \
      --seed "$seed" --timeout "$tmo" --gap 15 --python "$PY" --cmd-template "$tmpl" --out "$OUT/$name" ) > "$OUT/$name.log" 2>&1
  echo "[$(date +%T)] END $name rc=$? oom_kills_since_boot=$(sudo -n dmesg | grep -c 'Out of memory')" >> "$OUT/driver.log"
  sudo -n pkill -x sysdig 2>/dev/null; sudo -n docker network prune -f > /dev/null 2>&1; sleep 5
}
block() {   # block ON|OFF
  local cfg="$1" t0; use_jit "$cfg"; t0=$(date +%s)
  lidds "$cfg-default6" "CVE-2017-7529,CVE-2018-3760,CVE-2019-5418,CVE-2020-9484,EPS_CWE-434,ZipSlip" normal,exploit 420 "$NOTTY" 4101
  lidds "$cfg-mysql"    CVE-2012-2122    normal,exploit 420 "$NOTTY n 0" 4101
  lidds "$cfg-couchdb"  CVE-2017-12635_6 normal,exploit 420 "$NOTTY 1" 4101
  echo "[$(date +%T)] START $cfg synthetic regression (seed 4101, 10 runs)" >> "$OUT/driver.log"
  ( cd "$LAB" && python3 runner.py --ack-isolated --scenarios memory_exploit,process_injection --repeats 10 --seed 4101 --out "$OUT/$cfg-synthetic" ) > "$OUT/$cfg-synthetic.log" 2>&1
  echo "[$(date +%T)] END $cfg synthetic rc=$?" >> "$OUT/driver.log"
  sudo -n journalctl -u kb-sensor --since "@$t0" --until now -o short-unix --no-pager > "$OUT/$cfg-sensor.journal" 2>/dev/null
}
block ON
block OFF
use_jit ON; t1=$(date +%s)
lidds "ON-tty-jit4" "CVE-2018-3760,CVE-2019-5418,CVE-2020-9484,ZipSlip" normal,exploit 420 "$TTY" 4102
sudo -n journalctl -u kb-sensor --since "@$t1" --until now -o short-unix --no-pager > "$OUT/ON-tty-sensor.journal" 2>/dev/null
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
