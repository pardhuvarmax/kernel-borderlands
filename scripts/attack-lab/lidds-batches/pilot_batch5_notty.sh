#!/bin/bash
# A/B on the throwaway clone kbvm-pilot: does the sensor's shell_spawn rule fire for in-container shells when the
# LID-DS containers have NO controlling tty? (LID-DS starts them with tty=True, which the sensor treats as an operator
# shell.) Same scenarios as batch 4 group "default6" subset: EPS_CWE-434 and ZipSlip, 5 repeats, normal + exploit,
# but with KB_LIDDS_NO_TTY=1 (patched dockerize.py, default unchanged). Observe-only, isolated, as batch 4.
set -u
export PATH="$HOME/kbfix:$PATH"
export PYTHONPATH="$HOME/kb-lab-pilot/pydeps"
LAB="$HOME/kb-lab-pilot/scripts/attack-lab"
OUT="$HOME/kb-lab-pilot/batch5-notty"
PY="$HOME/LID-DS/venv37/bin/python3"
mkdir -p "$OUT"
if [ "$(ip route | grep -c default)" != "0" ]; then echo "ABORT: default route present" > "$OUT/driver.log"; exit 1; fi
echo "[$(date +%T)] START notty EPS_CWE-434,ZipSlip repeats=5" >> "$OUT/driver.log"
( cd "$LAB" && python3 lidds_runner.py --lidds "$HOME/LID-DS" --ack-isolated --scenarios "EPS_CWE-434,ZipSlip" \
    --repeats 5 --modes normal,exploit --seed 21 --timeout 420 --gap 15 --python "$PY" \
    --cmd-template "sudo -n env KB_LIDDS_NO_TTY=1 {python} main.py {normal} {seconds} {exploit}" \
    --out "$OUT/notty" ) > "$OUT/notty.log" 2>&1
echo "[$(date +%T)] END notty rc=$? oom_kills_since_boot=$(sudo -n dmesg | grep -c 'Out of memory')" >> "$OUT/driver.log"
sudo -n pkill -x sysdig 2>/dev/null
sudo -n docker network prune -f > /dev/null 2>&1
echo "[$(date +%T)] ALL DONE" >> "$OUT/driver.log"
