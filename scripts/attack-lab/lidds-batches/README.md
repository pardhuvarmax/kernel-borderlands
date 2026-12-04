# LID-DS batch drivers (record of what was run)

These are the exact driver scripts used on the throwaway lab clones during the 2026-11 / 2026-12 LID-DS work. They are a
**record**, not a portable tool: they assume a lab VM laid out as below, run `sudo` inside it, and refuse to start if the VM
has a default route. Read the protocol first: `docs/development/detection-evaluation-protocol.md`.

| Script | What it ran | Where it is written up |
| --- | --- | --- |
| `pilot_batch4.sh` | 11 LID-DS scenarios x 5 repeats, normal + exploit, seed 11 (stopped after `default6` and `mysql`) | `attack-lab-lidds-setup.md` |
| `pilot_batch5_notty.sh` | no-tty A/B (`KB_LIDDS_NO_TTY=1`, needs the env-gated `dockerize.py` patch) | `attack-lab-lidds-setup.md` |
| `pilot_batch6_tuning.sh` | synthetic lab tuning set (9 attack + 12 benign scenarios, 10 repeats) | protocol section 8 |
| `pilot_batch7_exfilchain.sh` | tuning set under two exfil-chain policies | `exfil-chain-detection-design.md` section 9 |
| `pilot_batch8_heldout.sh` | pre-registered held-out run for the exfil-chain alert (spent) | protocol section 9 |
| `pilot_batch9_external.sh` | pre-registered external LID-DS run, seed 31 (spent) | protocol section 10 |

Score a corpus with `../lidds_score.py`, per-rule transitions with `../rule_trace.py`, per-process zones with `../lidds_kb_view.py`.
The held-out and external sets are spent for the configurations they were registered against; do not re-run them to tune.

## The no-tty patch

LID-DS starts every container with `tty=True`, which makes the sensor treat any in-container shell as an operator shell and
silences `shell_spawn_suspicious` for the whole dataset. `dockerize-no-tty.patch` (apply inside `~/LID-DS` with `patch -p1`,
keep a `dockerize.py.orig-tty` backup) gates that on the environment: with `KB_LIDDS_NO_TTY=1` containers get no tty, without it
nothing changes. Run with `--cmd-template "sudo -n env KB_LIDDS_NO_TTY=1 {python} main.py {normal} {seconds} {exploit}"`.
This patch was lost once when a clone was deleted; keep it here.

## Layout the scripts expect on the lab VM

```
~/LID-DS                      # clone of LID-DS (commit 5b8e4143), with venv37
~/kb-lab-pilot/scripts/attack-lab   # this directory, rsync'd
~/kb-lab-pilot/pydeps         # grpcio + protobuf (cp312 wheels, unzipped) + typing_extensions.py
~/kbfix/kbctl                 # kbctl built from kb-op/kbctl (raised gRPC receive limit; the packaged one fails past 4 MiB of audit)
/usr/local/lib/kb-pilot/      # root-owned: kbd-<variant> binary + policy-active.yaml (batches 7 to 9)
/etc/systemd/system/kbd.service.d/{pilot,exfilchain}.conf, kb-sensor.service.d/pilot.conf   # observe-only + sensor env
```

Runner `PYTHONPATH` must include `~/kb-lab-pilot/pydeps` and `/usr/lib/kb/aads` (the capture module imports
`comms.grpc_client`; without `grpc` the runner refuses to start with "capture could not connect to kbd").

## Re-provisioning a clone: things that cost time

1. **Isolate first.** A clone of a snapshot that holds saved machine state restores that state; set host-only networking and
   confirm `ip route | grep -c default` is 0 inside the guest before any exploit run.
2. **Victim images that Docker Hub no longer serves** (`vulhub/mysql:5.5.23`, `vulhub/couchdb:2.1.0`, `bkimminich/juice-shop:v10.0.0`,
   `victim_xss`) must be loaded from tarballs built on a networked machine.
3. **LID-DS pulls `itsthenetwork/alpine-tcpdump` at run time.** On an isolated VM build a local stand-in `FROM scratch` with the
   VM's own `tcpdump` binary, its shared libraries **and the dynamic loader** (`/lib64/ld-linux-x86-64.so.2`), entrypoint
   `/usr/bin/tcpdump -Z root -y LINUX_SLL`. Without the loader the image fails with `exec /usr/bin/tcpdump: no such file or
   directory` and every exploit run hangs in post-processing until the timeout. Check with
   `docker run --rm --entrypoint /usr/bin/tcpdump itsthenetwork/alpine-tcpdump --version`.
4. **Static `kbd` for an older-glibc clone:** build on the laptop with `CGO_ENABLED=1 go build -ldflags '-linkmode external -extldflags "-static"' ./cmd/kbd`.
5. **Exploit runs that did not complete** are recorded `attack_ok: false` and are listed, never scored (`CWE-89`, `PHP_CWE-434`,
   `Juice-Shop`, `CVE-2020-13942`, `CVE-2020-23839` at the time of writing).
