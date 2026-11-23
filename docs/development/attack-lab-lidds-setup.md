# LID-DS 2021 Setup Notes (Tier 3, Attack Lab Plan) — 2026-11-02, updated 2026-11-03

Status: **12 of 15 scenarios build cleanly (victim+normal+exploit, or normal+exploit
where the scenario has no victim image); 2 blocked (`ubuntu:13.04`); 1 (`CVE-2020-23839`) is missing
its victim image (see "Correction 2026-11-19" below). Pilot captures on 2026-11-19 (n = 1 to 2 per
scenario; see "Pilot run" and "Pilot detection view" below): 11 of the 13 buildable scenarios have a valid
attack execution; no repeated (10 + 10) run yet.
`kbvm` is currently host-only/isolated (verified from the host: only route is
`192.168.56.0/24`, no default route, Tailscale unreachable) — see "Next steps" below for
what's still needed before a real run.**
Per `scripts/attack-lab/README.md`'s "Real exploits: LID-DS 2021" section and the Attack
Lab Plan (`~/Downloads/Kernel Borderlands Attack Lab Plan.md`, Nov 1 2026), LID-DS lives in
its own checkout on `kbvm` (`~/LID-DS`), **never copied into this repo** (GPL-3.0). This
doc records what was done there and what's still broken, so the next session doesn't have
to rediscover it. `lidds_runner.py` itself (the KB-side integration, MIT/project-licensed)
is already committed — see `scripts/attack-lab/lidds_runner.py` and its README section.

## What's provisioned on kbvm

- `python3.7` (deadsnakes PPA, noble build `3.7.17-1+noble2` — Ubuntu 24.04 doesn't ship it)
- `sysdig` (apt, `0.36.0+repack-1`; DKMS `scap` kernel module built and loaded for
  `6.8.0-147-generic`) — no Secure Boot issue, this VM boots BIOS/CSM, not UEFI
- `~/LID-DS`: cloned from `https://github.com/LID-DS/LID-DS` (commit `5b8e4143...`,
  2026-08-29). `venv37` (python3.7 venv) with `requirements.txt` installed and
  `pip install -e .` done (`lid-ds==2.2.0`)
- `emergence` added to the `kb` group (needed for `/run/kb/kba.sock`, same as the
  scripted-scenario lab)

## Docker image build results (`build_all.sh`, 15 scenarios)

**First pass** (before any fix) is kept below for history. **Current state**, after the
blocker #2/#3 fixes (archive repos, Chromium swap), a second round that fixed the
archive-repo fix missing from 5 **victim** Dockerfiles whose base image sits on an EOL
Debian release indirectly (`vulhub/rails:5.0.7`, `ruby:2.5.1`, `apache/unomi:1.5.1`,
`vulnerables/web-dvwa` ×2), and a third round that resolved both remaining blocker #4
`COPY`/`ADD` failures (EPS_CWE-434, ZipSlip — see blocker #4 below for the root cause and
fix of each). Confirmed by rebuilding each scenario's own `./build_images.sh` end to end,
not just a standalone `docker build`.

| Status (current) | Scenarios |
| --- | --- |
| Complete (victim+normal+exploit, or normal+exploit where no victim is used) | CVE-2012-2122, CVE-2017-12635_6, CVE-2017-7529, CVE-2018-3760, CVE-2019-5418, CVE-2020-13942, CVE-2020-9484, CWE-89-SQL-injection, EPS_CWE-434, Juice-Shop, PHP_CWE-434, ZipSlip |
| Partial (normal + exploit built, **victim missing**) | CVE-2020-23839 (`victim_xss`; see the correction below) |
| Blocked (`ubuntu:13.04`, blocker #1) | Bruteforce_CWE-307 (victim + exploit — exploit also separately fails in the vendored Metasploit `bundle install` step, exit 5, not triaged), CVE-2014-0160/Heartbleed (victim + exploit, same two blockers) |

**Relevance to KB, if prioritizing which blockers to chase further:** KB's eBPF sensor
hooks (`docs/architecture/hookpoints.md`) see process fork/exec, privilege changes,
sensitive-file access, and network connections — not in-memory/protocol-only flaws.
Bruteforce and Heartbleed are the two lowest-relevance scenarios against that hook set
(Heartbleed is a pure in-memory OpenSSL read overrun with no process/file/privilege
signature; Bruteforce is mostly repeated auth/network connections). The `ubuntu:13.04`
and Metasploit-build blockers remain deliberately unfixed on that basis — the 12
now-complete scenarios already cover the higher-relevance RCE/file-access/path-traversal
cases (CVE-2020-9484 Tomcat deserialization, CVE-2020-13942 Unomi expression injection,
CVE-2017-12635_6 CouchDB priv-esc→RCE, EPS/PHP_CWE-434 file upload, ZipSlip
path-traversal write, CVE-2019-5418/CVE-2018-3760 Rails path traversal reads).

**Correction 2026-11-19 (my error):** earlier versions of this doc, the CHANGELOG and commit
`826d1f1` said 13 of 15 scenarios were complete. `CVE-2020-23839` was counted as built but its
`victim_xss` image never existed: the first-pass fix left its `victim/Dockerfile` with a `RUN printf`
whose string spans three lines, which Docker rejects (`unknown instruction: deb`), the same defect fixed
in five other Dockerfiles on 2026-11-03. That scenario's script reported "fix already present" and was
skipped, and the final image list was never compared against what `build_images.sh` builds. Found by the
first full pilot batch, where the victim could not be created and the run hung to its time limit
(`Unable to find image 'victim_xss:latest' locally`). The Dockerfile is fixed on the lab VM; **the image
still has to be built** (it needs internet for `apt` and the `php:7.4.9-apache-buster` base, so it has to be
built on a machine with network access and loaded into the isolated VM). Check any "complete" claim with
`docker images` against each scenario's `build_images.sh`, not from build exit codes.

<details>
<summary>First build pass (before blocker #2/#3 fixes) — kept for history</summary>

| Status (first pass, pre-fix) | Scenarios |
| --- | --- |
| Complete (victim+normal+exploit) | CVE-2020-9484 |
| Partial (2/3 images) | CVE-2012-2122, CVE-2017-12635_6, CVE-2017-7529, CVE-2019-5418, ZipSlip |
| Minimal (1/3) | EPS_CWE-434, PHP_CWE-434 |
| Failed (0/3) | Bruteforce_CWE-307, CVE-2014-0160 (Heartbleed), CVE-2018-3760, CVE-2020-13942, CVE-2020-23839, CWE-89-SQL-injection, Juice-Shop |

</details>

## Known blockers (in the vendored `~/LID-DS` checkout, not this repo)

1. **`ubuntu:13.04` base image (Heartbleed `victim/Dockerfile`, Bruteforce_CWE-307)** — Docker
   Hub removed schema-1 manifest support; `docker pull ubuntu:13.04` fails outright
   (`support Docker Image manifest version 2, schema 1 has been removed`), including with
   `DOCKER_BUILDKIT=0`. **Not resolved.** Needs either a re-pushed schema-2 mirror (verify
   provenance before trusting one) or rebuilding the image from an archived layer tarball.
2. **Debian stretch (`debian:9.2`) / buster (`debian:10`) EOL apt repos** — `deb.debian.org`
   and `security.debian.org` no longer serve stretch/buster; **fixed** by overwriting
   `/etc/apt/sources.list` in each affected Dockerfile with `archive.debian.org` entries
   marked `[trusted=yes]` (archive's stretch Release is signed with expired/missing keys,
   so plain apt trust fails) plus `Acquire::Check-Valid-Until "false"` in a new
   `/etc/apt/apt.conf.d/99archive`. Applied to 16 Dockerfiles across 11 scenarios (every
   `FROM debian:9.2`/`FROM debian:10` in the checkout). This fix is **local to kbvm's
   `~/LID-DS` checkout only** — re-cloning LID-DS loses it; reapply before rebuilding.
   **2026-11-03 follow-up:** this first pass only caught Dockerfiles that `FROM debian:X`
   directly. 5 victim Dockerfiles `FROM` a third-party image itself built on an EOL Debian
   release — `CVE-2018-3760/victim` (`vulhub/rails:5.0.7`), `CVE-2019-5418/victim`
   (`ruby:2.5.1`), `CVE-2020-13942/victim` (`apache/unomi:1.5.1`), `CWE-89-SQL-injection/victim`
   and `PHP_CWE-434/victim` (both `vulnerables/web-dvwa`) — and needed the same fix applied
   separately. Confirmed each base image's codename (`docker run --rm --entrypoint sh <image>
   -c "cat /etc/os-release"`, bypassing the image's own `ENTRYPOINT`, which otherwise runs
   its app server instead of the detection command) before patching: all 5 are Debian 9
   (stretch). All 5 now build; see the results table above.
3. **Chrome/glibc incompatibility (blocked most "normal"/browser-driving containers)** — the
   shared `normal/Dockerfile` template (debian:9.2 + `xvfb` + `google-chrome-stable`, used by
   13 Dockerfiles across 10 scenarios, 12 of them via Selenium + `chromedriver`, 1 via plain
   `webbrowser.open()`) installs *current* Chrome from Google's live apt repo, which needs
   `glibc >= 2.25`; stretch ships `glibc 2.24`. **Fixed**, confirmed by a clean rebuild of
   `CVE-2018-3760/normal` (previously failed here): swapped `google-chrome-stable` for
   Debian stretch's own archived `chromium` + `chromium-driver` packages (both
   `73.0.3683.75-1~deb9u1`, version-matched since they're built together in the same stretch
   snapshot — installs via the same `archive.debian.org` fix from blocker #2, no Google repo
   needed at all). Also: removed each Dockerfile's redundant manual
   `chromedriver.storage.googleapis.com/2.42/...` download (pinned to an old, Chrome-66-era
   driver that conflicted with the apt-installed one); pinned `pip3 install 'selenium<4'`
   (classic API — Selenium 4's "Selenium Manager" tries to auto-download/match a driver
   online at runtime, which both isn't needed here and would need internet during actual
   scenario runs, defeating the isolation requirement in `[[kbvm-environment]]`/the Attack Lab
   Plan's safety rules); added `chrome_options.binary_location = "/usr/bin/chromium"`
   explicitly in all 13 client scripts so ChromeDriver never has to guess the browser binary.
   **Caveat for any write-up that cites this as reproducing LID-DS**: the "normal" traffic
   these containers generate now comes from **Chromium, not Google Chrome** — different
   build, different default behaviour (rendering engine lineage is shared, but telemetry,
   default flags, and version are not identical to what LID-DS's original published dataset
   used). A reviewer familiar with LID-DS could reasonably flag this as a deviation from the
   benchmark if it's presented as an unqualified reproduction; say explicitly that
   browser-driven "normal" traffic was regenerated with Chromium due to the glibc
   incompatibility, not with the original Chrome build.
4. Two `COPY`/`ADD`-step failures (`"/filesplits": not found`, `"/images": not found`) seen
   in the original `build_all.log`. **Both resolved 2026-11-03.**
   - **`/images`** (EPS_CWE-434/normal) — the earlier grep for `images`-named `COPY` lines
     missed it because `EPS_CWE-434/normal/Dockerfile` uses `ADD images /home/images`, not
     `COPY`. Root cause: `build_images.sh` already calls a data-prep script
     (`normal/download_images.py`, downloads 500 placeholder images from
     `picsum.photos` and converts each to EPS via ImageMagick's `convert`) to generate that
     directory, but invokes it with the **system** `python3`, which lacks the `wget` package
     the script needs — it crashed immediately with `ModuleNotFoundError`, and since the
     shell script has no `set -e`, the build proceeded anyway and failed on the missing
     directory. The project's own `venv37` has `wget` installed (from LID-DS's
     `requirements.txt`). Fix: ran `~/LID-DS/venv37/bin/python3 normal/download_images.py`
     directly (kbvm bridged to the internet for this step, ~3 minutes to download+convert
     all 500 images) — no code change needed. `normal_eps` now builds clean.
   - **`/filesplits`** (ZipSlip/normal) — same shape of problem (`COPY filesplits/
     /home/filesplits/`, directory missing, generator script exists but uses system
     `python3`): `prepare_zips.py` downloads a German Wikipedia "abstract" XML dump
     (`dumps.wikimedia.org/dewiki/latest/dewiki-latest-abstract1.xml.gz`), splits it into
     ~2MB chunks, zips each one. Running it correctly (via `venv37`) surfaced a second,
     independent problem: the download now returns `403 Forbidden`, and investigating
     further found the cause isn't a missing header — Wikimedia has **discontinued
     "abstract" dumps entirely**: absent from dewiki's current `latest/` index and from
     every dated snapshot checked back to 2025-01-01. The upstream data source LID-DS's
     2021 script depends on no longer exists. Fix: wrote
     `scenarios/ZipSlip/normal/gen_zipslip_filesplits.py` (kbvm-local, not in this repo) to
     generate synthetic XML in the same shape (root element, many `<doc><title>/<abstract>`
     entries, well-formed) and zip it into the same ~2MB-chunk pattern `normal.py` expects
     (`glob.glob("/home/filesplits/*.xml.zip")`). The ZipSlip CVE is a zip-extraction
     path-traversal bug in the victim container — its vulnerability doesn't depend on the
     zip's content being real Wikipedia text, only on realistic file count/size for "normal"
     upload traffic. **Caveat for any write-up that cites this as reproducing LID-DS**: like
     the Chromium/Chrome substitution (blocker #3), this is a content substitution — the
     "normal" traffic's payload is synthetic data, not the original Wikipedia corpus; say so
     explicitly rather than presenting it as an unqualified reproduction. `normal_zipslip`
     now builds clean.

## A real, independent finding from this session: kbvm disk exhaustion

While debugging the above, `kbvm`'s root filesystem hit **100% full (0 bytes free)** during
repeated `docker build` attempts across concurrent sessions (this one + another Claude Code
session's `kb-core` work, both building/running on the same VM). GNOME's own "Low Disk
Space" notification fired at 982.6 MB remaining, ~30 minutes before actual exhaustion.
`docker builder prune -f` reclaimed ~7GB; free space is workable (~2GB) but tight — expect
to prune again before further LID-DS build attempts. This is a credible contributing factor
to the VM freezes/`ext4` damage found and `fsck`'d earlier in this session (see
`CHANGELOG.md`/session history for 2026-11-02); not confirmed as *the* cause of any specific
freeze, since free space wasn't checked at the time, but worth monitoring going forward —
`df -h /` before any build-heavy work on kbvm.

## Next steps, in priority order

1. ~~Finish the rebuild.~~ 12/15 scenarios build complete, 1 missing its victim image, 2
   blocked (corrected 2026-11-19; an earlier version of this line said 13/15 and was wrong).
2. ~~Identify and fix the `/images`/`filesplits` COPY failures.~~ **Done 2026-11-03** —
   both resolved; see blocker #4 above.
3. Resolve blocker #1 (`ubuntu:13.04`) and the Metasploit `bundle install` failure, if
   Heartbleed/Bruteforce turn out to be needed after all — deliberately deprioritized this
   round as the two lowest-relevance scenarios against KB's eBPF hook set (no process
   exec/file-access/privilege-change signature; see the "Relevance to KB" note above).
4. **Before any real `lidds_runner.py --ack-isolated` run** (not just image builds): confirm
   `kbvm` is network-isolated (host-only, `vboxnet0`, no default route — verified from the
   host as of this update) and `kbd` is in the mode you intend (observe-only still needs
   the operator's explicit go-ahead per `[[kbvm-environment]]`/`Attack-LabTest-Suite.md`
   §6.2, same standing rule as the scripted-scenario lab).
5. Carry both substitution caveats into any paper/report text that cites LID-DS as the
   reproduced benchmark: Chrome→Chromium (blocker #3) and ZipSlip's synthetic
   filesplits data replacing the now-discontinued Wikipedia abstract dump (blocker #4).

## Pilot run 2026-11-19 (CVE-2020-9484 Tomcat, 1 repeat, observe-only)

First real-exploit LID-DS capture. **n = 1 pair, one seed: a pilot of the pipeline, not a detection
result.** It ran on a throwaway linked clone of kbvm (4 vCPU, 8 GB, host-only `192.168.56.51`, no
default route, Tailscale off), never on the shared kbvm. `kbd` ran with `KB_OBSERVE_ONLY=1` and the
sensor with `KB_SENSOR_EXIT_STATE=all` and `KB_BYTES_SENT=1` (settings on the clone only; `kbd`/sensor
binaries unchanged from kbvm, hashes `48aeeeb82ee96926` / `1f3654f38ec1519e`, kernel 6.8.0-147).
Corpus `20261119T123251`: 9,615 events, 0 stream gaps, both executions with a victim identified,
schema 7. Kept locally in `~/kb-lidds-pilot-20261119` (not in the repo).

**Pipeline findings (all fixed or recorded):**
1. **LID-DS pulls `itsthenetwork/alpine-tcpdump` from Docker Hub at run time.** `build_images.sh` builds
   only the three scenario images, so on an isolated VM the pull hangs until the runner's limit (first
   attempt: 900 s, no output). Fixed without any download: a local image of that name built `FROM
   scratch` from the VM's own Ubuntu `tcpdump` binary and its libraries (recipe in
   `~/kb-lidds-pilot-20261119/tcpdump-image.Dockerfile`). Deviation: the side-recorded `.pcap` comes from
   a different tcpdump build; KB does not read it.
2. **The pcap link type matters.** Current `tcpdump -i any` writes `LINUX_SLL2` (276), which LID-DS's old
   `scapy` cannot read; its attack-time post-processing then never finishes. The image must pass
   `-y LINUX_SLL` (link type 113, verified in the pcap header). With it, post-processing ends in ~4 s.
3. **`lidds_runner.py` bugs, fixed (this commit):** the timeout path ran `sudo kill -9 -<pgid>` without
   `--`, so `kill` read the group id as an option, killed nothing and `proc.wait()` blocked forever;
   and `main.py`'s output went to `/dev/null`, which made the hang undiagnosable. It now uses `--` and
   writes `<scenario>_<mode>_<rep>.main.log` into the corpus directory. The runner also now refuses to
   start unless the sensor has `KB_SENSOR_EXIT_STATE=all` and `KB_BYTES_SENT=1` (as `runner.py` does)
   and records both in the manifest, with `--allow-partial-exit-state` / `--allow-no-bytes-sent`
   overrides. Tests: 14 pass (3 new).
4. **`kbctl audit export` fails once the audit log exceeds 4 MiB** (`ResourceExhausted: received
   message larger than max (5215879 vs. 4194304)`), so `audit_export_ok` is false in this corpus and any
   rule or containment decision outside the `process_state` snapshots is not visible. A client-side
   gRPC receive limit in `kbctl`, not caused by the run; it would affect any long capture. **Fixed
   2026-11-19:** `kb-op/kbctl/main.go` `dial()` now sets `MaxCallRecvMsgSize` to 512 MiB (regression test
   `main_test.go` reproduces the exact error with a >4 MiB reply; a streaming export RPC is the proper fix
   for an unbounded log). On the lab VM the fixed binary exported all 21,201 entries where the packaged
   one failed, and a following 16-execution corpus has `audit_export_ok: true`.
5. `kbd_stats` in the manifest records `{'error': 'AttributeError'}` (the Python protobuf stubs in
   `kb-aads/comms` lack the message `runner.kbd_stats` uses). Informational only. **Open.**
6. **Label precision:** the runner sets `first_malicious_ns` to the exploit container's start; LID-DS's
   own log has the exact moment (`Executing the exploit step attack now at <epoch>`), about 20 s later.
   Parsing it from the saved `main.log` would tighten time-to-detect. **Fixed 2026-11-19:** the runner now
   parses it (as text, nanosecond-exact) into `first_malicious_ns` with source `lidds_exploit_step_log`, and
   keeps the container start as `exploit_container_start_ns`. In the next 16-execution corpus the exact
   step fell 9.6–21.8 s after the exploit container's start, so the old label was 10–22 s early.

**What the telemetry shows (OBSERVED, one pair):**
- The exploit worked: a reverse shell was received, `whoami` returned `root`, `/etc/passwd` was read.
- The chain is in the process telemetry: `catalina.sh` -> `bash` -> `bash` (connect to port 4444,
  `dest_class 2`) -> `whoami`, `cat`. Each of those processes stayed **SAFE** (composite 1.0–2.5), one
  exit snapshot each; `seq_shell_then_connect` was not set on them.
- The only victim-container processes that reached BORDERLANDS were Tomcat's JVM threads
  (`dim_memory` 90, JIT executable memory), in **both** the normal and the exploit execution, so that
  signal does not separate them (a JVM false-positive pattern to check on more runs).
- `bytes_sent_kib` is populated and non-trivial for normal Tomcat traffic (the JVM thread sent ~1.7 MiB
  during the normal execution), so the real-byte feature has signal on LID-DS, unlike the scripted lab.
- The capture is host-wide: most SUSPICIOUS/BORDERLANDS events in each window are the lab's own
  processes (`sudo`, `python3`, `sshd`, `gnome-shell`), i.e. the background noise `analyze.py` counts.

**Caveat on every detection view in this document (found 2026-11-23):** LID-DS starts all containers with `tty=True`
(`lid_ds/sim/dockerize.py`). The sensor treats a shell with a controlling tty as an operator and clears
`SPAWNED_SHELL` (`kbd_sensor.c`), so the `shell_spawn_suspicious` rule cannot fire for any in-container shell in this
dataset. Process-zone results here therefore understate shell-spawn detection for ordinary non-tty service containers.
See `detection-evaluation-protocol.md` section 0.

**NOT DEMONSTRATED:** that KB misses this exploit in general (one run, one seed; rules that fire outside
the snapshots are invisible without the audit export), the JVM false-positive rate, or anything about
the other 12 scenarios. **INFERRED:** the shell chain stays SAFE because each process is short-lived and
its network dimension is 15 on a single connect; not tested.

## Findings from the first full pilot batches (2026-11-19)

Running every scenario once on the throwaway clone exposed problems that image builds and a single Tomcat
pair never showed. Several were mistakes in my own earlier setup work; they are listed as such so the same
checks get done next time.

1. **Memory.** An 8 GB VM was out-of-memory-killed by the browser-driven scenarios (5 to 10 Chromium
   clients per run): kernel OOM kills, load average above 100, SSH starved, and the runs captured during the
   thrash unusable. 12 GB worked (0 OOM kills over the later batches). The batch driver logs the kernel's
   OOM count after every group; check it before trusting a group.
2. **Public registry victims.** Three scenarios do not build a victim: their `main.py` names a public image
   that LID-DS pulls at run time (`vulhub/mysql:5.5.23`, `vulhub/couchdb:2.1.0`,
   `bkimminich/juice-shop:v10.0.0`). On an isolated VM the pull cannot happen and the run hangs to its time
   limit with no victim. They were pulled on the laptop with rootless podman, saved with SHA-256 checksums,
   and loaded into the VM (the VM never had a route out). `victim_xss` was built the same way after its
   Dockerfile was repaired. Image digests: `vulhub/mysql:5.5.23` `sha256:17813a42…`, `vulhub/couchdb:2.1.0`
   `sha256:c77e0916…`, `bkimminich/juice-shop:v10.0.0` `sha256:81925828…` (image IDs), base
   `php:7.4.9-apache-buster` `sha256:fdf22fe3…`. This laptop's network passes HTTPS but drops plain HTTP and
   IPv6, so the laptop-side build used `https://` Debian archive URLs and `Acquire::ForceIPv4`; the VM's
   own Dockerfile is unchanged.
3. **My earlier Chromium patch broke three scripts (mistake).** The line that points Chromium at
   `/usr/bin/chromium` was inserted with a fixed 4-space indent after `chrome_options = Options()`, which is
   only valid where the surrounding code is indented 4. In `CWE-89-SQL-injection/victim/dvwa_init.py`,
   `PHP_CWE-434/victim/dvwa_init.py` and `Juice-Shop/exploit/sql_injection_user.py` it raised
   `IndentationError`, so the DVWA database was never created, the SQL-injection exploit found no link to
   click (`'int' object has no attribute 'click'`), the file-upload exploit never finished, and the
   Juice-Shop exploit would have crashed. Every patched script is now re-indented to match its context and
   compile-checked (all 13 compile); `victim_sql`, `victim_php` and `exploit_juice` were rebuilt. Lesson:
   after patching vendored scripts, run `python3 -m py_compile` on each, and confirm the image's own copy.
4. **An execution labelled "attack" may not contain an attack.** The first batch's exploit executions
   included crashed ones (CWE-89, three runs; CVE-2020-13942: the exploit ran 18 s after LID-DS declared the
   victim available and got `Connection refused`, because Unomi was not listening yet), ones whose exploit
   container died at start (PHP_CWE-434, with a Selenium 4 image) and ones that stalled mid-chain
   (CVE-2020-23839's reverse-shell step). `lidds_runner.py` now scans each execution's LID-DS log and writes
   `lidds_log` (attacker tracebacks, whether the exploit thread failed, the exact exploit-step time, when the
   attacker container went offline, when post-processing started) and `attack_ok`: true only if the exploit's
   first step ran, the attacker script raised nothing, the exploit thread did not fail, the attacker
   container was still alive at the step, and LID-DS got through the recording (post-processing started or
   "attack finished"). A time-out alone does not invalidate a run: LID-DS's post-processing re-times the
   attack on a second victim and can hang after the recording is complete (seen on PHP_CWE-434), so the
   labelled window now ends where post-processing starts (`end_ns`; the old value is kept as
   `end_ns_original`). `attack_ok` is a proxy for a completed exploit, not proof it succeeded. Corpora
   captured by older runner versions are corrected from their saved `*.main.log` files with
   `lidds_runner.py --relabel <corpus dir>` (keeps `labels.jsonl.orig`). State on 2026-11-19 across all
   pilot corpora: 17 exploit executions, 9 valid (CVE-2012-2122, CVE-2017-12635_6, CVE-2017-7529,
   CVE-2018-3760, CVE-2019-5418, CVE-2020-9484 x2, EPS_CWE-434, ZipSlip), 8 not (reasons recorded per run).
5. **Exploit start versus victim readiness.** With `recording_time -1` the exploit starts 5 to 15 s after
   the victim answers its availability check, which on this VM is sometimes before the service works
   (Unomi). A fixed recording (`main.py 1 120 1`, exploit at 36 to 96 s) avoids that without editing LID-DS;
   such executions are labelled by their real exploit-step time.
6. **Runner hang handling now works,** so a stuck execution costs its time limit (batches used 420 to
   600 s) and leaves a log, instead of blocking forever.
7. **Victim detection for public-image victims.** The runner guessed a container's role from its name or
   image (`victim|server|target`), which `vulhub/mysql`, `vulhub/couchdb` and `juice-shop` do not match, so
   their victim pids were empty. The tcpdump sidecar now has its own role, and when no container was
   recognised as the victim and exactly one is still unknown, that one is the victim (an explicit
   `--victim-match` is never overridden; pids are tracked per container so a late decision loses nothing).
8. **One exploit image had Selenium 4 (mine to catch).** `exploit_php` is Alpine-based and its
   `pip install selenium` was never pinned, so it carried Selenium 4.36, which removed the
   `chrome_options=` argument and `find_element_by_*` this script uses: the container crashed at start.
   Every image's Selenium version should be checked (`import selenium` in each `normal_*`/`exploit_*`/
   `victim_*`); only this one differed. Repaired offline through a derived image: Selenium 3.141.0 and
   `urllib3` 1.23 copied from a Debian image (Selenium 3.141 breaks on `urllib3` 2.x), and the Alpine
   Chromium path (`/usr/bin/chromium-browser`, not `/usr/bin/chromium`) set in `exploit.py`.

## Pilot detection view, 2026-11-19 (descriptive; n = 1 to 2 per scenario, one seed, observe-only)

Eleven of the thirteen buildable scenarios produced at least one valid attack execution (`attack_ok`):
CVE-2012-2122, CVE-2017-12635_6, CVE-2017-7529, CVE-2018-3760, CVE-2019-5418, CVE-2020-9484, CWE-89, EPS_CWE-434,
Juice-Shop, PHP_CWE-434, ZipSlip. CVE-2020-13942 (the exploit crashed again with a fixed 120 s recording) and
CVE-2020-23839 (the reverse-shell step stalls) produced none. 14 of 23 exploit executions are valid.
The view below uses only the victim-container process family (labels `pids`) inside the labelled window, from
the `process_state` snapshots; the lab's own processes (`sudo`, `python3`, `sshd`) are excluded. The script is
`lidds_kb_view.py` in `~/kb-lidds-pilot-20261119` (not in the repo). Corpora: `~/kb-lidds-pilot-20261119/
clone-corpora` (399 MB, not in the repo).

**OBSERVED, by what the attack left in the victim's process telemetry (processes first seen after the exact
exploit step):**
- *Visible and scored:* **CVE-2017-12635_6** (CouchDB, full chain): 184 new processes, 93 at SUSPICIOUS or
  higher, `bash` and `child_setup` at BORDERLANDS, first 1.8 s after the step; the normal run had 5 SUSPICIOUS
  and no BORDERLANDS. The only clear separation of attack from normal in this pilot (one pair).
  **PHP_CWE-434:** one of two runs had a new `sh` at SUSPICIOUS 3.9 s after the step, the other none.
- *Visible as new processes but never scored (all SAFE):* **CVE-2020-9484** (Tomcat RCE: `bash`, `cat`,
  `whoami`, both runs), **EPS_CWE-434** (84 new processes: ghostscript, `pstoedit`, `wget`), **CVE-2017-7529**
  (`bash`). KB saw the processes and did not flag them.
- *No new victim process at all:* **CVE-2012-2122** (MySQL auth bypass), **CVE-2018-3760** and **CVE-2019-5418**
  (Rails), **Juice-Shop** (SQL injection). Nothing in the process telemetry to score; these are the plan's
  "attacks with no kernel-visible step" candidates (not tested beyond this).
- *Flagged, but the normal run is flagged too:* **CVE-2020-9484**, **ZipSlip** (JVM), **CVE-2018-3760**
  (Node.js), **CVE-2019-5418** (Ruby), and the DVWA scenarios (`apache2`: 10 to 22 victim processes at
  BORDERLANDS in the *normal* runs). Server runtimes reach BORDERLANDS on their own (`dim_memory` around 90,
  executable anonymous memory), so "the victim reached BORDERLANDS" is not evidence of an attack here and is a
  false-alarm pattern to quantify. The "first SUSPICIOUS+ after the step" is about 0 s for these only because
  the processes were already flagged before the step.

**Audit log (OBSERVED; `kbd_audit` on each execution record, entries attributed by the runner to the
execution's pids and window):** only two kinds of entry appear in these runs, zone transitions
(`ZONE_SAFE_TO_SUSPICIOUS`, `ZONE_SUSPICIOUS_TO_BORDERLANDS`, `ZONE_SAFE_TO_BORDERLANDS`) and, in observe-only
mode, `OBSERVE_ONLY_WOULD_CGROUP_THROTTLE`, the containment KB would have applied to a process that reached
BORDERLANDS. There is no would-terminate and no other action. Across the pilot the would-throttle count is
**418 in normal executions and 490 in exploit executions**, so under enforcement the benign server workloads
would have been throttled as well: normal runs with would-throttle entries were CVE-2020-9484 (18),
CVE-2019-5418 (14), CVE-2018-3760 (8), ZipSlip (166), PHP_CWE-434 (16 and 22), CWE-89 (15 and 10),
CVE-2020-13942 (130) and CVE-2020-23839 (19); normal runs with none were CVE-2012-2122, CVE-2017-7529,
CVE-2017-12635_6 (5 SAFE-to-SUSPICIOUS transitions only), EPS_CWE-434 and Juice-Shop. CouchDB's exploit is the
one that stands apart in the audit as in the process view (101 SAFE-to-SUSPICIOUS and 2 would-throttle against
5 and 0 in its normal run). This is the false-containment side of the earlier observation that server
runtimes reach BORDERLANDS by themselves; it is counted in entries, not in rates, and no enforcement run was
made.

**NOT DEMONSTRATED:** a detection rate or a false-alarm rate (too few runs); the effect of rules other than
these zone transitions (none appeared in the audit); enforcement behaviour (all runs were observe-only);
anything about CVE-2020-13942 and CVE-2020-23839, or the two `ubuntu:13.04` scenarios. **INFERRED:** the
JVM/Apache/Node/Ruby BORDERLANDS comes from their JIT/executable-memory behaviour; not isolated by a test.

## Documentation consulted

`scripts/attack-lab/README.md` (its "Real exploits: LID-DS 2021" section, added this
session), `docs/development/Attack-LabTest-Suite.md` (stage model, promotion gates),
`docs/development/attack-lab-cve-repro/2026-11-cycle1-scoping.md` (isolation-design
precedent for real-exploit work), the Attack Lab Plan document (Tier 3 / LID-DS re-run
procedure).
