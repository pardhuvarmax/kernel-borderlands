# Runbook: the comparison clone and the tool install

Companion to `README.md` (the plan). Steps T-77 and T-78. **Everything here happens on the throwaway clone
`kbvm-compare`, never on the shared `kbvm`.** Commands that change the host or the clone are marked HOST or CLONE.

## 0. Rules that apply throughout
- `kbvm` stays powered off while `kbvm-compare` uses `192.168.56.50` (its first-boot address), and `kbvm-compare` is
  re-addressed to `192.168.56.52` at once. Tell the other sessions before either VM is started.
- The clone is host-only (`vboxnet0`), no default route, Tailscale off, no internet. Packages are downloaded on the host,
  verified, and copied in with `scp`. The host's `nft` table `inet kbpilot_guard` drops VM-initiated traffic toward the
  laptop; host-to-VM traffic (ssh, scp) is unaffected.
- At most 2 vCPUs and 6 GB (the host has 31 GB and thermal-throttled before; the peer's clone uses 12 GB / 4 vCPUs). Boot
  with the cable disconnected (`VBoxManage modifyvm kbvm-compare --cableconnected1 off`), connect it with
  `controlvm kbvm-compare setlinkstate1 on` once nothing else holds `.50`. Use the `kbvm_hostonly_ed25519` key; the
  clone autostarts tailscaled, kb-sensor and kbd, so disable them at once.
- Do not rely on the host nft drop rule: it is not persistent and its state is unknown. The clone has no default route.
- `kb-checker` stays down. KB is stopped on the clone for the tool-alone runs and left as shipped otherwise.
- Detect/observe only: no Falco response engine, no Tetragon enforcement action.

## 1. Clone (HOST)
```bash
VBoxManage clonevm UbuntuVM-eBPF --name kbvm-compare --mode machine --register    # full, independent copy of the current state
VBoxManage modifyvm kbvm-compare --cpus 4 --memory 8192
VBoxManage showvminfo kbvm-compare --machinereadable | grep -E '^(nic[0-9]|hostonlyadapter|bridgeadapter|cableconnected)'
# expect nic1 = hostonly on vboxnet0; nic2 = none or off. If any NIC is bridged, fix it BEFORE the first boot:
# VBoxManage modifyvm kbvm-compare --nic1 hostonly --hostonlyadapter1 vboxnet0 --nic2 none
```
A full clone adds no child to the base disk or to any snapshot, so it does not block deleting another clone or a snapshot.

## 2. First boot and re-address (HOST, then CLONE over ssh)
```bash
VBoxManage startvm kbvm-compare --type headless
ssh -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new emergence@192.168.56.50 'hostname; uptime'   # key auth, no password needed
```
On the clone (passwordless sudo is configured):
```bash
sudo hostnamectl set-hostname kbvm-compare
sudo nmcli con mod "Wired connection 1" ipv4.addresses 192.168.56.52/24 ipv4.method manual && sudo nmcli con up "Wired connection 1"   # the session drops; reconnect on .52
sudo systemctl disable --now tailscaled 2>/dev/null; sudo tailscale down 2>/dev/null
sudo systemctl stop kb-sensor kbd; sudo systemctl disable kb-sensor kbd      # tool-alone runs; re-enable for configuration K
systemctl is-active kb-checker                                                # must stay inactive
ip route | grep -c default                                                    # must be 0
```
Re-addressing is a few seconds after first boot; if the console password were needed it would be the operator's to type
(an assistant does not type guest login passwords), but ssh key auth makes that unnecessary.

## 3. Packages (HOST): download, verify, copy
Files used on 2026-11-19, each downloaded into its own directory and never executed on the host:

| File | Source | Verification |
| --- | --- | --- |
| `tetragon-v1.8.0-amd64.tar.gz` | GitHub release `cilium/tetragon` v1.8.0 | sha256 matches the published `.sha256sum` (OK) |
| `tetra-linux-amd64.tar.gz` | same release | sha256 `56f98357...9204` matches the published value |
| `falco-0.45.2-x86_64.tar.gz` | `download.falco.org/packages/bin/x86_64/` | **no publisher checksum reachable**; computed sha256 `b2e9961e51601095765c6c644329673e6af2f06c02357d0e77da0f680e4910da`, recorded, not verified against the publisher |

Treat the Falco tarball as unverified until a publisher checksum or signature is checked. It contains the stock
`falco_rules.yaml`, `falco.yaml`, `falcoctl` and the container plugin; the modern eBPF probe is built into the binary (no
kernel module build on the clone).
```bash
scp -o StrictHostKeyChecking=accept-new <dl-dir>/*.tar.gz emergence@192.168.56.52:/tmp/
ssh emergence@192.168.56.52 'cd /tmp && sha256sum falco-0.45.2-x86_64.tar.gz tetragon-v1.8.0-amd64.tar.gz tetra-linux-amd64.tar.gz'   # compare with the table
```

## 4. Install (CLONE), one tool at a time
Falco (kept out of `/` so it can be removed cleanly):
```bash
sudo mkdir -p /opt/falco && sudo tar -xzf /tmp/falco-0.45.2-x86_64.tar.gz -C /opt/falco --strip-components=1
/opt/falco/usr/bin/falco --version
# run (foreground, JSON to a file; modern eBPF probe; detect only):
sudo /opt/falco/usr/bin/falco -c /opt/falco/etc/falco/falco.yaml -o engine.kind=modern_ebpf \
     -o json_output=true -o file_output.enabled=true -o file_output.filename=/var/tmp/falco-alerts.jsonl \
     -r /opt/falco/etc/falco/falco_rules.yaml                        # F0 (stock only)
#   F1: add  -r ~/kb-lab/comparison/falco_kblab_rules.yaml  after validating it (section 5)
```
Tetragon:
```bash
cd /tmp && tar -xzf tetragon-v1.8.0-amd64.tar.gz && cd tetragon-v1.8.0-amd64 && sudo ./install.sh   # installs tetragon, tetra and a systemd unit
sudo systemctl start tetragon && sudo tetra status
sudo tetra tracingpolicy add ~/kb-lab/comparison/tetragon/kb-ptrace.yaml    # one policy at a time after validating
sudo tetra getevents -o json > /var/tmp/tetragon-events.jsonl &
```
Uninstall at the end: `sudo systemctl stop tetragon; sudo ./uninstall.sh`; `sudo rm -rf /opt/falco`.

## 5. Validate the drafts on the tools (T-78)
```bash
/opt/falco/usr/bin/falco -c /opt/falco/etc/falco/falco.yaml -V ~/kb-lab/comparison/falco_kblab_rules.yaml   # syntax and field check
/opt/falco/usr/bin/falco --list | head -200                                                               # fields available
sudo tetra tracingpolicy add <each policy>; sudo tetra tracingpolicy list                                  # loads or fails with a reason
```
Fix every line marked `VERIFY`, keep a diff of what changed, then smoke-test each primitive with a one-line trigger
(`sudo cat /etc/shadow`; a one-shot ptrace; `python3 -c` connect to 127.0.0.1:4444; an RW to R-X flip) and confirm the
expected rule fires before any corpus run. A rule that cannot fire on its own primitive is a draft defect, not a result.
Re-run `python3 compare.py validate` on the host after editing.

## 6. Record
Tool versions, kernel (`uname -r`), the sha256 of every rule and policy file used, the exact command lines, and the
state of KB services, next to every capture.
