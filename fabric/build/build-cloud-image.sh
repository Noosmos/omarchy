#!/bin/bash
# Build the Fabric cloud image: Omarchy installed unattended in a VM, the Fabric instance layer added, the disk
# generalised and captured as one qcow2 (or raw) that a cloud provider boots once per instance.
#
#   fabric/build/build-cloud-image.sh --iso <omarchy.iso> --iso-repo <omarchy-iso checkout> --out <dir>
#                                     [--arch x86_64|aarch64] [--format qcow2|raw] [--port 2222] [--plan]
#
# It reuses upstream's own VM harness (omarchy-iso's bin/omarchy-iso-test): that installs from the ISO in headless
# QEMU, unlocks the disk, authorises an SSH key and leaves the VM running (--keep-running). This script then copies
# the layer in over SSH, installs it with its units enabled, turns on Passwordless Login so the VM boots with nobody
# at the console, generalises (`fabric-instance generalise`: no device
# key, no machine-id, no SSH host keys, no authorised build key), powers off and flattens the disk.
#
# Host: Linux with /dev/kvm, qemu-system-<arch>, qemu-img, ssh. A host without them gets exit 3 and the reason.
# --plan prints the steps and the host check and changes nothing.
#
# The root of a generic image is the same in every copy (and so is its LUKS key file), so it is no confidentiality
# boundary: first boot makes each VM its own LUKS2 data volume with a TPM2-held key (firstboot step datavolume). Order
# VMs with a vTPM; without one the volume is deferred and the beacon reports `disk-encrypted` failing.
set -euo pipefail

iso="" iso_repo="" out="" arch="$(uname -m)" format=qcow2 port=2222 plan=0
[[ $arch == "arm64" ]] && arch=aarch64
while (( $# )); do
  case $1 in
    --iso) iso=${2:?}; shift 2 ;;
    --iso-repo) iso_repo=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --arch) arch=${2:?}; shift 2 ;;
    --format) format=${2:?}; shift 2 ;;
    --port) port=${2:?}; shift 2 ;;
    --plan) plan=1; shift ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "build-cloud-image: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ $arch == "x86_64" || $arch == "aarch64" ]] || { echo "build-cloud-image: --arch is x86_64 or aarch64" >&2; exit 2; }
[[ $format == "qcow2" || $format == "raw" ]] || { echo "build-cloud-image: --format is qcow2 or raw" >&2; exit 2; }

layer="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

host_problems() {
  local p=()
  [[ $(uname -s) == "Linux" ]] || p+=("the host is $(uname -s): the build needs Linux with KVM (Apple silicon runs aarch64 guests under Apple Virtualization, which upstream's QEMU harness does not drive)")
  [[ -e /dev/kvm ]] || p+=("no /dev/kvm: QEMU without KVM is too slow for an install")
  command -v "qemu-system-$arch" >/dev/null || p+=("no qemu-system-$arch")
  command -v qemu-img >/dev/null || p+=("no qemu-img")
  command -v ssh >/dev/null || p+=("no ssh")
  # Upstream's harness drives qemu-system-x86_64 with Arch's x64 OVMF only (omarchy-iso-test OVMF_CODE, OVMF_VARS).
  [[ $arch == "x86_64" ]] || p+=("--arch $arch: upstream's harness boots x86_64 only today; the aarch64 image waits for its aarch64 support")
  [[ -f /usr/share/edk2/x64/OVMF_CODE.4m.fd && -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]] || p+=("no /usr/share/edk2/x64/OVMF_{CODE,VARS}.4m.fd (Arch's edk2-ovmf paths the harness uses)")
  [[ $(uname -m) == "$arch" || ( $(uname -m) == "arm64" && $arch == "aarch64" ) ]] || p+=("host arch $(uname -m) differs from --arch $arch (KVM runs the host's architecture only)")
  printf '%s\n' "${p[@]}"
}

print_plan() {
  cat <<PLAN
build-cloud-image plan (arch $arch, format $format)
  1. check inputs: the ISO's .sha256 beside it, the omarchy-iso checkout's commit recorded
  2. upstream harness: $iso_repo/bin/omarchy-iso-test $iso --keep-running --port $port --no-preview
     (installs unattended, unlocks, authorises its SSH key, runs the acceptance suite, keeps the VM up)
  3. copy fabric/ over SSH; as root fabric/install/fabric-layer.sh --enable; layer user drop-in for the harness user
  4. Passwordless Login on (omarchy-[setup-]security-passwordless-login __enable always), read back with --active;
     the harness passphrase slot stays until the per-VM rekey step ships (fabric/docs/design.md floor S2: test VMs only)
  5. one root shell: fabric-instance generalise; remove the build SSH key and shell history; disable the harness's
     sshd and its firewall rule (a clone opens SSH only for its seed's keys); lock the build password; power off
  6. wait until QEMU has exited; qemu-img convert the run overlay to one $format file in $out
  7. write $out/SHA256SUMS and $out/image-build.json (layer commit, omarchy-iso commit, ISO sha256, artifact
     sha256 and size): the release step turns it into image-manifest/1 and signs it by key name, never here
PLAN
}

problems="$(host_problems)"
if (( plan )); then
  print_plan
  if [[ -n $problems ]]; then
    echo "host check: this host cannot build:"; sed 's/^/  - /' <<<"$problems"
  else
    echo "host check: ok"
  fi
  exit 0
fi

[[ -n $iso && -n $iso_repo && -n $out ]] || { echo "build-cloud-image: --iso, --iso-repo and --out are required" >&2; exit 2; }
if [[ -n $problems ]]; then
  echo "build-cloud-image: this host cannot build the image:" >&2
  sed 's/^/  - /' <<<"$problems" >&2
  exit 3
fi
[[ -f $iso && -f $iso.sha256 ]] || { echo "build-cloud-image: need $iso and $iso.sha256" >&2; exit 1; }
(cd "$(dirname "$iso")" && sha256sum -c "$(basename "$iso").sha256" >/dev/null) || { echo "build-cloud-image: ISO checksum mismatch" >&2; exit 1; }
[[ -x $iso_repo/bin/omarchy-iso-test ]] || { echo "build-cloud-image: $iso_repo is not an omarchy-iso checkout" >&2; exit 1; }
[[ ! -e $out ]] || { echo "build-cloud-image: $out exists" >&2; exit 1; }
mkdir -p "$out"

# Where upstream's harness keeps its runs and its SSH key (omarchy-iso-test: BASE_DIR="$REPO_DIR/test-runs/$BASE_NAME",
# BASE_NAME = the ISO's name plus "-encrypted" for the default keyboard and hardware this script uses).
base_dir="${OMARCHY_ISO_TEST_DIR:-$iso_repo/test-runs/$(basename "$iso" .iso)-encrypted}"
key="$base_dir/id_ed25519"
guest_user=omarchy
# The harness's guest password, upstream's public test value (omarchy-iso-test GUEST_PASSWORD). It is locked in step 5
# and never opens a shipped image.
guest_password=omarchy
ssh_vm() { ssh -i "$key" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$guest_user@127.0.0.1" "$@"; }
# One root shell per call: the guest's sudo asks for the password, as the harness itself feeds it.
root_vm() { ssh_vm "echo $guest_password | sudo -S -p '' bash -c $(printf %q "$1")"; }

echo "[2] upstream harness: install and keep the VM running"
"$iso_repo/bin/omarchy-iso-test" "$iso" --keep-running --port "$port" --no-preview
[[ -f $key ]] || { echo "build-cloud-image: no harness key at $key (set OMARCHY_ISO_TEST_DIR)" >&2; exit 1; }

echo "[3] layer"
tar -C "$layer/.." -cf - fabric | ssh_vm 'rm -rf /tmp/fabric-layer && mkdir /tmp/fabric-layer && tar -C /tmp/fabric-layer -xf -'
root_vm 'bash /tmp/fabric-layer/fabric/install/fabric-layer.sh --enable'
root_vm "mkdir -p /etc/systemd/system/fabric-instance-firstboot.service.d && printf '[Service]\nEnvironment=FABRIC_INSTANCE_USER=$guest_user\n' >/etc/systemd/system/fabric-instance-firstboot.service.d/10-user.conf"

echo "[4] boot with nobody at the console"
# The harness passphrase is upstream's public test value. This script does NOT replace it: the slot stays until the
# per-VM rekey step ships (fabric/docs/design.md floor S2), so an image built here is for test VMs only.
# Release 4.6.1 names it omarchy-setup-security-passwordless-login; upstream quattro renamed it (seen 17.12).
pl='$(command -v omarchy-security-passwordless-login || command -v omarchy-setup-security-passwordless-login)'
root_vm "printf '%s\0' omarchy | $pl __enable always"
root_vm "$pl --active"

echo "[5] generalise"
# Everything as one root shell, because the last steps lock the password that sudo needs: the clone opens SSH only
# when its own seed brings keys (firstboot step ssh), so the harness's sshd and its firewall rule go too.
root_vm "fabric-instance generalise && rm -rf /tmp/fabric-layer /home/$guest_user/.bash_history \
  && sed -i '/omarchy-iso-test/d' /home/$guest_user/.ssh/authorized_keys \
  && systemctl disable sshd.service \
  && { ufw --force delete allow from 10.0.2.2 to any port 22 proto tcp || true; } \
  && passwd -l $guest_user >/dev/null && systemctl --no-block poweroff" || true  # the connection drops as it goes down

echo "[6] capture"
run_dir="$(ls -td "$base_dir"/runs/*/ | head -n1)"
run_disk="${run_dir%/}/run.qcow2"
pidfile="${run_dir%/}/qemu.pid"
# The harness daemonised QEMU (-pidfile, -daemonize): capture only after it has exited, never a half shut-down disk.
for _ in $(seq 1 120); do
  [[ -f $pidfile ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null || break
  sleep 1
done
if [[ -f $pidfile ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
  echo "build-cloud-image: the VM did not power off within 120 s; nothing captured" >&2
  exit 1
fi
qemu-img convert -O "$format" "$run_disk" "$out/omarchy-fabric-instance-$arch.$format"
(cd "$out" && sha256sum ./*."$format" > SHA256SUMS)
python3 -I - "$out" "$arch" "$format" "$(git -C "$layer/.." rev-parse HEAD)" "$(git -C "$iso_repo" rev-parse HEAD)" \
  "$(cut -d' ' -f1 "$iso.sha256")" <<'PY'
import hashlib, json, os, sys
out, arch, fmt, layer_commit, iso_commit, iso_sha = sys.argv[1:7]
art = [f for f in os.listdir(out) if f.endswith("." + fmt)][0]
h = hashlib.sha256()
with open(os.path.join(out, art), "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
doc = {"schema": "image-build/1", "family": "omarchy-fabric-instance", "arch": arch,
       "source": {"repo": "Noosmos/omarchy", "commit": layer_commit},
       "builder": {"repo": "omacom/omarchy-iso", "commit": iso_commit, "iso_sha256": iso_sha},
       "artifacts": [{"format": fmt, "file": art, "sha256": h.hexdigest(), "size": os.path.getsize(os.path.join(out, art))}],
       "seed_schema": "fabric-node-seed/2", "secrets_in_image": "none", "test_only": True}
json.dump(doc, open(os.path.join(out, "image-build.json"), "w"), indent=2)
PY
echo "build-cloud-image: wrote $out"
