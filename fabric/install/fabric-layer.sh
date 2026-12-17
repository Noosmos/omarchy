#!/bin/bash
# Install the Fabric instance layer into a root: / on a running Omarchy machine, or the mounted target of an image
# build. Idempotent: a second run changes nothing. Needs no network and holds no secret.
#
#   fabric/install/fabric-layer.sh [--root DIR] [--enable]
#
# --enable links the first-boot and cidata units into multi-user.target (what an image build wants); without it the
# units are installed but nothing starts until `systemctl enable --now fabric-instance-firstboot.service`.
set -euo pipefail

root=/
enable=0
while (( $# )); do
  case $1 in
    --root) root=${2:?--root needs a folder}; shift 2 ;;
    --enable) enable=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "fabric-layer: unknown argument $1" >&2; exit 2 ;;
  esac
done

src="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -d $root ]] || { echo "fabric-layer: no such root $root" >&2; exit 1; }

put() { # put <mode> <source> <target-relative-to-root>
  local mode=$1 from=$2 to="$root/${3#/}"
  mkdir -p "$(dirname "$to")"
  if [[ ! -f $to ]] || ! cmp -s "$from" "$to"; then
    install -m "$mode" "$from" "$to"
  fi
  chmod "$mode" "$to"
}

for f in "$src"/lib/fabric_instance/*.py; do
  put 0644 "$f" "/usr/lib/fabric-instance/fabric_instance/$(basename "$f")"
done
put 0755 "$src/bin/fabric-instance" /usr/bin/fabric-instance
for u in "$src"/system/*.service "$src"/system/*.timer; do
  put 0644 "$u" "/usr/lib/systemd/system/$(basename "$u")"
done
put 0644 "$src/schemas/fabric-node-seed-instance.schema.json" /usr/share/fabric-instance/fabric-node-seed-instance.schema.json
put 0644 "$src/README.md" /usr/share/doc/fabric-instance/README.md
put 0644 "$src/system/metadata-urls" /usr/share/fabric-instance/metadata-urls

mkdir -p "$root/var/lib/fabric-instance" "$root/var/log/fabric-instance" "$root/etc/fabric-instance"
chmod 0700 "$root/var/lib/fabric-instance" "$root/etc/fabric-instance"
chmod 0750 "$root/var/log/fabric-instance"

if (( enable )); then
  wants="$root/etc/systemd/system/multi-user.target.wants"
  mkdir -p "$wants"
  for u in fabric-instance-cidata.service fabric-instance-firstboot.service; do
    ln -sfn "/usr/lib/systemd/system/$u" "$wants/$u"
  done
fi
echo "fabric-layer: installed into $root"
