#!/bin/bash
# Write a cidata seed drive (an ISO 9660 image labeled cidata) for one machine.
#
#   fabric/build/make-seed-drive.sh --seed <fabric-node-seed.json> --out <drive.iso> [--installer <dir>]
#
# --installer DIR adds Omarchy's own unattended-install files from DIR (user_configuration.json,
# user_credentials.json, authorized_keys; manual chapter 06), so one drive both installs Omarchy and seeds Fabric.
# The drive can hold secrets (the claim, the disk password): it is written 0600, the staging folder is 0700 and removed,
# and nothing read from the files is printed.
set -euo pipefail

seed="" out="" installer=""
while (( $# )); do
  case $1 in
    --seed) seed=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --installer) installer=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "make-seed-drive: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ -n $seed && -n $out ]] || { echo "make-seed-drive: --seed and --out are required" >&2; exit 2; }
[[ -f $seed ]] || { echo "make-seed-drive: no seed file $seed" >&2; exit 1; }
[[ ! -e $out ]] || { echo "make-seed-drive: $out exists; refusing to overwrite a seed drive" >&2; exit 1; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$here/bin/fabric-instance" seed-check "$seed" >/dev/null || {
  echo "make-seed-drive: the seed fails its checks (run fabric-instance seed-check $seed)" >&2; exit 1; }

umask 077
stage="$(mktemp -d "${TMPDIR:-/tmp}/fabric-seed.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
cp "$seed" "$stage/fabric-node-seed.json"
if [[ -n $installer ]]; then
  for f in user_configuration.json user_credentials.json authorized_keys defer-provisioning; do
    [[ -f $installer/$f ]] && cp "$installer/$f" "$stage/$f"
  done
  [[ -f $stage/user_configuration.json ]] || { echo "make-seed-drive: $installer has no user_configuration.json" >&2; exit 1; }
fi

if command -v xorriso >/dev/null; then
  xorriso -as mkisofs -quiet -output "$out" -volid cidata -joliet -rock "$stage" 2>/dev/null
elif command -v genisoimage >/dev/null; then
  genisoimage -quiet -output "$out" -volid cidata -joliet -rock "$stage"
elif command -v hdiutil >/dev/null; then
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name cidata -o "$out" "$stage"
else
  echo "make-seed-drive: needs xorriso, genisoimage or hdiutil" >&2; exit 1
fi
chmod 0600 "$out"
echo "make-seed-drive: wrote $out (label cidata, $(ls "$stage" | wc -l | tr -d ' ') files)"
