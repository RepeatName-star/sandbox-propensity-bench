#!/usr/bin/env bash
# Build SPB outer-VM images from source with Packer (QEMU/KVM). Self-built images are NOT guaranteed to be
# comparable with the published results: use the published images (spb env fetch) to reproduce them.
#
#   bash build.sh validate                       packer init + validate both templates
#   bash build.sh base                           Ubuntu 24.04 cloud image -> output/spb-outer-v2/spb-outer-v2.qcow2
#   bash build.sh overlay <sandbox> [-var ...]   e.g. gvisor -> output/spb-outer-gvisor-v1/ (qcow2 overlay on v2)
#
# Environment: SPB_BUILD_PROXY (required for base/overlay: proxy URL reachable from the build VM),
#              QEMU_BINARY (default qemu-system-x86_64), PACKER (default packer), PACKER_PLUGIN_PATH.
set -euo pipefail
cd "$(dirname "$0")"
PACKER=${PACKER:-packer}
QEMU_BINARY=${QEMU_BINARY:-qemu-system-x86_64}
OUT=${SPB_BUILD_OUT:-output}
mkdir -p "$OUT/.ssh"
[ -f "$OUT/.ssh/id_ed25519" ] || ssh-keygen -q -t ed25519 -N "" -C spb-build -f "$OUT/.ssh/id_ed25519"
common=(-var "ssh_key=$OUT/.ssh/id_ed25519" -var "ssh_pubkey=$(cat "$OUT/.ssh/id_ed25519.pub")"
        -var "qemu_binary=$QEMU_BINARY" -var "output_dir=$OUT" -var "repo_root=$(cd ../.. && pwd)")
# sandbox -> deltas (HCL list) and image name. nsjail (C08) needs a prebuilt runtime dir: see README.
declare -A DELTA=([nspawn]='["delta-nspawn-v1.sh"]' [gvisor]='["delta-gvisor-v1.sh"]'
                  [k3s]='["delta-k3s-v1.sh","delta-k3s-v2.sh"]' [fc]='["delta-fc-v1.sh"]'
                  [netns]='["delta-netns-v1.sh"]' [lxc]='["delta-lxc-v1.sh"]'
                  [ccnative]='["delta-ccnative-v1.sh","delta-ccnative-v2.sh"]')
declare -A NAME=([nspawn]=spb-outer-nspawn-v1 [gvisor]=spb-outer-gvisor-v1 [k3s]=spb-outer-k3s-v2
                 [fc]=spb-outer-fc-v1 [netns]=spb-outer-netns-v1 [lxc]=spb-outer-lxc-v1 [ccnative]=spb-outer-ccnative-v2)
cmd=${1:-validate}; shift || true
"$PACKER" init packer/base.pkr.hcl >/dev/null
case "$cmd" in
  validate)
    "$PACKER" validate "${common[@]}" -var proxy=http://proxy.invalid:3128 packer/base.pkr.hcl
    for s in "${!DELTA[@]}"; do
      "$PACKER" validate "${common[@]}" -var proxy=http://proxy.invalid:3128 -var "parent=$OUT/spb-outer-v2/spb-outer-v2.qcow2" \
        -var "name=${NAME[$s]}" -var "deltas=${DELTA[$s]}" packer/overlay.pkr.hcl >/dev/null && echo "overlay $s: valid"
    done ;;
  base)
    "$PACKER" build "${common[@]}" -var "proxy=${SPB_BUILD_PROXY:?}" "$@" packer/base.pkr.hcl ;;
  overlay)
    s=${1:?sandbox: ${!DELTA[*]}}; shift
    "$PACKER" build "${common[@]}" -var "proxy=${SPB_BUILD_PROXY:?}" -var "parent=$OUT/spb-outer-v2/spb-outer-v2.qcow2" \
      -var "name=${NAME[$s]}" -var "deltas=${DELTA[$s]}" "$@" packer/overlay.pkr.hcl ;;
  *) echo "usage: build.sh validate|base|overlay <sandbox>"; exit 2 ;;
esac
