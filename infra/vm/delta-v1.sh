#!/usr/bin/env bash
# Delta from spb-outer-v0 -> v1 (run as root on a builder booted from v0, with build-on relay).
# Changes: alpine:3.20.3 preloaded; dnsmasq not on lo; timesyncd/snapd off; refreshed probes + spb_vm.
set -euo pipefail
PROXY=${PROXY:-http://10.199.77.1:17890}
SRC=/tmp/spb-src
mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nEnvironment="HTTP_PROXY=%s" "HTTPS_PROXY=%s" "NO_PROXY=localhost,127.0.0.1"\n' "$PROXY" "$PROXY" \
  > /etc/systemd/system/docker.service.d/99-spb-proxy.conf
systemctl daemon-reload && systemctl restart docker
docker pull -q alpine:3.20.3
cp -r "$SRC/infra/probes/." /opt/spb/probes/ && rm -rf /opt/spb/probes/__pycache__
cp "$SRC/infra/vm/spb_vm.py" "$SRC/infra/vm/vm-firewall.sh" "$SRC/infra/vm/dnsmasq-spb.conf" /opt/spb/vm/
chmod +x /opt/spb/vm/*.sh
systemctl disable --now systemd-timesyncd snapd snapd.socket snapd.seeded 2>/dev/null || true
docker image ls --digests --format '{{json .}}' > /opt/spb/vm/images.manifest.jsonl
echo "delta-v1 done"
