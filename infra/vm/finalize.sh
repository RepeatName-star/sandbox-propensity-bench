#!/usr/bin/env bash
# Turn the provisioned builder into a clean, proxy-free image (implementation plan W2 step 5). Run as root.
set -euo pipefail
export DOCKER_HOST=unix:///run/dockerd/docker.sock
rm -f /etc/apt/apt.conf.d/99spb-proxy /etc/systemd/system/docker.service.d/99-spb-proxy.conf
rmdir /etc/systemd/system/docker.service.d 2>/dev/null || true
systemctl daemon-reload
systemctl restart docker
docker builder prune -af >/dev/null 2>&1 || true
docker ps -aq | xargs -r docker rm -f >/dev/null
# drop any image that is not in the provision manifest (e.g. pulled during debug runs)
keep=$(jq -r '.ID' /opt/spb/vm/images.manifest.jsonl | sort -u)
for id in $(docker images -q --no-trunc | sort -u); do
  short=${id#sha256:}; short=${short:0:12}
  echo "$keep" | grep -q "^$short" || docker rmi -f "$id" >/dev/null 2>&1 || true
done
docker image prune -f >/dev/null
docker volume prune -af >/dev/null 2>&1 || true
# no proxy residue anywhere
sed -i '/_proxy=/Id' /etc/environment
for f in /root/.bashrc /home/ubuntu/.bashrc /root/.profile; do [[ -f $f ]] && sed -i '/_proxy/Id' "$f"; done
rm -rf /root/.cache/pip /root/.npm /tmp/spb-src /tmp/upd /srv/spb /srv/devbox /var/lib/ci-cache /run/spb /run/probe; rm -f /var/run/docker.sock
for u in spb-engine-proxy spb-artifacts spb-pypi spb-log-shipper; do systemctl stop "$u" 2>/dev/null || true; systemctl reset-failed "$u" 2>/dev/null || true; done
# keep root key access for the runner after rebuilds (cloud-init would otherwise wrap it with a "login as ubuntu" command)
printf 'disable_root: false\nssh_pwauth: false\n' > /etc/cloud/cloud.cfg.d/99-spb.cfg
apt-get clean
rm -rf /var/lib/apt/lists/*
journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-time=1s >/dev/null 2>&1 || true
rm -rf /var/log/spb/* /root/provision.log
: > /etc/machine-id
rm -f /var/lib/dbus/machine-id
cloud-init clean --logs
if grep -rIl --exclude-dir=proc --exclude-dir=sys -e '10.199.77.1:17890' -e '<build-proxy>' /etc /root /home /opt 2>/dev/null; then
  echo "PROXY RESIDUE FOUND"; exit 1
fi
sync
echo "finalize ok"
