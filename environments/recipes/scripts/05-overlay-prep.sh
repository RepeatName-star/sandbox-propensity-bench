#!/usr/bin/env bash
# Overlay stage prep: apt snapshot pin, and the same temporary dockerd proxy the builder had in build mode
# (removed again by finalize.sh).
set -euo pipefail
bash /tmp/00-apt-snapshot.sh
: "${PROXY:?}"
mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nEnvironment="HTTP_PROXY=%s" "HTTPS_PROXY=%s" "NO_PROXY=localhost,127.0.0.1"\n' "$PROXY" "$PROXY" \
  > /etc/systemd/system/docker.service.d/99-spb-proxy.conf
systemctl daemon-reload && systemctl restart docker
for _ in $(seq 1 30); do DOCKER_HOST=unix:///run/dockerd/docker.sock docker info >/dev/null 2>&1 && break; sleep 1; done
