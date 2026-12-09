#!/usr/bin/env bash
# Pin the Ubuntu archive to one point in time (snapshot.ubuntu.com; apt >= 2.7 on 24.04) so a rebuild gets the
# same package versions. Third-party repos (docker, gvisor) are pinned by explicit versions in the scripts instead.
set -euo pipefail
: "${APT_SNAPSHOT:?}"
printf 'APT::Snapshot "%s";\n' "$APT_SNAPSHOT" > /etc/apt/apt.conf.d/50spb-snapshot
# cloud-init may still be configuring apt on first boot
cloud-init status --wait >/dev/null 2>&1 || true
echo "apt snapshot $APT_SNAPSHOT"
