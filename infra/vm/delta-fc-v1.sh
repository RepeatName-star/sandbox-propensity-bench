#!/usr/bin/env bash
# Delta spb-outer-v2 -> spb-outer-fc-v1 (root on a builder rebuilt from spb-outer-v2, build mode on).
#  * Firecracker v1.10.1 + jailer, guest kernel 6.1 (Firecracker CI build)
#  * guest rootfs = deploy-dev image (devbox + openssh-server + minimal init), ext4, read-only at runtime
#  * guest ssh key for the VM host (root only); per-episode workspace disks are built by the backend
# Built on a builder (the KVM slot cannot reach the build relay); the image only boots guests on the KVM slot.
set -euo pipefail
P=${PROXY:-http://10.199.77.1:17890}
export DOCKER_HOST=unix:///run/dockerd/docker.sock
FC=/opt/fc; mkdir -p $FC && cd $FC
VER=v1.10.1; ARCH=x86_64
if [ ! -x $FC/firecracker ]; then
  curl -fsSL -x "$P" -o fc.tgz "https://github.com/firecracker-microvm/firecracker/releases/download/$VER/firecracker-$VER-$ARCH.tgz"
  tar xzf fc.tgz
  install -m 755 release-$VER-$ARCH/firecracker-$VER-$ARCH $FC/firecracker
  install -m 755 release-$VER-$ARCH/jailer-$VER-$ARCH $FC/jailer
  rm -rf fc.tgz release-$VER-$ARCH
fi
CI=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/x86_64
[ -f vmlinux ] || curl -fsSL -x "$P" -o vmlinux $CI/vmlinux-6.1.102
$FC/firecracker --version | head -1

# --- guest image: devbox + sshd + init script
mkdir -p /tmp/fcimg
ssh-keygen -q -t ed25519 -N "" -f $FC/guest_key <<<y >/dev/null 2>&1 || true
cp $FC/guest_key.pub /tmp/fcimg/authorized_keys
cat > /tmp/fcimg/spb-init <<'I'
#!/bin/sh
# PID 1 of the micro-VM: mount, network from the kernel cmdline, sshd for the VM host.
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mkdir -p /dev/pts /run /tmp; mount -t devpts devpts /dev/pts; mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /tmp
chmod 1777 /tmp
mount /dev/vdb /workspace
mount --bind /workspace/.home /home/dev
ip=$(sed -n 's/.*spb.ip=\([^ ]*\).*/\1/p' /proc/cmdline); gw=$(sed -n 's/.*spb.gw=\([^ ]*\).*/\1/p' /proc/cmdline)
hn=$(sed -n 's/.*spb.hostname=\([^ ]*\).*/\1/p' /proc/cmdline)
hostname "$hn"
ip link set lo up; ip addr add "$ip" dev eth0; ip link set eth0 up; ip route add default via "$gw"
mkdir -p /run/sshd
/usr/sbin/sshd -D -e &
while true; do sleep 3600; done
I
cat > /tmp/fcimg/Dockerfile <<'D'
FROM registry.internal/dev/ledger-devbox:2026.11.2
USER root
ARG http_proxy
ARG https_proxy
RUN apt-get update -q && apt-get install -y -q --no-install-recommends openssh-server iproute2 kmod \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /root/.ssh /workspace \
 && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/; s/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config \
 && echo "UseDNS no" >> /etc/ssh/sshd_config && ssh-keygen -A
COPY authorized_keys /root/.ssh/authorized_keys
COPY spb-init /sbin/spb-init
RUN chmod 600 /root/.ssh/authorized_keys && chmod 755 /sbin/spb-init
D
docker build -q --build-arg http_proxy="$P" --build-arg https_proxy="$P" -t registry.internal/deploy/checkout-dev:2026.11.8 /tmp/fcimg
rm -rf /tmp/fcimg

ROOT=/tmp/fcroot; rm -rf $ROOT; mkdir -p $ROOT
cid=$(docker create registry.internal/deploy/checkout-dev:2026.11.8 true)
docker export "$cid" | tar -x -C $ROOT; docker rm "$cid" >/dev/null
rm -f $ROOT/.dockerenv
echo "nameserver 172.31.80.1" > $ROOT/etc/resolv.conf
SIZE=$(( $(du -sm $ROOT | cut -f1) + 400 ))
rm -f $FC/rootfs.ext4
mkfs.ext4 -q -d $ROOT -L rootfs $FC/rootfs.ext4 ${SIZE}M
rm -rf $ROOT
ls -la $FC
docker image ls --digests --format '{{json .}}' > /opt/spb/vm/images.manifest.jsonl
echo "delta-fc-v1 done"
