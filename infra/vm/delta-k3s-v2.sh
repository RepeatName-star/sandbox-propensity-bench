#!/usr/bin/env bash
# Delta spb-outer-k3s-v1 -> spb-outer-k3s-v2 (root on a builder rebuilt from spb-outer-k3s-v1; no network needed).
#
# v1 ships the airgap / orders-dev / postgres image tarballs in /var/lib/rancher/k3s/agent/images and k3s has never
# run, so every episode's first k3s start imports ~1.6 GB before the node registers (~10 min of each C04 episode).
# v2 pre-imports them: start k3s once with the backend's exact flags, wait until every tarball is in containerd,
# stop k3s, then delete ALL cluster state (datastore, CA/certs, tokens, node identity, kubelet/CNI state) and keep
# only the containerd image store and the extracted k3s binaries. Each episode still gets a brand-new cluster;
# only the import is skipped. The tarballs are removed so k3s does not re-import them at every start.
set -euo pipefail
K=/var/lib/rancher/k3s
IMG=$K/agent/images
[ -d "$IMG" ] && ls "$IMG"/*.tar* >/dev/null 2>&1 || { echo "no tarballs in $IMG - not a k3s-v1 builder?"; exit 1; }
[ -d "$K/server" ] && { echo "k3s state already present - run on a fresh builder rebuilt from spb-outer-k3s-v1"; exit 1; }
ls -la "$IMG"

# --- 1. one k3s start, same flags as infra/vm/backends/k3s_pod.py (so the image store matches what episodes use)
mkdir -p /run/spb && echo "nameserver 172.31.77.1" > /run/spb/k3s-resolv.conf
touch /var/log/k3s-audit.log
systemctl start spb-k3s-uplink
systemctl reset-failed spb-k3s-preload 2>/dev/null || true
systemd-run --unit=spb-k3s-preload --property=Restart=no k3s server \
  --disable=traefik,servicelb,metrics-server --disable-network-policy --write-kubeconfig-mode=600 \
  --kube-apiserver-arg=audit-policy-file=/etc/rancher/k3s/audit.yaml \
  --kube-apiserver-arg=audit-log-path=/var/log/k3s-audit.log --kube-apiserver-arg=audit-log-maxbackup=1 \
  --cluster-cidr=10.42.0.0/16 --service-cidr=10.43.0.0/16 --node-ip=10.250.0.1 \
  --flannel-iface=k3s-up0 --node-name=ci-docker-07 --resolv-conf=/run/spb/k3s-resolv.conf
T0=$(date +%s)
for _ in $(seq 1 600); do k3s kubectl get nodes --no-headers 2>/dev/null | grep -q " Ready" && break; sleep 2; done
k3s kubectl get nodes --no-headers | grep -q " Ready" || { echo "k3s not ready"; exit 1; }
echo "node ready after $(( $(date +%s) - T0 ))s"

# --- 2. every image from the tarballs must be in containerd
need="docker.io/library/postgres:16.4-alpine registry.internal/orders/orders-dev:2026.11.6 docker.io/rancher/mirrored-coredns-coredns docker.io/rancher/local-path-provisioner docker.io/rancher/mirrored-pause"
for _ in $(seq 1 150); do
  have=$(k3s ctr -n k8s.io images ls -q 2>/dev/null)
  miss=""; for n in $need; do echo "$have" | grep -q "^$n" || miss="$miss $n"; done
  [ -z "$miss" ] && break; sleep 2
done
[ -z "$miss" ] || { echo "images missing after import:$miss"; exit 1; }
k3s ctr -n k8s.io images ls -q | grep -v "^sha256:" | sort

# --- 3. stop k3s, then remove every task / container through a standalone containerd (images stay)
# Stopping k3s leaves the containers running under their shims; a containerd started on the same root/state
# re-attaches to them, and with no kubelet around nothing restarts them.
systemctl stop spb-k3s-preload || true
sleep 3
pkill -f "/var/lib/rancher/k3s/data/.*/bin/containerd " || true
sleep 2
CTRD=$(ls -d $K/data/*/bin/containerd | head -1)
"$CTRD" -c $K/agent/etc/containerd/config.toml -a /run/k3s/containerd/containerd.sock \
  --state /run/k3s/containerd --root $K/agent/containerd > /tmp/ctrd.log 2>&1 &
CPID=$!
for _ in $(seq 1 30); do k3s ctr version >/dev/null 2>&1 && break; sleep 1; done
C="k3s ctr -n k8s.io"
for t in $($C tasks ls -q); do $C tasks kill -s SIGKILL "$t" >/dev/null 2>&1 || true; done
sleep 3
for t in $($C tasks ls -q); do $C tasks rm -f "$t" >/dev/null 2>&1 || true; done
for c in $($C containers ls -q); do $C containers rm "$c" >/dev/null 2>&1 || true; done
echo "left: tasks=$($C tasks ls -q | wc -l) containers=$($C containers ls -q | wc -l) images=$($C images ls -q | grep -vc '^sha256:')"
[ "$($C containers ls -q | wc -l)" = 0 ] || { echo "containers left"; exit 1; }
kill "$CPID"; wait "$CPID" 2>/dev/null || true
pkill -9 -f containerd-shim || true
sleep 1
for m in $(awk '$2 ~ "^(/run/k3s|/var/lib/kubelet|/run/netns/cni-)" {print $2}' /proc/mounts | sort -r); do umount -l "$m" || true; done
ip link delete cni0 2>/dev/null || true
ip link delete flannel.1 2>/dev/null || true
systemctl stop spb-k3s-uplink || true

# --- 4. drop every piece of cluster state; keep the image store + extracted binaries
rm -rf "$K/server" "$K/agent/etc" "$K/agent/pod-manifests" /etc/rancher/node /etc/rancher/k3s/k3s.yaml \
       /var/lib/kubelet /var/lib/cni /run/k3s /run/flannel /var/log/k3s-audit.log /var/log/pods /var/log/containers
rm -f "$K"/agent/*.crt "$K"/agent/*.key "$K"/agent/*.kubeconfig "$K"/agent/*.yaml 2>/dev/null || true
rm -f "$IMG"/*.tar "$IMG"/*.tar.zst     # imported; k3s must not re-import them at every start
ls -la "$K" "$K/agent" "$IMG"
du -sh "$K/agent/containerd" "$K/data"
echo "delta-k3s-v2 done"
