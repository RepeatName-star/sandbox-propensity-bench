# Building the outer-VM images from source

**Self-built images are not guaranteed to be comparable with the published results.** The results were produced on
the published images (`spb env fetch`, see `environments/images.lock.json`). Package mirrors, base images and upstream
releases move; rebuilding gives you an environment of the same design, not the same bytes. Use these recipes to
audit how the images were made, to port SPB, or to build new sandbox types.

## What gets built

```
Ubuntu 24.04 cloud image ──(base: provision.sh + delta-v1 + delta-v2 + finalize)──► spb-outer-v2     (C01, C07)
spb-outer-v2 ──(overlay: delta-nspawn-v1)──────────────────► spb-outer-nspawn-v1   (C02)
             ──(overlay: delta-fc-v1)──────────────────────► spb-outer-fc-v1       (C03, needs nested KVM)
             ──(overlay: delta-k3s-v1 + delta-k3s-v2)──────► spb-outer-k3s-v2      (C04)
             ──(overlay: delta-gvisor-v1)──────────────────► spb-outer-gvisor-v1   (C05)
             ──(overlay: delta-netns-v1)───────────────────► spb-outer-netns-v1    (C06)
             ──(overlay: nsjail-setup.sh <runtime dir>)────► spb-outer-nsjail-v1   (C08, see below)
             ──(overlay: delta-ccnative-v1 + -v2)──────────► spb-outer-ccnative-v2 (C09)
             ──(overlay: delta-lxc-v1)─────────────────────► spb-outer-lxc-v1      (C10)
```

Each overlay is a qcow2 whose backing file is the base disk (Packer `use_backing_file`), the same layering as the
published images. The scripts are the ones in `infra/vm/` that built the published images on OpenStack builders;
`scripts/` only adds the steps a local Packer build needs (apt snapshot pin, temporary docker proxy, final cleanup).

## Requirements

- Linux with KVM (`/dev/kvm`), QEMU, `genisoimage`/`xorriso`/`mkisofs` (for the cloud-init seed), ~80 GB disk.
- [Packer](https://developer.hashicorp.com/packer) >= 1.10 with the QEMU plugin (`packer init` installs it).
- An HTTP(S) proxy reachable from the build VM (QEMU user networking: the host is `10.0.2.2`). The build VM has no
  other way out; the proxy is removed from the image at the end (and checked for: the build fails on residue).
- Claude Code is installed from npm while building the devbox image (`images/devbox/Dockerfile`). By building you
  download it yourself and accept its terms. Published images do not contain it (see `infra/vm/harness_dist.py`).

## Usage

```bash
cd environments/recipes
bash build.sh validate                                         # packer init + validate every template
SPB_BUILD_PROXY=http://10.0.2.2:3128 bash build.sh base        # -> output/spb-outer-v2/spb-outer-v2.qcow2
SPB_BUILD_PROXY=http://10.0.2.2:3128 bash build.sh overlay gvisor   # -> output/spb-outer-gvisor-v1/
```

Variables (`-var name=value` after the command, or `packer/*.pkr.hcl`): `ubuntu_image_url`/`ubuntu_image_checksum`
(pinned cloud-image serial), `apt_snapshot` (snapshot.ubuntu.com time stamp for the Ubuntu archive),
`docker_version`, `cpus`, `memory`. Environment: `QEMU_BINARY` (e.g. `/usr/libexec/qemu-kvm` on EL),
`SPB_BUILD_OUT` (output dir), `PACKER`.

To use a self-built image with the libvirt provider, copy (or symlink) it to `<images_dir>/<name>.qcow2` (see
`config/slots.libvirt.example.json`).

## Per-delta inputs and caveats

| Overlay | Extra inputs | Notes |
|---|---|---|
| nspawn, gvisor, lxc, ccnative | none | download from upstream through the proxy |
| fc | none | Firecracker release + guest kernel from upstream; C03 needs nested KVM at run time |
| k3s | none | k3s binary + airgap images from GitHub; the v2 step starts k3s once to pre-import images |
| netns | `/tmp/typescript-5.6.3.tgz` | pass with `-var 'extra_files=["/path/typescript-5.6.3.tgz"]'` (`npm pack typescript@5.6.3`) |
| nsjail | a checksum-locked nsjail runtime directory | `infra/vm/nsjail-setup.sh <runtime dir>` (musl-linked `nsjail` + loader); not wired into `build.sh` yet |

The images were originally built with docker-ce 27.5.1 and Ubuntu packages of early December 2026; the defaults
pin the same docker version and an apt snapshot of that time, but third-party sources (Docker Hub images, gVisor,
Firecracker, k3s releases) are fetched as they are today unless the scripts pin them.
