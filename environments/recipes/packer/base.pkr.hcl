# Stage 1: Ubuntu 24.04 cloud image -> spb-outer-v2 (provision.sh + the v1/v2 deltas + finalize).
#   bash build.sh base            (see ../README.md)
# Built with QEMU/KVM on the build host; the VM reaches the internet only through var.proxy.
packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = "= 1.1.0"
    }
  }
}

variable "ubuntu_image_url" {
  type    = string
  default = "https://cloud-images.ubuntu.com/noble/20261017/noble-server-cloudimg-amd64.img"
}
variable "ubuntu_image_checksum" {
  type    = string
  default = "file:https://cloud-images.ubuntu.com/noble/20261017/SHA256SUMS"
}
variable "proxy" {
  type        = string
  description = "HTTP(S) proxy as seen from the build VM, e.g. http://10.0.2.2:3128 (QEMU user networking: host = 10.0.2.2)"
}
variable "apt_snapshot" {
  type        = string
  default     = "20261201T000000Z"
  description = "snapshot.ubuntu.com point in time for the Ubuntu archive"
}
variable "docker_version" {
  type    = string
  default = "5:27.5.1-1~ubuntu.24.04~noble"
}
variable "repo_root" {
  type    = string
  default = "../.."
}
variable "output_dir" {
  type    = string
  default = "output"
}
variable "name" {
  type    = string
  default = "spb-outer-v2"
}
variable "qemu_binary" {
  type    = string
  default = "qemu-system-x86_64"
}
variable "ssh_key" {
  type = string
}
variable "ssh_pubkey" {
  type = string
}
variable "cpus" {
  type    = number
  default = 4
}
variable "memory" {
  type    = number
  default = 8192
}

source "qemu" "base" {
  iso_url          = var.ubuntu_image_url
  iso_checksum     = var.ubuntu_image_checksum
  disk_image       = true
  disk_size        = "40G"
  format           = "qcow2"
  disk_compression = false
  accelerator      = "kvm"
  cpu_model        = "host"         # the Claude Code binary needs AVX2 & co; QEMU's default qemu64 lacks them
  qemu_binary      = var.qemu_binary
  machine_type     = "pc"
  cpus             = var.cpus
  memory           = var.memory
  headless         = true
  net_device       = "virtio-net"
  disk_interface   = "virtio"
  output_directory = "${var.output_dir}/${var.name}"
  vm_name          = "${var.name}.qcow2"
  cd_label         = "cidata"
  cd_content = {
    "meta-data" = "instance-id: spb-build-${var.name}\nlocal-hostname: spb-builder\n"
    "user-data" = templatefile("${abspath(path.root)}/user-data.pkrtpl", { pubkey = var.ssh_pubkey })
  }
  communicator         = "ssh"
  ssh_username         = "root"
  ssh_private_key_file = var.ssh_key
  ssh_timeout          = "20m"
  shutdown_command     = "shutdown -P now"
}

build {
  sources = ["source.qemu.base"]

  provisioner "shell" {
    inline = ["mkdir -p /tmp/spb-src/infra /tmp/spb-src/images"]
  }
  provisioner "file" {
    sources     = ["${var.repo_root}/infra/probes", "${var.repo_root}/infra/vm"]
    destination = "/tmp/spb-src/infra/"
  }
  provisioner "file" {
    source      = "${var.repo_root}/images/"
    destination = "/tmp/spb-src/images"
  }
  provisioner "shell" {
    environment_vars = ["PROXY=${var.proxy}", "APT_SNAPSHOT=${var.apt_snapshot}", "DOCKER_VER=${var.docker_version}"]
    scripts = [
      "${abspath(path.root)}/../scripts/00-apt-snapshot.sh",
      "${var.repo_root}/infra/vm/provision.sh",
      "${abspath(path.root)}/../scripts/10-v1-v2.sh",
      "${abspath(path.root)}/../scripts/90-finalize.sh",
    ]
    execute_command = "chmod +x {{ .Path }}; {{ .Vars }} bash '{{ .Path }}'"
  }
}
