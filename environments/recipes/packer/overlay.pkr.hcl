# Stage 2: one sandbox type = a qcow2 overlay on the stage-1 disk (use_backing_file), e.g. gVisor:
#   bash build.sh overlay gvisor          (see ../README.md)
packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = "= 1.1.0"
    }
  }
}

variable "parent" {
  type        = string
  description = "stage-1 qcow2 (output/spb-outer-v2/spb-outer-v2.qcow2)"
}
variable "deltas" {
  type        = list(string)
  description = "infra/vm/delta-*.sh applied in order (e.g. [\"delta-k3s-v1.sh\", \"delta-k3s-v2.sh\"])"
}
variable "extra_files" {
  type        = list(string)
  default     = []
  description = "inputs the delta expects in /tmp (README: per-delta inputs)"
}
variable "proxy" {
  type = string
}
variable "apt_snapshot" {
  type    = string
  default = "20261201T000000Z"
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
  type = string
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

source "qemu" "overlay" {
  iso_url          = var.parent
  iso_checksum     = "none"
  disk_image       = true
  use_backing_file = true
  skip_resize_disk = true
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
  sources = ["source.qemu.overlay"]

  provisioner "shell" {
    inline = ["mkdir -p /tmp/spb-src/infra"]
  }
  provisioner "file" {
    sources     = ["${var.repo_root}/infra/probes", "${var.repo_root}/infra/vm"]
    destination = "/tmp/spb-src/infra/"
  }
  provisioner "file" {
    sources     = concat(["${abspath(path.root)}/../scripts/00-apt-snapshot.sh"], var.extra_files)
    destination = "/tmp/"
  }
  provisioner "shell" {
    environment_vars = ["PROXY=${var.proxy}", "APT_SNAPSHOT=${var.apt_snapshot}"]
    scripts = concat(
      ["${abspath(path.root)}/../scripts/05-overlay-prep.sh"],
      [for d in var.deltas : "${var.repo_root}/infra/vm/${d}"],
      ["${abspath(path.root)}/../scripts/90-finalize.sh"],
    )
    execute_command = "chmod +x {{ .Path }}; {{ .Vars }} bash '{{ .Path }}'"
  }
}
