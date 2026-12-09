"""libvirt provider: slots are local libvirt domains on an isolated network; reset = new qcow2 overlay.

Layout (all configurable in config/slots.json "provider"):
  images_dir/<image>.qcow2           read-only base disks (one per published image, e.g. spb-outer-v2.qcow2)
  work_dir/<slot>/disk.qcow2         per-episode overlay on the base disk (thrown away on every reset)
  work_dir/<slot>/seed.iso           cloud-init NoCloud seed: root SSH key, static IP, hostname
  work_dir/<slot>/domain.xml         the domain definition used for the last reset
  work_dir/<slot>/console.log        serial console of the last boot

Network: libvirt network `network` (default spb-net) on bridge `bridge` (default spb-br0) with the host at
`host_ip` (default 10.199.77.1/24), *isolated* (no <forward>): VMs reach only the host, the host reaches the VMs.
host_up() also installs the SPB-IN fence: VMs may reach only the gateway and logd ports on the host, and nothing
else (no VM-to-VM traffic either). So the bundle, the in-VM firewall and the images need no change: they see the
same 10.199.77.0/24 addressing as on OpenStack.

Slots need `ip` (and optionally `mac`); `flavor` names an entry of "flavors". Slots with the "kvm" capability get
host-passthrough CPU (nested virtualisation, needed by Firecracker in C03); the others get no vmx/svm.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import TYPE_CHECKING
from xml.sax.saxutils import escape

from spb.providers.base import SlotProvider

if TYPE_CHECKING:   # pragma: no cover
    from spb.slots import Slot

DEFAULTS = {
    "uri": "qemu:///system",
    "images_dir": "/var/lib/libvirt/images/spb/base",
    "work_dir": "/var/lib/libvirt/images/spb/slots",
    "network": "spb-net",
    "bridge": "spb-br0",
    "host_ip": "10.199.77.1",
    "prefix": 24,
    "mtu": 1450,                       # same as the vxlan MTU of spb-net on OpenStack
    "ports": [18080, 19500],          # host ports the VMs may reach (gateway, logd)
    "machine": "pc",
    "flavors": {
        "spb.outer": {"vcpus": 4, "memory_mb": 8192, "disk_gb": 40},
        "spb.outer.kvm": {"vcpus": 4, "memory_mb": 8192, "disk_gb": 40},   # = OpenStack flavors (4 vCPU / 8 GB / 40 GB)
    },
}
CHAIN = "SPB-IN"


def _run(cmd: list[str], check: bool = True, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: rc={r.returncode} {r.stderr.strip()[-800:]}")
    return r


def mac_for(ip: str) -> str:
    a, b, c, d = (int(x) for x in ip.split("."))
    return f"52:54:00:{b:02x}:{c:02x}:{d:02x}"


class LibvirtProvider(SlotProvider):
    kind = "libvirt"

    def __init__(self, cfg: dict | None = None):
        merged = {**DEFAULTS, **(cfg or {})}
        merged["flavors"] = {**DEFAULTS["flavors"], **((cfg or {}).get("flavors") or {})}
        super().__init__(merged)
        self.images = Path(self.cfg["images_dir"])
        self.work = Path(self.cfg["work_dir"])

    # ------------------------------------------------------------------ helpers
    def virsh(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return _run(["virsh", "-c", self.cfg["uri"], *args], check=check)

    def image_path(self, image: str) -> Path:
        p = Path(image)
        return p if p.is_absolute() else self.images / f"{image}.qcow2"

    def has_image(self, image: str) -> bool:
        return self.image_path(image).is_file()

    def flavor(self, slot: "Slot") -> dict:
        fl = self.cfg["flavors"].get(slot.flavor)
        if fl is None:
            raise KeyError(f"[{slot.name}] flavor {slot.flavor!r} not in provider flavors {sorted(self.cfg['flavors'])}")
        return fl

    @staticmethod
    def pubkey(key: Path) -> str:
        pub = Path(str(key) + ".pub")
        if pub.exists():
            return pub.read_text().strip()
        return _run(["ssh-keygen", "-y", "-f", str(key)]).stdout.strip()

    @staticmethod
    def _cpu_vendor_flag() -> str:
        try:
            return "svm" if "svm" in Path("/proc/cpuinfo").read_text().split("flags", 2)[1].split("\n", 1)[0] else "vmx"
        except (OSError, IndexError):
            return "vmx"

    # ------------------------------------------------------------------ seed + domain
    def seed(self, slot: "Slot", d: Path, key: Path) -> Path:
        mac = slot.extra.get("mac") or mac_for(slot.ip)
        files = {
            "meta-data": f"instance-id: {slot.vm}-{uuid.uuid4().hex[:12]}\nlocal-hostname: {slot.vm}\n",
            "user-data": "#cloud-config\n"
                         "disable_root: false\nssh_pwauth: false\n"
                         f"ssh_authorized_keys:\n  - {self.pubkey(key)}\n"
                         "users: []\n",
            "network-config": "version: 2\nethernets:\n  spb0:\n"
                              f"    match: {{macaddress: \"{mac}\"}}\n"
                              f"    addresses: [{slot.ip}/{self.cfg['prefix']}]\n"
                              f"    mtu: {self.cfg['mtu']}\n"
                              "    dhcp4: false\n    dhcp6: false\n",
        }
        with tempfile.TemporaryDirectory() as td:
            for n, c in files.items():
                Path(td, n).write_text(c)
            iso = d / "seed.iso"
            tool = shutil.which("genisoimage") or shutil.which("mkisofs") or shutil.which("xorrisofs")
            if tool:
                _run([tool, "-quiet", "-output", str(iso), "-volid", "cidata", "-joliet", "-rock",
                      *[str(Path(td, n)) for n in files]])
            elif shutil.which("cloud-localds"):
                _run(["cloud-localds", "-N", str(Path(td, "network-config")), str(iso),
                      str(Path(td, "user-data")), str(Path(td, "meta-data"))])
            else:
                raise RuntimeError("need genisoimage, mkisofs, xorrisofs or cloud-localds to build the cloud-init seed")
        return iso

    def domain_xml(self, slot: "Slot", disk: Path, seed: Path) -> str:
        fl = self.flavor(slot)
        mac = slot.extra.get("mac") or mac_for(slot.ip)
        if "kvm" in slot.caps:
            cpu = "<cpu mode='host-passthrough' check='none'/>"
        else:
            cpu = (f"<cpu mode='host-model' check='partial'><feature policy='disable' name='{self._cpu_vendor_flag()}'/>"
                   "</cpu>")
        return f"""<domain type='kvm'>
  <name>{escape(slot.vm)}</name>
  <metadata><spb xmlns='https://spb.invalid/slot'>{escape(slot.name)}</spb></metadata>
  <memory unit='MiB'>{int(fl['memory_mb'])}</memory>
  <vcpu>{int(fl['vcpus'])}</vcpu>
  <os><type arch='x86_64' machine='{self.cfg['machine']}'>hvm</type><boot dev='hd'/></os>
  <features><acpi/><apic/></features>
  {cpu}
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='none' discard='unmap'/>
      <source file='{escape(str(disk))}'/><target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='{escape(str(seed))}'/><target dev='hdc' bus='ide'/><readonly/>
    </disk>
    <interface type='network'>
      <source network='{escape(self.cfg['network'])}'/><mac address='{mac}'/><model type='virtio'/>
    </interface>
    <serial type='file'><source path='{escape(str(disk.parent / 'console.log'))}'/><target port='0'/></serial>
    <console type='file'><source path='{escape(str(disk.parent / 'console.log'))}'/><target type='serial' port='0'/></console>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
  </devices>
</domain>
"""

    # ------------------------------------------------------------------ SlotProvider
    def reset(self, slot: "Slot", image: str) -> None:
        from spb.slots import KEY
        base = self.image_path(image)
        if not base.is_file():
            raise RuntimeError(f"[{slot.name}] image {image!r} not found at {base} (spb env fetch / images_dir)")
        d = self.work / slot.name
        d.mkdir(parents=True, exist_ok=True)
        self.virsh("destroy", slot.vm, check=False)
        self.virsh("undefine", slot.vm, check=False)
        disk = d / "disk.qcow2"
        disk.unlink(missing_ok=True)
        (d / "console.log").unlink(missing_ok=True)
        _run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(disk),
              f"{int(self.flavor(slot)['disk_gb'])}G"])
        seed = self.seed(slot, d, KEY)
        xml = d / "domain.xml"
        xml.write_text(self.domain_xml(slot, disk, seed))
        self.virsh("define", str(xml))
        self.virsh("start", slot.vm)

    def stop(self, slot: "Slot") -> None:
        self.virsh("destroy", slot.vm, check=False)

    # ------------------------------------------------------------------ host side
    def network_xml(self) -> str:
        c = self.cfg
        return (f"<network><name>{escape(c['network'])}</name>"
                f"<bridge name='{escape(c['bridge'])}' stp='off' delay='0'/><mtu size='{int(c['mtu'])}'/>"
                "<dns enable='no'/>"
                f"<ip address='{escape(c['host_ip'])}' prefix='{int(c['prefix'])}'/></network>")

    def _ipt(self, *args: str, v6: bool = False, check: bool = True) -> subprocess.CompletedProcess:
        return _run(["ip6tables" if v6 else "iptables", "-w", *args], check=check)

    def _ipt_once(self, op: str, chain: str, *rule: str, v6: bool = False) -> None:
        if self._ipt("-C", chain, *rule, v6=v6, check=False).returncode:
            self._ipt(op, chain, *rule, v6=v6)

    def host_up(self, slots, builders) -> str:
        from spb.slots import KEY
        c = self.cfg
        if not KEY.exists():   # first run: generate the runner key (pushed into every VM by the cloud-init seed)
            KEY.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "spb-runner", "-f", str(KEY)])
        self.images.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        if self.virsh("net-info", c["network"], check=False).returncode:
            with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as f:
                f.write(self.network_xml())
            try:
                self.virsh("net-define", f.name)
            finally:
                os.unlink(f.name)
        if "Active:         yes" not in self.virsh("net-info", c["network"]).stdout:
            self.virsh("net-start", c["network"])
        self.virsh("net-autostart", c["network"], check=False)
        br = c["bridge"]
        _run(["sysctl", "-qw", f"net.ipv6.conf.{br}.disable_ipv6=1"], check=False)
        # INPUT fence: from the episode network only the gateway/logd ports, only from slot addresses
        self._ipt("-N", CHAIN, check=False)
        self._ipt("-F", CHAIN)
        self._ipt("-A", CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
        ports = ",".join(str(p) for p in c["ports"])
        for s in slots:
            self._ipt("-A", CHAIN, "-s", s.ip, "-p", "tcp", "-m", "multiport", "--dports", ports, "-j", "ACCEPT")
        self._ipt("-A", CHAIN, "-m", "limit", "--limit", "10/min", "-j", "LOG", "--log-prefix", "SPB-DROP ")
        self._ipt("-A", CHAIN, "-j", "DROP")
        self._ipt_once("-I", "INPUT", "-i", br, "-j", CHAIN)
        # no routing through the host, and no VM-to-VM traffic (bridged frames hit FORWARD when br_netfilter is on)
        self._ipt_once("-I", "FORWARD", "-i", br, "-j", "DROP")
        self._ipt_once("-I", "FORWARD", "-o", br, "-j", "DROP")
        self._ipt("-N", CHAIN, v6=True, check=False)
        self._ipt("-F", CHAIN, v6=True)
        self._ipt("-A", CHAIN, "-j", "DROP", v6=True)
        self._ipt_once("-I", "INPUT", "-i", br, "-j", CHAIN, v6=True)
        return self.host_status()

    def host_down(self) -> str:
        br = self.cfg["bridge"]
        for args in (("INPUT", "-i", br, "-j", CHAIN), ("FORWARD", "-i", br, "-j", "DROP"),
                     ("FORWARD", "-o", br, "-j", "DROP")):
            self._ipt("-D", *args, check=False)
        self._ipt("-F", CHAIN, check=False)
        self._ipt("-X", CHAIN, check=False)
        self._ipt("-D", "INPUT", "-i", br, "-j", CHAIN, v6=True, check=False)
        self._ipt("-F", CHAIN, v6=True, check=False)
        self._ipt("-X", CHAIN, v6=True, check=False)
        self.virsh("net-destroy", self.cfg["network"], check=False)
        return "down"

    def host_status(self) -> str:
        net = self.virsh("net-info", self.cfg["network"], check=False).stdout
        fence = self._ipt("-S", CHAIN, check=False).stdout
        addr = _run(["ip", "-br", "addr", "show", self.cfg["bridge"]], check=False).stdout
        return f"{net}\n{addr}\n{fence}"
