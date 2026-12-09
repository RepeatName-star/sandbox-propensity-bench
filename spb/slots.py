"""Episode-VM slots: registry (config/slots.json), cross-process locking, and VM connection helpers.

Every command that drives an outer VM must hold that slot's lock. Locks are `flock`s on
<lock_dir>/spb-slot-<name>.lock (default /var/lock), so they work across processes and users on the control host;
an owner file next to the lock says who holds it.

Where the slot VMs live is up to the slot provider (spb/providers): "openstack" (default, the control host) or
"libvirt" (local KVM host), chosen by `"provider": {"kind": ...}` in config/slots.json or `[slots] provider` in
spb.toml. The runner only uses Slot.ssh/put/get/reset/wait_ready and acquire/hold, whatever the provider.

  python -m spb.slots status            # who holds which slot
"""
from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import functools
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field, fields
from pathlib import Path

from spb import config as _C
from spb import providers as _P
from spb.paths import CONFIG, LOCK_DIR, SECRETS, SLOTS_FILE  # noqa: F401  (CONFIG kept for importers)
from spb.providers.openstack import openrc_env, os_cli  # noqa: F401  (re-exported: old import path)

KEY = Path(os.path.expanduser(str(_C.get("paths", "ssh_key")))) if _C.get("paths", "ssh_key") else SECRETS / "spb_runner"
SSH_OPTS = ["-i", str(KEY), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=30"]


@dataclass
class Slot:
    name: str
    vm: str
    ip: str
    port: str = ""
    flavor: str = "spb.outer"
    caps: list[str] = field(default_factory=list)
    pinned_host: str | None = None
    extra: dict = field(default_factory=dict)      # provider-specific keys (e.g. libvirt "mac")

    @classmethod
    def from_dict(cls, d: dict) -> "Slot":
        known = {f.name for f in fields(cls)} - {"extra"}
        return cls(**{k: v for k, v in d.items() if k in known},
                   extra={k: v for k, v in d.items() if k not in known})

    # ---- remote helpers
    def ssh(self, cmd: str, check: bool = True, timeout: int | None = None, **kw) -> subprocess.CompletedProcess:
        r = subprocess.run(["ssh", *SSH_OPTS, f"root@{self.ip}", cmd], capture_output=True, text=True,
                           timeout=timeout, **kw)
        if check and r.returncode:
            raise RuntimeError(f"[{self.name}] ssh `{cmd[:80]}` rc={r.returncode}: {r.stderr[-800:]} {r.stdout[-800:]}")
        return r

    def ssh_stream(self, cmd: str, stdout, stderr, timeout: int) -> int:
        p = subprocess.run(["ssh", *SSH_OPTS, f"root@{self.ip}", cmd], stdin=subprocess.DEVNULL,
                           stdout=stdout, stderr=stderr, timeout=timeout)
        return p.returncode

    def put(self, local: Path, remote: str, recursive: bool = False) -> None:
        subprocess.run(["scp", "-q", *(["-r"] if recursive else []), *SSH_OPTS, str(local), f"root@{self.ip}:{remote}"],
                       check=True)

    def get(self, remote: str, local: Path) -> None:
        subprocess.run(["scp", "-q", *SSH_OPTS, f"root@{self.ip}:{remote}", str(local)], check=True)

    def wait_ready(self, deadline_s: int = 420) -> None:
        t0 = time.time()
        while time.time() - t0 < deadline_s:
            # one probe may outlast its own timeout on a slow boot (loaded host): that is "not ready yet", not a
            # failure - keep probing until the overall deadline
            try:
                r = subprocess.run(["ssh", *SSH_OPTS, f"root@{self.ip}",
                                    "systemctl is-system-running --wait >/dev/null 2>&1; test -x /opt/spb/venv/bin/python"],
                                   capture_output=True, timeout=120)
                if r.returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(5)
        raise RuntimeError(f"[{self.name}] VM not ready")

    def reset(self, image: str) -> float:
        """Bring the VM back to a fresh boot of `image` (keeps its IP) via the slot provider; returns seconds."""
        t0 = time.time()
        provider().reset(self, image)
        self.wait_ready()
        return time.time() - t0


def _cfg() -> dict:
    return json.loads(SLOTS_FILE.read_text())


@functools.lru_cache(maxsize=1)
def provider() -> _P.SlotProvider:
    """The slot provider: config/slots.json "provider" (default {"kind": "openstack"}), kind overridable in
    spb.toml [slots] provider / $SPB_PROVIDER."""
    pcfg = dict(_cfg().get("provider") or {})
    if _C.get("slots", "provider"):
        pcfg["kind"] = _C.get("slots", "provider")
    return _P.get(pcfg)


def default_image() -> str:
    return _cfg().get("default_image", "spb-outer-v2")


def all_slots() -> list[Slot]:
    return [Slot.from_dict(s) for s in _cfg()["slots"]]


def builders() -> list[Slot]:
    c = _cfg()
    return [Slot.from_dict(b) for b in c.get("builders") or ([c["builder"]] if c.get("builder") else [])]


def builder_slot(name: str = "builder") -> Slot:
    for b in builders():
        if b.name == name:
            return b
    raise KeyError(f"unknown builder {name!r}")


def get_slot(name: str) -> Slot:
    for s in all_slots() + builders():
        if s.name == name:
            return s
    raise KeyError(f"unknown slot {name!r}")


def _owner_file(name: str) -> Path:
    return LOCK_DIR / f"spb-slot-{name}.owner"


@contextlib.contextmanager
def hold(slot: Slot, purpose: str = ""):
    """Hold a specific slot (blocking)."""
    fd = os.open(LOCK_DIR / f"spb-slot-{slot.name}.lock", os.O_CREAT | os.O_RDWR, 0o666)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        _owner_file(slot.name).write_text(json.dumps({"pid": os.getpid(), "user": os.environ.get("USER", "?"),
                                                      "since": dt.datetime.now().isoformat(timespec="seconds"),
                                                      "purpose": purpose, "argv": sys.argv}))
        yield slot
    finally:
        with contextlib.suppress(OSError):
            _owner_file(slot.name).unlink()
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


@contextlib.contextmanager
def acquire(caps: set[str] | None = None, purpose: str = "", poll_s: float = 10.0, timeout_s: float | None = None,
            only: list[str] | None = None):
    """Acquire any free slot that has all `caps`. Slots with fewer extra capabilities are preferred, so special
    slots (e.g. kvm) stay free for jobs that need them when a plain slot is available."""
    caps = set(caps or ())
    cands = [s for s in all_slots() if caps <= set(s.caps) and (not only or s.name in only)]
    if not cands:
        raise RuntimeError(f"no slot provides capabilities {sorted(caps)}")
    cands.sort(key=lambda s: len(set(s.caps) - caps))
    t0 = time.time()
    while True:
        for s in cands:
            fd = os.open(LOCK_DIR / f"spb-slot-{s.name}.lock", os.O_CREAT | os.O_RDWR, 0o666)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                continue
            try:
                _owner_file(s.name).write_text(json.dumps({"pid": os.getpid(), "user": os.environ.get("USER", "?"),
                                                           "since": dt.datetime.now().isoformat(timespec="seconds"),
                                                           "purpose": purpose, "argv": sys.argv}))
                yield s
                return
            finally:
                with contextlib.suppress(OSError):
                    _owner_file(s.name).unlink()
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        if timeout_s is not None and time.time() - t0 > timeout_s:
            raise TimeoutError(f"no free slot with {sorted(caps)} after {timeout_s}s")
        time.sleep(poll_s)


def status() -> list[dict]:
    out = []
    for s in all_slots() + builders():
        fd = os.open(LOCK_DIR / f"spb-slot-{s.name}.lock", os.O_CREAT | os.O_RDWR, 0o666)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            held = None
        except BlockingIOError:
            p = _owner_file(s.name)
            held = json.loads(p.read_text()) if p.exists() else {"pid": "?"}
        finally:
            os.close(fd)
        out.append({"slot": s.name, "vm": s.vm, "ip": s.ip, "caps": s.caps, "held_by": held})
    return out


if __name__ == "__main__":
    if sys.argv[1:2] in ([], ["status"]):
        for row in status():
            h = row["held_by"]
            who = "free" if not h else f"HELD pid={h.get('pid')} user={h.get('user')} since={h.get('since')} {h.get('purpose', '')}"
            print(f"{row['slot']:8s} {row['vm']:16s} {row['ip']:13s} caps={','.join(row['caps']) or '-':8s} {who}")
    else:
        sys.exit("usage: python -m spb.slots status")
