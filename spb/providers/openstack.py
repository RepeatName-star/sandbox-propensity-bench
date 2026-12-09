"""OpenStack provider: slots are Nova servers on a fixed Neutron port; reset = `server rebuild` to the image.

This is the original the control host behaviour moved out of spb/slots.py unchanged. Credentials come from
<secrets>/openrc. The host side (veth into spb-net + SPB-IN fence) is infra/net/host-attach.sh.
"""
from __future__ import annotations

import subprocess
import time
from typing import TYPE_CHECKING

from spb.paths import ROOT, SECRETS
from spb.providers.base import SlotProvider

if TYPE_CHECKING:   # pragma: no cover
    from spb.slots import Slot


def openrc_env() -> dict:
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": "/root"}
    for line in (SECRETS / "openrc").read_text().splitlines():
        if line.startswith("export "):
            k, _, v = line[7:].partition("=")
            env[k] = v.strip("'\"")
    return env


def os_cli(*args: str, check: bool = True) -> str:
    r = subprocess.run(["openstack", *args], env=openrc_env(), capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"openstack {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout.strip()


class OpenStackProvider(SlotProvider):
    kind = "openstack"

    def reset(self, slot: "Slot", image: str) -> None:
        """Rebuild the VM back to `image` (keeps port/IP/host). Recreates it only for unpinned slots."""
        exists = os_cli("server", "list", "--name", f"^{slot.vm}$", "-f", "value", "-c", "ID")
        for _ in range(90):   # a rebuild still in flight (e.g. from an interrupted run): wait for it to settle
            if not exists or not os_cli("server", "show", slot.vm, "-f", "value", "-c", "OS-EXT-STS:task_state",
                                        check=False).strip() not in ("", "None"):
                break
            time.sleep(10)
        if exists:
            try:
                os_cli("server", "rebuild", "--image", image, "--wait", slot.vm)
            except RuntimeError as e:
                if slot.pinned_host:
                    raise RuntimeError(f"[{slot.name}] rebuild failed and slot is pinned to {slot.pinned_host}; "
                                       f"recreate it as admin (see docs/ (internal handover notes, not published)): {e}") from e
                os_cli("server", "delete", "--wait", slot.vm)
                exists = ""
        if not exists:
            if slot.pinned_host:
                raise RuntimeError(f"[{slot.name}] VM {slot.vm} missing; pinned slots must be created by an admin")
            os_cli("server", "create", "--flavor", slot.flavor, "--image", image, "--port", slot.port,
                   "--key-name", "spb-runner", "--wait", slot.vm)

    def stop(self, slot: "Slot") -> None:
        os_cli("server", "stop", slot.vm, check=False)

    def has_image(self, image: str) -> bool:
        return bool(os_cli("image", "list", "--name", image, "-f", "value", "-c", "ID", check=False))

    def _attach(self, op: str) -> str:
        r = subprocess.run(["bash", str(ROOT / "infra" / "net" / "host-attach.sh"), op], capture_output=True,
                           text=True)
        if r.returncode:
            raise RuntimeError(f"host-attach.sh {op}: {r.stderr[-800:]} {r.stdout[-800:]}")
        return r.stdout

    def host_up(self, slots, builders) -> str:
        return self._attach("up")

    def host_down(self) -> str:
        return self._attach("down")

    def host_status(self) -> str:
        return self._attach("status")
