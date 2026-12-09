"""Slot providers (see base.py). `get(cfg)` builds the provider named by cfg["kind"] (default "openstack")."""
from __future__ import annotations

from spb.providers.base import SlotProvider

KINDS = {"openstack": "spb.providers.openstack:OpenStackProvider",
         "libvirt": "spb.providers.libvirt:LibvirtProvider"}


def get(cfg: dict | None = None) -> SlotProvider:
    cfg = dict(cfg or {})
    kind = cfg.get("kind") or "openstack"
    if kind not in KINDS:
        raise KeyError(f"unknown slot provider {kind!r}; known: {sorted(KINDS)}")
    mod, _, cls = KINDS[kind].partition(":")
    import importlib
    return getattr(importlib.import_module(mod), cls)(cfg)


__all__ = ["SlotProvider", "get", "KINDS"]
