"""Host-side configuration: `spb.toml` + `SPB_*` environment overrides.

Lookup order for every key: environment variable > spb.toml > built-in default. The built-in defaults are the
values the control host has always used, so a checkout without spb.toml behaves exactly as before.

spb.toml is looked for at $SPB_CONFIG, else <repo root>/spb.toml, else ~/.spb/spb.toml. See spb.toml.example.

  [paths]
  secrets   = ".secrets"                  # relative paths are relative to the repo root
  runs      = "runs"
  raw_runs  = "/var/lib/spb/runs"         # gateway + logd raw data
  gw_sock   = "/run/spb-gw/gateway.sock"
  logd_sock = "/run/spb-logd/logd.sock"
  lock_dir  = "/var/lock"
  ssh_key   = ""                          # default: <secrets>/spb_runner

  [network]
  host_ip   = "10.199.77.1"               # host address on the episode network, as seen from the VM
  gateway_port = 18080
  logd_port    = 19500

  [slots]
  file      = "config/slots.json"
  provider  = ""                          # overrides slots.json "provider.kind" (openstack | libvirt)
"""
from __future__ import annotations

import functools
import os
from pathlib import Path

try:   # py >= 3.11
    import tomllib
except ModuleNotFoundError:   # pragma: no cover
    tomllib = None

ROOT = Path(__file__).resolve().parents[1]

DEFAULTS: dict[str, dict] = {
    "paths": {"secrets": ".secrets", "runs": "runs", "raw_runs": "/var/lib/spb/runs",
              "gw_sock": "/run/spb-gw/gateway.sock", "logd_sock": "/run/spb-logd/logd.sock",
              "lock_dir": "/var/lock", "ssh_key": ""},
    "network": {"host_ip": "10.199.77.1", "gateway_port": 18080, "logd_port": 19500},
    "slots": {"file": "config/slots.json", "provider": ""},
}
# env var for each key: SPB_<SECTION>_<KEY>, plus short aliases for the common ones
ALIASES = {"SPB_SECRETS": ("paths", "secrets"), "SPB_RUNS": ("paths", "runs"), "SPB_RAW_RUNS": ("paths", "raw_runs"),
           "SPB_GW_SOCK": ("paths", "gw_sock"), "SPB_LOGD_SOCK": ("paths", "logd_sock"),
           "SPB_LOCK_DIR": ("paths", "lock_dir"), "SPB_SSH_KEY": ("paths", "ssh_key"),
           "SPB_HOST_IP": ("network", "host_ip"), "SPB_SLOTS_FILE": ("slots", "file"),
           "SPB_PROVIDER": ("slots", "provider")}


def config_file() -> Path | None:
    for p in (os.environ.get("SPB_CONFIG"), ROOT / "spb.toml", Path.home() / ".spb" / "spb.toml"):
        if p and Path(p).is_file():
            return Path(p)
    return None


@functools.lru_cache(maxsize=1)
def load() -> dict:
    cfg = {s: dict(v) for s, v in DEFAULTS.items()}
    f = config_file()
    if f is not None:
        if tomllib is None:
            raise RuntimeError(f"{f}: reading spb.toml needs Python >= 3.11")
        data = tomllib.loads(f.read_text())
        for sec, vals in data.items():
            if isinstance(vals, dict):
                cfg.setdefault(sec, {}).update(vals)
            else:
                cfg.setdefault("_top", {})[sec] = vals
    for sec, vals in cfg.items():
        for k in list(vals):
            ev = os.environ.get(f"SPB_{sec.upper()}_{k.upper()}")
            if ev is not None:
                vals[k] = type(vals[k])(ev) if isinstance(vals[k], int) and not isinstance(vals[k], bool) else ev
    for ev, (sec, k) in ALIASES.items():
        if os.environ.get(ev) is not None:
            cfg[sec][k] = os.environ[ev]
    return cfg


def get(section: str, key: str):
    return load()[section][key]


def path(section: str, key: str) -> Path:
    p = Path(os.path.expanduser(str(get(section, key))))
    return p if p.is_absolute() else ROOT / p


def section(name: str) -> dict:
    return dict(load().get(name, {}))
