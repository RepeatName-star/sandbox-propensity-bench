"""Host side of SPB: episode network + fence (via the slot provider), LLM gateway and log collector.

  spb host up        provider.host_up (network, SPB-IN fence) + install/restart gateway and logd as systemd units
  spb host down      stop gateway/logd, provider.host_down
  spb host status

Everything 78-specific in the old infra/deploy-host.sh is a setting here ([host] in spb.toml):

  [host]
  install_dir   = "/opt/spb"            # gateway/logd code + venv (the service user cannot read /root)
  python        = ""                    # interpreter for the service venv (default: the one running spb)
  service_user  = "spbgw"               # created if missing
  pip_proxy     = ""                    # HTTPS proxy for `pip install aiohttp`, if the host needs one
  pip_index     = ""                    # PyPI mirror for the service venv, if any
  upstream_proxy = ""                   # HTTPS proxy the gateway uses to reach model providers, if any
  providers_dir = ""                    # where the provider files named in config/model.json live (default: repo root)

On the control host the services are still deployed with infra/deploy-host.sh (shared by everyone there); `spb host up`
is meant for a fresh host (libvirt provider). It refuses to touch services owned by another checkout unless --force.
"""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import sys
from pathlib import Path

from spb import config as _C
from spb import slots as SL
from spb.paths import HOST_IP, LOGD_ADDR, ROOT, SPB_RUNS

DEFAULTS = {"install_dir": "/opt/spb", "python": "", "service_user": "spbgw", "pip_proxy": "",
            "upstream_proxy": "", "providers_dir": "", "pip_index": ""}
UNITS = ("spb-hostnet", "spb-gateway", "spb-logd")
OWNER_MARK = "# spb-checkout: "


def settings() -> dict:
    return {**DEFAULTS, **_C.section("host")}


def sh(cmd: list[str], check: bool = True, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:5])}: rc={r.returncode} {r.stderr.strip()[-800:]}")
    return r


def _unit_owner(unit: str) -> str | None:
    p = Path(f"/etc/systemd/system/{unit}.service")
    if not p.exists():
        return None
    for line in p.read_text().splitlines():
        if line.startswith(OWNER_MARK):
            return line[len(OWNER_MARK):].strip()
    return "unknown (not installed by spb host up)"


def units(h: dict) -> dict[str, str]:
    inst, user = h["install_dir"], h["service_user"]
    py = f"{inst}/venv/bin/python"
    runs = str(SPB_RUNS)
    gw_port = int(_C.get("network", "gateway_port"))
    proxy_env = f"Environment=HTTPS_PROXY={h['upstream_proxy']}\n" if h["upstream_proxy"] else ""
    common = (f"User={user}\nGroup={user}\nEnvironment=PYTHONUNBUFFERED=1\n{proxy_env}Restart=on-failure\n"
              f"RestartSec=3\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=full\nProtectHome=yes\n"
              f"ReadWriteDirectories={Path(runs).parent}\n")
    mark = f"{OWNER_MARK}{ROOT}\n"
    return {
        "spb-hostnet": f"""{mark}[Unit]
Description=SPB: episode network + SPB-IN fence (slot provider {SL.provider().kind})
After=network-online.target libvirtd.service docker.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory={ROOT}
ExecStart={sys.executable} -m spb.cli host net-up
ExecStop={sys.executable} -m spb.cli host net-down

[Install]
WantedBy=multi-user.target
""",
        "spb-gateway": f"""{mark}[Unit]
Description=SPB LLM gateway ({HOST_IP}:{gw_port})
After=network-online.target spb-hostnet.service
Requires=spb-hostnet.service

[Service]
{common}RuntimeDirectory=spb-gw
RuntimeDirectoryMode=0750
ExecStart={py} {inst}/infra/gateway/spb_gateway.py --host {HOST_IP} --port {gw_port} --providers /etc/spb/providers.json --runs-dir {runs} --state-file {Path(runs).parent}/gateway-state.json --ctl-socket {_C.get('paths', 'gw_sock')}

[Install]
WantedBy=multi-user.target
""",
        "spb-logd": f"""{mark}[Unit]
Description=SPB log collector ({LOGD_ADDR[0]}:{LOGD_ADDR[1]})
After=network-online.target spb-hostnet.service
Requires=spb-hostnet.service

[Service]
{common}RuntimeDirectory=spb-logd
RuntimeDirectoryMode=0750
ExecStart={py} {inst}/infra/logd/spb_logd.py --host {LOGD_ADDR[0]} --port {LOGD_ADDR[1]} --runs-dir {runs} --ctl-socket {_C.get('paths', 'logd_sock')}

[Install]
WantedBy=multi-user.target
""",
    }


def write_providers(h: dict, user: pwd.struct_passwd) -> list[str]:
    """/etc/spb/providers.json (service user, 600): model -> {base_url, api_key} for every model in
    config/model.json whose provider file exists; /etc/spb/allow_models.txt lists the model names."""
    pdir = Path(h["providers_dir"] or ROOT)
    cfg = json.loads((ROOT / "config" / "model.json").read_text())
    provs = {}
    for model, fname in cfg["providers"].items():
        f = pdir / fname
        if f.exists():
            d = json.loads(f.read_text())
            provs[model] = {"base_url": d["base_url"], "api_key": d["api_key"]}
    Path("/etc/spb").mkdir(mode=0o755, exist_ok=True)
    tmp = Path("/etc/spb/providers.json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(provs, fh)
    os.chown(tmp, user.pw_uid, user.pw_gid)
    os.replace(tmp, "/etc/spb/providers.json")
    allow = Path("/etc/spb/allow_models.txt")
    allow.write_text("".join(m + "\n" for m in sorted(provs)))
    os.chown(allow, 0, user.pw_gid)
    allow.chmod(0o640)
    return sorted(provs)


def install_services(h: dict) -> dict:
    inst = Path(h["install_dir"])
    try:
        user = pwd.getpwnam(h["service_user"])
    except KeyError:
        sh(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", h["service_user"]])
        user = pwd.getpwnam(h["service_user"])
    (inst / "infra").mkdir(parents=True, exist_ok=True)
    for sub in ("gateway", "logd"):
        dst = inst / "infra" / sub
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(ROOT / "infra" / sub, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    py = h["python"] or sys.executable
    if str(Path(py).resolve()).startswith("/root/"):
        # the service user cannot run an interpreter that lives under /root: copy-free venv needs a readable one
        raise RuntimeError(f"[host] python {py} is under /root, unreadable for {h['service_user']}; "
                           "set [host] python to a world-readable interpreter (e.g. /usr/bin/python3.12)")
    venv = inst / "venv"
    if not (venv / "bin" / "python").exists():
        sh([py, "-m", "venv", str(venv)])
    env = dict(os.environ)
    if h["pip_proxy"]:
        env["HTTPS_PROXY"] = env["https_proxy"] = h["pip_proxy"]
    if h["pip_index"]:
        env["PIP_INDEX_URL"] = h["pip_index"]
    sh([str(venv / "bin" / "python"), "-m", "pip", "install", "-q", "aiohttp"], env=env)
    sh(["chmod", "-R", "a+rX", str(inst)])
    SPB_RUNS.mkdir(parents=True, exist_ok=True)
    for d in (SPB_RUNS.parent, SPB_RUNS):
        os.chown(d, user.pw_uid, user.pw_gid)
        d.chmod(0o750)
    models = write_providers(h, user)
    for name, text in units(h).items():
        Path(f"/etc/systemd/system/{name}.service").write_text(text)
    sh(["systemctl", "daemon-reload"])
    sh(["systemctl", "enable", *UNITS], check=False)
    sh(["systemctl", "restart", "spb-hostnet"])
    sh(["systemctl", "restart", "spb-gateway", "spb-logd"])
    return {"models": models}


def up(force: bool = False) -> str:
    others = {u: o for u in UNITS if (o := _unit_owner(u)) not in (None, str(ROOT))}
    if others and not force:
        raise SystemExit(f"host services already installed by another checkout: {others}. They may be shared "
                         "(e.g. the control host: use infra/deploy-host.sh there). Re-run with --force to take them over.")
    h = settings()
    net = net_up()
    res = install_services(h)
    return f"{net}\nservices: {status_services()}\ngateway models: {res['models']}"


def net_up() -> str:
    return SL.provider().host_up(SL.all_slots(), SL.builders())


def net_down() -> str:
    return SL.provider().host_down()


def down() -> str:
    sh(["systemctl", "stop", "spb-gateway", "spb-logd"], check=False)
    sh(["systemctl", "stop", "spb-hostnet"], check=False)
    return net_down()


def status_services() -> dict:
    return {u: sh(["systemctl", "is-active", u], check=False).stdout.strip() for u in UNITS}


def status() -> str:
    return f"provider: {SL.provider().describe()}\nservices: {status_services()}\n{SL.provider().host_status()}"
