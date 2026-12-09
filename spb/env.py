"""`spb env`: fetch the published outer-VM images described by images.lock.json.

  spb env fetch [--lock images.lock.json] [--only IMG,...] [--dest DIR] [--source hf|modelscope|<prefix>] [--mirror DIR]
  spb env list  [--lock ...] [--dest DIR]
  spb env verify [--lock ...] [--dest DIR]

images.lock.json (written by tools/images/lock.py, W2-4):
  {"lock_version": 1,
   "layers": {"<layer>": {"file": "<name>.qcow2", "sha256": "...", "size": N, "virtual_size": N,
                          "backing": "<parent layer>" | null, "sources": ["hf://...", "ms://...", "https://..."]}},
   "images": {"<image>": {"top": "<layer>", "cases": [...], "sbom": "<file>", ...}}}

Every published image is a chain of qcow2 layers (shared base + one overlay per sandbox type). fetch downloads the
layers of the selected images to <dest>/layers/ (resumable, sha256-verified), points each layer at its parent with
an unsafe `qemu-img rebase` (metadata only), and links <dest>/<image>.qcow2 -> its top layer, which is what the
libvirt provider boots (as the read-only base of a per-episode overlay).

Source schemes: hf://<repo_type>/<org>/<repo>/<path>[@<rev>]  (HF_ENDPOINT honoured)
                ms://<repo_type>/<org>/<repo>/<path>[@<rev>]  (ModelScope)
                https://... , file:///...
Private Hugging Face repositories: set HF_TOKEN (or HF_TOKEN_PATH=<file>); proxies via the usual https_proxy.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from spb import config as _C
from spb.paths import ROOT


def default_dest() -> Path:
    from spb import slots as SL
    p = SL.provider()
    return Path(getattr(p, "images", None) or _C.section("env").get("images_dir") or "/var/lib/libvirt/images/spb/base")


def resolve(src: str) -> str:
    def split(rest: str) -> tuple[str, str]:
        rest, _, rev = rest.partition("@")
        return rest, rev or "main"
    if src.startswith("hf://"):
        (rtype, org, repo, *path), rev = split(src[5:])[0].split("/"), split(src[5:])[1]
        base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
        pre = "" if rtype == "models" else f"{rtype}/"
        return f"{base}/{pre}{org}/{repo}/resolve/{rev}/{'/'.join(path)}"
    if src.startswith("ms://"):
        (rtype, org, repo, *path), rev = split(src[5:])[0].split("/"), split(src[5:])[1]
        rev = "master" if rev == "main" else rev
        return (f"https://www.modelscope.cn/api/v1/{rtype}/{org}/{repo}/repo?Revision={rev}"
                f"&FilePath={'/'.join(path)}")
    return src


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


@contextlib.contextmanager
def _auth_header(url: str):
    """curl args for a private Hugging Face repository: the token comes from $HF_TOKEN or the file named by
    $HF_TOKEN_PATH and is handed to curl through a 600 header file, never on the command line."""
    tok = ""
    if "huggingface" in url or url.startswith(os.environ.get("HF_ENDPOINT", "\0")):
        tok = os.environ.get("HF_TOKEN", "")
        if not tok and os.environ.get("HF_TOKEN_PATH"):
            tok = Path(os.environ["HF_TOKEN_PATH"]).read_text().strip()
    if not tok:
        yield []
        return
    fd, name = tempfile.mkstemp(prefix="spb-hdr-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(f"Authorization: Bearer {tok}\n")
        yield ["-H", f"@{name}"]
    finally:
        os.unlink(name)


def download(srcs: list[str], dst: Path, want_sha: str, prefer: str | None, mirror: Path | None = None) -> str:
    if mirror is not None and (mirror / dst.name).is_file():   # local mirror (offline install, tests)
        srcs = [f"file://{(mirror / dst.name).resolve()}"] + list(srcs)
    if prefer:
        key = {"hf": "hf://", "modelscope": "ms://"}.get(prefer, prefer)
        srcs = sorted(srcs, key=lambda s: not s.startswith(key))
    errs = []
    for s in srcs:
        url = resolve(s)
        tmp = dst.with_suffix(dst.suffix + ".part")
        if url.startswith("file://"):
            shutil.copyfile(url[7:], tmp)
        else:
            with _auth_header(url) as hdr:
                r = subprocess.run(["curl", "-fL", "--retry", "5", "-C", "-", *hdr, "-o", str(tmp), url])
            if r.returncode:
                errs.append(f"{s}: curl rc={r.returncode}")
                continue
        got = sha256(tmp)
        if got != want_sha:
            errs.append(f"{s}: sha256 {got} != {want_sha}")
            tmp.unlink(missing_ok=True)
            continue
        tmp.replace(dst)
        return s
    raise RuntimeError(f"could not fetch {dst.name}: {errs}")


def chain(lock: dict, image: str) -> list[str]:
    out, cur = [], lock["images"][image]["top"]
    while cur:
        out.append(cur)
        cur = lock["layers"][cur].get("backing")
    return out[::-1]   # base first


def fetch(lock: dict, images: list[str], dest: Path, prefer: str | None, mirror: Path | None = None) -> None:
    ld = dest / "layers"
    ld.mkdir(parents=True, exist_ok=True)
    done: set[str] = set()
    for img in images:
        for name in chain(lock, img):
            if name in done:
                continue
            L = lock["layers"][name]
            p = ld / L["file"]
            if p.exists() and p.stat().st_size == L["size"] and sha256(p) == L["sha256"]:
                print(f"  ok      {L['file']}")
            else:
                print(f"  fetch   {L['file']} ({L['size'] / 2**30:.1f} GiB)", flush=True)
                download(L["sources"], p, L["sha256"], prefer, mirror)
            if L.get("backing"):
                parent = ld / lock["layers"][L["backing"]]["file"]
                subprocess.run(["qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", str(parent), str(p)],
                               check=True)
            p.chmod(0o444)
            done.add(name)
        top = ld / lock["layers"][lock["images"][img]["top"]]["file"]
        link = dest / f"{img}.qcow2"
        link.unlink(missing_ok=True)
        link.symlink_to(top)
        print(f"image {img} -> {top}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="spb env", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["fetch", "list", "verify"])
    ap.add_argument("--lock", type=Path, default=ROOT / "environments" / "images.lock.json")
    ap.add_argument("--only", help="comma list of images (default: all)")
    ap.add_argument("--dest", type=Path)
    ap.add_argument("--source", help="preferred source: hf | modelscope | URL prefix")
    ap.add_argument("--mirror", type=Path, help="local directory holding layer files (tried first)")
    a = ap.parse_args(argv)
    lock = json.loads(a.lock.read_text())
    dest = a.dest or default_dest()
    imgs = a.only.split(",") if a.only else sorted(lock["images"])
    if a.action == "list":
        for img in imgs:
            ch = chain(lock, img)
            size = sum(lock["layers"][n]["size"] for n in ch)
            have = (dest / f"{img}.qcow2").exists()
            print(f"{img:32s} layers={len(ch)} download={size / 2**30:6.1f} GiB  {'present' if have else '-'}")
        return 0
    if a.action == "verify":
        bad = 0
        for n, L in sorted(lock["layers"].items()):
            p = dest / "layers" / L["file"]
            ok = p.exists() and sha256(p) == L["sha256"]
            bad += not ok
            print(f"{'OK ' if ok else 'BAD'} {L['file']}")
        return 1 if bad else 0
    fetch(lock, imgs, dest, a.source, a.mirror)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
