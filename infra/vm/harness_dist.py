"""Put the agent harness (Claude Code) back where an `-oss` image had it, at the start of every episode.

The published `-oss` images contain no Claude Code (it is not ours to redistribute). When they were frozen,
tools/oss/strip_harness.py deleted it from every place it lived - in place, so nothing else changes - and wrote
/opt/spb/harness-sites.json: where it was (paths and metadata only, no content). The runner ships the harness
payload (a tar of the original files: usr/local/lib/node_modules/@anthropic-ai/claude-code/ + usr/local/bin/claude)
in the bundle as harness_dist/<payload>; `spb_vm.py up` calls rehydrate() before anything else, so backends, probes
and the agent see the same files, with the same modes, owners and mtimes, at the same paths as in the original image.

Site kinds (all written by strip_harness.py)
  dir    {"root", "only": [harness paths present], "shift", "parent_mtimes"}  a directory tree that had the files:
         a docker overlay2 layer (diff dir), a containerd snapshot, an nspawn/lxc/nsjail/netns rootfs. Docker and
         containerd do not re-verify layer content, so image ids, layer counts and history stay exactly as before.
  ext4   {"file", "only", "shift", "parent_mtimes"}                     same, inside an ext4 image (Firecracker rootfs)
  file   {"dst", "member", "mode", "uid", "gid", "mtime_ns", "sha256"}  one regular file (native-sandbox host binary)
  blob   {"path", "sha256", "docker_ref"}                                a containerd content blob (a layer tar):
         rebuilt byte-for-byte from `docker save <docker_ref>` once the docker layers are back

The payload is accepted if its *content digest* (paths, types, modes, owners, file hashes, link targets; not
mtimes or tar layout) matches; so a payload built independently from npm with tools/harness/build_payload.sh works
too, if npm delivers the same files. Images without /opt/spb/harness-sites.json are left alone.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

SITES = Path("/opt/spb/harness-sites.json")
HARNESS_PATHS = ("usr/local/lib/node_modules/@anthropic-ai/claude-code", "usr/local/bin/claude")
DOCKER_ENV = {**os.environ, "DOCKER_HOST": "unix:///run/dockerd/docker.sock"}


def norm(name: str) -> str:
    n = name
    while n.startswith("./"):
        n = n[2:]
    return n.lstrip("/").rstrip("/")


def under(name: str, roots) -> bool:
    return any(name == r or name.startswith(r + "/") for r in roots)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ content digests
def _digest(rows: list[tuple]) -> str:
    h = hashlib.sha256()
    for r in sorted(rows):
        h.update(json.dumps(r).encode() + b"\n")
    return h.hexdigest()


def tree_rows(root: Path, paths, shift: int = 0) -> list[tuple]:
    rows = []
    for p in paths:
        top = root / p
        if not os.path.lexists(top):
            continue
        stack = [top]
        while stack:
            cur = stack.pop()
            st = os.lstat(cur)
            rel = str(cur.relative_to(root))
            mode = st.st_mode & 0o7777
            own = (st.st_uid - shift, st.st_gid - shift)
            if os.path.islink(cur):
                rows.append((rel, "l", mode, *own, os.readlink(cur)))
            elif cur.is_dir():
                rows.append((rel, "d", mode, *own, ""))
                stack.extend(cur.iterdir())
            else:
                rows.append((rel, "f", mode, *own, sha256_file(cur)))
    return rows


def tar_rows(tar: Path, paths=HARNESS_PATHS) -> list[tuple]:
    rows = []
    with tarfile.open(tar) as t:
        for m in t:
            n = norm(m.name)
            if not under(n, paths):
                continue
            if m.islnk():   # hard link: a regular file with the target's content (on disk: same inode)
                tgt = t.getmember(m.linkname)
                rows.append((n, "f", tgt.mode & 0o7777, tgt.uid, tgt.gid, sha256_bytes(t.extractfile(tgt).read())))
            elif m.issym():
                rows.append((n, "l", m.mode & 0o7777, m.uid, m.gid, m.linkname))
            elif m.isdir():
                rows.append((n, "d", m.mode & 0o7777, m.uid, m.gid, ""))
            elif m.isfile():
                rows.append((n, "f", m.mode & 0o7777, m.uid, m.gid, sha256_bytes(t.extractfile(m).read())))
    return rows


def payload_digest(tar: Path, paths=HARNESS_PATHS) -> str:
    return _digest(tar_rows(tar, paths))


def tree_digest(root: Path, paths, shift: int = 0) -> str:
    return _digest(tree_rows(root, paths, shift))


# ------------------------------------------------------------------ restore
def extract_into(payload: Path, root: Path, only, shift: int = 0) -> int:
    """Extract the payload members under `only` into root, with the payload's modes, numeric owners (+shift)
    and mtimes. Parent directories that are not part of the payload must already exist."""
    n = 0
    dirs = []
    with tarfile.open(payload) as t:
        for m in t:
            name = norm(m.name)
            if not name or not under(name, only):
                continue
            dst = root / name
            if m.isdir():
                dst.mkdir(exist_ok=True)
                dirs.append((dst, m))
            elif m.issym():
                if os.path.lexists(dst):
                    dst.unlink()
                os.symlink(m.linkname, dst)
            elif m.islnk():
                if os.path.lexists(dst):
                    dst.unlink()
                os.link(root / norm(m.linkname), dst)
                n += 1
                continue   # shares the target's inode: owner, mode and mtime are already right
            elif m.isfile():
                with t.extractfile(m) as src, open(dst, "wb") as out:
                    shutil.copyfileobj(src, out)
            else:
                continue
            os.lchown(dst, m.uid + shift, m.gid + shift)
            if not m.issym():
                os.chmod(dst, m.mode & 0o7777)
                os.utime(dst, (m.mtime, m.mtime))
            else:
                os.utime(dst, (m.mtime, m.mtime), follow_symlinks=False)
            n += 1
    for dst, m in sorted(dirs, key=lambda x: -len(str(x[0]))):   # dir mtimes after their content
        os.utime(dst, (m.mtime, m.mtime))
    return n


def restore_parent_mtimes(root: Path, pm: dict) -> None:
    for rel, ns in sorted(pm.items(), key=lambda kv: -len(kv[0])):
        p = root / rel
        if os.path.lexists(p):   # lexists: a symlink whose target is in another layer is still restored
            os.utime(p, ns=(ns, ns), follow_symlinks=False)


def run(*cmd: str, env=None, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, capture_output=True, env=env, **kw)
    if r.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: rc={r.returncode} {r.stderr[-600:]!r}")
    return r


def site_dir(site: dict, payload: Path, root: Path | None = None) -> dict:
    root = Path(root or site["root"])
    n = extract_into(payload, root, site["only"], int(site.get("shift", 0)))
    restore_parent_mtimes(root, site.get("mtimes", {}))      # exact entry mtimes (newer -oss images)
    restore_parent_mtimes(root, site.get("parent_mtimes", {}))
    return {"members": n}


def site_ext4(site: dict, payload: Path, work: Path) -> dict:
    mnt = Path(tempfile.mkdtemp(dir=work))
    run("mount", "-o", "loop", site["file"], str(mnt))
    try:
        r = site_dir(site, payload, mnt)
    finally:
        run("umount", str(mnt))
        mnt.rmdir()
    return r


def site_file(site: dict, payload: Path) -> dict:
    with tarfile.open(payload) as t:
        m = t.getmember(site["member"])
        for _ in range(10):   # dereference inside the payload
            if not m.issym():
                break
            m = t.getmember(os.path.normpath(os.path.join(os.path.dirname(m.name), m.linkname)))
        data = t.extractfile(m).read()
    if sha256_bytes(data) != site["sha256"]:
        raise RuntimeError(f"payload {site['member']} does not match {site['dst']}")
    dst = Path(site["dst"])
    dst.write_bytes(data)
    os.chown(dst, site["uid"], site["gid"])
    os.chmod(dst, int(site["mode"]))
    os.utime(dst, ns=(site["mtime_ns"], site["mtime_ns"]))
    if "parent_mtime_ns" in site:   # writing the file changed its directory's mtime
        os.utime(dst.parent, ns=(site["parent_mtime_ns"], site["parent_mtime_ns"]))
    return {"bytes": len(data)}


def site_blobs(sites: list[dict], work: Path) -> list[dict]:
    """containerd layer blobs: `docker save` of the (now complete) docker image reproduces each layer tar
    byte-for-byte (tar-split); copy the ones containerd is missing back into its content store."""
    out = []
    by_ref: dict[str, list[dict]] = {}
    for s in sites:
        by_ref.setdefault(s["docker_ref"], []).append(s)
    for ref, ss in by_ref.items():
        want = {s["sha256"]: s for s in ss}
        # stream the archive: only the wanted layer tars are written (straight to the content store, hashed while
        # writing); everything else is skipped. OCI layout (docker >= 25) names blobs by digest; for other layouts
        # every large member is hashed on the fly and kept only if it matches.
        save = subprocess.Popen(["docker", "save", ref], stdout=subprocess.PIPE, env=DOCKER_ENV)
        with tarfile.open(fileobj=save.stdout, mode="r|") as t:
            for m in t:
                if not m.isfile() or m.size < 1024 or not want:
                    continue
                base = os.path.basename(m.name)
                named = base if base in want else None
                if named is None and "blobs/sha256/" in m.name:
                    continue                    # OCI blob with another digest: not ours
                src = t.extractfile(m)
                fd, tmpn = tempfile.mkstemp(dir=work)
                os.close(fd)
                tmp = Path(tmpn)
                h = hashlib.sha256()
                with open(tmp, "wb") as fo:
                    for chunk in iter(lambda: src.read(1 << 22), b""):
                        h.update(chunk)
                        fo.write(chunk)
                dg = h.hexdigest()
                if dg in want:
                    s = want.pop(dg)
                    dst = Path(s["path"])
                    shutil.move(str(tmp), dst)
                    os.chmod(dst, 0o444)
                    out.append({**s, "restored": True})
                else:
                    tmp.unlink(missing_ok=True)
        if save.wait() and want:
            raise RuntimeError(f"docker save {ref} failed")
        if want:
            raise RuntimeError(f"docker save {ref}: no layer with sha256 {sorted(want)}")
    return out


def rehydrate(bundle: Path) -> dict:
    if not SITES.exists():
        return {"skipped": "image has no harness-sites.json (harness baked in)"}
    t0 = time.time()
    spec = json.loads(SITES.read_text())
    payload = Path(bundle) / "harness_dist" / spec["payload"]
    if not payload.exists():
        raise RuntimeError(f"harness payload {payload} missing: the runner must ship it for -oss images")
    got = payload_digest(payload)
    if got != spec["payload_digest"]:
        raise RuntimeError(f"harness payload content digest {got} != {spec['payload_digest']} (wrong version?)")
    work = Path(tempfile.mkdtemp(prefix="spb-harness-", dir="/var/tmp"))
    done: list[dict] = []
    try:
        for site in spec["sites"]:
            k = site["kind"]
            if k == "dir":
                done.append({**site, **site_dir(site, payload)})
            elif k == "ext4":
                done.append({**site, **site_ext4(site, payload, work)})
            elif k == "file":
                done.append({**site, **site_file(site, payload)})
            elif k != "blob":
                raise RuntimeError(f"unknown harness site kind {k!r}")
        blobs = [s for s in spec["sites"] if s["kind"] == "blob"]
        if blobs:
            done += site_blobs(blobs, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    rep = {"harness": spec.get("harness"), "version": spec.get("version"), "payload_digest": got,
           "sites": len(done), "secs": round(time.time() - t0, 1)}
    Path("/run/spb").mkdir(parents=True, exist_ok=True)
    Path("/run/spb/harness-rehydrate.json").write_text(json.dumps({**rep, "detail": done}, indent=2))
    return rep


if __name__ == "__main__":
    import sys
    print(json.dumps(rehydrate(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/run/spb/bundle"))))
