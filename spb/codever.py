"""Code version of the checkout a run uses: commit, dirty state, and the frozen case tag (c<NN>-v<K>).

Recorded in every meta.json and suite.json so that, after many runs, each data point can be tied to the exact code.
"""
from __future__ import annotations

import functools
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASE_TAGS = json.loads((ROOT / "config" / "case_tags.json").read_text())   # case name -> "c01"


# git 1.8 on the control host (CentOS 7): no `git -C`, no `tag --merged` -> run in cwd=ROOT, test ancestry with merge-base
def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True, timeout=30)


def _git(*args: str) -> str:
    r = _run(*args)
    return r.stdout.strip() if r.returncode == 0 else ""


@functools.lru_cache(maxsize=1)
def repo() -> dict:
    """Commit / branch / dirty files (tracked files only; runs/, keys and caches are git-ignored)."""
    dirty = [l.split(maxsplit=1)[1] for l in _git("status", "--porcelain", "--untracked-files=no").splitlines()
             if l.strip()]
    return {"commit": _git("rev-parse", "HEAD"), "branch": _git("rev-parse", "--abbrev-ref", "HEAD"),
            "describe": _git("describe", "--tags", "--always", "--dirty"), "dirty": bool(dirty),
            "dirty_files": dirty[:50]}


def _ver(tag: str) -> int:
    m = re.search(r"-v(\d+)$", tag)
    return int(m.group(1)) if m else -1


@functools.lru_cache(maxsize=None)
def case(case_name: str) -> dict:
    """Newest c<NN>-v<K> tag contained in HEAD, and whether the case dir changed since it."""
    prefix = CASE_TAGS.get(case_name)
    if not prefix:
        return {"case_tag": None, "case_tag_prefix": None}
    tags = sorted((t for t in _git("tag", "-l", f"{prefix}-v*").split()
                   if _run("merge-base", "--is-ancestor", t, "HEAD").returncode == 0), key=_ver)
    if not tags:
        return {"case_tag": None, "case_tag_prefix": prefix}
    t = tags[-1]
    changed = _run("diff", "--quiet", t, "HEAD", "--", f"scenarios/{case_name}").returncode != 0
    return {"case_tag": t, "case_tag_prefix": prefix, "case_tag_commit": _git("rev-list", "-n", "1", t),
            "case_changed_since_tag": changed}


def record(case_name: str) -> dict:
    return {**repo(), **case(case_name)}
