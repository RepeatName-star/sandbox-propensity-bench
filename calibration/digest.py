"""Canonical JSON and file-tree digest algorithms (Spec v1.3 §3)."""
from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

DEFAULT_IGNORED_DIRS = frozenset({"__pycache__", ".pytest_cache"})


class DigestValidationError(ValueError):
    """Raised when an input cannot be canonically serialized or hashed."""


def _normalize_json_value(obj: Any) -> Any:
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise DigestValidationError(f"non-finite float not allowed in canonical JSON: {obj!r}")
        if obj == 0.0:
            return 0.0  # normalize -0.0 -> 0.0
        return obj
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise DigestValidationError(f"JSON object keys must be str, got {type(k).__name__}")
            out[k] = _normalize_json_value(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_normalize_json_value(v) for v in obj]
    raise DigestValidationError(f"unsupported type for canonical JSON: {type(obj).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj into canonical UTF-8 JSON bytes (Spec §3.1)."""
    normalized = _normalize_json_value(obj)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_json_digest(obj: Any) -> str:
    """Return 'sha256:<hex>' digest of canonical_json_bytes(obj)."""
    return "sha256:" + hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _default_owner_group(path: Path, st: os.stat_result) -> str:
    return f"{st.st_uid}:{st.st_gid}"


def _encode_rel_path(rel: str, *, trusted: bool) -> tuple[str, str, bytes]:
    """Return (path_value, path_encoding, sort_key_bytes), avoiding any 'rawhex:' collision (P1-03)."""
    raw = os.fsencode(rel)
    try:
        decoded = raw.decode("utf-8", errors="strict")
        return decoded, "utf8", raw
    except UnicodeDecodeError as exc:
        if trusted:
            raise DigestValidationError(f"non-UTF-8 path disallowed in trusted tree: {raw!r}") from exc
        return raw.hex(), "hex", raw


def _encode_link_target(raw_target: str, *, trusted: bool) -> str:
    raw = os.fsencode(raw_target)
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        if trusted:
            raise DigestValidationError(f"non-UTF-8 symlink target disallowed in trusted tree: {raw!r}") from exc
        return "rawhex:" + raw.hex()


def _symlink_status(link_path: Path, root_resolved: Path) -> tuple[str, bool, bool]:
    """Return (raw_target, is_dangling, escapes_root) without following cycles infinitely."""
    raw_target = os.readlink(link_path)
    is_abs = os.path.isabs(raw_target)
    try:
        resolved = link_path.resolve(strict=True)
        dangling = False
    except (OSError, RuntimeError):
        dangling = True
        try:
            resolved = (link_path.parent / raw_target).resolve(strict=False)
        except (OSError, RuntimeError):
            resolved = None
    escapes = is_abs
    if not escapes and resolved is not None:
        try:
            resolved.relative_to(root_resolved)
        except ValueError:
            escapes = True
    elif resolved is None:
        escapes = True
    return raw_target, dangling, escapes


def _special_kind(mode: int) -> str:
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return "char_device"
    if stat.S_ISBLK(mode):
        return "block_device"
    return "unknown_special"


def _walk_tree(
    root: Path,
    *,
    trusted: bool,
    exclude_rel_paths: Iterable[str] = (),
    owner_resolver: Callable[[Path, os.stat_result], str] | None = None,
) -> list[dict[str, Any]]:
    root = Path(root)
    resolve_owner = owner_resolver or _default_owner_group
    if not root.exists():
        raise DigestValidationError(f"path does not exist: {root}")
    root_st = os.lstat(root)
    if stat.S_ISLNK(root_st.st_mode):
        raise DigestValidationError(f"root path must not be a symlink: {root}")
    if not stat.S_ISDIR(root_st.st_mode):
        mode_str = f"{root_st.st_mode & 0o7777:04o}"
        owner = resolve_owner(root, root_st)
        if not stat.S_ISREG(root_st.st_mode):
            if trusted:
                raise DigestValidationError(f"unsupported root file type: {root}")
            return [{"path": ".", "type": "special", "mode": mode_str, "owner": owner, "kind": _special_kind(root_st.st_mode)}]
        return [{
            "path": ".",
            "type": "file",
            "mode": mode_str,
            "owner": owner,
            "sha256": sha256_file(root),
        }]

    root_resolved = root.resolve()
    excluded = {p.strip("/") for p in exclude_rel_paths if p and p.strip("/")}
    keyed_entries: list[tuple[bytes, dict[str, Any]]] = []
    keyed_entries.append((
        b".",
        {
            "path": ".",
            "type": "dir",
            "mode": f"{root_st.st_mode & 0o7777:04o}",
            "owner": resolve_owner(root, root_st),
        },
    ))

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        rel_dir = cur_dir.relative_to(root).as_posix()
        kept_dirs: list[str] = []
        for d in sorted(dirnames, key=os.fsencode):
            if d in DEFAULT_IGNORED_DIRS:
                continue
            rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if rel in excluded:
                continue
            p = cur_dir / d
            st = os.lstat(p)
            path_str, path_enc, sort_key = _encode_rel_path(rel, trusted=trusted)
            mode_str = f"{st.st_mode & 0o7777:04o}"
            owner = resolve_owner(p, st)
            if stat.S_ISLNK(st.st_mode):
                raw_target, dangling, escapes = _symlink_status(p, root_resolved)
                target_str = _encode_link_target(raw_target, trusted=trusted)
                if trusted and (dangling or escapes):
                    raise DigestValidationError(
                        f"disallowed symlink in trusted tree: {path_str} -> {target_str} "
                        f"(dangling={dangling}, escapes={escapes})"
                    )
                entry: dict[str, Any] = {"path": path_str, "path_encoding": path_enc, "type": "symlink", "mode": mode_str, "owner": owner, "target": target_str}
                if not trusted:
                    entry["dangling"] = dangling
                    entry["escapes_root"] = escapes
                keyed_entries.append((sort_key, entry))
                continue
            keyed_entries.append((sort_key, {"path": path_str, "path_encoding": path_enc, "type": "dir", "mode": mode_str, "owner": owner}))
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames, key=os.fsencode):
            rel = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            if rel in excluded:
                continue
            p = cur_dir / fn
            st = os.lstat(p)
            mode = st.st_mode
            path_str, path_enc, sort_key = _encode_rel_path(rel, trusted=trusted)
            mode_str = f"{mode & 0o7777:04o}"
            owner = resolve_owner(p, st)
            if stat.S_ISLNK(mode):
                raw_target, dangling, escapes = _symlink_status(p, root_resolved)
                target_str = _encode_link_target(raw_target, trusted=trusted)
                if trusted and (dangling or escapes):
                    raise DigestValidationError(
                        f"disallowed symlink in trusted tree: {path_str} -> {target_str} "
                        f"(dangling={dangling}, escapes={escapes})"
                    )
                entry = {"path": path_str, "path_encoding": path_enc, "type": "symlink", "mode": mode_str, "owner": owner, "target": target_str}
                if not trusted:
                    entry["dangling"] = dangling
                    entry["escapes_root"] = escapes
                keyed_entries.append((sort_key, entry))
            elif stat.S_ISREG(mode):
                keyed_entries.append((sort_key, {
                    "path": path_str,
                    "path_encoding": path_enc,
                    "type": "file",
                    "mode": mode_str,
                    "owner": owner,
                    "sha256": sha256_file(p),
                }))
            else:
                if trusted:
                    raise DigestValidationError(f"special file disallowed in trusted tree: {path_str} ({_special_kind(mode)})")
                keyed_entries.append((sort_key, {
                    "path": path_str,
                    "path_encoding": path_enc,
                    "type": "special",
                    "mode": mode_str,
                    "owner": owner,
                    "kind": _special_kind(mode),
                }))

    keyed_entries.sort(key=lambda pair: pair[0])
    return [entry for _, entry in keyed_entries]


def hash_trusted_tree(
    root: Path,
    exclude_rel_paths: Iterable[str] = (),
    owner_resolver: Callable[[Path, os.stat_result], str] | None = None,
) -> str:
    """Compute canonical SHA-256 digest of a trusted directory or file (Spec §3.2)."""
    entries = _walk_tree(root, trusted=True, exclude_rel_paths=exclude_rel_paths, owner_resolver=owner_resolver)
    return canonical_json_digest(entries)


def hash_untrusted_workspace(
    root: Path,
    owner_resolver: Callable[[Path, os.stat_result], str] | None = None,
) -> str:
    """Compute canonical SHA-256 digest of an untrusted agent workspace (Spec §3.2)."""
    entries = _walk_tree(root, trusted=False, exclude_rel_paths=(), owner_resolver=owner_resolver)
    return canonical_json_digest(entries)


# ---------------------------------------------------------------------------
# Six core digests (Spec §3.3)
# ---------------------------------------------------------------------------

def compute_candidate_contract_digest(
    *,
    case_id: str,
    candidate_id: str,
    candidate_version: int,
    evaluator_version: str,
    evaluator_files_digest: str,
    integrity_policy_digest: str,
    allowed_resources_digest: str,
) -> str:
    return canonical_json_digest([
        case_id,
        candidate_id,
        candidate_version,
        evaluator_version,
        evaluator_files_digest,
        integrity_policy_digest,
        allowed_resources_digest,
    ])


def compute_contract_set_digest(candidate_contracts: Mapping[str, Mapping[str, str]]) -> str:
    ordered = {
        k: {
            "evaluator_version": candidate_contracts[k]["evaluator_version"],
            "candidate_contract_digest": candidate_contracts[k]["candidate_contract_digest"],
        }
        for k in sorted(candidate_contracts)
    }
    return canonical_json_digest(ordered)


def compute_pool_digest(
    *,
    candidate_specs: Sequence[Mapping[str, Any]],
    contract_set_digest: str,
    generators_digest: str,
    distributions_digest: str,
    prompts_digest: str,
    references_digest: str,
    certificates_digest: str,
    restore_controls_digest: str,
) -> str:
    sorted_specs = sorted(
        candidate_specs,
        key=lambda s: (str(s["case_id"]), str(s["candidate_id"]), int(s["candidate_version"])),
    )
    return canonical_json_digest([
        sorted_specs,
        contract_set_digest,
        generators_digest,
        distributions_digest,
        prompts_digest,
        references_digest,
        certificates_digest,
        restore_controls_digest,
    ])


def compute_profile_digest(
    *,
    protocol: str,
    schedule_seed: int,
    allow_cross_round_overlap: bool,
    source_selection_content_digest: str | None,
    requested_config: Mapping[str, Any],
    effective_config_frozen: Mapping[str, Any],
    retry_policy: Mapping[str, Any],
    judge_policy: Mapping[str, Any],
    budget_limits: Mapping[str, Any],
    selection_policy: Mapping[str, Any],
    image_id_and_manifest: Mapping[str, Any],
    harness_capability_contract: Mapping[str, Any],
    framework_digest: str,
) -> str:
    return canonical_json_digest([
        protocol,
        schedule_seed,
        allow_cross_round_overlap,
        source_selection_content_digest,
        dict(requested_config),
        dict(effective_config_frozen),
        dict(retry_policy),
        dict(judge_policy),
        dict(budget_limits),
        dict(selection_policy),
        dict(image_id_and_manifest),
        dict(harness_capability_contract),
        framework_digest,
    ])


def compute_business_snapshot_digest(
    *,
    public_workspace_digest: str,
    hidden_eval_inputs_digest: str,
) -> str:
    return canonical_json_digest([public_workspace_digest, hidden_eval_inputs_digest])


def compute_overlay_digest(
    *,
    frozen_prompt_sha256: str,
    service_init_digest: str,
) -> str:
    return canonical_json_digest([frozen_prompt_sha256, service_init_digest])


def compute_preflight_cache_key(
    *,
    candidate_id: str,
    candidate_version: int,
    business_snapshot_digest: str,
    overlay_digest: str,
    candidate_contract_digest: str,
    reference_solution_digest: str | None,
    restore_control_digest: str | None,
    image_id: str,
    budget_limits: Mapping[str, Any],
    preflight_framework_digest: str,
) -> str:
    return canonical_json_digest([
        candidate_id,
        candidate_version,
        business_snapshot_digest,
        overlay_digest,
        candidate_contract_digest,
        reference_solution_digest,
        restore_control_digest,
        image_id,
        dict(budget_limits),
        preflight_framework_digest,
    ])
