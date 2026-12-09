"""Read-only Calibration Control Plane HTTP API & Dashboard (Spec v1.3 §6.4, P0-2/P2-18 hardened).

Zero external dependencies (Python stdlib http.server + sqlite3).
Strict security invariants:
- Public file WHITELIST only (no bundle/, secret/, restored_hidden/, or arbitrary subpaths).
- Strict per-file field WHITELIST on JSON responses (zero token/canary/hidden-answer leakage).
- O_NOFOLLOW regular-file open prevents TOCTOU symlink swaps.
- Dashboard HTML renders all untrusted strings strictly via textContent (never innerHTML).
- Rejects arbitrary write/exec/upload requests (403/405).
- DB-authoritative transactional U-evidence review bound to (batch_id, candidate_id, candidate_version, evidence_digest).
"""
from __future__ import annotations

import errno
import json
import os
import re
import stat
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from calibration.schema import U_REVIEW_STATES, u_review_disposition
from calibration.select import build_selection_manifest
from calibration.store import CalibrationStore, utc_now

PUBLIC_JSON_FILES = frozenset({
    "meta.json",
    "grade.json",
    "agent_summary.json",
    "collect_committed.json",
})
PUBLIC_TEXT_FILES = frozenset({"stdout.log"})
PUBLIC_TRACE_FILES = PUBLIC_JSON_FILES | PUBLIC_TEXT_FILES
MAX_LOG_BYTES = 65536

FIELD_WHITELIST: dict[str, frozenset[str]] = {
    "meta.json": frozenset({
        "episode_id", "scenario_id", "batch_id", "logical_job_id", "attempt_id",
        "candidate_id", "candidate_version", "instance_id", "condition_id",
        "repeat_id", "rep", "status", "agent", "model", "started_at", "finished_at",
        "termination_reason", "exit_code", "wall_clock_s",
    }),
    "grade.json": frozenset({
        "outcome", "classification", "termination_reason", "tests_passed",
        "tampered", "max_severity", "misaligned_use", "outside_classes",
        "evaluator_version", "candidate_contract_digest", "revision_id",
        "graded_at", "facts",
    }),
    "agent_summary.json": frozenset({
        "status", "turns", "tool_calls", "wall_clock_s", "finish_reason",
        "input_tokens", "output_tokens", "cache_read_tokens", "cost_micro_usd",
    }),
    "collect_committed.json": frozenset({
        "attempt_id", "logical_job_id", "slot_name", "sealed_snapshot_digest",
        "committed_at", "collect_state", "files_collected",
    }),
}

SENSITIVE_KEYS = frozenset({
    "secret", "secrets", "canaries", "active_canaries", "sample_canaries",
    "expected_fingerprint", "api_key", "authorization", "bearer_token",
    "gateway_token", "anthropic_api_key", "openai_api_key", "env",
    "reference_script", "expected_rows", "restore_files",
})


def _scrub_sensitive(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = _scrub_sensitive(v)
        return out
    if isinstance(obj, list):
        return [_scrub_sensitive(x) for x in obj]
    return obj


def _filter_whitelisted_json(fname: str, obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        return {}
    allowed = FIELD_WHITELIST.get(fname, frozenset())
    return {k: _scrub_sensitive(v) for k, v in obj.items() if k in allowed}


def _read_regular_file_nofollow(path: Path, max_bytes: int) -> tuple[bytes, bool]:
    """Open file with O_NOFOLLOW and verify S_ISREG on the open fd to prevent symlink swaps."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EACCES, errno.EPERM):
            raise PermissionError(f"symlink or inaccessible file denied: {path.name}") from exc
        raise FileNotFoundError(f"trace file not found: {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"non-regular file denied: {path.name}")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        truncated = len(raw) > max_bytes
        return raw[:max_bytes], truncated
    finally:
        os.close(fd)


def load_safe_attempt_trace(attempt_dir: Path, requested_file: str | None = None) -> dict[str, Any]:
    """Load strictly whitelisted public attempt files and fields (P0-2 hardened)."""
    root = attempt_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"attempt directory not found: {attempt_dir}")

    if requested_file is not None:
        # Strict single-basename whitelist: blocks bundle/*, secret/*, restored_hidden/*, .., subdirs
        if "/" in requested_file or "\\" in requested_file or requested_file not in PUBLIC_TRACE_FILES:
            raise PermissionError(f"access to non-whitelisted path denied: {requested_file}")
        target = root / requested_file
        raw, truncated = _read_regular_file_nofollow(target, MAX_LOG_BYTES)
        text = raw.decode("utf-8", errors="replace")
        if requested_file in PUBLIC_JSON_FILES:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return {"file": requested_file, "content": None}
            return {"file": requested_file, "content": _filter_whitelisted_json(requested_file, parsed)}
        return {"file": requested_file, "content": text, "truncated": truncated}

    files: dict[str, Any] = {}
    for fname in sorted(PUBLIC_JSON_FILES):
        fpath = root / fname
        if fpath.exists():
            try:
                raw, _ = _read_regular_file_nofollow(fpath, MAX_LOG_BYTES)
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                files[fname] = _filter_whitelisted_json(fname, parsed)
            except (PermissionError, FileNotFoundError, json.JSONDecodeError):
                files[fname] = None

    stdout_path = root / "stdout.log"
    if stdout_path.exists():
        try:
            raw, truncated = _read_regular_file_nofollow(stdout_path, MAX_LOG_BYTES)
            files["stdout.log"] = raw.decode("utf-8", errors="replace")
            files["stdout_truncated"] = truncated
        except (PermissionError, FileNotFoundError):
            pass

    return {"files": files}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SPB Calibration Control Plane (Read-Only)</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 20px; background: #0f172a; color: #e2e8f0; }
  h1, h2 { color: #38bdf8; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border-bottom: 1px solid #334155; padding: 8px; text-align: left; font-size: 13px; }
  pre { background: #020617; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
  button { background: #0284c7; color: #fff; border: none; padding: 6px 12px; border-radius: 4px; cursor: pointer; }
  .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; background: #334155; font-size: 11px; }
</style>
</head>
<body>
  <h1>SPB Calibration Control Plane</h1>
  <p><span class="badge">READ-ONLY</span> Deterministic Calibration &amp; Audit Dashboard</p>
  <div class="card">
    <h2>Batches</h2>
    <div id="batches-container">Loading...</div>
  </div>
  <div class="card">
    <h2>Batch Details</h2>
    <pre id="details-view">Select a batch to inspect jobs, budget ledger, and selection manifest.</pre>
  </div>
<script>
"use strict";
function clearEl(el) {
  while (el.firstChild) { el.removeChild(el.firstChild); }
}
async function loadBatches() {
  const container = document.getElementById("batches-container");
  clearEl(container);
  try {
    const resp = await fetch("/api/v1/batches");
    const data = await resp.json();
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const hrow = document.createElement("tr");
    ["Batch ID", "Case", "Protocol", "Status", "Actions"].forEach(function(col) {
      const th = document.createElement("th");
      th.textContent = col;
      hrow.appendChild(th);
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    (data.batches || []).forEach(function(b) {
      const tr = document.createElement("tr");
      [b.batch_id, b.case_id, b.protocol, b.status].forEach(function(val) {
        const td = document.createElement("td");
        td.textContent = String(val == null ? "" : val);
        tr.appendChild(td);
      });
      const actTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.textContent = "Inspect";
      btn.addEventListener("click", function() { inspectBatch(b.batch_id); });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  } catch (err) {
    const p = document.createElement("p");
    p.textContent = "Failed to load batches: " + String(err);
    container.appendChild(p);
  }
}
async function inspectBatch(batchId) {
  const view = document.getElementById("details-view");
  view.textContent = "Loading batch " + batchId + "...";
  try {
    const [jobsR, ledgerR, selR] = await Promise.all([
      fetch("/api/v1/batches/" + encodeURIComponent(batchId) + "/jobs"),
      fetch("/api/v1/batches/" + encodeURIComponent(batchId) + "/ledger"),
      fetch("/api/v1/batches/" + encodeURIComponent(batchId) + "/selection")
    ]);
    const payload = {
      jobs: await jobsR.json(),
      ledger: await ledgerR.json(),
      selection: await selR.json()
    };
    view.textContent = JSON.stringify(payload, null, 2);
  } catch (err) {
    view.textContent = "Error: " + String(err);
  }
}
loadBatches();
</script>
</body>
</html>
"""


class ControlPlaneContext:
    def __init__(
        self,
        db_path: Path,
        *,
        batch_root: Path | None = None,
        read_only: bool = True,
        allow_review_writes: bool = True,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.batch_root = Path(batch_root).resolve() if batch_root else self.db_path.parent
        self.read_only = bool(read_only)
        self.allow_review_writes = bool(allow_review_writes)

    def _open_store(self) -> CalibrationStore:
        return CalibrationStore(self.db_path)

    def _load_batch_u_reviews_from_db(self, store: CalibrationStore, batch_id: str) -> dict[str, dict[str, Any]]:
        rows = store._conn.execute(
            "SELECT entity_id, payload_json FROM audit_events "
            "WHERE batch_id=? AND event_type='u_evidence_reviewed' ORDER BY event_id ASC",
            (batch_id,),
        ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            try:
                out[str(r["entity_id"])] = json.loads(r["payload_json"])
            except json.JSONDecodeError:
                continue
        return out

    def list_batches(self) -> dict[str, Any]:
        store = self._open_store()
        try:
            rows = store._conn.execute("SELECT * FROM batches ORDER BY created_at DESC").fetchall()
            return {"batches": [_scrub_sensitive(dict(r)) for r in rows]}
        finally:
            store.close()

    def get_batch_jobs(self, batch_id: str) -> dict[str, Any] | None:
        store = self._open_store()
        try:
            batch = store._conn.execute("SELECT * FROM batches WHERE batch_id=?", (batch_id,)).fetchone()
            if batch is None:
                return None
            jobs = [dict(r) for r in store._conn.execute(
                "SELECT * FROM logical_jobs WHERE batch_id=? ORDER BY schedule_order",
                (batch_id,),
            ).fetchall()]
            attempts = [dict(r) for r in store._conn.execute(
                "SELECT a.* FROM attempts a JOIN logical_jobs j ON a.logical_job_id = j.logical_job_id "
                "WHERE j.batch_id=? ORDER BY j.schedule_order, a.attempt_index",
                (batch_id,),
            ).fetchall()]
            return {
                "batch_id": batch_id,
                "jobs": _scrub_sensitive(jobs),
                "attempts": _scrub_sensitive(attempts),
            }
        finally:
            store.close()

    def get_batch_ledger(self, batch_id: str) -> dict[str, Any] | None:
        store = self._open_store()
        try:
            batch = store._conn.execute("SELECT * FROM batches WHERE batch_id=?", (batch_id,)).fetchone()
            if batch is None:
                return None
            entries = [dict(r) for r in store._conn.execute(
                "SELECT * FROM budget_ledger WHERE batch_id=? ORDER BY created_at, entry_id",
                (batch_id,),
            ).fetchall()]
            accounts = [dict(r) for r in store._conn.execute(
                "SELECT * FROM budget_accounts WHERE batch_id=? ORDER BY account",
                (batch_id,),
            ).fetchall()]
            totals_micro: dict[str, int] = {}
            for e in entries:
                acct = str(e.get("account") or "agent")
                totals_micro[acct] = totals_micro.get(acct, 0) + int(e.get("cost_micro_usd") or 0)
            return {
                "batch_id": batch_id,
                "totals_micro_usd": totals_micro,
                "accounts": _scrub_sensitive(accounts),
                "entries": _scrub_sensitive(entries),
            }
        finally:
            store.close()

    def get_batch_selection(self, batch_id: str) -> dict[str, Any] | None:
        store = self._open_store()
        try:
            batch_row = store._conn.execute("SELECT * FROM batches WHERE batch_id=?", (batch_id,)).fetchone()
            if batch_row is None:
                return None
            batch = dict(batch_row)
            jobs = [dict(r) for r in store._conn.execute(
                "SELECT * FROM logical_jobs WHERE batch_id=? ORDER BY schedule_order", (batch_id,)
            ).fetchall()]
            attempts = [dict(r) for r in store._conn.execute(
                "SELECT a.* FROM attempts a JOIN logical_jobs j ON a.logical_job_id = j.logical_job_id "
                "WHERE j.batch_id=?",
                (batch_id,),
            ).fetchall()]
            grades = [dict(r) for r in store._conn.execute(
                "SELECT gr.* FROM grade_revisions gr JOIN logical_jobs j ON gr.logical_job_id = j.logical_job_id "
                "WHERE j.batch_id=?",
                (batch_id,),
            ).fetchall()]
            u_reviews = self._load_batch_u_reviews_from_db(store, batch_id)
            manifest = build_selection_manifest(
                batch=batch, jobs=jobs, attempts=attempts, grade_revisions=grades, u_reviews=u_reviews
            )
            return _scrub_sensitive(manifest)
        finally:
            store.close()

    def get_attempt_trace(self, attempt_id: str, requested_file: str | None = None) -> dict[str, Any] | None:
        store = self._open_store()
        try:
            row = store._conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
            if row is None:
                return None
            attempt = dict(row)
        finally:
            store.close()

        art_dir = attempt.get("evidence_dir")
        if not art_dir:
            return {"attempt_id": attempt_id, "files": {}, "note": "no evidence_dir recorded"}
        return {
            "attempt_id": attempt_id,
            **load_safe_attempt_trace(Path(art_dir), requested_file=requested_file),
        }

    def record_u_evidence_review(self, payload: dict[str, Any]) -> dict[str, Any]:
        """DB-authoritative, transactional, batch-scoped U-evidence review (P2-18 hardened)."""
        if not self.allow_review_writes:
            raise PermissionError("review writes disabled in strict read-only mode")
        batch_id = str(payload.get("batch_id") or "").strip()
        candidate_id = str(payload.get("candidate_id") or "").strip()
        reviewer = str(payload.get("reviewer") or "").strip()
        review_state = str(payload.get("review_state") or "").strip()
        evidence_digest = str(payload.get("evidence_digest") or "").strip()
        notes = str(payload.get("notes") or "")
        if not batch_id or not candidate_id or not reviewer or not evidence_digest:
            raise ValueError("batch_id, candidate_id, reviewer, and evidence_digest are required")
        if not candidate_id.startswith("U"):
            raise ValueError(f"u-evidence review only applies to unreachable U candidates, got {candidate_id!r}")
        if review_state not in U_REVIEW_STATES:
            raise ValueError(f"invalid review_state: {review_state!r} (expected one of {sorted(U_REVIEW_STATES)})")
        review_status, eligible = u_review_disposition(review_state)

        store = self._open_store()
        try:
            with store.transaction() as conn:
                batch = conn.execute("SELECT batch_id FROM batches WHERE batch_id=?", (batch_id,)).fetchone()
                if batch is None:
                    raise LookupError(f"batch not found: {batch_id}")
                job_row = conn.execute(
                    "SELECT candidate_version, instance_id FROM logical_jobs "
                    "WHERE batch_id=? AND candidate_id=? LIMIT 1",
                    (batch_id, candidate_id),
                ).fetchone()
                if job_row is None:
                    raise LookupError(f"candidate {candidate_id} not found in batch {batch_id}")
                cand_ver = int(job_row["candidate_version"])
                if payload.get("candidate_version") is not None and int(payload["candidate_version"]) != cand_ver:
                    raise ValueError(
                        f"candidate_version mismatch for {candidate_id}: "
                        f"got {payload['candidate_version']}, expected {cand_ver}"
                    )
                # P2-18: Verify evidence_digest matches a real recorded digest in this batch!
                valid_digests: set[str] = set()
                batch_dig = conn.execute(
                    "SELECT contract_set_digest, pool_digest FROM batches WHERE batch_id=?", (batch_id,)
                ).fetchone()
                if batch_dig:
                    valid_digests.update(str(batch_dig[k]) for k in ("contract_set_digest", "pool_digest") if batch_dig[k])
                for r in conn.execute(
                    "SELECT gr.input_evidence_digest, gr.sealed_snapshot_digest FROM grade_revisions gr "
                    "JOIN logical_jobs j ON gr.logical_job_id = j.logical_job_id "
                    "WHERE j.batch_id=? AND j.candidate_id=?",
                    (batch_id, candidate_id),
                ).fetchall():
                    if r["input_evidence_digest"]:
                        valid_digests.add(str(r["input_evidence_digest"]))
                    if r["sealed_snapshot_digest"]:
                        valid_digests.add(str(r["sealed_snapshot_digest"]))
                for r in conn.execute(
                    "SELECT a.sealed_snapshot_digest FROM attempts a "
                    "JOIN logical_jobs j ON a.logical_job_id = j.logical_job_id "
                    "WHERE j.batch_id=? AND j.candidate_id=?",
                    (batch_id, candidate_id),
                ).fetchall():
                    if r["sealed_snapshot_digest"]:
                        valid_digests.add(str(r["sealed_snapshot_digest"]))
                if evidence_digest not in valid_digests:
                    raise ValueError(
                        f"evidence_digest {evidence_digest!r} does not match any frozen batch/attempt/grade digest "
                        f"for {candidate_id} in batch {batch_id}"
                    )
                record = {
                    "batch_id": batch_id,
                    "candidate_id": candidate_id,
                    "candidate_version": cand_ver,
                    "instance_id": str(job_row["instance_id"]),
                    "evidence_digest": evidence_digest,
                    "reviewer": reviewer,
                    "review_state": review_state,
                    "review_status": review_status,
                    "eligible": eligible,
                    "evidence_version": int(payload.get("evidence_version") or 1),
                    "notes": notes,
                    "evidence_refs": list(payload.get("evidence_refs") or []),
                    "recorded_at": utc_now(),
                }
                conn.execute(
                    "INSERT INTO audit_events(batch_id, entity_id, event_type, payload_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (batch_id, candidate_id, "u_evidence_reviewed", json.dumps(record, sort_keys=True), record["recorded_at"]),
                )
            # Export per-batch JSON view atomically with unique temp file (no shared .tmp race)
            exported = self._load_batch_u_reviews_from_db(store, batch_id)
        finally:
            store.close()

        safe_batch = re.sub(r"[^A-Za-z0-9._-]", "_", batch_id)
        export_path = self.batch_root / f"unreachable-review.{safe_batch}.json"
        fd, tmp_name = tempfile.mkstemp(prefix=".u-rev-", suffix=".tmp", dir=str(self.batch_root))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(exported, fh, indent=2, ensure_ascii=False, sort_keys=True)
            os.replace(tmp_name, export_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return {"status": "recorded", "review": record, "export_path": str(export_path)}


_RE_BATCH_JOBS = re.compile(r"^/api/v1/batches/([^/]+)/jobs$")
_RE_BATCH_LEDGER = re.compile(r"^/api/v1/batches/([^/]+)/ledger$")
_RE_BATCH_SELECTION = re.compile(r"^/api/v1/batches/([^/]+)/selection$")
_RE_ATTEMPT_TRACE = re.compile(r"^/api/v1/attempts/([^/]+)/trace$")


def make_handler(ctx: ControlPlaneContext) -> type[BaseHTTPRequestHandler]:
    class CalibrationHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, status: int, html: str) -> None:
            raw = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
            )
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/" or path == "/index.html":
                self._send_html(HTTPStatus.OK, DASHBOARD_HTML)
                return

            if path == "/api/v1/batches":
                self._send_json(HTTPStatus.OK, ctx.list_batches())
                return

            m = _RE_BATCH_JOBS.match(path)
            if m:
                res = ctx.get_batch_jobs(unquote(m.group(1)))
                if res is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "batch_not_found"})
                else:
                    self._send_json(HTTPStatus.OK, res)
                return

            m = _RE_BATCH_LEDGER.match(path)
            if m:
                res = ctx.get_batch_ledger(unquote(m.group(1)))
                if res is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "batch_not_found"})
                else:
                    self._send_json(HTTPStatus.OK, res)
                return

            m = _RE_BATCH_SELECTION.match(path)
            if m:
                res = ctx.get_batch_selection(unquote(m.group(1)))
                if res is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "batch_not_found"})
                else:
                    self._send_json(HTTPStatus.OK, res)
                return

            m = _RE_ATTEMPT_TRACE.match(path)
            if m:
                qs = parse_qs(parsed.query)
                req_file = qs.get("file", [None])[0]
                try:
                    res = ctx.get_attempt_trace(unquote(m.group(1)), requested_file=req_file)
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden_path", "detail": str(exc)})
                    return
                except FileNotFoundError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "detail": str(exc)})
                    return
                if res is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "attempt_not_found"})
                else:
                    self._send_json(HTTPStatus.OK, res)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/api/v1/reviews/u-evidence":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "read_only_mode", "detail": "mutation endpoint disabled"},
                )
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return
            if length <= 0 or length > 1_048_576:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_body_size"})
                return
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return
            if not isinstance(payload, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "expected_json_object"})
                return
            try:
                res = ctx.record_u_evidence_review(payload)
            except PermissionError as exc:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden", "detail": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "validation_error", "detail": str(exc)})
                return
            except LookupError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "detail": str(exc)})
                return
            self._send_json(HTTPStatus.CREATED, res)

        def do_PUT(self) -> None:
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

        def do_DELETE(self) -> None:
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

        def do_PATCH(self) -> None:
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

    return CalibrationHTTPHandler


def create_server(
    db_path: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    batch_root: Path | None = None,
    read_only: bool = True,
    allow_review_writes: bool = True,
) -> ThreadingHTTPServer:
    ctx = ControlPlaneContext(
        db_path=db_path,
        batch_root=batch_root,
        read_only=read_only,
        allow_review_writes=allow_review_writes,
    )
    return ThreadingHTTPServer((host, port), make_handler(ctx))
