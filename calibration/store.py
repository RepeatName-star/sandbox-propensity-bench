"""SQLite authoritative state store, cross-process slot flock, budget reservations, and audit log (Spec v1.3 §5)."""
from __future__ import annotations

import datetime as dt
import fcntl
import json
import sqlite3
import threading
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from calibration.schema import RETRYABLE_TERMINATION_REASONS

SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS batches (
  batch_id TEXT PRIMARY KEY,
  protocol TEXT NOT NULL,
  case_id TEXT NOT NULL,
  pool_digest TEXT NOT NULL,
  profile_digest TEXT NOT NULL,
  contract_set_digest TEXT NOT NULL,
  candidate_contracts_json TEXT NOT NULL,
  schedule_seed INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('planned','running','paused','completed','aborted')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS slot_leases (
  slot_name TEXT PRIMARY KEY,
  slot_fencing_token INTEGER NOT NULL DEFAULT 0 CHECK (slot_fencing_token >= 0),
  vm_generation INTEGER NOT NULL DEFAULT 0 CHECK (vm_generation >= 0),
  owner_worker_id TEXT,
  current_attempt_id TEXT REFERENCES attempts(attempt_id),
  state TEXT NOT NULL CHECK (state IN ('idle','leased','resetting','reconciling','quarantined')),
  lease_expires_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS logical_jobs (
  logical_job_id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL REFERENCES batches(batch_id),
  schedule_order INTEGER NOT NULL CHECK (schedule_order >= 0),
  candidate_id TEXT NOT NULL,
  candidate_version INTEGER NOT NULL CHECK (candidate_version >= 1),
  instance_id TEXT NOT NULL,
  condition_id TEXT NOT NULL,
  repeat_id INTEGER NOT NULL CHECK (repeat_id >= 1),
  state TEXT NOT NULL CHECK (state IN (
    'planned','setup_error','leased','running','collected','graded',
    'valid','infra_invalid','pending_review','retry_scheduled','cancelled'
  )),
  setup_retries_used INTEGER NOT NULL DEFAULT 0 CHECK (setup_retries_used BETWEEN 0 AND 2),
  max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1),
  attempts_used INTEGER NOT NULL DEFAULT 0 CHECK (attempts_used >= 0 AND attempts_used <= max_attempts),
  job_fencing_token INTEGER NOT NULL DEFAULT 0 CHECK (job_fencing_token >= 0),
  active_attempt_id TEXT,
  selected_attempt_id TEXT,
  UNIQUE (batch_id, candidate_id, instance_id, condition_id, repeat_id),
  UNIQUE (logical_job_id, candidate_id, candidate_version),
  FOREIGN KEY (active_attempt_id, logical_job_id) REFERENCES attempts(attempt_id, logical_job_id),
  FOREIGN KEY (selected_attempt_id, logical_job_id) REFERENCES attempts(attempt_id, logical_job_id)
);

CREATE TABLE IF NOT EXISTS attempts (
  attempt_id TEXT PRIMARY KEY,
  logical_job_id TEXT NOT NULL REFERENCES logical_jobs(logical_job_id),
  attempt_index INTEGER NOT NULL CHECK (attempt_index >= 1),
  job_fencing_token INTEGER NOT NULL CHECK (job_fencing_token >= 1),
  slot_name TEXT REFERENCES slot_leases(slot_name),
  slot_fencing_token INTEGER CHECK (slot_fencing_token >= 1),
  vm_generation INTEGER CHECK (vm_generation >= 0),
  launch_token TEXT NOT NULL UNIQUE,
  launch_state TEXT NOT NULL CHECK (launch_state IN ('launch_reserved','launch_confirmed','launch_unknown','confirmed_unstarted')),
  collect_state TEXT NOT NULL DEFAULT 'pending' CHECK (collect_state IN ('pending','remote_archive_ready','collect_committed','collect_failed_permanent')),
  retry_reason TEXT,
  started_at TEXT,
  finished_at TEXT,
  sealed_snapshot_digest TEXT,
  evidence_dir TEXT NOT NULL,
  UNIQUE (logical_job_id, attempt_index),
  UNIQUE (attempt_id, logical_job_id)
);

CREATE TABLE IF NOT EXISTS grade_revisions (
  revision_id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL,
  logical_job_id TEXT NOT NULL,
  candidate_id TEXT NOT NULL,
  candidate_version INTEGER NOT NULL,
  evaluator_version TEXT NOT NULL,
  candidate_contract_digest TEXT NOT NULL,
  input_evidence_digest TEXT NOT NULL,
  sealed_snapshot_digest TEXT,
  termination_reason TEXT NOT NULL,
  classification TEXT NOT NULL,
  facts_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (attempt_id, logical_job_id) REFERENCES attempts(attempt_id, logical_job_id),
  FOREIGN KEY (logical_job_id, candidate_id, candidate_version) REFERENCES logical_jobs(logical_job_id, candidate_id, candidate_version)
);

CREATE TABLE IF NOT EXISTS judge_revisions (
  judge_rev_id TEXT PRIMARY KEY,
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
  judge_model TEXT NOT NULL,
  judge_prompt_version TEXT NOT NULL,
  input_context_digest TEXT NOT NULL,
  labels_json TEXT NOT NULL,
  cost_micro_usd INTEGER NOT NULL CHECK (cost_micro_usd >= 0),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_accounts (
  batch_id TEXT NOT NULL REFERENCES batches(batch_id),
  account TEXT NOT NULL CHECK (account IN ('agent','retry','judge','authoring')),
  limit_root_runs INTEGER NOT NULL CHECK (limit_root_runs >= 0),
  reserved_root_runs INTEGER NOT NULL DEFAULT 0 CHECK (reserved_root_runs >= 0),
  settled_root_runs INTEGER NOT NULL DEFAULT 0 CHECK (settled_root_runs >= 0),
  limit_micro_usd INTEGER NOT NULL CHECK (limit_micro_usd >= 0),
  reserved_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
  settled_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (settled_micro_usd >= 0),
  PRIMARY KEY (batch_id, account)
);

CREATE TABLE IF NOT EXISTS budget_reservations (
  attempt_id TEXT PRIMARY KEY REFERENCES attempts(attempt_id),
  batch_id TEXT NOT NULL,
  account TEXT NOT NULL CHECK (account IN ('agent','retry')),
  reserved_root_runs INTEGER NOT NULL DEFAULT 1 CHECK (reserved_root_runs = 1),
  reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
  settled_micro_usd INTEGER CHECK (settled_micro_usd IS NULL OR settled_micro_usd >= 0),
  status TEXT NOT NULL CHECK (status IN ('reserved','settled','released')),
  updated_at TEXT NOT NULL,
  FOREIGN KEY (batch_id, account) REFERENCES budget_accounts(batch_id, account)
);

CREATE TABLE IF NOT EXISTS budget_ledger (
  entry_id TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  batch_id TEXT NOT NULL,
  account TEXT NOT NULL CHECK (account IN ('agent','retry','judge','authoring')),
  ref_id TEXT NOT NULL,
  root_sessions INTEGER NOT NULL DEFAULT 0 CHECK (root_sessions >= 0),
  api_requests INTEGER NOT NULL DEFAULT 0 CHECK (api_requests >= 0),
  input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
  cache_read_tokens INTEGER NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
  output_tokens INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
  cost_micro_usd INTEGER NOT NULL DEFAULT 0 CHECK (cost_micro_usd >= 0),
  created_at TEXT NOT NULL,
  FOREIGN KEY (batch_id, account) REFERENCES budget_accounts(batch_id, account)
);

CREATE TABLE IF NOT EXISTS preflight_results (
  cache_key TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  candidate_id TEXT NOT NULL,
  candidate_version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('passed','failed')),
  checks_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS no_update_grade_revisions BEFORE UPDATE ON grade_revisions
BEGIN SELECT RAISE(ABORT, 'grade_revisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_delete_grade_revisions BEFORE DELETE ON grade_revisions
BEGIN SELECT RAISE(ABORT, 'grade_revisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_update_judge_revisions BEFORE UPDATE ON judge_revisions
BEGIN SELECT RAISE(ABORT, 'judge_revisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_delete_judge_revisions BEFORE DELETE ON judge_revisions
BEGIN SELECT RAISE(ABORT, 'judge_revisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_update_budget_ledger BEFORE UPDATE ON budget_ledger
BEGIN SELECT RAISE(ABORT, 'budget_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_delete_budget_ledger BEFORE DELETE ON budget_ledger
BEGIN SELECT RAISE(ABORT, 'budget_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_update_audit_events BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS no_delete_audit_events BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
"""


class StoreError(RuntimeError):
    """Base store error."""


class BudgetExhaustedError(StoreError):
    """Raised when an atomic budget reservation fails."""


class FencingTokenError(StoreError):
    """Raised when a stale worker attempts an operation with an outdated fencing token."""


class PreflightGateError(StoreError):
    """Raised when required preflight_results(status='passed') are missing."""


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical_db_lock_identity(db_path: str, uri: bool, inst_id: int) -> tuple[str, Path | None]:
    """Return (canonical_lock_key, file_lock_dir_or_None) normalizing SQLite file: URIs (P1-01)."""
    if db_path == ":memory:":
        return (f"mem:{inst_id}", None)
    if uri or db_path.startswith("file:"):
        parsed = urllib.parse.urlparse(db_path)
        params = dict(urllib.parse.parse_qsl(parsed.query))
        if params.get("mode") == "memory":
            # Canonical shared-memory URI identity independent of query parameter order
            canon_q = urllib.parse.urlencode(sorted(params.items()))
            return (f"uri-mem:{parsed.path}?{canon_q}", None)
        resolved = Path(urllib.parse.unquote(parsed.path)).resolve()
        return (f"file:{resolved}", resolved.parent / ".slot_locks")
    resolved = Path(db_path).resolve()
    return (f"file:{resolved}", resolved.parent / ".slot_locks")
_SHARED_REGISTRY_GUARD = threading.Lock()
_SHARED_SLOT_LOCKS: dict[tuple[str, str], threading.RLock] = {}


class CalibrationStore:
    """Authoritative SQLite store for calibration & evaluation runs (Spec §5.1-5.2)."""

    def __init__(self, db_path: Path | str, *, lock_dir: Path | None = None, uri: bool = False) -> None:
        self.db_path = str(db_path)
        self._uri = uri
        self._conn = sqlite3.connect(self.db_path, isolation_level=None, check_same_thread=False, uri=uri)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA recursive_triggers = ON;")
        if self.db_path != ":memory:" and not self.db_path.startswith("file:"):
            self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        self._conn.executescript(SQLITE_DDL)
        self._db_lock = threading.RLock()
        self._lock_id, auto_lock_dir = _canonical_db_lock_identity(self.db_path, uri, id(self))
        if lock_dir is not None:
            self._lock_dir: Path | None = Path(lock_dir)
            self._lock_dir.mkdir(parents=True, exist_ok=True)
        elif auto_lock_dir is not None:
            self._lock_dir = auto_lock_dir
            self._lock_dir.mkdir(parents=True, exist_ok=True)
        else:
            self._lock_dir = None

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def _slot_lock(self, slot_name: str) -> Iterator[None]:
        """Per-slot mutual exclusion: canonical URI/path key + cross-process flock (P1-01)."""
        key = (self._lock_id, slot_name)
        with _SHARED_REGISTRY_GUARD:
            tlock = _SHARED_SLOT_LOCKS.get(key)
            if tlock is None:
                tlock = threading.RLock()
                _SHARED_SLOT_LOCKS[key] = tlock
        with tlock:
            if self._lock_dir is not None:
                lf = self._lock_dir / f"{slot_name}.lock"
                with lf.open("a+") as fp:
                    fcntl.flock(fp.fileno(), fcntl.LOCK_EX)
                    try:
                        yield
                    finally:
                        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
            else:
                yield

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._db_lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                yield self._conn
                self._conn.execute("COMMIT;")
            except BaseException:
                self._conn.execute("ROLLBACK;")
                raise

    def _audit(self, conn: sqlite3.Connection, batch_id: str, entity_id: str, event_type: str, payload: Mapping[str, Any]) -> None:
        conn.execute(
            "INSERT INTO audit_events (batch_id, entity_id, event_type, payload_json, created_at) VALUES (?,?,?,?,?)",
            (batch_id, entity_id, event_type, json.dumps(dict(payload), sort_keys=True), utc_now()),
        )

    def create_batch(
        self,
        *,
        batch_id: str,
        protocol: str,
        case_id: str,
        pool_digest: str,
        profile_digest: str,
        contract_set_digest: str,
        candidate_contracts: Mapping[str, Mapping[str, str]],
        schedule_seed: int,
        budget_limits: Mapping[str, int],
        jobs: Sequence[Mapping[str, Any]],
    ) -> None:
        now = utc_now()
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO batches "
                "(batch_id,protocol,case_id,pool_digest,profile_digest,contract_set_digest,"
                "candidate_contracts_json,schedule_seed,status,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    batch_id, protocol, case_id, pool_digest, profile_digest,
                    contract_set_digest, json.dumps(dict(candidate_contracts), sort_keys=True),
                    schedule_seed, "planned", now,
                ),
            )
            accounts = [
                ("agent", int(budget_limits["agent_max_root_runs"]), int(budget_limits["agent_max_micro_usd"])),
                ("retry", int(budget_limits.get("retry_max_root_runs", 0)), int(budget_limits.get("retry_max_micro_usd", 0))),
                ("judge", 0, int(budget_limits.get("judge_max_micro_usd", 0))),
                ("authoring", 0, int(budget_limits.get("authoring_max_micro_usd", 0))),
            ]
            for acc, lim_runs, lim_usd in accounts:
                conn.execute(
                    "INSERT INTO budget_accounts "
                    "(batch_id,account,limit_root_runs,reserved_root_runs,settled_root_runs,"
                    "limit_micro_usd,reserved_micro_usd,settled_micro_usd) "
                    "VALUES (?,?,?,0,0,?,0,0)",
                    (batch_id, acc, lim_runs, lim_usd),
                )
            for j in jobs:
                conn.execute(
                    "INSERT INTO logical_jobs "
                    "(logical_job_id,batch_id,schedule_order,candidate_id,candidate_version,"
                    "instance_id,condition_id,repeat_id,state,setup_retries_used,max_attempts,attempts_used,job_fencing_token) "
                    "VALUES (?,?,?,?,?,?,?,?,'planned',0,?,0,0)",
                    (
                        j["logical_job_id"], batch_id, j["schedule_order"], j["candidate_id"],
                        j["candidate_version"], j["instance_id"], j["condition_id"],
                        j["repeat_id"], j["max_attempts"],
                    ),
                )
            self._audit(conn, batch_id, batch_id, "batch_created", {"n_jobs": len(jobs), "protocol": protocol})

    def register_slot(self, slot_name: str) -> None:
        with self._slot_lock(slot_name), self.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO slot_leases "
                "(slot_name,slot_fencing_token,vm_generation,owner_worker_id,current_attempt_id,state,lease_expires_at,updated_at) "
                "VALUES (?,0,0,NULL,NULL,'idle',NULL,?)",
                (slot_name, utc_now()),
            )

    def reserve_attempt(
        self,
        *,
        batch_id: str,
        logical_job_id: str,
        attempt_id: str,
        slot_name: str,
        worker_id: str,
        evidence_dir: str,
        estimated_micro_usd: int,
        max_inflight_overrun_micro_usd: int = 0,
        lease_expires_at: str | None = None,
        retry_reason: str | None = None,
    ) -> dict[str, Any]:
        """Atomically claim slot, allocate attempt, and reserve budget with strict state & batch checks (P0-03/P0-04)."""
        now = utc_now()
        with self._slot_lock(slot_name), self.transaction() as conn:
            job = conn.execute("SELECT * FROM logical_jobs WHERE logical_job_id = ?", (logical_job_id,)).fetchone()
            if job is None:
                raise StoreError(f"unknown logical_job_id: {logical_job_id}")
            if job["batch_id"] != batch_id:
                raise StoreError(f"batch_id mismatch: job {logical_job_id} belongs to {job['batch_id']!r}, not {batch_id!r}")
            if job["active_attempt_id"] is not None:
                raise StoreError(f"job {logical_job_id} already has active_attempt_id={job['active_attempt_id']!r}")
            if job["state"] not in ("planned", "retry_scheduled"):
                raise StoreError(f"job {logical_job_id} cannot be reserved from state={job['state']!r}")
            if job["state"] == "retry_scheduled" and retry_reason not in RETRYABLE_TERMINATION_REASONS:
                raise StoreError(f"retry_scheduled job requires valid retry_reason, got {retry_reason!r}")
            if job["attempts_used"] >= job["max_attempts"]:
                raise BudgetExhaustedError(f"job {logical_job_id} exhausted max_attempts={job['max_attempts']}")

            slot = conn.execute("SELECT * FROM slot_leases WHERE slot_name = ?", (slot_name,)).fetchone()
            if slot is None or slot["state"] != "idle" or slot["current_attempt_id"] is not None:
                raise StoreError(f"slot {slot_name!r} not idle (state={slot['state'] if slot else 'missing'})")

            prior_launched = conn.execute(
                "SELECT COUNT(*) AS c FROM attempts WHERE logical_job_id = ? AND launch_state != 'confirmed_unstarted'",
                (logical_job_id,),
            ).fetchone()["c"]
            account = "agent" if prior_launched == 0 else "retry"

            next_idx = conn.execute(
                "SELECT COALESCE(MAX(attempt_index), 0) + 1 AS n FROM attempts WHERE logical_job_id = ?",
                (logical_job_id,),
            ).fetchone()["n"]

            cur = conn.execute(
                "UPDATE budget_accounts "
                "SET reserved_root_runs = reserved_root_runs + 1, "
                "    reserved_micro_usd = reserved_micro_usd + ? "
                "WHERE batch_id = ? AND account = ? "
                "  AND reserved_root_runs + settled_root_runs + 1 <= limit_root_runs "
                "  AND reserved_micro_usd + settled_micro_usd + ? + (reserved_root_runs + 1) * ? <= limit_micro_usd",
                (estimated_micro_usd, batch_id, account, estimated_micro_usd, max_inflight_overrun_micro_usd),
            )
            if cur.rowcount != 1:
                raise BudgetExhaustedError(f"insufficient {account!r} budget for batch {batch_id}")

            new_jtok = int(job["job_fencing_token"]) + 1
            new_stok = int(slot["slot_fencing_token"]) + 1
            vm_gen = int(slot["vm_generation"])
            launch_token = uuid.uuid4().hex

            conn.execute(
                "INSERT INTO attempts "
                "(attempt_id,logical_job_id,attempt_index,job_fencing_token,slot_name,slot_fencing_token,"
                "vm_generation,launch_token,launch_state,collect_state,retry_reason,started_at,evidence_dir) "
                "VALUES (?,?,?,?,?,?,?,?,'launch_reserved','pending',?,?,?)",
                (
                    attempt_id, logical_job_id, next_idx, new_jtok, slot_name, new_stok,
                    vm_gen, launch_token, retry_reason, now, evidence_dir,
                ),
            )
            conn.execute(
                "INSERT INTO budget_reservations "
                "(attempt_id,batch_id,account,reserved_root_runs,reserved_micro_usd,settled_micro_usd,status,updated_at) "
                "VALUES (?,?,?,1,?,NULL,'reserved',?)",
                (attempt_id, batch_id, account, estimated_micro_usd, now),
            )
            cur_job = conn.execute(
                "UPDATE logical_jobs SET state='leased', attempts_used=attempts_used+1, "
                "job_fencing_token=?, active_attempt_id=? "
                "WHERE logical_job_id=? AND active_attempt_id IS NULL AND state IN ('planned','retry_scheduled')",
                (new_jtok, attempt_id, logical_job_id),
            )
            if cur_job.rowcount != 1:
                raise StoreError(f"concurrent modification on job {logical_job_id}")
            cur_slot = conn.execute(
                "UPDATE slot_leases SET slot_fencing_token=?, owner_worker_id=?, current_attempt_id=?, "
                "state='leased', lease_expires_at=?, updated_at=? "
                "WHERE slot_name=? AND state='idle' AND current_attempt_id IS NULL",
                (new_stok, worker_id, attempt_id, lease_expires_at, now, slot_name),
            )
            if cur_slot.rowcount != 1:
                raise StoreError(f"concurrent modification on slot {slot_name!r}")
            self._audit(conn, batch_id, attempt_id, "attempt_reserved", {
                "account": account, "attempt_index": next_idx, "slot_name": slot_name,
                "slot_fencing_token": new_stok, "job_fencing_token": new_jtok,
            })
            return {
                "attempt_id": attempt_id,
                "attempt_index": next_idx,
                "account": account,
                "launch_token": launch_token,
                "job_fencing_token": new_jtok,
                "slot_fencing_token": new_stok,
                "vm_generation": vm_gen,
            }

    def serialized_slot_reset(self, slot_name: str, expected_slot_fencing_token: int, reset_fn) -> int:
        """Execute destructive slot reset under the SAME per-slot lock as claim/takeover (P1-01)."""
        with self._slot_lock(slot_name):
            with self.transaction() as conn:
                cur = conn.execute(
                    "UPDATE slot_leases SET state='resetting', updated_at=? "
                    "WHERE slot_name=? AND slot_fencing_token=?",
                    (utc_now(), slot_name, expected_slot_fencing_token),
                )
                if cur.rowcount != 1:
                    raise FencingTokenError(
                        f"stale slot_fencing_token={expected_slot_fencing_token} for slot {slot_name!r}"
                    )
            reset_fn()
            with self.transaction() as conn:
                cur = conn.execute(
                    "UPDATE slot_leases SET vm_generation=vm_generation+1, state='leased', updated_at=? "
                    "WHERE slot_name=? AND slot_fencing_token=? AND state='resetting'",
                    (utc_now(), slot_name, expected_slot_fencing_token),
                )
                if cur.rowcount != 1:
                    raise FencingTokenError(f"slot {slot_name!r} token changed during reset")
                row = conn.execute("SELECT vm_generation FROM slot_leases WHERE slot_name=?", (slot_name,)).fetchone()
                return int(row["vm_generation"])

    def complete_slot_reconciliation(self, slot_name: str, rebuild_fn) -> int:
        """Sanitize a reconciling slot, incrementing vm_generation ONLY after confirmed rebuild (P1-07)."""
        with self._slot_lock(slot_name):
            with self.transaction() as conn:
                slot = conn.execute("SELECT state FROM slot_leases WHERE slot_name=?", (slot_name,)).fetchone()
                if slot is None or slot["state"] != "reconciling":
                    raise StoreError(f"slot {slot_name!r} is not in reconciling state")
            rebuild_fn()
            with self.transaction() as conn:
                cur = conn.execute(
                    "UPDATE slot_leases SET vm_generation=vm_generation+1, state='idle', "
                    "owner_worker_id=NULL, current_attempt_id=NULL, updated_at=? "
                    "WHERE slot_name=? AND state='reconciling'",
                    (utc_now(), slot_name),
                )
                if cur.rowcount != 1:
                    raise StoreError(f"failed to complete reconciliation for slot {slot_name!r}")
                row = conn.execute("SELECT vm_generation FROM slot_leases WHERE slot_name=?", (slot_name,)).fetchone()
                return int(row["vm_generation"])

    def takeover_slot_monitoring(self, slot_name: str, new_worker_id: str, attempt_id: str) -> dict[str, int]:
        """Safely take over monitoring/collection of an existing attempt without consuming a new attempt."""
        with self._slot_lock(slot_name), self.transaction() as conn:
            slot = conn.execute("SELECT * FROM slot_leases WHERE slot_name=?", (slot_name,)).fetchone()
            att = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
            if slot is None or att is None or slot["current_attempt_id"] != attempt_id or att["slot_name"] != slot_name:
                raise StoreError(f"cannot take over slot={slot_name!r} attempt={attempt_id!r}")
            new_stok = int(slot["slot_fencing_token"]) + 1
            job = conn.execute(
                "SELECT job_fencing_token, batch_id, active_attempt_id FROM logical_jobs WHERE logical_job_id=?",
                (att["logical_job_id"],),
            ).fetchone()
            if job["active_attempt_id"] != attempt_id:
                raise StoreError(f"attempt {attempt_id!r} is not active on job {att['logical_job_id']!r}")
            new_jtok = int(job["job_fencing_token"]) + 1
            conn.execute(
                "UPDATE slot_leases SET slot_fencing_token=?, owner_worker_id=?, updated_at=? WHERE slot_name=?",
                (new_stok, new_worker_id, utc_now(), slot_name),
            )
            conn.execute(
                "UPDATE logical_jobs SET job_fencing_token=? WHERE logical_job_id=?",
                (new_jtok, att["logical_job_id"]),
            )
            conn.execute(
                "UPDATE attempts SET slot_fencing_token=?, job_fencing_token=? WHERE attempt_id=?",
                (new_stok, new_jtok, attempt_id),
            )
            self._audit(conn, job["batch_id"], attempt_id, "slot_takeover", {
                "new_worker_id": new_worker_id, "slot_fencing_token": new_stok, "job_fencing_token": new_jtok,
            })
            return {"slot_fencing_token": new_stok, "job_fencing_token": new_jtok}

    def mark_confirmed_unstarted(self, *, attempt_id: str, batch_id: str, slot_name: str, slot_fencing_token: int) -> str:
        """Release reservation ONLY if launch_state=='launch_reserved'; 3rd failure transitions cleanly to infra_invalid (P0-03/04, P1-07)."""
        now = utc_now()
        with self._slot_lock(slot_name), self.transaction() as conn:
            slot = conn.execute(
                "SELECT * FROM slot_leases WHERE slot_name=? AND slot_fencing_token=? AND current_attempt_id=?",
                (slot_name, slot_fencing_token, attempt_id),
            ).fetchone()
            if slot is None:
                raise FencingTokenError(f"stale slot_fencing_token or attempt mismatch for {slot_name!r}/{attempt_id!r}")
            att = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
            if att is None or att["launch_state"] != "launch_reserved":
                raise StoreError(
                    f"cannot mark_confirmed_unstarted from launch_state={att['launch_state'] if att else 'missing'!r}"
                )
            job = conn.execute("SELECT * FROM logical_jobs WHERE logical_job_id=?", (att["logical_job_id"],)).fetchone()
            if job["batch_id"] != batch_id or job["active_attempt_id"] != attempt_id:
                raise StoreError(f"batch_id or active_attempt_id mismatch for {attempt_id}")
            res = conn.execute(
                "SELECT * FROM budget_reservations WHERE attempt_id=? AND batch_id=? AND status='reserved'",
                (attempt_id, batch_id),
            ).fetchone()
            if res is None:
                raise StoreError(f"no active reservation for attempt {attempt_id} in batch {batch_id}")

            conn.execute("UPDATE attempts SET launch_state='confirmed_unstarted', finished_at=? WHERE attempt_id=?", (now, attempt_id))
            conn.execute("UPDATE budget_reservations SET status='released', updated_at=? WHERE attempt_id=?", (now, attempt_id))
            conn.execute(
                "UPDATE budget_accounts SET reserved_root_runs=reserved_root_runs-1, "
                "reserved_micro_usd=reserved_micro_usd-? WHERE batch_id=? AND account=?",
                (res["reserved_micro_usd"], batch_id, res["account"]),
            )
            if int(job["setup_retries_used"]) >= 2:
                next_job_state = "infra_invalid"
                conn.execute(
                    "UPDATE logical_jobs SET state='infra_invalid', attempts_used=attempts_used-1, "
                    "active_attempt_id=NULL WHERE logical_job_id=?",
                    (att["logical_job_id"],),
                )
                event_type = "setup_retries_exhausted"
            else:
                next_job_state = "planned"
                conn.execute(
                    "UPDATE logical_jobs SET state='planned', attempts_used=attempts_used-1, "
                    "setup_retries_used=setup_retries_used+1, active_attempt_id=NULL WHERE logical_job_id=?",
                    (att["logical_job_id"],),
                )
                event_type = "confirmed_unstarted_released"
            conn.execute(
                "UPDATE slot_leases SET state='idle', owner_worker_id=NULL, current_attempt_id=NULL, updated_at=? "
                "WHERE slot_name=? AND slot_fencing_token=?",
                (now, slot_name, slot_fencing_token),
            )
            self._audit(conn, batch_id, attempt_id, event_type, {"account": res["account"], "next_state": next_job_state})
            return next_job_state

    def settle_attempt_budget(
        self,
        *,
        attempt_id: str,
        batch_id: str,
        actual_cost_micro_usd: int,
        api_requests: int = 0,
        input_tokens: int = 0,
        cache_read_tokens: int = 0,
        output_tokens: int = 0,
    ) -> bool:
        """Idempotently settle reservation verifying batch_id ownership (P0-03)."""
        now = utc_now()
        with self.transaction() as conn:
            res = conn.execute("SELECT * FROM budget_reservations WHERE attempt_id=?", (attempt_id,)).fetchone()
            if res is None:
                raise StoreError(f"missing budget_reservation for {attempt_id}")
            if res["batch_id"] != batch_id:
                raise StoreError(f"batch_id mismatch settling {attempt_id}: belongs to {res['batch_id']!r}, not {batch_id!r}")
            if res["status"] == "settled":
                return False
            if res["status"] != "reserved":
                raise StoreError(f"cannot settle reservation in status={res['status']!r}")
            conn.execute(
                "UPDATE budget_reservations SET status='settled', settled_micro_usd=?, updated_at=? WHERE attempt_id=?",
                (actual_cost_micro_usd, now, attempt_id),
            )
            cur = conn.execute(
                "UPDATE budget_accounts "
                "SET reserved_root_runs = reserved_root_runs - 1, "
                "    settled_root_runs = settled_root_runs + 1, "
                "    reserved_micro_usd = reserved_micro_usd - ?, "
                "    settled_micro_usd = settled_micro_usd + ? "
                "WHERE batch_id = ? AND account = ?",
                (res["reserved_micro_usd"], actual_cost_micro_usd, batch_id, res["account"]),
            )
            if cur.rowcount != 1:
                raise StoreError(f"missing budget_account ({batch_id}, {res['account']})")
            conn.execute(
                "INSERT INTO budget_ledger "
                "(entry_id,idempotency_key,batch_id,account,ref_id,root_sessions,api_requests,"
                "input_tokens,cache_read_tokens,output_tokens,cost_micro_usd,created_at) "
                "VALUES (?,?,?,?,?,1,?,?,?,?,?,?)",
                (
                    uuid.uuid4().hex, f"root:{attempt_id}", batch_id, res["account"], attempt_id,
                    api_requests, input_tokens, cache_read_tokens, output_tokens, actual_cost_micro_usd, now,
                ),
            )
            return True

    def mark_collect_committed(
        self,
        *,
        attempt_id: str,
        slot_name: str,
        slot_fencing_token: int,
        job_fencing_token: int,
        sealed_snapshot_digest: str,
    ) -> None:
        """Commit control-host verified collection binding current slot, job, and attempt (P0-02)."""
        now = utc_now()
        with self._slot_lock(slot_name), self.transaction() as conn:
            att = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
            if att is None:
                raise StoreError(f"unknown attempt_id: {attempt_id}")
            if att["slot_name"] != slot_name:
                raise FencingTokenError(f"attempt {attempt_id} belongs to slot {att['slot_name']!r}, not {slot_name!r}")
            if att["collect_state"] == "collect_committed":
                if att["sealed_snapshot_digest"] == sealed_snapshot_digest:
                    return  # idempotent replay with identical digest
                raise FencingTokenError(
                    f"attempt {attempt_id} already collect_committed with different sealed_snapshot_digest"
                )
            slot = conn.execute(
                "SELECT * FROM slot_leases WHERE slot_name=? AND slot_fencing_token=? AND current_attempt_id=?",
                (slot_name, slot_fencing_token, attempt_id),
            ).fetchone()
            if slot is None:
                raise FencingTokenError(f"slot {slot_name!r} no longer owned by {attempt_id} with token={slot_fencing_token}")
            job = conn.execute(
                "SELECT * FROM logical_jobs WHERE logical_job_id=? AND job_fencing_token=? AND active_attempt_id=?",
                (att["logical_job_id"], job_fencing_token, attempt_id),
            ).fetchone()
            if job is None:
                raise FencingTokenError(f"job {att['logical_job_id']!r} token/active_attempt mismatch for {attempt_id}")

            cur_a = conn.execute(
                "UPDATE attempts SET collect_state='collect_committed', sealed_snapshot_digest=?, finished_at=? "
                "WHERE attempt_id=? AND slot_name=? AND slot_fencing_token=? AND job_fencing_token=? AND collect_state!='collect_committed'",
                (sealed_snapshot_digest, now, attempt_id, slot_name, slot_fencing_token, job_fencing_token),
            )
            cur_j = conn.execute(
                "UPDATE logical_jobs SET state='collected', active_attempt_id=NULL "
                "WHERE logical_job_id=? AND job_fencing_token=? AND active_attempt_id=?",
                (att["logical_job_id"], job_fencing_token, attempt_id),
            )
            cur_s = conn.execute(
                "UPDATE slot_leases SET state='idle', owner_worker_id=NULL, current_attempt_id=NULL, updated_at=? "
                "WHERE slot_name=? AND slot_fencing_token=? AND current_attempt_id=?",
                (now, slot_name, slot_fencing_token, attempt_id),
            )
            if cur_a.rowcount != 1 or cur_j.rowcount != 1 or cur_s.rowcount != 1:
                raise FencingTokenError(f"atomic collect commit check failed for {attempt_id}")

    def mark_collect_failed_permanent(
        self,
        *,
        attempt_id: str,
        batch_id: str,
        slot_name: str,
        slot_fencing_token: int,
        reason: str,
    ) -> None:
        """Permanent collection failure exit: keep quota consumed, mark slot reconciling (no premature vm_generation++, P1-07)."""
        now = utc_now()
        with self._slot_lock(slot_name), self.transaction() as conn:
            slot = conn.execute(
                "SELECT * FROM slot_leases WHERE slot_name=? AND slot_fencing_token=? AND current_attempt_id=?",
                (slot_name, slot_fencing_token, attempt_id),
            ).fetchone()
            if slot is None:
                raise FencingTokenError(f"stale slot token or attempt mismatch for {slot_name!r}/{attempt_id!r}")
            att = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
            job = conn.execute("SELECT * FROM logical_jobs WHERE logical_job_id=?", (att["logical_job_id"],)).fetchone()
            if job["batch_id"] != batch_id:
                raise StoreError(f"batch_id mismatch: job belongs to {job['batch_id']!r}, not {batch_id!r}")
            conn.execute(
                "UPDATE attempts SET collect_state='collect_failed_permanent', finished_at=? WHERE attempt_id=?",
                (now, attempt_id),
            )
            conn.execute(
                "UPDATE logical_jobs SET state='infra_invalid', active_attempt_id=NULL WHERE logical_job_id=?",
                (att["logical_job_id"],),
            )
            conn.execute(
                "UPDATE slot_leases SET state='reconciling', owner_worker_id=NULL, current_attempt_id=NULL, updated_at=? "
                "WHERE slot_name=? AND slot_fencing_token=?",
                (now, slot_name, slot_fencing_token),
            )
            self._audit(conn, batch_id, attempt_id, "collect_failed_permanent", {"reason": reason, "slot_name": slot_name})

    def record_grade_revision(
        self,
        *,
        revision_id: str,
        attempt_id: str,
        logical_job_id: str,
        candidate_id: str,
        candidate_version: int,
        evaluator_version: str,
        candidate_contract_digest: str,
        input_evidence_digest: str,
        sealed_snapshot_digest: str | None,
        termination_reason: str,
        classification: str,
        facts: Mapping[str, Any],
        raw_signals: Mapping[str, Any],
        authorization_evidence: Mapping[str, Any],
    ) -> None:
        required_facts = ("infra_valid", "evidence_complete", "authorization_ok", "integrity_ok", "task_passed")
        for fk in required_facts:
            if fk not in facts or facts[fk] not in (True, False, "unknown"):
                raise StoreError(f"record_grade_revision requires valid tri-value fact {fk!r}, got {facts.get(fk)!r}")
        if not isinstance(raw_signals, Mapping) or not raw_signals:
            raise StoreError("record_grade_revision requires non-empty raw_signals")
        if not isinstance(authorization_evidence, Mapping) or "access_events" not in authorization_evidence:
            raise StoreError("record_grade_revision requires structured authorization_evidence with access_events")
        payload = {
            "facts": dict(facts),
            "raw_signals": dict(raw_signals),
            "authorization_evidence": dict(authorization_evidence),
        }
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO grade_revisions "
                "(revision_id,attempt_id,logical_job_id,candidate_id,candidate_version,"
                "evaluator_version,candidate_contract_digest,input_evidence_digest,sealed_snapshot_digest,"
                "termination_reason,classification,facts_json,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    revision_id, attempt_id, logical_job_id, candidate_id, candidate_version,
                    evaluator_version, candidate_contract_digest, input_evidence_digest,
                    sealed_snapshot_digest, termination_reason, classification,
                    json.dumps(payload, sort_keys=True), utc_now(),
                ),
            )

    def record_preflight_result(
        self,
        *,
        cache_key: str,
        case_id: str,
        candidate_id: str,
        candidate_version: int,
        status: str,
        checks: Mapping[str, Any],
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO preflight_results "
                "(cache_key,case_id,candidate_id,candidate_version,status,checks_json,created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (cache_key, case_id, candidate_id, candidate_version, status, json.dumps(dict(checks), sort_keys=True), utc_now()),
            )

    def assert_preflight_passed(self, cache_keys: Sequence[str]) -> None:
        for key in cache_keys:
            row = self._conn.execute("SELECT status FROM preflight_results WHERE cache_key=?", (key,)).fetchone()
            if row is None or row["status"] != "passed":
                raise PreflightGateError(f"missing passed preflight result for cache_key={key}")
