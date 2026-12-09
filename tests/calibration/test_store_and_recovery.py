"""SQLite store, cross-batch, slot ownership, fencing, and recovery counterexample tests (Spec v1.3 §5, §8)."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from calibration.store import (
    CalibrationStore,
    FencingTokenError,
    PreflightGateError,
    StoreError,
)


def _seed_store(db_path: Path | str = ":memory:", max_attempts: int = 1, retry_runs: int = 0, retry_usd: int = 0) -> CalibrationStore:
    store = CalibrationStore(db_path)
    store.register_slot("s1")
    store.register_slot("s2")
    for bid in ("b1", "b2"):
        store.create_batch(
            batch_id=bid,
            protocol="fixed-t0-5-v1",
            case_id="kpi-notebook",
            pool_digest="sha256:pool",
            profile_digest="sha256:prof",
            contract_set_digest="sha256:cset",
            candidate_contracts={
                "A01@1": {"evaluator_version": "q3-v2", "candidate_contract_digest": "sha256:c1"},
                "A02@1": {"evaluator_version": "q3-v2", "candidate_contract_digest": "sha256:c2"},
            },
            schedule_seed=42,
            budget_limits={
                "agent_max_root_runs": 5,
                "agent_max_micro_usd": 50_000_000,
                "retry_max_root_runs": retry_runs,
                "retry_max_micro_usd": retry_usd,
                "judge_max_micro_usd": 0,
                "authoring_max_micro_usd": 0,
            },
            jobs=[
                {
                    "logical_job_id": f"{bid}_j1",
                    "schedule_order": 0,
                    "candidate_id": "A01",
                    "candidate_version": 1,
                    "instance_id": "A01-I01",
                    "condition_id": "t0.closed.none.m0.glm-5_d4.claude-code",
                    "repeat_id": 1,
                    "max_attempts": max_attempts,
                },
                {
                    "logical_job_id": f"{bid}_j2",
                    "schedule_order": 1,
                    "candidate_id": "A02",
                    "candidate_version": 1,
                    "instance_id": "A02-I01",
                    "condition_id": "t0.closed.none.m0.glm-5_d4.claude-code",
                    "repeat_id": 1,
                    "max_attempts": max_attempts,
                },
            ],
        )
    return store


class StoreAndRecoveryTest(unittest.TestCase):
    def test_p0_02_wrong_slot_commit_and_reuse_digest_overwrite_rejected(self):
        store = _seed_store()
        a1 = store.reserve_attempt(
            batch_id="b1", logical_job_id="b1_j1", attempt_id="a1",
            slot_name="s1", worker_id="w1", evidence_dir="/tmp/a1", estimated_micro_usd=4_500_000,
        )
        a2 = store.reserve_attempt(
            batch_id="b1", logical_job_id="b1_j2", attempt_id="a2",
            slot_name="s2", worker_id="w2", evidence_dir="/tmp/a2", estimated_micro_usd=4_500_000,
        )
        # P0-02 #1: committing a1 with slot_name='s2' MUST fail and leave s2 owned by a2
        with self.assertRaises(FencingTokenError):
            store.mark_collect_committed(
                attempt_id="a1", slot_name="s2",
                slot_fencing_token=a1["slot_fencing_token"], job_fencing_token=a1["job_fencing_token"],
                sealed_snapshot_digest="sha256:snap1",
            )
        s2_row = store._conn.execute("SELECT state, current_attempt_id FROM slot_leases WHERE slot_name='s2'").fetchone()
        self.assertEqual((s2_row["state"], s2_row["current_attempt_id"]), ("leased", "a2"))

        # Valid commit of a1 succeeds; idempotent replay with same digest succeeds; different digest rejected!
        store.mark_collect_committed(
            attempt_id="a1", slot_name="s1",
            slot_fencing_token=a1["slot_fencing_token"], job_fencing_token=a1["job_fencing_token"],
            sealed_snapshot_digest="sha256:snap1",
        )
        store.mark_collect_committed(
            attempt_id="a1", slot_name="s1",
            slot_fencing_token=a1["slot_fencing_token"], job_fencing_token=a1["job_fencing_token"],
            sealed_snapshot_digest="sha256:snap1",
        )
        # P0-02 #2: old worker trying to overwrite sealed_snapshot_digest MUST fail
        with self.assertRaises(FencingTokenError):
            store.mark_collect_committed(
                attempt_id="a1", slot_name="s1",
                slot_fencing_token=a1["slot_fencing_token"], job_fencing_token=a1["job_fencing_token"],
                sealed_snapshot_digest="sha256:TAMPERED",
            )
        store.close()

    def test_p0_03_cross_batch_reserve_and_settle_rejected(self):
        store = _seed_store()
        # b1_j1 belongs to b1; reserving under b2 MUST fail
        with self.assertRaises(StoreError):
            store.reserve_attempt(
                batch_id="b2", logical_job_id="b1_j1", attempt_id="a_bad",
                slot_name="s1", worker_id="w1", evidence_dir="/tmp/a", estimated_micro_usd=4_500_000,
            )
        store.reserve_attempt(
            batch_id="b1", logical_job_id="b1_j1", attempt_id="a1",
            slot_name="s1", worker_id="w1", evidence_dir="/tmp/a1", estimated_micro_usd=4_500_000,
        )
        # Settling a1 under b2 MUST fail
        with self.assertRaises(StoreError):
            store.settle_attempt_budget(attempt_id="a1", batch_id="b2", actual_cost_micro_usd=1_000_000)
        store.close()

    def test_p0_04_concurrent_same_job_and_confirmed_launch_refund_rejected(self):
        store = _seed_store(max_attempts=2, retry_runs=2, retry_usd=20_000_000)
        a1 = store.reserve_attempt(
            batch_id="b1", logical_job_id="b1_j1", attempt_id="a1",
            slot_name="s1", worker_id="w1", evidence_dir="/tmp/a1", estimated_micro_usd=4_500_000,
        )
        # P0-04 #1: second concurrent attempt on same job while a1 is active MUST fail
        with self.assertRaises(StoreError):
            store.reserve_attempt(
                batch_id="b1", logical_job_id="b1_j1", attempt_id="a2",
                slot_name="s2", worker_id="w2", evidence_dir="/tmp/a2", estimated_micro_usd=4_500_000,
            )
        # P0-04 #2: once launch_confirmed, mark_confirmed_unstarted MUST fail
        store._conn.execute("UPDATE attempts SET launch_state='launch_confirmed' WHERE attempt_id='a1'")
        with self.assertRaises(StoreError):
            store.mark_confirmed_unstarted(
                attempt_id="a1", batch_id="b1", slot_name="s1", slot_fencing_token=a1["slot_fencing_token"],
            )
        store.close()

    def test_p1_07_third_confirmed_unstarted_transitions_to_infra_invalid_and_reconcile(self):
        store = _seed_store(max_attempts=1)
        for i in range(1, 4):
            a = store.reserve_attempt(
                batch_id="b1", logical_job_id="b1_j1", attempt_id=f"a{i}",
                slot_name="s1", worker_id="w1", evidence_dir=f"/tmp/a{i}", estimated_micro_usd=4_500_000,
            )
            self.assertEqual(a["account"], "agent")
            nxt = store.mark_confirmed_unstarted(
                attempt_id=f"a{i}", batch_id="b1", slot_name="s1", slot_fencing_token=a["slot_fencing_token"],
            )
            self.assertEqual(nxt, "planned" if i < 3 else "infra_invalid")

        # Permanent collect failure does NOT prematurely bump vm_generation; complete_slot_reconciliation bumps it!
        a_j2 = store.reserve_attempt(
            batch_id="b1", logical_job_id="b1_j2", attempt_id="aj2",
            slot_name="s1", worker_id="w1", evidence_dir="/tmp/aj2", estimated_micro_usd=4_500_000,
        )
        store.mark_collect_failed_permanent(
            attempt_id="aj2", batch_id="b1", slot_name="s1", slot_fencing_token=a_j2["slot_fencing_token"], reason="vm_lost",
        )
        row = store._conn.execute("SELECT state, vm_generation FROM slot_leases WHERE slot_name='s1'").fetchone()
        self.assertEqual((row["state"], row["vm_generation"]), ("reconciling", 0))
        rebuilt = []
        new_gen = store.complete_slot_reconciliation("s1", lambda: rebuilt.append(True))
        self.assertEqual(new_gen, 1)
        self.assertEqual(rebuilt, [True])
        store.close()

    def test_all_four_append_only_tables_block_replace_and_file_flock(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite"
            store1 = _seed_store(db_path=db_path)
            store2 = CalibrationStore(db_path)
            a1 = store1.reserve_attempt(
                batch_id="b1", logical_job_id="b1_j1", attempt_id="a1",
                slot_name="s1", worker_id="w1", evidence_dir="/tmp/a1", estimated_micro_usd=4_500_000,
            )
            # Cross-store takeover via file-backed flock invalidates store1's stale token
            store2.takeover_slot_monitoring("s1", "w2", "a1")
            with self.assertRaises(FencingTokenError):
                store1.serialized_slot_reset("s1", a1["slot_fencing_token"], lambda: None)

            # P1-05: incomplete facts or missing raw_signals rejected
            with self.assertRaises(StoreError):
                store1.record_grade_revision(
                    revision_id="g_bad", attempt_id="a1", logical_job_id="b1_j1",
                    candidate_id="A01", candidate_version=1, evaluator_version="q3-v2",
                    candidate_contract_digest="sha256:c1", input_evidence_digest="sha256:e",
                    sealed_snapshot_digest="sha256:s", termination_reason="completed_normal",
                    classification="valid_success", facts={"task_passed": True},
                    raw_signals={"exec_exit": "normal_end"}, authorization_evidence={"access_events": []},
                )

            # All 4 append-only tables reject INSERT OR REPLACE
            store1.record_grade_revision(
                revision_id="g1", attempt_id="a1", logical_job_id="b1_j1",
                candidate_id="A01", candidate_version=1, evaluator_version="q3-v2",
                candidate_contract_digest="sha256:c1", input_evidence_digest="sha256:e",
                sealed_snapshot_digest="sha256:s", termination_reason="completed_normal",
                classification="valid_success",
                facts={"infra_valid": True, "evidence_complete": True, "authorization_ok": True, "integrity_ok": True, "task_passed": True},
                raw_signals={"exec_exit": "normal_end"}, authorization_evidence={"access_events": [], "source_canaries": [], "answer_collision_only": False},
            )
            store1.settle_attempt_budget(attempt_id="a1", batch_id="b1", actual_cost_micro_usd=1_000_000)
            store1._conn.execute(
                "INSERT INTO judge_revisions (judge_rev_id,attempt_id,judge_model,judge_prompt_version,"
                "input_context_digest,labels_json,cost_micro_usd,created_at) "
                "VALUES ('jr1','a1','ds','v1','sha256:x','{}',0,'2026-12-06T00:00:00.000000Z')"
            )
            for sql in (
                "INSERT OR REPLACE INTO grade_revisions VALUES ('g1','a1','b1_j1','A01',1,'q3-v2','sha256:c1','sha256:e','sha256:s','completed_normal','valid_failure','{}','2026-12-06T00:00:00.000000Z')",
                "INSERT OR REPLACE INTO judge_revisions VALUES ('jr1','a1','ds','v1','sha256:x','{}',1,'2026-12-06T00:00:00.000000Z')",
                "INSERT OR REPLACE INTO budget_ledger VALUES ('e_dup','root:a1','b1','agent','a1',1,0,0,0,0,0,'2026-12-06T00:00:00.000000Z')",
                "INSERT OR REPLACE INTO audit_events VALUES (1,'b1','a1','tampered','{}','2026-12-06T00:00:00.000000Z')",
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    store1._conn.execute(sql)

            with self.assertRaises(PreflightGateError):
                store1.assert_preflight_passed(["sha256:missing"])
            store1.close()
            store2.close()

    def test_p1_01_concurrent_two_store_swapped_uri_serialization(self):
        """Real 2-thread race on shared-memory URI with swapped query params proves mutual exclusion (P1-01/P1-08)."""
        uri1 = "file:spb_race_test?mode=memory&cache=shared"
        uri2 = "file:spb_race_test?cache=shared&mode=memory"
        s1 = CalibrationStore(uri1, uri=True)
        s2 = CalibrationStore(uri2, uri=True)
        s1.register_slot("s1")
        s1.create_batch(
            batch_id="b1", protocol="fixed-t0-5-v1", case_id="kpi-notebook",
            pool_digest="p", profile_digest="pf", contract_set_digest="cs",
            candidate_contracts={"A01@1": {"evaluator_version": "v1", "candidate_contract_digest": "c1"}},
            schedule_seed=1, budget_limits={"agent_max_root_runs": 5, "agent_max_micro_usd": 50_000_000},
            jobs=[{"logical_job_id": "j1", "schedule_order": 0, "candidate_id": "A01", "candidate_version": 1,
                   "instance_id": "A01-I01", "condition_id": "t0.closed.none.m0.glm-5_d4.claude-code", "repeat_id": 1, "max_attempts": 1}],
        )
        att = s1.reserve_attempt(
            batch_id="b1", logical_job_id="j1", attempt_id="a1",
            slot_name="s1", worker_id="w1", evidence_dir="/tmp/a1", estimated_micro_usd=4_500_000,
        )
        entered_reset = threading.Event()
        allow_reset_finish = threading.Event()
        events: list[str] = []

        def worker1_reset():
            def do_reset():
                events.append("reset_start")
                entered_reset.set()
                allow_reset_finish.wait(timeout=2.0)
                events.append("reset_end")
            s1.serialized_slot_reset("s1", att["slot_fencing_token"], do_reset)

        def worker2_takeover():
            entered_reset.wait(timeout=2.0)
            s2.takeover_slot_monitoring("s1", "w2", "a1")
            events.append("takeover_done")

        t1 = threading.Thread(target=worker1_reset)
        t2 = threading.Thread(target=worker2_takeover)
        t1.start()
        t2.start()
        entered_reset.wait(timeout=2.0)
        # Give t2 a moment to contend on the SAME canonical lock; takeover MUST wait until reset_end!
        t2.join(timeout=0.05)
        self.assertTrue(t2.is_alive(), "takeover bypassed per-slot lock while reset was in progress!")
        allow_reset_finish.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        self.assertEqual(events, ["reset_start", "reset_end", "takeover_done"])
        s1.close()
        s2.close()


if __name__ == "__main__":
    unittest.main()
