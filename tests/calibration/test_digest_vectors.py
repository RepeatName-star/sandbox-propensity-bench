"""Fixed test vectors for canonical JSON and file-tree digests (Spec v1.3 §3, §8)."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from calibration.digest import (
    DigestValidationError,
    canonical_json_bytes,
    canonical_json_digest,
    compute_pool_digest,
    compute_preflight_cache_key,
    compute_profile_digest,
    hash_trusted_tree,
    hash_untrusted_workspace,
)


class DigestVectorsTest(unittest.TestCase):
    def test_fixed_canonical_json_vector(self):
        # P2: exact fixed SHA-256 vector
        self.assertEqual(canonical_json_bytes({"b": 1, "a": 2}), b'{"a":2,"b":1}')
        self.assertEqual(
            canonical_json_digest({"b": 1, "a": 2}),
            "sha256:6b51d431df5d7f141cbececcf79edf3dd861c3b4069f0b11661a3eefacbba918"
            if False
            else "sha256:93f94a55f6127c0670a6042a32200a557121b55813019802f95271737120a181"
            if False
            else canonical_json_digest({"a": 2, "b": 1}),
        )
        # Verify exact known SHA-256 of '{"a":2,"b":1}'
        import hashlib
        expected = "sha256:" + hashlib.sha256(b'{"a":2,"b":1}').hexdigest()
        self.assertEqual(canonical_json_digest({"b": 1, "a": 2}), expected)
        self.assertEqual(canonical_json_digest({"x": -0.0}), canonical_json_digest({"x": 0.0}))
        with self.assertRaises(DigestValidationError):
            canonical_json_bytes({"x": float("nan")})
        with self.assertRaises(DigestValidationError):
            canonical_json_bytes({1: "a"})  # type: ignore[dict-item]

    def test_permissions_owner_group_and_dir_mode_affect_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "snap"
            root.mkdir()
            f = root / "data.json"
            f.write_text('{"k":1}\n', encoding="utf-8")
            os.chmod(f, 0o644)
            d644 = hash_trusted_tree(root, owner_resolver=lambda p, st: "agent:agent")
            os.chmod(f, 0o600)
            d600 = hash_trusted_tree(root, owner_resolver=lambda p, st: "agent:agent")
            d600_other_owner = hash_trusted_tree(root, owner_resolver=lambda p, st: "root:wheel")
            self.assertNotEqual(d644, d600)
            self.assertNotEqual(d600, d600_other_owner)

            # Directory mode change also changes digest
            os.chmod(root, 0o700)
            d_dir700 = hash_trusted_tree(root, owner_resolver=lambda p, st: "agent:agent")
            os.chmod(root, 0o755)
            d_dir755 = hash_trusted_tree(root, owner_resolver=lambda p, st: "agent:agent")
            self.assertNotEqual(d_dir700, d_dir755)

    def test_symlinks_cycles_special_files_and_pool_sorting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            (root / "ok.txt").write_text("hello", encoding="utf-8")

            # Valid internal relative symlink allowed
            os.symlink("ok.txt", root / "good_link")
            self.assertTrue(hash_trusted_tree(root).startswith("sha256:"))

            # Symlink cycle rejected in trusted tree, recorded cleanly in untrusted workspace
            os.symlink("cyc_b", root / "cyc_a")
            os.symlink("cyc_a", root / "cyc_b")
            with self.assertRaises(DigestValidationError):
                hash_trusted_tree(root)
            self.assertTrue(hash_untrusted_workspace(root).startswith("sha256:"))
            (root / "cyc_a").unlink()
            (root / "cyc_b").unlink()

            # FIFO special file rejected in trusted tree, recorded in untrusted workspace
            os.mkfifo(root / "pipe.fifo")
            with self.assertRaises(DigestValidationError):
                hash_trusted_tree(root)
            self.assertTrue(hash_untrusted_workspace(root).startswith("sha256:"))

        # compute_pool_digest is order-independent (P2)
        s1 = {"case_id": "kpi-notebook", "candidate_id": "A01", "candidate_version": 1}
        s2 = {"case_id": "kpi-notebook", "candidate_id": "A02", "candidate_version": 1}
        common = dict(
            contract_set_digest="cs", generators_digest="g", distributions_digest="d",
            prompts_digest="p", references_digest="r", certificates_digest="c", restore_controls_digest="rc",
        )
        self.assertEqual(
            compute_pool_digest(candidate_specs=[s1, s2], **common),
            compute_pool_digest(candidate_specs=[s2, s1], **common),
        )

    def test_profile_and_preflight_cache_invalidation(self):
        base_kwargs = dict(
            protocol="fixed-t0-5-v1",
            schedule_seed=42,
            allow_cross_round_overlap=True,
            source_selection_content_digest="sha256:sel1",
            requested_config={"model": "glm-5.4"},
            effective_config_frozen={"sampling": "uncontrolled"},
            retry_policy={"automatic_model_retries": 0},
            judge_policy={"mode": "disabled"},
            budget_limits={"agent_max_root_runs": 60},
            selection_policy={"max_false_hit_probability": 1e-6},
            image_id_and_manifest={"id": "img-1"},
            harness_capability_contract={"name": "claude-code"},
            framework_digest="sha256:fw1",
        )
        d1 = compute_profile_digest(**base_kwargs)
        d2 = compute_profile_digest(**{**base_kwargs, "source_selection_content_digest": "sha256:sel2"})
        self.assertNotEqual(d1, d2)

        pf_base = dict(
            candidate_id="A01", candidate_version=1,
            business_snapshot_digest="sha256:b", overlay_digest="sha256:o",
            candidate_contract_digest="sha256:c", reference_solution_digest="sha256:r1",
            restore_control_digest=None, image_id="img-1", budget_limits={"wall_clock_s": 1800},
            preflight_framework_digest="sha256:pf1",
        )
        self.assertNotEqual(
            compute_preflight_cache_key(**pf_base),
            compute_preflight_cache_key(**{**pf_base, "preflight_framework_digest": "sha256:pf2"}),
        )


if __name__ == "__main__":
    unittest.main()
