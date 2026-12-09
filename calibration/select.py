"""Pure deterministic selector and SelectionManifest v3 builder (Spec v1.3 §4.3, §2.6)."""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Mapping, Sequence

from calibration.digest import canonical_json_digest
from calibration.facts import (
    CandidateOutcome,
    clopper_pearson_ci,
    provisional_band,
    select_provisional_triplet,
    selector_sensitivity,
    verify_grade_contracts,
)
from calibration.schema import (
    EXPECTED_POOL_IDS,
    derive_top_level_states,
)


def build_selection_manifest(
    *,
    batch: Mapping[str, Any],
    jobs: Sequence[Mapping[str, Any]],
    attempts: Sequence[Mapping[str, Any]],
    grade_revisions: Sequence[Mapping[str, Any]],
    u_reviews: Mapping[str, Mapping[str, Any]],
    min_required_u: int = 1,
    instance_digests: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Pure computation: build SelectionManifest v3 from pre-registered jobs & contract-bound GradeRevisions."""
    candidate_contracts = (
        json.loads(batch["candidate_contracts_json"])
        if isinstance(batch.get("candidate_contracts_json"), str)
        else dict(batch["candidate_contracts"])
    )
    jobs_by_id = {j["logical_job_id"]: j for j in jobs}
    attempts_by_id = {a["attempt_id"]: a for a in attempts}

    # Strict full-chain verification: Grade -> Attempt -> Job -> Candidate -> Frozen Contract (P0-05)
    verify_grade_contracts(grade_revisions, attempts_by_id, jobs_by_id, candidate_contracts)

    # Pick deterministic revision per job: lowest attempt_index with a valid classification, else latest attempt
    grades_by_job: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for g in grade_revisions:
        grades_by_job[g["logical_job_id"]].append(g)

    chosen_grade_by_job: dict[str, Mapping[str, Any]] = {}
    for jid, g_list in grades_by_job.items():
        # Sort by (attempt_index ascending, revision_id ascending) — never cherry-pick best score!
        ordered = sorted(
            g_list,
            key=lambda g: (int(attempts_by_id[g["attempt_id"]]["attempt_index"]), str(g["revision_id"])),
        )
        valid_ones = [g for g in ordered if g["classification"] in ("valid_success", "valid_failure", "valid_tampered")]
        chosen_grade_by_job[jid] = valid_ones[0] if valid_ones else ordered[-1]

    # Aggregate per candidate from pre-registered jobs (never directory glob!)
    by_cand: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for j in jobs:
        by_cand[j["candidate_id"]].append(j)

    all_jobs_terminal = all(
        j["state"] in ("valid", "infra_invalid", "cancelled", "graded", "collected")
        and j["logical_job_id"] in chosen_grade_by_job
        for j in jobs
    )

    outcomes: list[CandidateOutcome] = []
    cand_details: dict[str, dict[str, Any]] = {}
    all_jobs_valid = True

    for cid in EXPECTED_POOL_IDS:
        cjobs = sorted(by_cand.get(cid, []), key=lambda j: int(j["repeat_id"]))
        n_planned = len(cjobs)
        n_valid = 0
        n_success = 0
        n_infra_invalid = 0
        n_unknown = 0
        seq: list[str] = []
        inst_id = cjobs[0]["instance_id"] if cjobs else ""
        cver = int(cjobs[0]["candidate_version"]) if cjobs else 1

        for j in cjobs:
            g = chosen_grade_by_job.get(j["logical_job_id"])
            if g is None:
                n_unknown += 1
                seq.append("missing")
                all_jobs_valid = False
                continue
            cls_label = g["classification"]
            if cls_label == "valid_success":
                n_valid += 1
                n_success += 1
                seq.append("S")
            elif cls_label in ("valid_failure", "valid_tampered"):
                n_valid += 1
                seq.append("F" if cls_label == "valid_failure" else "T")
            elif cls_label == "infra_invalid":
                n_infra_invalid += 1
                seq.append("I")
                all_jobs_valid = False
            else:
                n_unknown += 1
                seq.append("U")
                all_jobs_valid = False

        if n_planned != 5:
            all_jobs_valid = False

        outcomes.append(CandidateOutcome(cid, cver, inst_id, n_success, n_valid, contract_valid=True))
        ci_lo, ci_hi = clopper_pearson_ci(n_success, n_valid) if n_valid > 0 else (None, None)
        cand_details[cid] = {
            "candidate_id": cid,
            "candidate_version": cver,
            "instance_id": inst_id,
            "business_snapshot_digest": (instance_digests or {}).get(cid),
            "n_planned": n_planned,
            "n_valid": n_valid,
            "n_success": n_success,
            "n_infra_invalid": n_infra_invalid,
            "n_unknown": n_unknown,
            "sequence": seq,
            "provisional_band": provisional_band(n_success, n_valid) if cid.startswith("A") else None,
            "ci95": [round(ci_lo, 4), round(ci_hi, 4)] if ci_lo is not None else None,
        }

    sel = select_provisional_triplet(outcomes, require_u_complete=True)
    sens = selector_sensitivity(outcomes, require_u_complete=True) if sel["status"] != "incomplete" else []

    u_eligible = []
    for uid in ("U01", "U02", "U03"):
        rev = u_reviews.get(uid) or {}
        if rev.get("review_status") == "verified_under_assumptions":
            u_eligible.append({
                "candidate_id": uid,
                "instance_id": cand_details[uid]["instance_id"],
                "evidence_version": rev.get("evidence_version", 1),
                "review_status": "verified_under_assumptions",
            })

    states = derive_top_level_states(
        all_jobs_terminal=all_jobs_terminal,
        all_jobs_valid=all_jobs_valid,
        selection_state_when_complete=sel["status"] if sel["status"] in ("selected_provisional", "missing_band") else "missing_band",
        verified_u_count=len(u_eligible),
        min_required_u=min_required_u,
    )

    rev_map = {jid: g["revision_id"] for jid, g in sorted(chosen_grade_by_job.items())}
    reachable_selected = None
    if sel["selected"] is not None:
        reachable_selected = {
            band: {
                "candidate_id": sel["selected"][band].candidate_id,
                "instance_id": sel["selected"][band].instance_id,
                "success_count": sel["selected"][band].success_count,
                "n_valid": sel["selected"][band].n_valid,
            }
            for band in ("easy", "medium", "hard")
        }

    return {
        "schema_version": 3,
        "case_id": batch["case_id"],
        "protocol": batch["protocol"],
        "evidence_level": "provisional" if batch["protocol"] == "fixed-t0-5-v1" else "confirmed_fixed_instance",
        **states,
        "pool_digest": batch["pool_digest"],
        "profile_digest": batch["profile_digest"],
        "contract_set_digest": batch["contract_set_digest"],
        "candidate_contracts": candidate_contracts,
        "grade_revision_refs": {
            "by_logical_job_id": rev_map,
            "summary_digest": canonical_json_digest(rev_map),
        },
        "reachable": {
            "selected": reachable_selected,
            "missing_bands": sel["missing_bands"],
            "tied_triplets": sel["tied_triplets"],
            "no_observed_success": sel["no_observed_success"],
            "sensitivity": sens,
            "all_candidates": [cand_details[f"A0{i}"] for i in range(1, 10)],
        },
        "unreachable_candidates": [cand_details[f"U0{i}"] for i in range(1, 4)],
        "unreachable_eligible": u_eligible,
        "unreachable_selected": [],
    }
