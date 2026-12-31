#!/usr/bin/env python3
"""Release eligibility tests covering mandatory CI & compat-interop gating (Astra N6)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy/azure"))

from deploy_decision import (  # noqa: E402
    MANDATORY_CI_JOBS,
    CiRunSnapshot,
    evaluate_release_eligibility,
)


def full_jobs(**overrides: str) -> dict[str, str]:
    jobs = {job: "success" for job in MANDATORY_CI_JOBS}
    jobs.update(overrides)
    return jobs


class ReleaseEligibilityTests(unittest.TestCase):
    def test_main_push_with_all_mandatory_jobs_including_compat_interop_is_eligible(self) -> None:
        run = CiRunSnapshot("sha-1", "push", "main", "success", full_jobs())
        decision = evaluate_release_eligibility(
            event_name="workflow_run", ci_run=run, main_head="sha-1"
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.target_sha, "sha-1")

    def test_pull_request_ci_is_never_eligible_for_production_deploy(self) -> None:
        run = CiRunSnapshot("sha-pr", "pull_request", "verify/integrated-hardened-ci", "success", full_jobs())
        decision = evaluate_release_eligibility(
            event_name="workflow_run", ci_run=run, main_head="sha-pr"
        )
        self.assertFalse(decision.should_deploy)

    def test_mismatched_sha_is_rejected(self) -> None:
        run = CiRunSnapshot("sha-old", "push", "main", "success", full_jobs())
        decision = evaluate_release_eligibility(
            event_name="workflow_run", ci_run=run, main_head="sha-new"
        )
        self.assertFalse(decision.should_deploy)

    def test_failed_compat_interop_blocks_release_even_if_other_jobs_passed(self) -> None:
        run = CiRunSnapshot(
            "sha-1", "push", "main", "success", full_jobs(**{"compat-interop": "failure"})
        )
        decision = evaluate_release_eligibility(
            event_name="workflow_run", ci_run=run, main_head="sha-1"
        )
        self.assertFalse(decision.should_deploy)
        self.assertIn("compat-interop=failure", decision.reason)

    def test_missing_or_skipped_compat_interop_blocks_release(self) -> None:
        jobs = full_jobs()
        del jobs["compat-interop"]
        missing_run = CiRunSnapshot("sha-1", "push", "main", "success", jobs)
        self.assertFalse(
            evaluate_release_eligibility(
                event_name="workflow_run", ci_run=missing_run, main_head="sha-1"
            ).should_deploy
        )
        skipped_run = CiRunSnapshot(
            "sha-1", "push", "main", "success", full_jobs(**{"compat-interop": "skipped"})
        )
        self.assertFalse(
            evaluate_release_eligibility(
                event_name="workflow_run", ci_run=skipped_run, main_head="sha-1"
            ).should_deploy
        )

    def test_manual_workflow_dispatch_remains_supported(self) -> None:
        decision = evaluate_release_eligibility(
            event_name="workflow_dispatch", ci_run=None, main_head="sha-manual"
        )
        self.assertTrue(decision.should_deploy)
        self.assertEqual(decision.target_sha, "sha-manual")

    def test_ci_workflow_embeds_all_mandatory_jobs_and_deploy_uses_decision_module(self) -> None:
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        deploy_text = (ROOT / ".github/workflows/deploy-azure.yml").read_text(encoding="utf-8")
        self.assertFalse((ROOT / ".github/workflows/compat-interop.yml").exists())
        for job_key in ("rust:", "scripts:", "netns:", "router-arm64:", "compat-interop:"):
            self.assertIn(job_key, ci_text)
        self.assertIn("deploy/azure/deploy_decision.py", deploy_text)


if __name__ == "__main__":
    unittest.main()
