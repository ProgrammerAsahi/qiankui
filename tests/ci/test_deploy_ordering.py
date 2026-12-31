#!/usr/bin/env python3
"""Executable scheduling simulation for Deploy Azure rollout ordering (Astra N5)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy/azure"))

from deploy_decision import (  # noqa: E402
    MANDATORY_CI_JOBS,
    CiRunSnapshot,
    evaluate_release_eligibility,
    resolve_rollout_target,
)


def green_ci(sha: str) -> CiRunSnapshot:
    return CiRunSnapshot(
        head_sha=sha,
        event="push",
        head_branch="main",
        conclusion="success",
        job_conclusions={job: "success" for job in MANDATORY_CI_JOBS},
    )


@dataclass
class PendingRun:
    trigger_sha: str
    event_name: str = "workflow_run"


class ProductionGroupSimulator:
    """Models GitHub Actions concurrency group (`cancel-in-progress: false`).

    At most one rollout runs while at most one pending rollout waits. Any newly
    arriving run replaces the existing pending slot (GitHub's documented
    pending-job eviction semantics).
    """

    def __init__(self, initial_head: str) -> None:
        self.main_head = initial_head
        self.verified_ci: dict[str, CiRunSnapshot] = {}
        self.running: PendingRun | None = None
        self.pending: PendingRun | None = None
        self.deployed_shas: list[str] = []
        self.evicted_triggers: list[str] = []

    def push_main(self, sha: str) -> None:
        self.main_head = sha

    def finish_ci(self, sha: str, snapshot: CiRunSnapshot) -> None:
        self.verified_ci[sha] = snapshot

    def gate_and_enqueue(self, trigger_sha: str, event_name: str = "workflow_run") -> bool:
        snapshot = self.verified_ci.get(trigger_sha)
        gate = evaluate_release_eligibility(
            event_name=event_name,
            ci_run=snapshot,
            main_head=self.main_head,
        )
        if not gate.should_deploy:
            return False
        self.arrive_at_rollout_group(trigger_sha, event_name=event_name)
        return True

    def arrive_at_rollout_group(self, trigger_sha: str, event_name: str = "workflow_run") -> None:
        run = PendingRun(trigger_sha=trigger_sha, event_name=event_name)
        if self.running is None:
            self.running = run
            return
        if self.pending is not None:
            self.evicted_triggers.append(self.pending.trigger_sha)
        self.pending = run

    def complete_current_rollout(self, *, advance_during_lookup_to: str | None = None) -> str | None:
        assert self.running is not None
        current = self.running
        self.running = None
        decision = resolve_rollout_target(
            event_name=current.event_name,
            trigger_sha=current.trigger_sha,
            main_head=self.main_head,
            lookup_verified_ci=lambda sha: self.verified_ci.get(sha),
        )
        deployed = None
        if decision.should_deploy:
            # Step 1: initial pre-lookup freshness check.
            still_current = (
                current.event_name != "workflow_run" or decision.target_sha == self.main_head
            )
            if still_current:
                # Step 2: simulate slow `az containerapp list` lookup window during which
                # `main` may advance to a newer commit.
                if advance_during_lookup_to is not None:
                    self.push_main(advance_during_lookup_to)
                # Step 3: final freshness check AFTER app discovery and IMMEDIATELY BEFORE
                # `az containerapp update` (Astra P1-4).
                if current.event_name != "workflow_run" or decision.target_sha == self.main_head:
                    self.deployed_shas.append(decision.target_sha)
                    deployed = decision.target_sha
        if self.pending is not None:
            self.running = self.pending
            self.pending = None
        return deployed


class DeployOrderingTests(unittest.TestCase):
    def test_stale_eviction_of_newer_pending_job_reconciles_to_latest_head(self) -> None:
        """Exact Astra N5 race: A evicts pending B, yet B still deploys."""
        sim = ProductionGroupSimulator("sha-0")
        sim.finish_ci("sha-0", green_ci("sha-0"))
        self.assertTrue(sim.gate_and_enqueue("sha-0"))

        # Commit A passes gate while A is HEAD, but is delayed before entering the group.
        sim.push_main("sha-A")
        sim.finish_ci("sha-A", green_ci("sha-A"))
        gate_a = evaluate_release_eligibility(
            event_name="workflow_run", ci_run=sim.verified_ci["sha-A"], main_head=sim.main_head
        )
        self.assertTrue(gate_a.should_deploy)

        # Commit B becomes HEAD, passes CI, passes gate, and takes the pending slot.
        sim.push_main("sha-B")
        sim.finish_ci("sha-B", green_ci("sha-B"))
        self.assertTrue(sim.gate_and_enqueue("sha-B"))

        # Delayed run A arrives at the concurrency group and EVICTS pending B!
        sim.arrive_at_rollout_group("sha-A")
        self.assertEqual(sim.evicted_triggers, ["sha-B"])

        # sha-0 finishes (reconciling forward to verified sha-B or advancing to pending A).
        sim.complete_current_rollout()
        while sim.running is not None:
            sim.complete_current_rollout()

        # Invariant: latest eligible commit sha-B MUST be deployed, and stale sha-A MUST NOT.
        self.assertNotIn("sha-A", sim.deployed_shas)
        self.assertEqual(sim.deployed_shas[-1], "sha-B")

    def test_stale_run_never_deploys_unverified_new_head(self) -> None:
        """If B is HEAD but B's CI has not passed yet, stale A must NOT deploy A or B."""
        sim = ProductionGroupSimulator("sha-A")
        sim.finish_ci("sha-A", green_ci("sha-A"))
        self.assertTrue(sim.gate_and_enqueue("sha-A"))

        # Main moves to B before A executes, and B's CI is still pending.
        sim.push_main("sha-B")
        self.assertIsNone(sim.complete_current_rollout())
        self.assertEqual(sim.deployed_shas, [])

        # Once B's CI later succeeds, B's own workflow_run deploys B.
        sim.finish_ci("sha-B", green_ci("sha-B"))
        self.assertTrue(sim.gate_and_enqueue("sha-B"))
        self.assertEqual(sim.complete_current_rollout(), "sha-B")
        self.assertEqual(sim.deployed_shas, ["sha-B"])

    def test_failed_latest_head_blocks_stale_reconciliation(self) -> None:
        sim = ProductionGroupSimulator("sha-A")
        sim.finish_ci("sha-A", green_ci("sha-A"))
        self.assertTrue(sim.gate_and_enqueue("sha-A"))

        sim.push_main("sha-B")
        failed_b = CiRunSnapshot(
            head_sha="sha-B",
            event="push",
            head_branch="main",
            conclusion="failure",
            job_conclusions={**{j: "success" for j in MANDATORY_CI_JOBS}, "compat-interop": "failure"},
        )
        sim.finish_ci("sha-B", failed_b)
        self.assertFalse(sim.gate_and_enqueue("sha-B"))
        self.assertIsNone(sim.complete_current_rollout())
        self.assertEqual(sim.deployed_shas, [])

    def test_three_commit_burst_converges_on_sha_c_without_stale_updates(self) -> None:
        sim = ProductionGroupSimulator("sha-A")
        sim.finish_ci("sha-A", green_ci("sha-A"))
        self.assertTrue(sim.gate_and_enqueue("sha-A"))

        sim.push_main("sha-B")
        sim.finish_ci("sha-B", green_ci("sha-B"))
        self.assertTrue(sim.gate_and_enqueue("sha-B"))

        sim.push_main("sha-C")
        sim.finish_ci("sha-C", green_ci("sha-C"))
        self.assertTrue(sim.gate_and_enqueue("sha-C"))
        self.assertEqual(sim.evicted_triggers, ["sha-B"])

        while sim.running is not None:
            sim.complete_current_rollout()

        self.assertTrue(sim.deployed_shas)
        self.assertEqual(sim.deployed_shas[-1], "sha-C")
        self.assertNotIn("sha-A", sim.deployed_shas)
        self.assertNotIn("sha-B", sim.deployed_shas)

    def test_head_advancing_during_containerapp_lookup_aborts_before_update(self) -> None:
        """Astra P1-4: main moving A -> B during `az containerapp list` must stop A before update."""
        sim = ProductionGroupSimulator("sha-A")
        sim.finish_ci("sha-A", green_ci("sha-A"))
        self.assertTrue(sim.gate_and_enqueue("sha-A"))

        # `main` advances to B while A is performing `az containerapp list`.
        deployed = sim.complete_current_rollout(advance_during_lookup_to="sha-B")
        self.assertIsNone(deployed)
        self.assertEqual(sim.deployed_shas, [])

        # Once B's CI finishes, B rolls out cleanly.
        sim.finish_ci("sha-B", green_ci("sha-B"))
        self.assertTrue(sim.gate_and_enqueue("sha-B"))
        self.assertEqual(sim.complete_current_rollout(), "sha-B")
        self.assertEqual(sim.deployed_shas, ["sha-B"])

    def test_deploy_workflow_checks_main_head_between_lookup_and_update(self) -> None:
        deploy_text = (ROOT / ".github/workflows/deploy-azure.yml").read_text(encoding="utf-8")
        lookup_pos = deploy_text.index("az containerapp list")
        update_pos = deploy_text.index("az containerapp update")
        between = deploy_text[lookup_pos:update_pos]
        self.assertIn("git/ref/heads/main", between)
        self.assertIn('"$main_sha" != "$TARGET_SHA"', between)


if __name__ == "__main__":
    unittest.main()
