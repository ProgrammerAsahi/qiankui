#!/usr/bin/env python3
"""Release eligibility and rollout target convergence for Deploy Azure.

Shared directly between `.github/workflows/deploy-azure.yml` and the executable
workflow test suite (`tests/ci/test_deploy_ordering.py` and
`tests/ci/test_release_eligibility.py`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import subprocess
import sys
from typing import Callable, Iterable


MANDATORY_CI_JOBS = (
    "rust",
    "scripts",
    "netns (redirect)",
    "netns (tproxy)",
    "router build (aarch64-unknown-linux-musl)",
    "compat-interop",
)


@dataclass(frozen=True)
class CiRunSnapshot:
    head_sha: str
    event: str
    head_branch: str
    conclusion: str
    job_conclusions: dict[str, str]


@dataclass(frozen=True)
class RolloutDecision:
    should_deploy: bool
    target_sha: str
    reason: str
    reconciled: bool = False


def mandatory_jobs_passed(job_conclusions: dict[str, str],
                          mandatory: Iterable[str] = MANDATORY_CI_JOBS) -> tuple[bool, list[str]]:
    """Returns whether every mandatory CI job concluded with `success`."""
    problems: list[str] = []
    for name in mandatory:
        outcome = job_conclusions.get(name)
        if outcome != "success":
            problems.append(f"{name}={outcome or 'missing'}")
    return (len(problems) == 0), problems


def evaluate_release_eligibility(
    *,
    event_name: str,
    ci_run: CiRunSnapshot | None,
    main_head: str,
    mandatory: Iterable[str] = MANDATORY_CI_JOBS,
) -> RolloutDecision:
    """Decides whether a triggering event is eligible to enter rollout."""
    if event_name == "workflow_dispatch":
        return RolloutDecision(
            should_deploy=True,
            target_sha=main_head,
            reason="explicit manual dispatch",
        )
    if event_name != "workflow_run" or ci_run is None:
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason=f"unsupported trigger event {event_name!r}",
        )
    if ci_run.event != "push" or ci_run.head_branch != "main":
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason=f"non-main CI trigger ({ci_run.event} on {ci_run.head_branch})",
        )
    if ci_run.conclusion != "success":
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason=f"CI workflow concluded with {ci_run.conclusion!r}",
        )
    ok, problems = mandatory_jobs_passed(ci_run.job_conclusions, mandatory)
    if not ok:
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason="mandatory CI jobs did not all succeed: " + ", ".join(problems),
        )
    if ci_run.head_sha != main_head:
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason=f"stale CI SHA {ci_run.head_sha} behind main HEAD {main_head}",
        )
    return RolloutDecision(
        should_deploy=True,
        target_sha=ci_run.head_sha,
        reason="main HEAD matches verified CI run with all mandatory jobs green",
    )


def resolve_rollout_target(
    *,
    event_name: str,
    trigger_sha: str,
    main_head: str,
    lookup_verified_ci: Callable[[str], CiRunSnapshot | None],
    mandatory: Iterable[str] = MANDATORY_CI_JOBS,
) -> RolloutDecision:
    """Resolves the target SHA inside the serialized production rollout group.

    Target-SHA convergence eliminates the concurrency pending-slot eviction race:
    if a stale run A evicted a newer pending run B, A inspects `main_head` (B).
    If B already has a verified green CI run (including `compat-interop`), A
    reconciles forward and rolls out B; if B's CI is still running or failed, A
    exits without deploying either stale A or unverified B.
    """
    if event_name == "workflow_dispatch":
        return RolloutDecision(
            should_deploy=True,
            target_sha=trigger_sha,
            reason="explicit manual dispatch",
        )
    if trigger_sha == main_head:
        ci_run = lookup_verified_ci(trigger_sha)
        return evaluate_release_eligibility(
            event_name="workflow_run",
            ci_run=ci_run,
            main_head=main_head,
            mandatory=mandatory,
        )

    # `main` advanced after this run was triggered. Reconcile forward only if
    # `main_head` is already eligible; otherwise let `main_head`'s own CI fire.
    latest_ci = lookup_verified_ci(main_head)
    if latest_ci is None:
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason=f"main advanced from {trigger_sha} to {main_head}, whose CI is not yet green",
        )
    latest_decision = evaluate_release_eligibility(
        event_name="workflow_run",
        ci_run=latest_ci,
        main_head=main_head,
        mandatory=mandatory,
    )
    if not latest_decision.should_deploy:
        return RolloutDecision(
            should_deploy=False,
            target_sha="",
            reason=f"main advanced to {main_head}, not eligible: {latest_decision.reason}",
        )
    return RolloutDecision(
        should_deploy=True,
        target_sha=main_head,
        reason=f"reconciled forward from evicted/stale {trigger_sha} to verified main HEAD {main_head}",
        reconciled=True,
    )


def _gh_json(path: str) -> dict:
    output = subprocess.check_output(["gh", "api", path], text=True)
    return json.loads(output)


def _lookup_verified_ci_via_gh(repo: str, workflow_file: str, sha: str) -> CiRunSnapshot | None:
    runs = _gh_json(
        f"repos/{repo}/actions/workflows/{workflow_file}/runs"
        f"?branch=main&event=push&head_sha={sha}&per_page=20"
    ).get("workflow_runs", [])
    for run in runs:
        if (
            run.get("head_sha") != sha
            or run.get("event") != "push"
            or run.get("head_branch") != "main"
            or run.get("status") != "completed"
            or run.get("conclusion") != "success"
        ):
            continue
        jobs_payload = _gh_json(
            f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100"
        ).get("jobs", [])
        conclusions = {job["name"]: (job.get("conclusion") or "") for job in jobs_payload}
        snapshot = CiRunSnapshot(
            head_sha=run["head_sha"],
            event=run["event"],
            head_branch=run["head_branch"],
            conclusion=run["conclusion"],
            job_conclusions=conclusions,
        )
        ok, _ = mandatory_jobs_passed(conclusions)
        if ok:
            return snapshot
    return None


def _write_github_output(decision: RolloutDecision) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as handle:
        handle.write(f"should_deploy={'true' if decision.should_deploy else 'false'}\n")
        handle.write(f"target_sha={decision.target_sha}\n")
        handle.write(f"reconciled={'true' if decision.reconciled else 'false'}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("gate", "resolve"))
    parser.add_argument("--repo", required=True)
    parser.add_argument("--event", required=True)
    parser.add_argument("--trigger-sha", required=True)
    parser.add_argument("--workflow-file", default="ci.yml")
    parser.add_argument("--ci-run-id", default="")
    args = parser.parse_args(argv)

    main_head = _gh_json(f"repos/{args.repo}/git/ref/heads/main")["object"]["sha"]
    if args.mode == "gate":
        if args.event == "workflow_dispatch":
            decision = evaluate_release_eligibility(
                event_name=args.event, ci_run=None, main_head=args.trigger_sha
            )
        else:
            ci_run = _lookup_verified_ci_via_gh(args.repo, args.workflow_file, args.trigger_sha)
            decision = evaluate_release_eligibility(
                event_name=args.event, ci_run=ci_run, main_head=main_head
            )
    else:
        decision = resolve_rollout_target(
            event_name=args.event,
            trigger_sha=args.trigger_sha,
            main_head=main_head,
            lookup_verified_ci=lambda sha: _lookup_verified_ci_via_gh(
                args.repo, args.workflow_file, sha
            ),
        )

    print(
        f"[{args.mode}] should_deploy={decision.should_deploy} "
        f"target_sha={decision.target_sha or '-'} reconciled={decision.reconciled} "
        f"({decision.reason})"
    )
    _write_github_output(decision)
    return 0


if __name__ == "__main__":
    sys.exit(main())
