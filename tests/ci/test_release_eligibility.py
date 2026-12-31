#!/usr/bin/env python3
"""Release eligibility tests covering mandatory CI & compat-interop gating (Astra N6)."""

from __future__ import annotations

from pathlib import Path
import json
import os
import stat
import subprocess
import sys
import tempfile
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
        self.assertIn("actions: read", deploy_text)

    def _run_cli_with_stub_gh(
        self,
        args: list[str],
        responses: dict[str, tuple[int, object]],
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
        with tempfile.TemporaryDirectory(prefix="qiankui-decision-cli-") as tmp:
            tmp_path = Path(tmp)
            resp_file = tmp_path / "responses.json"
            resp_file.write_text(json.dumps(responses), encoding="utf-8")
            stub_gh = tmp_path / "gh"
            stub_gh.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "with open(os.environ['STUB_RESPONSES'], encoding='utf-8') as fh:\n"
                "    table = json.load(fh)\n"
                "if len(sys.argv) < 3 or sys.argv[1] != 'api':\n"
                "    sys.stderr.write(f'unexpected gh args: {sys.argv}\\n')\n"
                "    sys.exit(2)\n"
                "path = sys.argv[2]\n"
                "if path not in table:\n"
                "    sys.stderr.write(f'unexpected api path: {path}\\n')\n"
                "    sys.exit(2)\n"
                "rc, body = table[path]\n"
                "if rc != 0:\n"
                "    sys.stderr.write(str(body) + '\\n')\n"
                "    sys.exit(rc)\n"
                "print(json.dumps(body))\n",
                encoding="utf-8",
            )
            stub_gh.chmod(stub_gh.stat().st_mode | stat.S_IXUSR)
            gh_output = tmp_path / "github_output.txt"
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ.get('PATH', '')}",
                "STUB_RESPONSES": str(resp_file),
                "GITHUB_OUTPUT": str(gh_output),
            }
            proc = subprocess.run(
                [sys.executable, str(ROOT / "deploy/azure/deploy_decision.py"), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            outputs: dict[str, str] = {}
            if gh_output.exists():
                for line in gh_output.read_text(encoding="utf-8").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        outputs[k] = v
            return proc, outputs

    def test_cli_adapter_parses_actions_runs_and_jobs_and_reconciles_forward(self) -> None:
        sha_a = "a" * 40
        sha_b = "b" * 40
        jobs_ok = [{"name": name, "conclusion": "success"} for name in MANDATORY_CI_JOBS]
        responses = {
            "repos/o/r/git/ref/heads/main": (0, {"object": {"sha": sha_b}}),
            f"repos/o/r/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha_b}&per_page=20": (
                0,
                {
                    "workflow_runs": [
                        {
                            "id": 9001,
                            "head_sha": sha_b,
                            "event": "push",
                            "head_branch": "main",
                            "status": "completed",
                            "conclusion": "success",
                        }
                    ]
                },
            ),
            "repos/o/r/actions/runs/9001/jobs?per_page=100": (0, {"jobs": jobs_ok}),
        }
        proc, outputs = self._run_cli_with_stub_gh(
            ["resolve", "--repo", "o/r", "--event", "workflow_run", "--trigger-sha", sha_a],
            responses,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(outputs["should_deploy"], "true")
        self.assertEqual(outputs["target_sha"], sha_b)
        self.assertEqual(outputs["reconciled"], "true")

    def test_cli_adapter_rejects_run_with_failed_compat_interop_job(self) -> None:
        sha = "c" * 40
        jobs_bad = [
            {"name": name, "conclusion": ("failure" if name == "compat-interop" else "success")}
            for name in MANDATORY_CI_JOBS
        ]
        responses = {
            "repos/o/r/git/ref/heads/main": (0, {"object": {"sha": sha}}),
            f"repos/o/r/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}&per_page=20": (
                0,
                {
                    "workflow_runs": [
                        {
                            "id": 9002,
                            "head_sha": sha,
                            "event": "push",
                            "head_branch": "main",
                            "status": "completed",
                            "conclusion": "success",
                        }
                    ]
                },
            ),
            "repos/o/r/actions/runs/9002/jobs?per_page=100": (0, {"jobs": jobs_bad}),
        }
        proc, outputs = self._run_cli_with_stub_gh(
            ["gate", "--repo", "o/r", "--event", "workflow_run", "--trigger-sha", sha],
            responses,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(outputs["should_deploy"], "false")

    def test_cli_adapter_fails_loudly_on_actions_api_403(self) -> None:
        sha = "d" * 40
        responses = {
            "repos/o/r/git/ref/heads/main": (0, {"object": {"sha": sha}}),
            f"repos/o/r/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}&per_page=20": (
                1,
                "gh: Resource not accessible by integration (HTTP 403)",
            ),
        }
        proc, outputs = self._run_cli_with_stub_gh(
            ["gate", "--repo", "o/r", "--event", "workflow_run", "--trigger-sha", sha],
            responses,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(outputs, {})


if __name__ == "__main__":
    unittest.main()
