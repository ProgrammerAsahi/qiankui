#!/usr/bin/env python3
"""Exercise rotate-token.sh against a local Azure CLI double."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
PROJECT = "rotation-test"
REGIONS = ("north", "south")
STATUS_FIELDS = "[properties.healthState, properties.runningState]"
VAULT = "rotation-test-vault"
IDENTITY = "/test/runtime-identity"
SECRET_ROOT = f"https://{VAULT}.example.invalid/secrets/relay-token"


def mock_az(args):
    log = Path(os.environ["QK_AZ_LOG"])
    scenario = os.environ["QK_AZ_SCENARIO"]

    def record(*words):
        with log.open("a") as stream:
            print(*words, file=stream)

    # Container App lookups have two command words; the other calls have three.
    verb_count = 2 if args[:2] in (["containerapp", "list"], ["containerapp", "show"]) else 3
    verb = " ".join(args[:verb_count])
    opts = dict(zip(args[verb_count::2], args[verb_count + 1::2], strict=True))
    expected_output = (
        "none" if verb in ("containerapp secret set", "containerapp revision restart") else "tsv"
    )
    assert opts["--output"] == expected_output, f"{verb} must request {expected_output} output"

    if verb == "deployment group show":
        outputs = {
            "properties.outputs.keyVaultName.value": ("vault", VAULT),
            "properties.outputs.runtimeIdentityId.value": ("identity", IDENTITY),
        }
        name, value = outputs[opts["--query"]]
        record("deployment", name)
        assert opts["--resource-group"] == f"{PROJECT}-shared"
        assert opts["--name"] == f"{PROJECT}-shared"
        print(value)
        return

    if verb in ("keyvault secret show", "keyvault secret set"):
        action = verb.rsplit(" ", 1)[1]
        record("keyvault", action)
        assert opts["--vault-name"] == VAULT
        assert opts["--name"] == "relay-token"
        assert opts["--query"] == "id"
        if action == "set":
            token_file = Path(opts["--file"])
            assert (token_file.stat().st_mode & 0o077) == 0
            assert re.fullmatch(rb"[0-9a-f]{64}", token_file.read_bytes())
            print(f"{SECRET_ROOT}/new")
        elif scenario != "missing-secret":
            print(f"{SECRET_ROOT}/current")
        return

    region = opts["--resource-group"].removeprefix(f"{PROJECT}-")
    assert region in REGIONS
    app = f"custom-relay-{region}"
    ready = f"{app}--ready"
    if verb == "containerapp list":
        record("list", region)
        assert opts["--query"] == (
            f"[?name=='{PROJECT}-relay-{region}' || "
            f"(tags.project=='{PROJECT}' && tags.region=='{region}')].name"
        )
        if region == "south" and scenario == "missing-app":
            return
        print(app)
        if region == "south" and scenario == "duplicate-app":
            print(f"{app}-other")
        return

    assert opts["--name"] == app
    if verb == "containerapp show":
        field = opts["--query"]
        record("show", region, field)
        if field == "properties.latestReadyRevisionName":
            if not (scenario == "missing-ready" and region == "south"):
                observations = log.read_text().splitlines().count(f"show {region} {field}")
                print(f"{app}--other" if scenario == "drift" and region == "north"
                      and observations > 1 else ready)
        elif field == "properties.latestRevisionName":
            print(f"{app}--pending")
        else:
            raise ValueError(f"Unexpected Container App field: {field}")
        return

    if verb == "containerapp secret set":
        ref = opts["--secrets"]
        for version in ("current", "new"):
            if ref == f"relay-token=keyvaultref:{SECRET_ROOT}/{version},identityref:{IDENTITY}":
                record("set", region, version)
                return
        raise ValueError("Unexpected token secret reference or runtime identity")

    assert opts["--revision"] == ready
    if verb == "containerapp revision restart":
        record("restart", region)
    elif verb == "containerapp revision show":
        field = opts["--query"]
        entry = f"revision {region} {field}"
        record(entry)
        health, running = "Healthy", "RunningAtMaxScale"
        if scenario == "unhealthy":
            health, running = "Unhealthy", "Failed"
        elif scenario == "warming" and region == "north":
            poll = log.read_text().splitlines().count(entry)
            # The two conditions must each prevent success on their own.
            if poll == 1:
                health, running = "Unhealthy", "Running"
            elif poll == 2:
                health, running = "Healthy", "Processing"
        elif scenario == "split-snapshot" and region == "north":
            observations = sum(line.startswith("revision north ") for line in log.read_text().splitlines())
            health, running = ("Healthy", "Processing") if observations % 2 else ("Unhealthy", "Running")
        if field == STATUS_FIELDS:
            print(health, running, sep="\n")
        else:
            print({"properties.healthState": health, "properties.runningState": running}[field])
    else:
        raise ValueError(f"Unexpected Azure CLI command: {verb}")


def preflight(region):
    return [
        f"list {region}",
        f"show {region} properties.latestReadyRevisionName",
        f"show {region} properties.latestRevisionName",
    ]


def update(region, version):
    return [
        f"set {region} {version}",
        f"restart {region}",
        f"revision {region} {STATUS_FIELDS}",
        f"show {region} properties.latestReadyRevisionName",
    ]


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.work / "repo"
        self.azure = self.repo / "deploy" / "azure"
        self.azure.mkdir(parents=True)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        # A wrapper avoids relying on the executable bit of this test file.
        az = self.bin / "az"
        az.write_text('#!/bin/sh\nexec python3 "$QK_AZ_DOUBLE" --mock-az "$@"\n')
        az.chmod(0o700)
        sleep = self.bin / "sleep"
        sleep.write_text(
            '#!/bin/sh\n[ "$#" -eq 1 ] && [ "$1" = 10 ] || exit 2\n'
            'printf "sleep %s\\n" "$1" >> "$QK_AZ_LOG"\n'
        )
        sleep.chmod(0o700)
        self.log = self.work / "calls"

        # The production script uses git rev-parse to locate its region manifest.
        shutil.copyfile(HERE / "app-name.sh", self.azure / "app-name.sh")
        self.write_manifest(REGIONS)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True, timeout=10)

    def write_manifest(self, regions):
        (self.azure / "regions.json").write_text(json.dumps({
            "schemaVersion": 1,
            "regions": [{"slug": slug} for slug in regions],
        }))

    def rotate(self, *args, status=0, scenario="normal"):
        self.log.write_text("")
        result = subprocess.run(
            ["bash", HERE / "rotate-token.sh", "--name", PROJECT, *args],
            cwd=self.repo,
            env={
                "HOME": str(self.work),
                "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                "TMPDIR": str(self.work),
                "QK_AZ_LOG": str(self.log),
                "QK_AZ_SCENARIO": scenario,
                "QK_AZ_DOUBLE": str(Path(__file__).resolve()),
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr
                         + "\nAzure CLI calls:\n" + self.log.read_text())
        return self.log.read_text().splitlines(), result.stderr

    def test_rotates_once_after_all_regions_have_a_ready_revision(self):
        calls, _ = self.rotate()
        self.assertEqual(calls, [
            *preflight("north"), *preflight("south"),
            "deployment vault", "deployment identity", "keyvault set",
            *update("north", "new"), *update("south", "new"),
        ])

    def test_resync_reads_the_current_version_and_updates_only_the_selected_region(self):
        calls, _ = self.rotate("--region", "south")
        self.assertEqual(calls, [
            *preflight("south"),
            "deployment vault", "deployment identity", "keyvault show",
            *update("south", "current"),
        ])

    def test_invalid_or_unknown_region_never_calls_azure(self):
        for args in (("--region",), ("--region", ""), ("--region", "unknown")):
            with self.subTest(args=args):
                calls, _ = self.rotate(*args, status=2)
                self.assertEqual(calls, [])

    def test_invalid_manifest_never_calls_azure(self):
        self.write_manifest(["north", "north"])
        calls, _ = self.rotate(status=1)
        self.assertEqual(calls, [])

    def test_missing_ready_revision_in_a_later_region_aborts_before_rotation(self):
        calls, stderr = self.rotate(status=1, scenario="missing-ready")
        self.assertIn("No ready revision found", stderr)
        self.assertEqual(calls, [
            *preflight("north"), "list south", "show south properties.latestReadyRevisionName",
        ])

    def test_missing_or_ambiguous_app_in_a_later_region_aborts_before_rotation(self):
        for scenario, diagnostic in (
            ("missing-app", "No relay Container App found"),
            ("duplicate-app", "More than one relay Container App found"),
        ):
            with self.subTest(scenario=scenario):
                calls, stderr = self.rotate(status=1, scenario=scenario)
                self.assertIn(diagnostic, stderr)
                self.assertEqual(calls, [*preflight("north"), "list south"])

    def test_missing_current_secret_never_updates_the_region(self):
        calls, stderr = self.rotate("--region", "south", status=1, scenario="missing-secret")
        self.assertIn("Could not read current relay-token secret version", stderr)
        self.assertEqual(calls, [
            *preflight("south"), "deployment vault", "deployment identity", "keyvault show",
        ])

    def test_unhealthy_restart_does_not_update_the_next_region(self):
        calls, stderr = self.rotate(status=1, scenario="unhealthy")
        self.assertIn("did not become healthy", stderr)
        self.assertEqual(calls, [
            *preflight("north"), *preflight("south"),
            "deployment vault", "deployment identity", "keyvault set", *update("north", "new"),
        ])

    def test_split_snapshots_do_not_advance_to_the_next_region(self):
        calls, stderr = self.rotate(status=1, scenario="split-snapshot")
        self.assertIn("did not become healthy", stderr)
        self.assertNotIn("set south new", calls)
        self.assertEqual(calls.count(f"revision north {STATUS_FIELDS}"), 30)

    def test_ready_revision_drift_does_not_advance_to_the_next_region(self):
        calls, stderr = self.rotate(status=1, scenario="drift")
        self.assertIn("Active ready revision drifted", stderr)
        self.assertIn("custom-relay-north--other", stderr)
        self.assertNotIn("set south new", calls)

    def test_restart_waits_for_both_a_healthy_and_running_revision(self):
        calls, _ = self.rotate("--region", "north", scenario="warming")
        status_checks = [
            f"revision north {STATUS_FIELDS}", "show north properties.latestReadyRevisionName",
        ]
        self.assertEqual(calls, [
            *preflight("north"), "deployment vault", "deployment identity", "keyvault show",
            "set north current", "restart north",
            *status_checks, "sleep 10", *status_checks, "sleep 10", *status_checks,
        ])


if __name__ == "__main__":
    if sys.argv[1:2] == ["--mock-az"]:
        mock_az(sys.argv[2:])
    else:
        unittest.main()
