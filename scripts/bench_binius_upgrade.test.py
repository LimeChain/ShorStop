#!/usr/bin/env python3
"""Driver control-flow checks; no Rust, proofs, or resource-monitor subprocesses."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "binius_runner", Path(__file__).with_name("bench_binius_upgrade.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class DriverTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.binary = self.root / "fake-binary"
        self.binary.write_bytes(b"not executable")
        self.root.joinpath("Cargo.toml").write_text(
            'binius-core = {git = "https://github.com/IrreducibleOSS/binius64.git", rev = "' + "1" * 40 + '"}\n')
        self.root.joinpath("Cargo.lock").write_text(
            'source = "git+https://github.com/IrreducibleOSS/binius64.git?rev=' + "1" * 40 + '#' + "1" * 40 + '"\n')
        self.fixture = self.root / "fixture.json"
        self.fixture.write_text(json.dumps({
            "mnemonic": runner.MNEMONIC, "derivation_path": "m/44'/60'/0'/0/0",
            "account": 0, "change": 0, "address_index": 0,
            "provenance": "independent test fixture", "addresses": {"1": "ab" * 20, "2": "cd" * 20}}))

    def run_driver(self, attempt, fixture=True, warm_runs=0):
        arguments = ["driver", "--test-bin", str(self.binary), "--source-root", str(self.root),
                     "--output", str(self.root / "results"), "--revision", "1" * 40,
                     "--label", "fake", "--suite", "ethereum-smoke", "--warm-runs", str(warm_runs)]
        if fixture:
            arguments += ["--expected-json", str(self.fixture)]
        with patch.object(sys, "argv", arguments), \
                patch.object(runner, "capture", return_value={}), \
                patch.object(runner, "host_snapshot", return_value={"fake": True}), \
                patch.object(runner, "run_attempt", side_effect=attempt) as calls:
            result = runner.main()
        return result, self.manifest(), calls

    def manifest(self):
        return json.loads((self.root / "results" / "manifest.json").read_text())

    @staticmethod
    def success(binary, root, name, env, prefix):
        if name.endswith("prove"):
            # The reference receipt must already exist before launching any proof.
            reference = root / "results" / "references" / (prefix.name.removesuffix("-prove") + ".json")
            assert reference.is_file()
            Path(env["SHORSTOP_PROOF_PATH"]).write_bytes(env["SHORSTOP_EXPECTED_ADDRESS_HEX"].encode())
        return {"status": "ok", "metrics": {"api_seconds": "0.01", "api_scope": "fake API",
                "verification_accepted": "true", "independent_expected_checked": "true"}}

    def test_resource_failure_caps_all_later_attempts(self):
        status, manifest, calls = self.run_driver(lambda *a: {"status": "memory_limit"}, warm_runs=3)
        self.assertEqual(status, 1)
        self.assertEqual(calls.call_count, 1)
        self.assertEqual(len(manifest["results"]), 16)
        self.assertTrue(all(row["status"] == "skipped_after_resource_failure"
                            for row in manifest["results"][1:]))

    def test_missing_independent_fixture_never_launches(self):
        with self.assertRaisesRegex(ValueError, "independent reference fixture"):
            self.run_driver(lambda *a: self.fail("must not launch"), fixture=False)
        self.assertEqual(self.manifest()["results"], [])
        self.assertIn("host_after", self.manifest())

    def test_incomplete_fixture_never_launches(self):
        data = json.loads(self.fixture.read_text())
        data["addresses"] = {}
        self.fixture.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "Missing independent"):
            self.run_driver(lambda *a: self.fail("must not launch"))

    def test_revision_mismatch_never_launches(self):
        self.root.joinpath("Cargo.lock").write_text(
            'source = "git+https://github.com/IrreducibleOSS/binius64.git?rev=' + "1" * 40 + '#' + "2" * 40 + '"\n')
        with self.assertRaisesRegex(ValueError, "exact revisions disagree"):
            self.run_driver(lambda *a: self.fail("must not launch"))

    def test_zero_tests_cannot_produce_a_verified_proof(self):
        status, manifest, calls = self.run_driver(lambda *a: {"status": "missing_test"})
        self.assertEqual(status, 1)
        self.assertEqual(calls.call_count, 2)
        self.assertEqual([row["status"] for row in manifest["results"]],
                         ["missing_test", "skipped_prove_failed"] * 2)
        self.assertEqual(list((self.root / "results" / "proofs").iterdir()), [])

    def test_failed_verifier_retains_each_proof(self):
        def attempt(*args):
            if args[2].endswith("verify"):
                return {"status": "test_failure"}
            return self.success(*args)
        status, manifest, _ = self.run_driver(attempt)
        self.assertEqual(status, 1)
        paths = [Path(row["retained_artifact_path"]) for row in manifest["results"][::2]]
        self.assertEqual(len(set(paths)), 2)
        self.assertEqual([p.read_bytes() for p in paths], [b"ab" * 20, b"cd" * 20])
        self.assertTrue(all(row["retained_artifact_role"] == "produced-unverified"
                            for row in manifest["results"]))

    def test_unique_artifacts_and_separate_verify_process_invocations(self):
        status, manifest, calls = self.run_driver(self.success, warm_runs=1)
        self.assertEqual(status, 0)
        self.assertEqual(calls.call_count, 8)
        paths = [Path(row["artifact_path"]) for row in manifest["results"] if row["phase"] == "verify"]
        self.assertEqual(len(set(paths)), 4)
        self.assertTrue(all(path.is_file() for path in paths))
        self.assertTrue(all(row["independent_verdict"] for row in manifest["results"] if row["phase"] == "verify"))

    def test_interrupt_retains_pending_proof(self):
        def attempt(*args):
            Path(args[3]["SHORSTOP_PROOF_PATH"]).write_bytes(b"partial")
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.run_driver(attempt)
        manifest = self.manifest()
        self.assertEqual(manifest["suite_error"]["type"], "KeyboardInterrupt")
        self.assertEqual(Path(manifest["pending_artifacts"][0]["path"]).read_bytes(), b"partial")

    def test_verifier_without_independent_check_is_failure(self):
        def attempt(*args):
            row = self.success(*args)
            row["metrics"].pop("independent_expected_checked")
            return row
        status, manifest, _ = self.run_driver(attempt)
        self.assertEqual(status, 1)
        self.assertTrue(all(row["status"] == "missing_independent_verification"
                            for row in manifest["results"] if row["phase"] == "verify"))


if __name__ == "__main__":
    unittest.main()
