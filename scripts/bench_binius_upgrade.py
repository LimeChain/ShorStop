#!/usr/bin/env python3
"""Serial Binius comparison using the existing bounded process supervisor."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re

_spec = importlib.util.spec_from_file_location(
    "upgrade_resources", Path(__file__).with_name("bench_plonky3_upgrade.py"))
resources = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(resources)
run_attempt = resources.run_attempt
digest = resources.digest
atomic_json = resources.atomic_json
capture = resources.capture
host_snapshot = resources.host_snapshot
MNEMONIC = resources.MNEMONIC
RESOURCE_FAILURES = {"memory_limit", "timeout", "rss_monitor_failure",
                     "timing_suspended_or_clock_changed"}


def reference(suite, count, fixture):
    if suite == "pbkdf2-sweep":
        return {"seed_hex": hashlib.pbkdf2_hmac(
            "sha512", MNEMONIC.encode(), b"mnemonic", count, 64).hex(),
                "oracle": "Python hashlib.pbkdf2_hmac SHA512"}
    if fixture is None:
        raise ValueError("Ethereum requires an independent reference fixture")
    data = json.loads(fixture.read_text())
    if (data.get("mnemonic") != MNEMONIC
            or data.get("derivation_path") != "m/44'/60'/0'/0/0"
            or any(data.get(key) != 0 for key in ("account", "change", "address_index"))
            or not data.get("provenance")):
        raise ValueError("Independent Ethereum fixture mnemonic/path/provenance mismatch")
    address = data.get("addresses", {}).get(str(count), "").lower().removeprefix("0x")
    if not re.fullmatch("[0-9a-f]{40}", address):
        raise ValueError(f"Missing independent Ethereum reference for c={count}")
    return {"address_hex": address, "oracle": data["provenance"],
            "fixture_sha256": digest(fixture), "fixture_path": str(fixture),
            "derivation_path": data["derivation_path"], "account": 0,
            "change": 0, "address_index": 0}


def jobs_for(suites, warm_runs, exact_iterations=None):
    jobs = []
    for suite in suites:
        counts = ([2**i for i in range(12)] if suite == "pbkdf2-sweep" else
                  [1, 2] if suite == "ethereum-smoke" else
                  [2048] if suite == "ethereum-full" else [exact_iterations])
        for count in counts:
            trials = (["single"] if suite == "pbkdf2-sweep" else
                      ["cold"] + [f"warm{i}" for i in range(1, warm_runs + 1)])
            jobs.extend((suite, count, trial) for trial in trials)
    return jobs


def source_receipt(root):
    sources = {}
    for directory, directories, files in os.walk(root):
        directories[:] = sorted(d for d in directories if d not in
                                {".git", "target", "node_modules", "benchmarks", ".venv"})
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_file() and (path.suffix in {".rs", ".toml", ".lock", ".py"}
                                   or name.startswith("rust-toolchain")):
                sources[str(path.relative_to(root))] = digest(path)
    # Exact manifest and lock entries accompany hashes; no cargo resolution/build is run.
    pins = {}
    for name in sources:
        if name.endswith(("Cargo.toml", "Cargo.lock")):
            lines = (root / name).read_text().splitlines()
            selected = [line for line in lines if "binius" in line.lower() or
                        "git+" in line or "rev =" in line]
            if selected:
                pins[name] = selected
    return sources, pins


def validate_revision(pins, revision):
    manifests, locks = [], []
    for name, lines in pins.items():
        for line in lines:
            if line.lstrip().startswith("#") or "binius64.git" not in line:
                continue
            if name.endswith("Cargo.toml"):
                match = re.search(r'\brev\s*=\s*"([0-9a-f]{40})"', line)
                manifests.append(match[1] if match else None)
            else:
                match = re.search(r'\?rev=([0-9a-f]{40})#([0-9a-f]{40})"', line)
                locks.extend([match[1], match[2]] if match else [None])
    if not manifests or not locks or any(pin != revision for pin in manifests + locks):
        raise ValueError("Binius manifest/lock exact revisions disagree with --revision or are missing")


def run_jobs(args, manifest, output, root, binary):
    stopped = failed = False
    for suite, count, trial in jobs_for(manifest["suites"], args.warm_runs, args.iterations):
        stem = f"{suite}-{count}-{trial}"
        pending = output / "proofs" / f"{stem}.pending.bin"
        final = output / "proofs" / f"{stem}.bin"
        env = dict(os.environ, SHORSTOP_ITERATIONS=str(count), SHORSTOP_PROOF_PATH=str(pending))
        expected = None
        if not stopped:
            expected = reference(suite, count, args.expected_json)
            # Freeze an independent expected value before the prover is launched.
            atomic_json(output / "references" / f"{stem}.json", expected)
            for key, variable in (("seed_hex", "SHORSTOP_EXPECTED_SEED_HEX"),
                                  ("address_hex", "SHORSTOP_EXPECTED_ADDRESS_HEX")):
                if key in expected:
                    env[variable] = expected[key]
        previous_ok = False
        produced_ok = False
        rows = []
        for phase in ("prove", "verify"):
            name = f"{stem}-{phase}"
            row = {"suite": suite, "iterations": count, "trial": trial, "phase": phase,
                   "independent_reference": expected, "artifact_path": str(pending)}
            if stopped:
                row["status"] = "skipped_after_resource_failure"
            elif phase == "verify" and not previous_ok:
                row["status"] = "skipped_prove_failed"
            else:
                primitive = "pbkdf2" if suite == "pbkdf2-sweep" else "ethereum"
                row.update(run_attempt(binary, root, f"binius_upgrade_bench::{primitive}_{phase}",
                                       env, output / "logs" / name))
                stopped |= row["status"] in RESOURCE_FAILURES
                if row["status"] == "ok" and (not pending.is_file() or pending.stat().st_size == 0):
                    row["status"] = "missing_artifact"
                metrics = row.get("metrics", {})
                if row["status"] == "ok":
                    try:
                        seconds = float(metrics["api_seconds"])
                        if not math.isfinite(seconds) or seconds < 0 or not metrics["api_scope"]:
                            raise ValueError("invalid API timing")
                    except (KeyError, ValueError):
                        row["status"] = "missing_api_metrics"
                if phase == "verify":
                    row["independent_verdict"] = (row["status"] == "ok" and
                        metrics.get("verification_accepted") == "true" and
                        metrics.get("independent_expected_checked") == "true")
                    if row["status"] == "ok" and not row["independent_verdict"]:
                        row["status"] = "missing_independent_verification"
                if pending.is_file():
                    row.update(artifact_bytes=pending.stat().st_size, artifact_sha256=digest(pending))
                previous_ok = row["status"] == "ok"
                if phase == "prove":
                    produced_ok = previous_ok
                elif previous_ok:
                    pending.replace(final)
                    row["artifact_path"] = str(final)
            failed |= row["status"] != "ok"
            rows.append(row)
            manifest["results"].append(row)
            atomic_json(output / "manifest.json", manifest)
            print(f"{name}: {row['status']}", flush=True)
        if pending.is_file():
            role = "produced-unverified" if produced_ok else "partial"
            retained = output / "proofs" / f"{stem}.{role}.bin"
            pending.replace(retained)
            for row in rows:
                row.update(retained_artifact_path=str(retained), retained_artifact_role=role)
        atomic_json(output / "results.json", manifest["results"])
        atomic_json(output / "manifest.json", manifest)
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("test-bin", "source-root", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--revision", required=True, help="Expected exact 40-character Binius git revision")
    parser.add_argument("--label", required=True)
    parser.add_argument("--expected-json", type=Path)
    parser.add_argument("--suite", action="append", required=True,
                        choices=["pbkdf2-sweep", "ethereum-smoke", "ethereum-full", "ethereum-exact"])
    parser.add_argument("--iterations", type=int, choices=range(1, 2049))
    parser.add_argument("--warm-runs", type=int, choices=range(4), default=0)
    parser.add_argument("--build-flags", default="")
    parser.add_argument("--toolchain-info", default="")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.revision):
        parser.error("--revision must be an exact lowercase 40-character git revision")
    if ("ethereum-exact" in args.suite) != (args.iterations is not None):
        parser.error("--iterations is required only with --suite ethereum-exact")
    root, binary, output = args.source_root.resolve(), args.test_bin.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    for name in ("logs", "proofs", "references"):
        (output / name).mkdir()
    sources, pins = source_receipt(root)
    manifest = {
        "label": args.label, "revision_supplied": args.revision,
        "source_root": str(root), "binary": str(binary), "binary_sha256": digest(binary),
        "source_sha256": sources, "dependency_pin_evidence": pins,
        "driver_sha256": digest(Path(__file__)),
        "resource_driver_sha256": digest(Path(resources.__file__)),
        "git_head": capture(["git", "rev-parse", "HEAD"], root),
        "git_status": capture(["git", "status", "--porcelain"], root),
        "rustc": capture(["rustc", "-Vv"], root), "cargo": capture(["cargo", "-V"], root),
        "build_flags_supplied": args.build_flags, "toolchain_info_supplied": args.toolchain_info,
        "environment_flags": {key: os.environ.get(key) for key in (
            "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "CARGO_BUILD_TARGET", "RAYON_NUM_THREADS")},
        "configuration_declared": {"prover": "ZKProver", "verifier": "ZKVerifier",
            "hash": "SHA256", "field": "B128", "log_inv_rate": 1},
        "configuration_evidence": "Adapter common.rs source declarations; not a security certification or runtime introspection.",
        "workload": {"mnemonic": MNEMONIC, "salt": "mnemonic", "passphrase": "",
            "destination_hex": "02" * 32, "blockhash_hex": "03" * 32,
            "ethereum_path": "m/44'/60'/0'/0/0",
            "pbkdf2_scope": "Standalone primitive with intentionally public seed; not an Ethereum recovery proof.",
            "reduced_iterations": "c < 2048 is a benchmark statement, not standard BIP39."},
        "cold_definition": "First process per workload; OS caches are not dropped.",
        "warm_runs": args.warm_runs, "suites": list(dict.fromkeys(args.suite)),
        "limits": {"seconds": resources.TIMEOUT, "rss_bytes": resources.RSS_LIMIT,
            "physical_footprint_bytes": resources.RSS_LIMIT if resources.sys.platform == "darwin" else None,
            "scope": "Existing process-group supervisor; 0.2-second polling may miss transient peaks."},
        "host_before": host_snapshot(), "results": []}
    atomic_json(output / "manifest.json", manifest)
    try:
        validate_revision(pins, args.revision)
        return run_jobs(args, manifest, output, root, binary)
    except BaseException as error:
        manifest["suite_error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        manifest["pending_artifacts"] = [{"path": str(path), "bytes": path.stat().st_size,
            "sha256": digest(path)} for path in sorted((output / "proofs").glob("*.pending.bin"))]
        manifest["host_after"] = host_snapshot()
        atomic_json(output / "manifest.json", manifest)


if __name__ == "__main__":
    raise SystemExit(main())
