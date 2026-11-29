#!/usr/bin/env python3
"""Run already compiled upgrade_bench tests with bounded process resources."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import time

TIMEOUT = 600
RSS_LIMIT = 10 * 1024**3
MNEMONIC = " ".join(["abandon"] * 11 + ["about"])
OPENSSL = shutil.which("openssl")


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def capture(command, cwd=None):
    try:
        p = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=15)
        return {"command": command, "returncode": p.returncode,
                "stdout": p.stdout, "stderr": p.stderr}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"command": command, "error": str(error)}


def expected_address(iterations):
    """Independent PBKDF2/SLIP-0010 reference; no optional packages installed."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError:
        Ed25519PrivateKey = None
    seed = hashlib.pbkdf2_hmac("sha512", MNEMONIC.encode(), b"mnemonic", iterations, 64)
    node = hmac.digest(b"ed25519 seed", seed, "sha512")
    for index in (44, 501, 0, 0):
        data = b"\0" + node[:32] + (index | 0x80000000).to_bytes(4, "big")
        node = hmac.digest(node[32:], data, "sha512")
    if Ed25519PrivateKey is not None:
        key = Ed25519PrivateKey.from_private_bytes(node[:32]).public_key()
        return key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    if OPENSSL:
        der = bytes.fromhex("302e020100300506032b657004220420") + node[:32]
        result = subprocess.run([OPENSSL, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                input=der, capture_output=True, timeout=15)
        prefix = bytes.fromhex("302a300506032b6570032100")
        if result.returncode == 0 and result.stdout.startswith(prefix) and len(result.stdout) == 44:
            return result.stdout[12:].hex()
    return None


def group_rss(pgid):
    p = subprocess.run(["ps", "-axo", "pid=,pgid=,rss="],
                       capture_output=True, text=True, timeout=5, check=True)
    return sum(int(row[2]) * 1024 for line in p.stdout.splitlines()
               if len(row := line.split()) == 3 and int(row[1]) == pgid)


def parse_time(stderr):
    real = re.search(r"([0-9.]+)\s+real\b", stderr)
    rss = re.search(r"^\s*(\d+)\s+maximum resident set size", stderr, re.M)
    return {"real_seconds": float(real[1]) if real else None,
            "maximum_rss_bytes": int(rss[1]) if rss else None}


def run_attempt(binary, cwd, test, env, prefix):
    stdout_path = prefix.with_suffix(".stdout.log")
    stderr_path = prefix.with_suffix(".stderr.log")
    command = ["/usr/bin/time", "-l", str(binary), "--ignored", "--exact",
               "--nocapture", "--test-threads=1", "upgrade_bench::" + test]
    record = {"command": command, "stdout_log": str(stdout_path),
              "stderr_log": str(stderr_path), "timeout_seconds": TIMEOUT,
              "rss_limit_bytes": RSS_LIMIT}
    start = time.monotonic()
    wall_start = time.time()
    reason = None
    observed_rss = 0
    with stdout_path.open("w") as out, stderr_path.open("w") as err:
        try:
            p = subprocess.Popen(command, cwd=cwd, env=env, stdout=out, stderr=err,
                                 start_new_session=True)
        except OSError as error:
            err.write(str(error))
            record.update(status="launch_failure", error=str(error))
            return record
        while p.poll() is None:
            try:
                observed_rss = max(observed_rss, group_rss(p.pid))
                if observed_rss > RSS_LIMIT:
                    reason = "memory_limit"
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                reason = "rss_monitor_failure"
                record["monitor_error"] = str(error)
            if max(time.monotonic() - start, time.time() - wall_start) > TIMEOUT:
                reason = "timeout"
            if reason:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                break
            time.sleep(0.2)
        record["returncode"] = p.wait()
    stdout = stdout_path.read_text(errors="replace")
    stderr = stderr_path.read_text(errors="replace")
    record.update(parse_time(stderr))
    record.update(observed_group_rss_bytes=observed_rss,
                  supervisor_seconds=time.monotonic() - start,
                  wall_elapsed_seconds=time.time() - wall_start)
    passed = bool(re.search(r"test result: ok\. 1 passed; 0 failed;", stdout))
    if reason:
        status = reason
    elif record["returncode"] != 0:
        status = "test_failure"
    elif not passed:
        status = "missing_test"
    elif record["real_seconds"] is None or record["maximum_rss_bytes"] is None:
        status = "timing_failure"
    elif record["maximum_rss_bytes"] > RSS_LIMIT:
        status = "memory_limit"
    else:
        status = "ok"
    record["timing_valid"] = (
        abs(record["wall_elapsed_seconds"] - record["supervisor_seconds"]) < 2
        and (record["real_seconds"] or 0) - record["supervisor_seconds"] < 2
    )
    if status == "ok" and not record["timing_valid"]:
        status = "timing_suspended_or_clock_changed"
    record["status"] = status
    record["test_passed"] = passed
    record["metrics"] = dict(re.findall(r"\b([a-z_]+)=([^\n]+)", stdout))
    record["hiding_bound_rejection"] = bool(re.search(
        r"HidingBudgetExceeded|insufficient hiding budget|hiding.{0,120}(?:bound|random|degree)|(?:random|degree).{0,120}hiding",
        stdout + "\n" + stderr, re.I)) and status == "test_failure"
    record["log_sha256"] = {"stdout": digest(stdout_path), "stderr": digest(stderr_path)}
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-bin", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--output", type=Path, required=True, help="New result directory")
    parser.add_argument("--suite", action="append",
                        choices=["sha1", "sha256", "sha1024", "pipeline-sweep", "full", "all"])
    parser.add_argument("--build-flags", default="", help="Exact build flags supplied by builder")
    parser.add_argument("--toolchain-info", default="", help="Build toolchain information supplied by builder")
    args = parser.parse_args()
    root, binary, output = args.source_root.resolve(), args.test_bin.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / "logs").mkdir()
    (output / "proofs").mkdir()
    suites = args.suite or ["sha256"]
    if "all" in suites:
        suites = [expanded for suite in suites for expanded in
                  (["sha256", "sha1024", "pipeline-sweep", "full"] if suite == "all" else [suite])]
    suites = list(dict.fromkeys(suites))
    sources = {}
    for directory, directories, files in os.walk(root):
        directories[:] = sorted(d for d in directories if d not in
                                {".git", "target", "node_modules", "benchmarks", ".venv"})
        for filename in sorted(files):
            path = Path(directory) / filename
            if path.is_file() and (path.suffix in {".rs", ".toml", ".lock", ".py"} or path.name.startswith("rust-toolchain")):
                sources[str(path.relative_to(root))] = digest(path)
    manifest = {
        "label": args.label, "source_root": str(root), "binary": str(binary),
        "binary_sha256": digest(binary), "source_sha256": sources,
        "driver_sha256": digest(Path(__file__)),
        "git_head": capture(["git", "rev-parse", "HEAD"], root),
        "git_status": capture(["git", "status", "--porcelain"], root),
        "rustc": capture(["rustc", "-Vv"], root), "cargo": capture(["cargo", "-V"], root),
        "openssl": capture([OPENSSL, "version"]) if OPENSSL else None,
        "build_flags_supplied": args.build_flags, "toolchain_info_supplied": args.toolchain_info,
        "environment_flags": {k: os.environ.get(k) for k in
                              ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "CARGO_BUILD_TARGET", "RAYON_NUM_THREADS")},
        "configuration_declared": {"log_blowup": 3, "log_final_poly_len": 0,
            "max_log_arity": 1, "num_queries": 78, "commit_pow_bits": 0,
            "query_pow_bits": 24, "num_random_codewords": 4,
            "hash": "keccak", "hiding": True, "parallel": False},
        "configuration_evidence": "Declared comparison settings; source hashes and supplied build flags are the receipt, not runtime introspection.",
        "cold_definition": "First process per workload relative to binary/filesystem state; OS caches are not dropped.",
        "limits": {"seconds": TIMEOUT, "rss_bytes": RSS_LIMIT, "poll_seconds": 0.2,
                   "timeout_clock": "Maximum of wall clock and monotonic clock, including suspension.",
                   "rss_scope": "Sum of process group RSS; transient spikes may occur between polls."},
        "suites": suites, "results": [],
    }
    atomic_json(output / "manifest.json", manifest)
    jobs = []
    for suite in suites:
        counts = list(2**i for i in range(12)) if suite == "pipeline-sweep" else [2048 if suite == "full" else int(suite[3:])]
        for count in counts:
            for trial in (["single"] if suite == "pipeline-sweep" else ["cold", "warm1", "warm2", "warm3"]):
                jobs.append((suite, count, trial))
    failed = False
    resource_stopped = False
    hiding_rejected = set()
    for suite, count, trial in jobs:
        pipeline = suite in {"pipeline-sweep", "full"}
        proof = output / "proofs" / f"{suite}-{count}-{trial}.bin"
        env = os.environ.copy()
        env["SHORSTOP_PROOF_PATH"] = str(proof)
        env["SHORSTOP_ITERATIONS" if pipeline else "SHORSTOP_SHA_COMPRESSIONS"] = str(count)
        reference = expected_address(count) if pipeline else None
        if reference:
            supplied = env.get("SHORSTOP_EXPECTED_ADDRESS_HEX")
            if supplied and supplied.lower() != reference:
                raise ValueError("Supplied expected address disagrees with independent reference")
            env["SHORSTOP_EXPECTED_ADDRESS_HEX"] = reference
        previous_ok = False
        produced_ok = False
        # Use a staging artifact so a failed attempt preserves the latest successful proof.
        staging = proof.with_suffix(".pending.bin")
        env["SHORSTOP_PROOF_PATH"] = str(staging)
        staging.unlink(missing_ok=True)
        for phase in ("prove", "verify"):
            name = f"{suite}-{count}-{trial}-{phase}"
            row = {"suite": suite, "count": count, "trial": trial, "phase": phase,
                   "expected_address_hex": env.get("SHORSTOP_EXPECTED_ADDRESS_HEX") if pipeline else None}
            if resource_stopped:
                row["status"] = "skipped_after_resource_limit_or_suspend"
            elif (suite, count) in hiding_rejected:
                row["status"] = "skipped_prior_hiding_bound_rejection"
            elif phase == "verify" and not previous_ok:
                row["status"] = "skipped_prove_failed"
            else:
                row.update(run_attempt(binary, root, ("pipeline_" if pipeline else "sha512_") + phase,
                                       env, output / "logs" / name))
                resource_stopped |= row["status"] in {
                    "memory_limit", "timeout", "rss_monitor_failure",
                    "timing_suspended_or_clock_changed",
                }
                if row.get("hiding_bound_rejection", False):
                    hiding_rejected.add((suite, count))
                if row["status"] == "ok" and not staging.is_file():
                    row["status"] = "missing_artifact"
                if staging.is_file():
                    row["artifact_bytes"] = staging.stat().st_size
                    row["artifact_sha256"] = digest(staging)
                previous_ok = row["status"] == "ok"
                if phase == "prove":
                    produced_ok = previous_ok
                if phase == "verify" and previous_ok:
                    staging.replace(proof)
                    row["artifact_path"] = str(proof)
            failed |= row["status"] != "ok"
            manifest["results"].append(row)
            atomic_json(output / "results.json", manifest["results"])
            atomic_json(output / "manifest.json", manifest)
            print(f"{name}: {row['status']}", flush=True)
        if staging.is_file():
            suffix = "produced-unverified" if produced_ok else "partial"
            retained = proof.with_name(f"{suite}-{count}-{trial}.{suffix}.bin")
            staging.replace(retained)
            for row in manifest["results"][-2:]:
                row["retained_artifact_path"] = str(retained)
                row["retained_artifact_role"] = suffix
            atomic_json(output / "results.json", manifest["results"])
            atomic_json(output / "manifest.json", manifest)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
