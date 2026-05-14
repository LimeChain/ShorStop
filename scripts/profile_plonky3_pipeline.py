#!/usr/bin/env python3
"""Profile the Plonky3 BIP-39 → Solana prove and verify phases under `samply`.

Output: Firefox-Profiler-compatible `.json.gz` files saved to
`benchmarks/profiles/<label>/`. Each file is a self-contained, symbolicated
sampling profile that can be:

  - Opened locally:  `samply load benchmarks/profiles/<label>/<name>.json.gz`
  - Uploaded to:     https://profiler.firefox.com/

Build is under the `profiling` Cargo profile (release optimizations + full
debug info, no symbol strip) so samply produces resolved stacks. The
sidecar `.syms.json` is written alongside each profile so the trace is
portable to machines without the original debug binaries.

The prove run also writes a `bip39_to_solana.proof.bin` artifact (used by
the verify run); it is snapshotted into the output dir so the profile and
the exact proof it characterises stay bundled.

Pipeline-only by design: per-N SHA-512 / Ed25519 splits are covered by
`bench_plonky3_split.py`'s wall-clock tables. The pipeline profile is
where time-attribution actually informs optimisation work.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path("/Users/danielhalachev/ShorStop")
MOPRO_DIR = REPO / "libs/mopro"
PROFILES_ROOT = REPO / "benchmarks" / "profiles"
PROOFS_DIR = REPO / "benchmarks" / "proofs"
PIPELINE_PROOF = PROOFS_DIR / "bip39_to_solana.proof.bin"

ADAPTER_CRATE = "plonky3-adapter"
SAMPLING_RATE_HZ = 997

# samply's stack walker on macOS only produces complete, correctly-attributed
# stacks when frame pointers are preserved. Rust's release-derived profiles
# omit them by default (the AArch64 ABI permits omission), so without this
# flag many inlined / leaf functions show up as `???` or get folded into
# their callers. Set via RUSTFLAGS so the `profiling` Cargo profile stays
# the single source of truth for debug-info config.
PROFILING_RUSTFLAGS = "-C force-frame-pointers=yes"

PROFILE_TARGETS = [
    ("bip39_to_solana_prove", "bench_split::bip39_to_solana_split_prove"),
    ("bip39_to_solana_verify", "bench_split::bip39_to_solana_split_verify"),
]


def require_tool(name: str) -> None:
    if shutil.which(name) is None:
        sys.exit(f"error: `{name}` not found in PATH. Install with `cargo install {name}`.")


def find_test_binary() -> Path:
    """Build the adapter's lib test under the `profiling` profile and return its path."""
    print("==> building lib tests under `profiling` Cargo profile (with frame pointers)", flush=True)
    env = os.environ.copy()
    existing = env.get("RUSTFLAGS", "")
    env["RUSTFLAGS"] = f"{existing} {PROFILING_RUSTFLAGS}".strip()
    proc = subprocess.run(
        [
            "cargo",
            "test",
            "--profile", "profiling",
            "-p", ADAPTER_CRATE,
            "--lib",
            "--no-run",
            "--message-format=json",
        ],
        cwd=MOPRO_DIR,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    candidates = []
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target", {})
        profile = msg.get("profile", {})
        if not profile.get("test"):
            continue
        # Cargo normalises hyphens to underscores in target names.
        target_name = target.get("name")
        if target_name not in (ADAPTER_CRATE, ADAPTER_CRATE.replace("-", "_")):
            continue
        if "lib" not in target.get("kind", []):
            continue
        exe = msg.get("executable")
        if exe:
            candidates.append(Path(exe))
    if not candidates:
        sys.exit("error: could not locate plonky3-adapter lib test binary in cargo output")
    # `--message-format=json` emits multiple artifact messages; the last one
    # is the freshly linked test binary.
    return candidates[-1]


def profile_one(test_bin: Path, out_dir: Path, name: str, test_filter: str, force: bool) -> Path:
    out_path = out_dir / f"{name}.json.gz"
    if out_path.exists() and not force:
        print(f"==> {name}: skipping (exists, pass --force to overwrite)", flush=True)
        return out_path
    out_dir.mkdir(parents=True, exist_ok=True)
    PROOFS_DIR.mkdir(parents=True, exist_ok=True)
    print(f"==> {name}: profiling → {out_path}", flush=True)
    cmd = [
        "samply", "record",
        "--rate", str(SAMPLING_RATE_HZ),
        "--save-only",
        "--no-open",
        "--unstable-presymbolicate",
        "--profile-name", name,
        "-o", str(out_path),
        "--",
        str(test_bin),
        test_filter,
        "--exact",
        "--nocapture",
        "--include-ignored",
        "--test-threads", "1",
    ]
    subprocess.run(cmd, cwd=REPO, check=True)
    return out_path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--label", required=True,
                    help="output subdir name under benchmarks/profiles/ (e.g. `poseidon2-pq`, "
                         "`poseidon2-classical128`). The label should describe the FRI config "
                         "the profile was taken under so the artifact bundle is self-explaining.")
    ap.add_argument("--force", action="store_true",
                    help="re-profile even if the output already exists")
    args = ap.parse_args()

    require_tool("samply")
    require_tool("cargo")

    out_dir = PROFILES_ROOT / args.label
    test_bin = find_test_binary()
    print(f"    test binary: {test_bin}", flush=True)
    print(f"    output dir:  {out_dir}", flush=True)

    written = []
    for name, test_filter in PROFILE_TARGETS:
        written.append(profile_one(test_bin, out_dir, name, test_filter, args.force))

    # Snapshot the proof artifact alongside the profiles so future readers
    # know exactly which proof these stacks correspond to.
    if PIPELINE_PROOF.exists():
        proof_snapshot = out_dir / PIPELINE_PROOF.name
        if not proof_snapshot.exists() or args.force:
            shutil.copy2(PIPELINE_PROOF, proof_snapshot)
            print(f"==> snapshotted proof artifact → {proof_snapshot}", flush=True)

    print("\n==> done", flush=True)
    for p in written:
        sidecar = p.with_suffix("").with_suffix(".syms.json")
        size_mb = p.stat().st_size / (1024 * 1024)
        print(f"    {p}  ({size_mb:.2f} MB)", flush=True)
        if sidecar.exists():
            print(f"    {sidecar}  (symbols)", flush=True)
    print("\nView with:")
    for name, _ in PROFILE_TARGETS:
        rel = (out_dir / f"{name}.json.gz").relative_to(REPO)
        print(f"  samply load {rel}")
    print("Or upload to https://profiler.firefox.com/")


if __name__ == "__main__":
    main()
