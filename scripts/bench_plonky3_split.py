#!/usr/bin/env python3
"""Plonky3 split-phase bench: prove and verify timed independently.

Each trial is one cargo test invocation under `/usr/bin/time -l`, so
prove and verify each get their own clean wall/RSS/peak measurement and
a crash in one row never loses the others. Results are appended to
`BenchmarksPlonky3.md` after every completed trial.

Inventory:
  - SHA-512 compressions at n ∈ {1, 2, 4, 8, 16, 256, 1024, 2048, 4096}
  - Ed25519 fixed-base scalar mult at n=1

Each challenge has two phases:
  - prove:  runs `bench_split::*_split_prove_<N>`, persists proof to
            `benchmarks/proofs/<name>.proof.bin`.
  - verify: runs `bench_split::*_split_verify_<N>`, loads the persisted
            proof, runs the verifier.

Skip-if-present semantics: if `BenchmarksPlonky3.md` already records an
OK row for `(challenge, phase)`, the trial is skipped. Re-run with
`--force` to remeasure.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = Path("/Users/danielhalachev/ShorStop")
MOPRO_DIR = REPO / "libs/mopro"
PROOFS_DIR = REPO / "benchmarks" / "proofs"
MD_PATH = REPO / "BenchmarksPlonky3.md"

BEGIN_MARK = "<!-- BENCHMARKS_BEGIN -->"
END_MARK = "<!-- BENCHMARKS_END -->"

# (cid, title, prove_test, verify_test, artifact_basename)
SHA512_SIZES = [1, 2, 4, 8, 16, 256, 1024, 2048, 4096]
CHALLENGES: list[tuple[str, str, str, str, str]] = [
    *[
        (
            f"sha512_n{n}",
            f"SHA-512 compression n={n}",
            f"bench_split::sha512_split_prove_{n}",
            f"bench_split::sha512_split_verify_{n}",
            f"sha512_n{n}",
        )
        for n in SHA512_SIZES
    ],
    (
        "ed25519_n1",
        "Ed25519 fixed-base scalar mult n=1",
        "bench_split::ed25519_split_prove_1",
        "bench_split::ed25519_split_verify_1",
        "ed25519_n1",
    ),
    (
        "bip39_to_solana",
        "Full BIP-39 → Solana pipeline (mnemonic → PBKDF2 c=2048 → SLIP-0010 m/44'/501'/0'/0' → Ed25519 → Solana address)",
        "bench_split::bip39_to_solana_split_prove",
        "bench_split::bip39_to_solana_split_verify",
        "bip39_to_solana",
    ),
]

PHASES = ["prove", "verify"]
NUM_HOT_RUNS = 3
TIMEOUT_SECONDS = 1800


# ── /usr/bin/time -l output parsing ─────────────────────────────────────────


_TIME_RE_REAL = re.compile(r"([0-9.]+)\s+real\b")
_TIME_RE_RSS = re.compile(r"^\s*(\d+)\s+maximum resident set size")
_TIME_RE_PEAK = re.compile(r"^\s*(\d+)\s+peak memory footprint")
_TIME_RE_INSTR = re.compile(r"^\s*(\d+)\s+instructions retired")
_TIME_RE_USER = re.compile(r"([0-9.]+)\s+user\b")
_TIME_RE_SYS = re.compile(r"([0-9.]+)\s+sys\b")


def parse_time_l(stderr: str) -> dict:
    """Extract wall, RSS, peak, user, sys, instructions from time -l output.

    macOS prints `real`, `user`, `sys` on a single line, so we use
    `re.search` rather than `re.match`.
    """
    out: dict[str, float | int | None] = {
        "wall": None, "rss": None, "peak": None,
        "user": None, "sys": None, "instr": None,
    }
    for line in stderr.splitlines():
        if out["wall"] is None:
            m = _TIME_RE_REAL.search(line)
            if m:
                out["wall"] = float(m.group(1))
        if out["user"] is None:
            m = _TIME_RE_USER.search(line)
            if m:
                out["user"] = float(m.group(1))
        if out["sys"] is None:
            m = _TIME_RE_SYS.search(line)
            if m:
                out["sys"] = float(m.group(1))
        if out["rss"] is None:
            m = _TIME_RE_RSS.search(line)
            if m:
                out["rss"] = int(m.group(1))
        if out["peak"] is None:
            m = _TIME_RE_PEAK.search(line)
            if m:
                out["peak"] = int(m.group(1))
        if out["instr"] is None:
            m = _TIME_RE_INSTR.search(line)
            if m:
                out["instr"] = int(m.group(1))
    return out


def find_test_bin() -> str:
    proc = subprocess.run(
        [
            "cargo", "test", "-p", "plonky3-adapter",
            "--release", "--lib", "--no-run",
            "--message-format=json",
        ],
        cwd=MOPRO_DIR,
        capture_output=True, text=True, check=True,
    )
    for line in proc.stdout.splitlines():
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("reason") != "compiler-artifact":
            continue
        if obj.get("target", {}).get("name") != "plonky3_adapter":
            continue
        exe = obj.get("executable")
        if exe:
            return exe
    raise SystemExit("could not locate plonky3-adapter test binary")


def run_one(test_bin: str, test_name: str, *, timeout: int = TIMEOUT_SECONDS) -> dict:
    res = subprocess.run(
        ["/usr/bin/time", "-l", test_bin, "--include-ignored", "--exact",
         "--nocapture", test_name],
        env=os.environ.copy(),
        capture_output=True, text=True,
        timeout=timeout,
    )
    parsed = parse_time_l(res.stderr)
    parsed["rc"] = res.returncode
    parsed["stderr"] = res.stderr
    parsed["stdout"] = res.stdout
    return parsed


# ── Markdown rendering ──────────────────────────────────────────────────────


def fmt_time(s):
    if s is None:
        return "—"
    if s < 1:
        return f"{s * 1000:.0f} ms"
    if s < 60:
        return f"{s:.2f} s"
    m = int(s // 60)
    sec = s - m * 60
    return f"{m}m{sec:.0f}s"


def fmt_bytes(b):
    if b is None:
        return "—"
    if b < 1024 ** 2:
        return f"{b / 1024:.0f} KB"
    if b < 1024 ** 3:
        return f"{b / 1024 ** 2:.0f} MB"
    return f"{b / 1024 ** 3:.2f} GB"


def fmt_count(n):
    if n is None:
        return "—"
    if n < 1_000_000:
        return f"{n / 1_000:.1f}k"
    if n < 1_000_000_000:
        return f"{n / 1_000_000:.2f}M"
    return f"{n / 1_000_000_000:.2f}G"


def proof_size_bytes(artifact_basename: str) -> int | None:
    p = PROOFS_DIR / f"{artifact_basename}.proof.bin"
    return p.stat().st_size if p.exists() else None


def render_markdown(results: dict) -> str:
    lines = [
        "# Plonky3 split-phase benchmarks",
        "",
        "Per-challenge tables. Each cell is a fresh-process measurement under "
        "`/usr/bin/time -l`, release profile. The split lets prove and verify "
        "each get their own RSS/peak — verify runs in a clean process loading "
        "only the persisted proof artifact, so its memory footprint is not "
        "polluted by the prover's working set.",
        "",
        "Cold = first invocation after `cargo test --no-run`; hot ×3 = three "
        "subsequent invocations on the warm filesystem cache. RSS and peak "
        "come from the cold run.",
        "",
        f"Host: see `uname -a` / `sysctl hw.memsize` at run time. Run via "
        f"`scripts/bench_plonky3_split.py`. Skip-if-present is the default; "
        f"pass `--force` to remeasure.",
        "",
    ]
    for cid, title, _, _, basename in CHALLENGES:
        proof_size = proof_size_bytes(basename)
        ps = fmt_bytes(proof_size) if proof_size is not None else "—"
        lines.append(f"### {title}")
        lines.append("")
        lines.append(f"Proof size: **{ps}**")
        lines.append("")
        lines.append("| Phase | Time (cold) | Time (hot ×3) | RSS | Peak | User | Sys | Instructions |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for phase in PHASES:
            r = results.get(f"{cid}::{phase}")
            if r is None:
                lines.append(
                    f"| {phase.capitalize()} | TBD | TBD | TBD | TBD | TBD | TBD | TBD |"
                )
                continue
            if r.get("status") != "OK":
                err = r.get("status", "FAIL")
                lines.append(f"| {phase.capitalize()} | {err} | — | — | — | — | — | — |")
                continue
            cold = fmt_time(r["cold"])
            hot = " / ".join(fmt_time(h) for h in r["hot"])
            rss = fmt_bytes(r["rss"])
            peak = fmt_bytes(r["peak"])
            user = fmt_time(r.get("user"))
            sys_ = fmt_time(r.get("sys"))
            instr = fmt_count(r.get("instr"))
            lines.append(
                f"| {phase.capitalize()} | {cold} | {hot} | {rss} | {peak} | {user} | {sys_} | {instr} |"
            )
        lines.append("")
    return "\n".join(lines)


def write_markdown(results: dict) -> None:
    text = render_markdown(results)
    body = f"{BEGIN_MARK}\n\n{text}\n\n{END_MARK}\n"
    MD_PATH.write_text(body)


def load_existing_results() -> dict:
    """Parse OK rows out of an existing BenchmarksPlonky3.md so we can skip them."""
    if not MD_PATH.exists():
        return {}
    sidecar = MD_PATH.with_suffix(".json")
    if sidecar.exists():
        try:
            return json.loads(sidecar.read_text())
        except Exception:
            return {}
    return {}


def save_sidecar(results: dict) -> None:
    sidecar = MD_PATH.with_suffix(".json")
    sidecar.write_text(json.dumps(results, indent=2))


# ── Main ────────────────────────────────────────────────────────────────────


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true",
                    help="remeasure even if BenchmarksPlonky3.md already has results")
    ap.add_argument("--challenge", action="append", default=None,
                    help="filter to challenge id (repeatable)")
    ap.add_argument("--phase", choices=PHASES, default=None,
                    help="filter to one phase")
    args = ap.parse_args()

    valid_cids = {c[0] for c in CHALLENGES}
    if args.challenge:
        for c in args.challenge:
            if c not in valid_cids:
                ap.error(f"unknown challenge: {c} (valid: {sorted(valid_cids)})")

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)

    results = {} if args.force else load_existing_results()
    print(f"==> resolving plonky3-adapter test binary", flush=True)
    test_bin = find_test_bin()
    print(f"    {test_bin}", flush=True)

    # Build trial list. Verify must come AFTER its matching prove (artifact dependency).
    trials: list[tuple[str, str, str, str, str]] = []
    for cid, title, prove_test, verify_test, basename in CHALLENGES:
        if args.challenge and cid not in args.challenge:
            continue
        for phase, test_name in (("prove", prove_test), ("verify", verify_test)):
            if args.phase and phase != args.phase:
                continue
            key = f"{cid}::{phase}"
            if not args.force and results.get(key, {}).get("status") == "OK":
                print(f"   skip {key} (already OK)", flush=True)
                continue
            trials.append((cid, title, phase, test_name, basename))

    if not trials:
        print("nothing to run", flush=True)
        write_markdown(results)
        save_sidecar(results)
        return 0

    print(f"==> {len(trials)} trial(s) -> {MD_PATH}", flush=True)
    write_markdown(results)
    save_sidecar(results)

    for cid, title, phase, test_name, basename in trials:
        key = f"{cid}::{phase}"
        print(f"\n── {key} ─ {test_name}", flush=True)
        try:
            t0 = time.time()
            cold = run_one(test_bin, test_name)
            print(
                f"   cold: rc={cold['rc']} wall={cold['wall']} "
                f"rss={cold['rss']} peak={cold['peak']} "
                f"({time.time() - t0:.1f}s elapsed)",
                flush=True,
            )

            if cold["rc"] != 0 or cold["wall"] is None:
                results[key] = {"status": "FAIL", "stderr_tail": cold["stderr"][-1000:]}
                write_markdown(results)
                save_sidecar(results)
                continue

            hot = []
            for i in range(1, NUM_HOT_RUNS + 1):
                t0 = time.time()
                r = run_one(test_bin, test_name)
                print(
                    f"   hot{i}: rc={r['rc']} wall={r['wall']} "
                    f"({time.time() - t0:.1f}s elapsed)",
                    flush=True,
                )
                hot.append(r["wall"] if r["rc"] == 0 else None)

            results[key] = {
                "status": "OK",
                "cold": cold["wall"],
                "user": cold.get("user"),
                "sys": cold.get("sys"),
                "rss": cold["rss"],
                "peak": cold["peak"],
                "instr": cold.get("instr"),
                "hot": hot,
            }
        except subprocess.TimeoutExpired:
            print("   TIMEOUT", flush=True)
            results[key] = {"status": "TIMEOUT"}
        except Exception as e:
            print(f"   EXCEPTION: {e}", flush=True)
            results[key] = {"status": "FAIL", "exception": str(e)}

        write_markdown(results)
        save_sidecar(results)

    print(f"\n==> done", flush=True)
    print(f"    md:   {MD_PATH}", flush=True)
    print(f"    json: {MD_PATH.with_suffix('.json')}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
