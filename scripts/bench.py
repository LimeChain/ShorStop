#!/usr/bin/env python3
"""Run the per-prover BIP-39 benchmark sweep, one trial per process.

Each trial is invoked under `/usr/bin/time -l` so a crash or OOM in one row
does not lose the others. After every completed trial the §25 tables in
MoproSetup.md are regenerated from the running results.json so partial data
survives a kill.

Usage:
    scripts/bench.py                        # all enabled provers, all challenges
    scripts/bench.py --prover binius        # filter by prover (binius|jolt|plonky3)
    scripts/bench.py --challenge L0         # filter to one challenge id
    scripts/bench.py --challenge L0 L3_1    # filter to several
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
from typing import Optional

REPO = Path("/Users/danielhalachev/ShorStop")
MOPRO_DIR = REPO / "libs/mopro"
JOLT_DIR = REPO / "libs/mopro/jolt-adapter"
MD_PATH = REPO / "MoproSetup.md"

BEGIN_MARK = "<!-- BENCHMARKS_BEGIN -->"
END_MARK = "<!-- BENCHMARKS_END -->"

CHALLENGES = [
    ("L0",          "L0 — check_42 (trivial assertion)"),
    ("L1",          "L1 — SHA-512 (single block, 128 B)"),
    ("L2",          "L2 — HMAC-SHA512"),
    ("L3_1",        "L3 — PBKDF2-HMAC-SHA512, c=1"),
    ("L3_2",        "L3 — PBKDF2-HMAC-SHA512, c=2"),
    ("L3_4",        "L3 — PBKDF2-HMAC-SHA512, c=4"),
    ("L3_8",        "L3 — PBKDF2-HMAC-SHA512, c=8"),
    ("L4",          "L4 — BIP-32 m/44'/60'/0' (Ethereum)"),
    ("L5L6",        "L5+L6 — secp256k1·G + Keccak → ETH address"),
    ("Keccak_1",    "Keccak n=1 (single permutation)"),
    ("Keccak_8",    "Keccak n=8 (eight permutations)"),
    ("Sha512_1",    "SHA-512 compression n=1 (Plonky3 AIR)"),
    ("Sha512_8",    "SHA-512 compression n=8"),
    ("Sha512_64",   "SHA-512 compression n=64"),
    ("Sha512_256",  "SHA-512 compression n=256"),
    ("Sha512_1024", "SHA-512 compression n=1024"),
    ("Sha512_4098", "SHA-512 compression n=4098 (BIP-39 PBKDF2 budget)"),
    ("L7",          "L7 — full BIP-39 → ETH address pipeline"),
]

PROVERS = ["Binius", "Jolt", "Plonky3"]

# (challenge_id) -> Binius cargo-test name, or None when not implemented.
BINIUS_TESTS = {
    "L0":       "check_42::tests::check_42_roundtrip",
    "L1":       "sha512::tests::sha512_roundtrip_max_len",
    "L2":       "hmac::tests::hmac_roundtrip_block_size_key",
    "L3_1":     "pbkdf2::tests::pbkdf2_zk_roundtrip_1",
    "L3_2":     "pbkdf2::tests::pbkdf2_zk_roundtrip_2",
    "L3_4":     "pbkdf2::tests::pbkdf2_zk_roundtrip_4",
    "L3_8":     "pbkdf2::tests::pbkdf2_zk_roundtrip_8",
    "L4":       "bip32::tests::bip32_ethereum_roundtrip",
    "L5L6":     "eth_address::tests::eth_address_zk_roundtrip",
    "Keccak_1": "keccak::tests::keccak_zk_roundtrip_64b",
    "Keccak_8": None,
    "L7":       "mnemonic_to_address::tests::mnemonic_to_address_zk_roundtrip",
}

JOLT_ARGS = {
    "L0":       ["check_42"],
    "L1":       ["sha512"],
    "L2":       ["hmac"],
    "L3_1":     ["pbkdf2", "1"],
    "L3_2":     ["pbkdf2", "2"],
    "L3_4":     ["pbkdf2", "4"],
    "L3_8":     ["pbkdf2", "8"],
    "L4":       ["bip32"],
    "L5L6":     ["eth_address"],
    "Keccak_1": ["keccak"],
    "Keccak_8": None,
    "L7":       ["mnemonic_to_address"],
}

PLONKY3_TESTS = {
    "Keccak_1":    "tests::keccak_zk_roundtrip_1",
    "Keccak_8":    "tests::keccak_zk_roundtrip_8",
    "Sha512_1":    "tests::sha512_compressions_zk_roundtrip_1",
    "Sha512_8":    "tests::sha512_compressions_zk_roundtrip_8",
    "Sha512_64":   "tests::sha512_compressions_zk_roundtrip_64",
    "Sha512_256":  "tests::sha512_compressions_zk_roundtrip_256",
    "Sha512_1024": "tests::sha512_compressions_zk_roundtrip_1024",
    "Sha512_4098": "tests::sha512_compressions_zk_roundtrip_4098",
    # everything else: not implemented for Plonky3 → cell renders as —
}

INVENTORY = {
    "Binius":  BINIUS_TESTS,
    "Jolt":    JOLT_ARGS,
    "Plonky3": PLONKY3_TESTS,
}

# ── helpers ─────────────────────────────────────────────────────────────────


def find_binius_test_bin() -> str:
    proc = subprocess.run(
        [
            "cargo", "test", "-p", "binius-adapter",
            "--release", "--no-run",
            "--message-format=json",
        ],
        cwd=MOPRO_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("reason") != "compiler-artifact":
            continue
        target = obj.get("target", {})
        if target.get("name") != "binius_adapter":
            continue
        exe = obj.get("executable")
        if exe:
            return exe
    raise SystemExit("could not locate binius-adapter test binary in cargo output")


def find_plonky3_test_bin() -> str:
    proc = subprocess.run(
        [
            "cargo", "test", "-p", "plonky3-adapter",
            "--release", "--lib", "--no-run",
            "--message-format=json",
        ],
        cwd=MOPRO_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("reason") != "compiler-artifact":
            continue
        target = obj.get("target", {})
        if target.get("name") != "plonky3_adapter":
            continue
        exe = obj.get("executable")
        if exe:
            return exe
    raise SystemExit("could not locate plonky3-adapter test binary in cargo output")


_TIME_RE_REAL = re.compile(r"^\s*([0-9.]+)\s+real\b")
_TIME_RE_RSS = re.compile(r"^\s*(\d+)\s+maximum resident set size")
_TIME_RE_PEAK = re.compile(r"^\s*(\d+)\s+peak memory footprint")


def parse_time_l(stderr: str):
    wall = rss = peak = None
    for line in stderr.splitlines():
        m = _TIME_RE_REAL.match(line)
        if m and wall is None:
            wall = float(m.group(1))
            continue
        m = _TIME_RE_RSS.match(line)
        if m and rss is None:
            rss = int(m.group(1))
            continue
        m = _TIME_RE_PEAK.match(line)
        if m and peak is None:
            peak = int(m.group(1))
    return wall, rss, peak


def run_one(argv, *, env=None, timeout=900, cwd=None):
    full_env = {**os.environ, **(env or {})}
    res = subprocess.run(
        ["/usr/bin/time", "-l", *argv],
        env=full_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )
    wall, rss, peak = parse_time_l(res.stderr)
    return {
        "wall": wall,
        "rss": rss,
        "peak": peak,
        "rc": res.returncode,
        "stderr": res.stderr,
        "stdout": res.stdout,
    }


def fmt_time(s):
    if s is None:
        return "FAIL"
    if s < 1:
        return f"{s * 1000:.0f} ms"
    if s < 60:
        return f"{s:.2f} s"
    m = int(s // 60)
    sec = s - m * 60
    return f"{m}m{sec:.0f}s"


def fmt_bytes(b):
    if b is None:
        return "FAIL"
    if b < 1024 ** 2:
        return f"{b / 1024:.0f} KB"
    if b < 1024 ** 3:
        return f"{b / 1024 ** 2:.0f} MB"
    return f"{b / 1024 ** 3:.2f} GB"


# ── markdown render ─────────────────────────────────────────────────────────


def has_inventory(challenge: str, prover: str) -> bool:
    return INVENTORY[prover].get(challenge) is not None


def render_markdown(results: dict) -> str:
    lines = []
    for cid, title in CHALLENGES:
        lines.append(f"### {title}")
        lines.append("")
        lines.append("| Prover | Time (cold) | Time (hot ×3) | RSS | Peak |")
        lines.append("|---|---|---|---|---|")
        for prover in PROVERS:
            r = results.get(f"{cid}::{prover}")
            if r is None:
                if has_inventory(cid, prover):
                    lines.append(f"| {prover} | TBD | TBD | TBD | TBD |")
                else:
                    lines.append(f"| {prover} | — | — | — | — |")
                continue
            if r.get("status") != "OK":
                err = r.get("status", "FAIL")
                lines.append(f"| {prover} | {err} | — | — | — |")
                continue
            cold = fmt_time(r["cold"])
            hot = " / ".join(fmt_time(h) for h in r["hot"])
            rss = fmt_bytes(r["rss"])
            peak = fmt_bytes(r["peak"])
            lines.append(f"| {prover} | {cold} | {hot} | {rss} | {peak} |")
        lines.append("")
    return "\n".join(lines)


def write_markdown(results: dict) -> None:
    inner = render_markdown(results)
    text = MD_PATH.read_text()
    pre, _, rest = text.partition(BEGIN_MARK)
    _, _, post = rest.partition(END_MARK)
    new = f"{pre}{BEGIN_MARK}\n\n{inner}\n{END_MARK}{post}"
    MD_PATH.write_text(new)


# ── per-prover trial execution ──────────────────────────────────────────────


def trial_argv(prover: str, cid: str, *, binius_bin: Optional[str], plonky3_bin: Optional[str] = None):
    """Returns (argv, env, cwd) tuple, or None if not implemented."""
    if prover == "Binius":
        test = BINIUS_TESTS.get(cid)
        if test is None:
            return None
        return (
            [binius_bin, "--include-ignored", "--exact", "--nocapture", test],
            None,
            None,
        )
    if prover == "Jolt":
        args = JOLT_ARGS.get(cid)
        if args is None:
            return None
        return (
            ["target/release/jolt-adapter", *args],
            # RUST_MIN_STACK lifts rayon worker thread stacks from the 2 MB
            # default; without this the Jolt prover overflows on PBKDF2 c≥8 and
            # the full L7 pipeline.
            {"RUST_LOG": "info", "RUST_MIN_STACK": "67108864"},
            str(JOLT_DIR),
        )
    if prover == "Plonky3":
        test = PLONKY3_TESTS.get(cid)
        if plonky3_bin is None or test is None:
            return None
        return (
            [plonky3_bin, "--include-ignored", "--exact", "--nocapture", test],
            None,
            None,
        )
    return None


# ── main loop ───────────────────────────────────────────────────────────────


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prover", action="append", default=None,
                    help="binius|jolt|plonky3 (repeatable; default = binius only)")
    ap.add_argument("--challenge", action="append", default=None,
                    help="challenge id filter (repeatable; default = all)")
    args = ap.parse_args()

    selected_provers = (
        [p.title() if p != "plonky3" else "Plonky3" for p in args.prover]
        if args.prover else ["Binius"]
    )
    for p in selected_provers:
        if p not in PROVERS:
            ap.error(f"unknown prover: {p}")

    selected_challenges = args.challenge or [c[0] for c in CHALLENGES]
    valid_ids = {c[0] for c in CHALLENGES}
    for c in selected_challenges:
        if c not in valid_ids:
            ap.error(f"unknown challenge: {c}")

    ts = time.strftime("%Y%m%d-%H%M%S")
    logdir = REPO / "benchmarks" / ts
    logdir.mkdir(parents=True, exist_ok=True)
    results_path = logdir / "results.json"
    results: dict = {}

    binius_bin = None
    if "Binius" in selected_provers:
        print("==> resolving binius-adapter test binary", flush=True)
        binius_bin = find_binius_test_bin()
        print(f"    {binius_bin}", flush=True)

    plonky3_bin = None
    if "Plonky3" in selected_provers:
        print("==> resolving plonky3-adapter test binary", flush=True)
        plonky3_bin = find_plonky3_test_bin()
        print(f"    {plonky3_bin}", flush=True)

    if "Jolt" in selected_provers:
        print("==> Jolt selected — caller must `cargo build --release` "
              "inside libs/mopro/jolt-adapter beforehand", flush=True)

    trials = []
    for prover in selected_provers:
        for cid, _ in CHALLENGES:
            if cid not in selected_challenges:
                continue
            spec = trial_argv(prover, cid, binius_bin=binius_bin, plonky3_bin=plonky3_bin)
            if spec is None:
                continue
            trials.append((prover, cid, spec))

    if not trials:
        print("no trials matched the filters", file=sys.stderr)
        return 1

    print(f"==> {len(trials)} trial(s); logs → {logdir}", flush=True)
    write_markdown(results)

    for prover, cid, (argv, env, cwd) in trials:
        key = f"{cid}::{prover}"
        print(f"\n── {prover} / {cid} ─ {' '.join(argv)}", flush=True)
        try:
            t0 = time.time()
            cold = run_one(argv, env=env, cwd=cwd)
            (logdir / f"{cid}_{prover}_cold.log").write_text(cold["stderr"])
            (logdir / f"{cid}_{prover}_cold.out").write_text(cold["stdout"])
            print(f"   cold: rc={cold['rc']} wall={cold['wall']} "
                  f"rss={cold['rss']} peak={cold['peak']} "
                  f"({time.time() - t0:.1f}s elapsed)", flush=True)

            if cold["rc"] != 0 or cold["wall"] is None:
                results[key] = {"status": "FAIL"}
                results_path.write_text(json.dumps(results, indent=2))
                write_markdown(results)
                continue

            hot = []
            for i in range(1, 4):
                t0 = time.time()
                r = run_one(argv, env=env, cwd=cwd)
                (logdir / f"{cid}_{prover}_hot{i}.log").write_text(r["stderr"])
                print(f"   hot{i}: rc={r['rc']} wall={r['wall']} "
                      f"({time.time() - t0:.1f}s elapsed)", flush=True)
                hot.append(r["wall"] if r["rc"] == 0 else None)

            results[key] = {
                "status": "OK",
                "cold": cold["wall"],
                "rss": cold["rss"],
                "peak": cold["peak"],
                "hot": hot,
            }
        except subprocess.TimeoutExpired:
            print("   TIMEOUT", flush=True)
            results[key] = {"status": "TIMEOUT"}
        except Exception as e:
            print(f"   EXCEPTION: {e}", flush=True)
            results[key] = {"status": "FAIL"}

        results_path.write_text(json.dumps(results, indent=2))
        write_markdown(results)

    print("\n==> done", flush=True)
    print(f"    json: {results_path}", flush=True)
    print(f"    md:   {MD_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
