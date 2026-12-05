#!/usr/bin/env python3
"""Validate frozen test executables and measure reduced recovery proofs serially."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
MNEMONIC = b'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver = load('compact_resources', ROOT / 'scripts/bench_plonky3_upgrade.py')
runner = load('compact_native_runner', ROOT / 'docs/benchmarks/plonky3-circuit-runner.py')


def sources(engine):
    common = [Path(__file__), ROOT / 'scripts/bench_plonky3_upgrade.py',
              ROOT / 'docs/benchmarks/plonky3-circuit-runner.py']
    if engine == 'plonky3':
        common += [ROOT / 'libs/mopro/Cargo.toml', ROOT / 'libs/mopro/Cargo.lock',
                   ROOT / 'libs/mopro/rust-toolchain.toml',
                   ROOT / 'libs/mopro/plonky3-adapter/Cargo.toml',
                   ROOT / 'scripts/recovery_profiles_bench.rs',
                   ROOT / 'scripts/recovery_proof_inspection.rs',
                   ROOT / 'scripts/plonky3_upgrade_bench.rs']
        common += sorted((ROOT / 'libs/mopro/plonky3-adapter/src').rglob('*.rs'))
    else:
        crate = ROOT / 'libs/mopro/binius-recovery-experiment'
        common += [crate / 'Cargo.toml', crate / 'Cargo.lock', crate / 'rust-toolchain.toml']
        common += sorted((crate / 'src').rglob('*.rs'))
    return {str(p.relative_to(ROOT)): driver.digest(p) for p in common}


def fixture():
    seed = hashlib.pbkdf2_hmac('sha512', MNEMONIC, b'mnemonic', 2048, 64)
    node = hmac.digest(b'ed25519 seed', seed, 'sha512')
    for index in (44, 501, 0, 0):
        node = hmac.digest(node[32:], b'\0' + node[:32] + (index | 0x80000000).to_bytes(4, 'big'), 'sha512')
    address = driver.expected_address(2048)
    if not address:
        raise RuntimeError('Independent Ed25519 reference unavailable')
    return seed, node[:32], address


def checked(row):
    assert row['status'] == 'ok' and row['test_passed'] and row['timing_valid'], row
    for channel in ['stdout', 'stderr']:
        assert driver.digest(Path(row[channel + '_log'])) == row['log_sha256'][channel]


def run(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    driver.TIMEOUT = args.timeout_seconds
    driver.RSS_LIMIT = args.memory_bytes
    env = os.environ.copy()
    env['RAYON_NUM_THREADS'] = '1'
    identity = sources(args.engine)
    build = json.loads(args.build_receipt.read_text())
    assert build.get('engine') == args.engine, 'Build receipt engine differs; use build_recovery_bench.py'
    for name, expected in build['source_sha256'].items():
        assert identity.get(name) == expected, f'Source differs from build receipt: {name}'
    binary = out / 'recovery-tests'
    shutil.copy2(args.test_bin.resolve(), binary)
    binary_hash = driver.digest(binary)
    assert binary_hash == build.get('binary_sha256'), 'Executable differs from the build receipt'
    for name in identity:
        target = out / 'frozen-source' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    receipt = {'engine': args.engine, 'source_sha256': identity, 'binary_sha256': binary_hash,
               'build_receipt': str(args.build_receipt.resolve()),
               'build_receipt_sha256': driver.digest(args.build_receipt),
               'operational_limits': {'seconds': args.timeout_seconds, 'memory_bytes': args.memory_bytes},
               'acceptance_budgets': {'prove_seconds': 30, 'physical_footprint_bytes': 3_000_000_000},
               'environment': {'RAYON_NUM_THREADS': '1'}, 'host_before': driver.host_snapshot()}
    driver.atomic_json(out / 'identity.json', receipt)

    def unchanged():
        assert sources(args.engine) == identity, 'Source changed during measurement'
        assert driver.digest(binary) == binary_hash

    def attempt(name, case_env, prefix):
        unchanged()
        row = driver.run_attempt(binary, ROOT, name, case_env, prefix)
        # Unlike the older driver parser, retain indices in diagnostic metric names.
        row['metrics'] = dict(re.findall(r'\b([a-z][a-z0-9_]*)=([^\n]+)',
                                        Path(row['stdout_log']).read_text(), re.M))
        return row

    checkdir = out / 'checks'
    checkdir.mkdir()
    listing = runner.bounded([str(binary), '--list', '--format', 'terse'], ROOT, env,
                             checkdir / 'list', driver, 120)
    tests = [line[:-6] for line in listing.splitlines() if line.endswith(': test')]
    if args.engine == 'plonky3':
        selected = sorted(name for name in tests if name.startswith(
            ('compact_seed_sha::', 'recovery_profiles_tests::', 'lookup_privacy_tests::'))
            or 'private_seed_root' in name)
        assert any(name.startswith('compact_seed_sha::') for name in selected)
    else:
        selected = sorted(name for name in tests if not name.startswith('recovery_bench::'))
    assert selected, 'No correctness checks selected'
    results = []
    if args.checks_from:
        prior = args.checks_from.resolve()
        prior_identity = json.loads((prior / 'identity.json').read_text())
        assert prior_identity['engine'] == args.engine
        assert prior_identity['binary_sha256'] == binary_hash
        assert prior_identity['operational_limits'] == receipt['operational_limits']
        assert prior_identity['environment'] == receipt['environment']
        # A parser-only harness fix does not require rerunning checks of the identical executable.
        for name, expected in prior_identity['source_sha256'].items():
            if name != str(Path(__file__).relative_to(ROOT)):
                assert identity.get(name) == expected, name
        results = json.loads((prior / 'checks/results.json').read_text())
        assert [row['test'] for row in results] == selected
        for row in results:
            checked(row)
            row['metrics'] = dict(re.findall(r'\b([a-z][a-z0-9_]*)=([^\n]+)',
                                             Path(row['stdout_log']).read_text()))
        receipt['validation_reused_from'] = str(prior)
        receipt['validation_identity_sha256'] = driver.digest(prior / 'identity.json')
        receipt['validation_results_sha256'] = driver.digest(prior / 'checks/results.json')
        driver.atomic_json(out / 'identity.json', receipt)
        driver.atomic_json(checkdir / 'results.json', results)
        print(f'Reused {len(results)} passing checks of the identical frozen executable.', flush=True)
    else:
        for i, name in enumerate(selected):
            row = {'test': name, **attempt(name, env, checkdir / f'test-{i:02}')}
            results.append(row)
            driver.atomic_json(checkdir / 'results.json', results)
            print(f'{args.engine} check {i+1}/{len(selected)} {name}: {row["status"]}', flush=True)
            checked(row)

    profiles = (['slip10-seed', 'ed25519-seed', 'ed25519-seed-compact'] if args.engine == 'plonky3'
                else ['slip10-seed', 'ed25519-seed'])
    schedule = [profiles]
    if len(profiles) == 3:
        schedule += [profiles[1:] + profiles[:1], profiles[2:] + profiles[:2], profiles]
    else:
        schedule += [list(reversed(profiles)), profiles, list(reversed(profiles))]
    seed64, seed32, expected = fixture()
    measures = out / 'measurements'
    measures.mkdir()
    driver.atomic_json(measures / 'schedule.json', schedule)
    rows = []
    cases = []
    namespace = 'recovery_profile_bench' if args.engine == 'plonky3' else 'recovery_bench'
    for trial, order in zip(['initial', 'warm1', 'warm2', 'warm3'], schedule):
        for profile in order:
            case = measures / f'{profile}-{trial}'
            case.mkdir()
            proof = case / 'proof.bin'
            case_env = dict(env, SHORSTOP_RECOVERY_PROFILE=profile,
                            SHORSTOP_SEED64_HEX=seed64.hex(), SHORSTOP_ED25519_SEED_HEX=seed32.hex(),
                            SHORSTOP_EXPECTED_ADDRESS_HEX=expected, SHORSTOP_PROOF_PATH=str(proof))
            pair = []
            proof_hash = None
            for phase in ['prove', 'verify']:
                row = {'profile': profile, 'trial': trial, 'phase': phase,
                       **attempt(namespace + '::' + phase, case_env, case / phase)}
                if proof.exists():
                    row.update(artifact_path=str(proof), artifact_bytes=proof.stat().st_size,
                               artifact_sha256=driver.digest(proof))
                rows.append(row)
                pair.append(row)
                driver.atomic_json(measures / 'results.json', rows)
                print(f'{args.engine} {profile} {trial} {phase}: {row["status"]} '
                      f'{row["metrics"].get("api_seconds", "")} s', flush=True)
                checked(row)
                assert proof.exists()
                value = float(row['metrics']['api_seconds'])
                assert math.isfinite(value) and value >= 0
                if phase == 'prove':
                    proof_hash = row['artifact_sha256']
                else:
                    assert row['artifact_sha256'] == proof_hash
                    assert row['metrics'].get('verification_accepted') == 'true'
                    assert row['metrics'].get('independent_address_checked') == 'true'
                    assert row['metrics']['address_hex'] == expected
            prove, verify = pair
            cases.append({'profile': profile, 'trial': trial,
                          'prove_api_seconds': float(prove['metrics']['api_seconds']),
                          'verify_api_seconds': float(verify['metrics']['api_seconds']),
                          'artifact_bytes': prove['artifact_bytes'],
                          'peak_rss_bytes': prove['maximum_rss_bytes'],
                          'physical_footprint_bytes': prove['peak_memory_footprint_bytes'],
                          'artifact_sha256': proof_hash})
            if args.engine == 'plonky3' and profile != 'slip10-seed':
                diagnostic_env = dict(case_env, SHORSTOP_CACHED_VERIFY_REPEATS='2')
                row = {'profile': profile, 'trial': trial, 'phase': 'inspect',
                       **attempt(namespace + '::inspect', diagnostic_env, case / 'inspect')}
                rows.append(row)
                driver.atomic_json(measures / 'results.json', rows)
                checked(row)
                assert driver.digest(proof) == proof_hash
                assert row['metrics'].get('verification_accepted') == 'true'
    unchanged()
    for row in results + rows:
        checked(row)
    assert len({case['artifact_sha256'] for case in cases}) == len(cases)
    aggregates = {}
    for profile in profiles:
        warm = [c for c in cases if c['profile'] == profile and c['trial'].startswith('warm')]
        aggregates[profile] = {key: {'median': statistics.median(c[key] for c in warm),
                                     'minimum': min(c[key] for c in warm),
                                     'maximum': max(c[key] for c in warm)}
                               for key in ['prove_api_seconds', 'verify_api_seconds', 'artifact_bytes',
                                           'peak_rss_bytes', 'physical_footprint_bytes']}
    summary = {'identity': receipt, 'profiles': profiles, 'checks_passed': len(results),
               'fresh_pipeline_pairs': len(cases), 'cases': cases, 'aggregates': aggregates,
               'initial_excluded': True, 'os_caches_cleared': False,
               'all_artifacts_rehashed': True, 'expected_address_hex': expected,
               'results_sha256': driver.digest(measures / 'results.json'),
               'checks_sha256': driver.digest(checkdir / 'results.json'),
               'host_after': driver.host_snapshot()}
    driver.atomic_json(out / 'summary.json', summary)
    print(json.dumps({'engine': args.engine, 'aggregates': aggregates}), flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--execute', action='store_true')
    p.add_argument('--engine', choices=['plonky3', 'binius-spartan'], required=True)
    p.add_argument('--test-bin', type=Path, required=True)
    p.add_argument('--build-receipt', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--checks-from', type=Path, help='Reuse passing checks of the identical binary and native inputs')
    p.add_argument('--timeout-seconds', type=int, default=120)
    p.add_argument('--memory-bytes', type=int, default=3_000_000_000)
    args = p.parse_args()
    if not args.execute:
        print('No native execution; pass --execute after checking competing jobs.')
        return
    assert 0 < args.timeout_seconds <= 600 and 0 < args.memory_bytes <= 10 * 1024**3
    args.output.resolve().parent.mkdir(parents=True, exist_ok=True)
    with (args.output.resolve().parent / '.execution.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(args)


if __name__ == '__main__':
    main()
