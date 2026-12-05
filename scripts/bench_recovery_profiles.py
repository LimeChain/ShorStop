#!/usr/bin/env python3
"""Build, validate and compare the three Solana proof statements serially."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import shutil
import statistics
import sys
import time
import tomllib

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
MNEMONIC = b'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
PROFILES = ['full', 'slip10-seed', 'ed25519-seed']
PIN = '62b250308b405e4a03181f0884d55b504d1657f3'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver = load('upgrade_driver', ROOT / 'scripts/bench_plonky3_upgrade.py')
runner = load('circuit_runner', ROOT / 'docs/benchmarks/plonky3-circuit-runner.py')


def source_identity():
    paths = [ROOT / 'libs/mopro/Cargo.toml', ROOT / 'libs/mopro/Cargo.lock',
             ROOT / 'libs/mopro/rust-toolchain.toml', ROOT / 'libs/mopro/plonky3-adapter/Cargo.toml',
             Path(__file__), ROOT / 'scripts/recovery_profiles_bench.rs',
             ROOT / 'scripts/recovery_proof_inspection.rs',
             ROOT / 'scripts/plonky3_upgrade_bench.rs', ROOT / 'scripts/bench_plonky3_upgrade.py',
             ROOT / 'docs/benchmarks/plonky3-circuit-runner.py']
    paths += sorted((ROOT / 'libs/mopro/plonky3-adapter/src').rglob('*.rs'))
    return {str(path.relative_to(ROOT)): driver.digest(path) for path in paths}


def prepared_witnesses():
    start = time.perf_counter()
    seed = hashlib.pbkdf2_hmac('sha512', MNEMONIC, b'mnemonic', 2048, 64)
    pbkdf_seconds = time.perf_counter() - start
    hd_start = time.perf_counter()
    node = hmac.digest(b'ed25519 seed', seed, 'sha512')
    for index in (44, 501, 0, 0):
        node = hmac.digest(node[32:], b'\0' + node[:32] + (index | 0x80000000).to_bytes(4, 'big'), 'sha512')
    return seed, node[:32], pbkdf_seconds, time.perf_counter() - hd_start


def checked_logs(row):
    assert row['status'] == 'ok' and row['test_passed'] and row['timing_valid'], row
    for channel in ['stdout', 'stderr']:
        assert driver.digest(Path(row[channel + '_log'])) == row['log_sha256'][channel]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true', help='Permit bounded native execution')
    parser.add_argument('--output', type=Path, required=True, help='Fresh run directory')
    parser.add_argument('--target-dir', type=Path)
    args = parser.parse_args()
    if not args.execute:
        print('No native execution; pass --execute after checking competing jobs.')
        return
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with (out.parent / '.execution.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        execute(out, args.target_dir)


def execute(out, target_dir):
    env = os.environ.copy()
    for key in list(env):
        if key in {'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET'} or key.startswith('CARGO_PROFILE_'):
            env.pop(key)
    env.update(RUSTUP_TOOLCHAIN='1.99.0', CARGO_BUILD_JOBS='1')
    if target_dir:
        env['CARGO_TARGET_DIR'] = str(target_dir.resolve())
    manifest = tomllib.loads((ROOT / 'libs/mopro/plonky3-adapter/Cargo.toml').read_text())
    p3 = [value for name, value in manifest['dependencies'].items() if name.startswith('p3-')]
    assert len(p3) == 16 and all(value['rev'] == PIN for value in p3)
    original = source_identity()
    fixtures = json.loads((ROOT / 'docs/benchmarks/plonky3-circuit-nist-fixtures.json').read_text())
    for name, expected in fixtures['files'].items():
        path = ROOT / 'references/sha512/nist/shabytetestvectors' / name
        assert path.stat().st_size == expected['bytes'] and driver.digest(path) == expected['sha256']
    build = out / 'build'
    build.mkdir()
    command = ['cargo', '+1.99.0', 'test', '-p', 'plonky3-adapter', '--release', '--lib',
               '--locked', '--offline', '--no-run', '--message-format=json', '-j', '1']
    text = runner.bounded(command, ROOT / 'libs/mopro', env, build / 'command', driver, 900)
    executables = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get('executable') and event.get('target', {}).get('name') == 'plonky3_adapter':
            executables.append(Path(event['executable']))
    assert len(executables) == 1, executables
    assert source_identity() == original, 'Source changed during build'
    binary = out / 'plonky3-recovery-profiles'
    shutil.copy2(executables[0], binary)
    for name in original:
        target = out / 'frozen-source' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    identity = {'source_sha256': original, 'binary_sha256': driver.digest(binary), 'revision': PIN,
                'toolchain': '1.99.0', 'build_command': command,
                'parameters': {'queries': 78, 'log_blowup': 3, 'extension_degree': 4, 'hiding': True,
                               'random_codewords': 4, 'minimum_rows': 256, 'serial': True},
                'host_before': driver.host_snapshot()}
    driver.atomic_json(out / 'identity.json', identity)
    print('Build passed; frozen source and executable.', flush=True)

    def unchanged():
        assert source_identity() == original, 'Source changed during execution'
        assert driver.digest(binary) == identity['binary_sha256']

    checks = out / 'checks'
    checks.mkdir()
    listing = runner.bounded([str(binary), '--list', '--format', 'terse'], ROOT, env, checks / 'list', driver, 600)
    tests = [line[:-6] for line in listing.splitlines() if line.endswith(': test')]
    selected = {name for name in tests if name.startswith(('recovery_profiles_tests::', 'lookup_privacy_tests::')) or 'private_seed_root' in name}
    baseline = ['headers_and_inputs_reject_invalid_metadata_before_setup',
                'private_layout_counts_and_heights_cover_small_and_production_profiles',
                'public_schema_has_only_fixed_public_statement_and_proof',
                'independent_reference_matches_all_public_synthetic_fixtures',
                'canonical_verifier_rejects_changed_selectors_basepoint_and_range_table',
                'public_preprocessing_is_reproducible_and_native_packed',
                'honest_producers_reject_regenerated_consumers_at_every_private_boundary',
                'honest_expansion_rejects_regenerated_ed25519_with_substituted_scalar']
    selected.update(runner.resolve_test(tests, suffix) for suffix in baseline)
    assert selected and any(name.startswith('recovery_profiles_tests::') for name in selected)
    driver.atomic_json(checks / 'selection.json', sorted(selected))
    validations = []
    for index, name in enumerate(sorted(selected)):
        unchanged()
        row = {'test': name, **driver.run_attempt(binary, ROOT, name, env, checks / f'test-{index:02}')}
        validations.append(row)
        driver.atomic_json(checks / 'results.json', validations)
        print(f'check {index+1}/{len(selected)} {row["status"]}: {name}', flush=True)
        checked_logs(row)

    measures = out / 'measurements'
    measures.mkdir()
    expected = driver.expected_address(2048)
    assert expected is not None
    schedule = [PROFILES, ['ed25519-seed', 'slip10-seed', 'full'],
                ['slip10-seed', 'full', 'ed25519-seed'], ['full', 'ed25519-seed', 'slip10-seed']]
    driver.atomic_json(measures / 'schedule.json', schedule)
    rows = []
    for trial, order in zip(['cold', 'warm1', 'warm2', 'warm3'], schedule):
        for profile in order:
            unchanged()
            seed, child, pbkdf_seconds, hd_seconds = prepared_witnesses()
            case = measures / f'{profile}-{trial}'
            case.mkdir()
            proof = case / 'proof.bin'
            case_env = env.copy()
            case_env.update(SHORSTOP_RECOVERY_PROFILE=profile, SHORSTOP_SEED64_HEX=seed.hex(),
                            SHORSTOP_ED25519_SEED_HEX=child.hex(), SHORSTOP_PROOF_PATH=str(proof),
                            SHORSTOP_EXPECTED_ADDRESS_HEX=expected)
            preparation = 0.0 if profile == 'full' else pbkdf_seconds + (hd_seconds if profile == 'ed25519-seed' else 0)
            proof_hash = None
            for phase in ['prove', 'verify']:
                row = {'profile': profile, 'trial': trial, 'phase': phase,
                       'expected_address_hex': expected, 'host_witness_preparation_seconds': preparation,
                       **driver.run_attempt(binary, ROOT, 'recovery_profile_bench::' + phase, case_env, case / phase)}
                if proof.exists():
                    row.update(artifact_path=str(proof), artifact_bytes=proof.stat().st_size,
                               artifact_sha256=driver.digest(proof))
                rows.append(row)
                driver.atomic_json(measures / 'results.json', rows)
                checked_logs(row)
                assert proof.exists()
                if phase == 'prove':
                    proof_hash = row['artifact_sha256']
                else:
                    assert row['artifact_sha256'] == proof_hash
                    assert row['metrics']['independent_address_checked'] == 'true'
                    assert row['metrics']['verification_accepted'] == 'true'
                    assert row['metrics']['address_hex'] == expected
                print(f'{profile} {trial} {phase}: {row["metrics"]["api_seconds"]} s', flush=True)
    unchanged()
    for row in validations + rows:
        checked_logs(row)
    assert len(rows) == 24
    cases = []
    for index in range(0, len(rows), 2):
        prove, verify = rows[index:index+2]
        assert driver.digest(Path(verify['artifact_path'])) == verify['artifact_sha256']
        cases.append({'profile': prove['profile'], 'trial': prove['trial'],
                      'prove_api_seconds': float(prove['metrics']['api_seconds']),
                      'verify_api_seconds': float(verify['metrics']['api_seconds']),
                      'proof_bytes': prove['artifact_bytes'], 'peak_rss_bytes': prove['maximum_rss_bytes'],
                      'physical_footprint_bytes': prove['peak_memory_footprint_bytes'],
                      'host_witness_preparation_seconds': prove['host_witness_preparation_seconds'],
                      'artifact_sha256': prove['artifact_sha256']})
    assert len({case['artifact_sha256'] for case in cases}) == 12
    keys = ['prove_api_seconds', 'verify_api_seconds', 'proof_bytes', 'peak_rss_bytes',
            'physical_footprint_bytes', 'host_witness_preparation_seconds']
    aggregates = {}
    for profile in PROFILES:
        warm = [case for case in cases if case['profile'] == profile and case['trial'].startswith('warm')]
        aggregates[profile] = {key: {'median': statistics.median(case[key] for case in warm),
                                     'minimum': min(case[key] for case in warm),
                                     'maximum': max(case[key] for case in warm)} for key in keys}
    summary = {'base_commit': '13d691d772d1c9579f175dcd313b9d6563617a1a', 'identity': identity,
               'profiles': {'full': {'witness': 'mnemonic bytes', 'sha_compressions': 4119, 'artifact_profile': 9},
                            'slip10-seed': {'witness': '64-byte derivation seed', 'sha_compressions': 21, 'artifact_profile': 10},
                            'ed25519-seed': {'witness': '32-byte account seed', 'sha_compressions': 1, 'artifact_profile': 11}},
               'checks_passed': len(validations), 'tests': sorted(selected), 'fresh_pipeline_pairs': 12,
               'cold_excluded_from_medians': True, 'os_caches_cleared': False,
               'cases': cases, 'aggregates': aggregates, 'all_artifacts_rehashed': True,
               'results_sha256': driver.digest(measures / 'results.json'),
               'checks_sha256': driver.digest(checks / 'results.json'), 'host_after': driver.host_snapshot(),
               'limits': ['Different statements; reduced profiles do not establish mnemonic knowledge.',
                          'Three warm samples; proof-of-work timing varies.',
                          'No new end-to-end PQ security or zero-knowledge audit claim.',
                          'Rust experimental APIs only; no mobile device or FFI test.']}
    driver.atomic_json(out / 'summary.json', summary)
    print(json.dumps({'checks_passed': len(validations), 'aggregates': aggregates}), flush=True)


if __name__ == '__main__':
    main()
