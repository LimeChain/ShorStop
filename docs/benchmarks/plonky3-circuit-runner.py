#!/usr/bin/env python3
"""Serial, opt-in build/freeze/test/measure runner; no Rust runs without --execute."""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import tomllib

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def load_module(path):
    spec = importlib.util.spec_from_file_location('experiment_driver', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_receipt(root, driver):
    # Only Rust workspace configuration, Rust source and the actual benchmark input.
    paths = [root / 'libs/mopro/Cargo.toml', root / 'libs/mopro/Cargo.lock',
             root / 'libs/mopro/rust-toolchain.toml',
             root / 'libs/mopro/plonky3-adapter/Cargo.toml',
             root / 'scripts/plonky3_upgrade_bench.rs']
    paths += sorted((root / 'libs/mopro/plonky3-adapter/src').rglob('*.rs'))
    paths += sorted((root / 'libs/mopro/.cargo').glob('*'))
    return {str(p.relative_to(root)): driver.digest(p) for p in paths if p.is_file()}


def bounded(command, cwd, env, prefix, driver, seconds):
    record = {'command': command, 'cwd': str(cwd), 'timeout_seconds': seconds,
              'memory_limit_bytes': 10 * 1024**3, 'host_before': driver.host_snapshot()}
    reason = None
    rss_peak = footprint_peak = 0
    start, wall = time.monotonic(), time.time()
    try:
        with prefix.with_suffix('.stdout.log').open('w') as out, prefix.with_suffix('.stderr.log').open('w') as err:
            proc = subprocess.Popen(command, cwd=cwd, env=env, stdout=out, stderr=err, start_new_session=True)
            try:
                while proc.poll() is None:
                    try:
                        rss, footprint = driver.group_resources(proc.pid)
                        rss_peak, footprint_peak = max(rss_peak, rss), max(footprint_peak, footprint or 0)
                        if max(rss_peak, footprint_peak) > record['memory_limit_bytes']:
                            reason = 'memory_limit'
                    except (OSError, subprocess.SubprocessError, ValueError) as error:
                        reason = 'monitor_failure'
                        record['monitor_error'] = str(error)
                    if max(time.monotonic() - start, time.time() - wall) > seconds:
                        reason = 'timeout'
                    if reason:
                        break
                    time.sleep(0.2)
            finally:
                driver.cleanup_group(proc)
                record['returncode'] = proc.returncode
    finally:
        record.update(reason=reason, elapsed_seconds=time.monotonic() - start,
                      observed_group_rss_bytes=rss_peak, observed_group_footprint_bytes=footprint_peak,
                      host_after=driver.host_snapshot())
        driver.atomic_json(prefix.with_suffix('.receipt.json'), record)
    if reason or record.get('returncode') != 0:
        raise RuntimeError(f'Native command failed; stop: {prefix}')
    return prefix.with_suffix('.stdout.log').read_text()


def resolve_test(tests, suffix):
    matches = [test for test in tests if test == suffix or test.endswith('::' + suffix)]
    if len(matches) != 1:
        raise RuntimeError(f'Expected exactly one test matching {suffix!r}; got {matches}')
    return matches[0]


def fixture_receipt(root, driver):
    provenance_path = HERE / 'nist-fixtures.json'
    provenance = json.loads(provenance_path.read_text())
    expected_names = {'SHA512ShortMsg.rsp', 'SHA512LongMsg.rsp'}
    if set(provenance['files']) != expected_names:
        raise RuntimeError('Unexpected NIST fixture allowlist')
    files = {}
    for name in sorted(expected_names):
        path = root / 'references/sha512/nist/shabytetestvectors' / name
        expected = provenance['files'][name]
        if path.stat().st_size != expected['bytes'] or driver.digest(path) != expected['sha256']:
            raise RuntimeError(f'NIST fixture does not match provenance: {path}')
        files[str(path.relative_to(root))] = expected['sha256']
    return {'files': files, 'provenance_path': str(provenance_path),
            'provenance_sha256': driver.digest(provenance_path)}


def reusable_validation(previous_root, directory, source, profile, driver):
    if previous_root is None:
        return None
    path = previous_root / directory / 'frozen.json'
    if not path.is_file():
        return None
    old = json.loads(path.read_text())
    run_receipt_path = previous_root / 'receipt.json'
    if not run_receipt_path.is_file():
        return None
    run_receipt = json.loads(run_receipt_path.read_text())
    environment = run_receipt.get('environment', {})
    if (environment.get('RUSTUP_TOOLCHAIN') != '1.95.0'
            or environment.get('RUSTFLAGS') is not None
            or environment.get('CARGO_ENCODED_RUSTFLAGS') is not None):
        return None
    binary = Path(old.get('binary', ''))
    if (old.get('directory') != directory or old.get('source_sha256') != source
            or old.get('release_profile') != profile or not binary.is_file()
            or driver.digest(binary) != old.get('binary_sha256')):
        return None
    return {'record': old, 'path': str(path), 'sha256': driver.digest(path)}


def reusable_test(path, test, previous, driver):
    if not path.is_file() or previous is None:
        return None
    old = json.loads(path.read_text())
    command = old.get('command', [])
    if not isinstance(command, list) or len(command) != 8 or not isinstance(command[2], str):
        return None
    executable = Path(command[2])
    if not executable.is_file() or driver.digest(executable) != previous['record']['binary_sha256']:
        return None
    expected = ['/usr/bin/time', '-l', str(executable), '--include-ignored',
                '--exact', '--nocapture', '--test-threads=1', test]
    if (old.get('status') != 'ok' or old.get('returncode') != 0
            or not old.get('test_passed') or old.get('command') != expected
            or old.get('test', test) != test):
        return None
    # Hash the original logs too; a damaged receipt or log is not reusable evidence.
    for kind in ('stdout', 'stderr'):
        log = Path(old.get(kind + '_log', ''))
        if not log.is_file() or driver.digest(log) != old.get('log_sha256', {}).get(kind):
            return None
    lineage = list(old.get('receipt_reuse_chain', []))
    if old.get('reused_receipt_path') and not any(
            ref['path'] == old['reused_receipt_path'] for ref in lineage):
        lineage.append({'path': old['reused_receipt_path'], 'sha256': old['reused_receipt_sha256']})
    for ref in lineage:
        ancestor = Path(ref['path'])
        if not ancestor.is_file() or driver.digest(ancestor) != ref['sha256']:
            return None
    lineage.append({'path': str(path), 'sha256': driver.digest(path)})
    return {**old, 'test': test, 'receipt_reuse_chain': lineage,
            'recorded_executable_path': str(executable),
            'recorded_executable_sha256': previous['record']['binary_sha256'],
            'reused_receipt_path': str(path),
            'reused_receipt_sha256': driver.digest(path),
            'reused_validation_path': previous['path'],
            'reused_validation_sha256': previous['sha256']}


def measurement_schedule(snapshots):
    schedule = []
    for round_index, trial in enumerate(['cold', 'warm1', 'warm2', 'warm3']):
        order = snapshots if round_index % 2 == 0 else list(reversed(snapshots))
        for item in order:
            schedule.append({'sequence': len(schedule) + 1, 'round': round_index + 1,
                             'trial': trial, 'directory': item['directory']})
    return schedule


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true', help='Parent has released the serial execution gate')
    parser.add_argument('--output', type=Path, help='New, unique result directory; required with --execute')
    parser.add_argument('--manifest', type=Path, default=HERE / 'experiment_manifest.json')
    parser.add_argument('--snapshots', nargs='+', metavar='DIRECTORY',
                        help='Subset of manifest snapshots; preserves manifest order and uses a fresh output')
    parser.add_argument('--reuse-validation-from', type=Path,
                        help='Read matching frozen binaries and passed validation receipts from a prior run')
    args = parser.parse_args()
    plan = json.loads(args.manifest.read_text())
    if args.snapshots:
        known = {item['directory'] for item in plan['snapshots']}
        unknown = set(args.snapshots) - known
        if unknown:
            parser.error(f'Unknown snapshot directories: {sorted(unknown)}')
        if len(set(args.snapshots)) != len(args.snapshots):
            parser.error('--snapshots must not contain duplicate directories')
        plan['snapshots'] = [item for item in plan['snapshots'] if item['directory'] in args.snapshots]
    previous_root = args.reuse_validation_from.resolve() if args.reuse_validation_from else None
    plan['reuse_validation_from'] = str(previous_root) if previous_root else None
    schedule = measurement_schedule(plan['snapshots'])
    plan['selected_snapshot_directories'] = [item['directory'] for item in plan['snapshots']]
    plan['global_measurement_order'] = schedule
    if not args.execute:
        print(json.dumps(plan, indent=2))
        return 0
    if args.output is None:
        parser.error('--output is required with --execute')
    if sys.platform != 'darwin':
        parser.error('Existing /usr/bin/time -l driver requires macOS')
    # Persistent lock file; kernel releases the lock on exit or interruption.
    with (HERE / '.experiment-runner.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=False)
        shutil.copy2(args.manifest, output / 'experiment_manifest.json')
        shutil.copy2(__file__, output / 'run_experiments.py')
        driver_path = HERE.parents[1] / 'scripts/bench_plonky3_upgrade.py'
        shutil.copy2(driver_path, output / 'bench_plonky3_upgrade.py')
        driver = load_module(output / 'bench_plonky3_upgrade.py')
        driver.atomic_json(output / 'effective-plan.json', plan)
        env = os.environ.copy()
        # Do not let shell settings alter the intended release profile or workload.
        for key in list(env):
            if key.startswith(('CARGO_PROFILE_', 'SHORSTOP_')) or key in (
                'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET',
                'RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'RUSTDOCFLAGS') or key.endswith('RUSTFLAGS'):
                env.pop(key)
        env.update(RUSTUP_TOOLCHAIN='1.95.0', CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true')
        receipt = {'status': 'running', 'plan_sha256': driver.digest(args.manifest),
                   'runner_sha256': driver.digest(Path(__file__)), 'driver_sha256': driver.digest(driver_path),
                   'environment': {key: env.get(key) for key in ('RUSTUP_TOOLCHAIN', 'RUSTFLAGS',
                       'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_JOBS', 'RAYON_NUM_THREADS')},
                   'phase': 'validation', 'reuse_validation_from': plan['reuse_validation_from'], 'selected_snapshot_directories': plan['selected_snapshot_directories'],
                   'global_measurement_order': schedule, 'measurement_runs': [], 'snapshots': []}
        try:
            for item in plan['snapshots']:
                root = (HERE / item['directory']).resolve()
                work = output / item['directory']
                work.mkdir()
                env['CARGO_TARGET_DIR'] = str(work / 'target')
                before = source_receipt(root, driver)
                profile = tomllib.loads((root / 'libs/mopro/Cargo.toml').read_text())['profile']['release']
                if any(profile.get(k) != v for k, v in {'opt-level': 3, 'lto': 'thin', 'codegen-units': 1}.items()):
                    raise RuntimeError('Release profile differs from intended comparison')
                fixtures = fixture_receipt(root, driver)
                previous = reusable_validation(previous_root, item['directory'], before, profile, driver)
                row = {'fixture_receipt': fixtures, 'directory': item['directory'], 'source': str(root), 'source_sha256': before, 'release_profile': profile, 'status': 'building'}
                receipt['snapshots'].append(row)
                driver.atomic_json(output / 'receipt.json', receipt)
                binary = work / 'frozen-test-binary'
                if previous is None:
                    command = ['cargo', '+1.95.0', 'test', '-p', 'plonky3-adapter', '--release', '--lib',
                               '--locked', '--offline', '--no-run', '--message-format=json', '-j', '1']
                    text = bounded(command, root / 'libs/mopro', env, work / 'build', driver, 900)
                    artifacts = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
                    bins = {a['executable'] for a in artifacts if a.get('reason') == 'compiler-artifact'
                            and a.get('target', {}).get('name') == 'plonky3_adapter'
                            and a.get('profile', {}).get('test') and a.get('executable')}
                    if len(bins) != 1:
                        raise RuntimeError(f'Expected one adapter test binary: {bins}')
                    if source_receipt(root, driver) != before:
                        raise RuntimeError('Source/configuration changed during build')
                    shutil.copy2(next(iter(bins)), binary)
                else:
                    shutil.copy2(previous['record']['binary'], binary)
                    if driver.digest(binary) != previous['record']['binary_sha256']:
                        raise RuntimeError('Previously frozen binary changed while copying')
                    row['reused_validation'] = {'path': previous['path'], 'sha256': previous['sha256'],
                        'run_receipt_path': str(previous_root / 'receipt.json'),
                        'run_receipt_sha256': driver.digest(previous_root / 'receipt.json')}
                    row['fixture_transition'] = ('Prior Rust source/lock receipt preserved unchanged; '
                        'NIST fixtures validated separately against nist-fixtures.json before all tests.')
                row.update(binary=str(binary), binary_sha256=driver.digest(binary), status='testing')
                driver.atomic_json(work / 'frozen.json', row)
                listing = bounded([str(binary), '--list', '--format', 'terse'], root, env, work / 'test-list', driver, 600)
                tests = [line[:-6] for line in listing.splitlines() if line.endswith(': test')]
                selected = set()
                for prefix in plan['focused_prefixes']:
                    matches = [t for t in tests if t.startswith(prefix)]
                    if not matches:
                        raise RuntimeError(f'No tests for required prefix: {prefix}')
                    selected.update(matches)
                for suffix in plan['common_tests'] + item['required_tests']:
                    selected.add(resolve_test(tests, suffix))
                selected.discard(resolve_test(tests, 'corrected_production_public_api_fixture'))
                row['focused_tests'] = sorted(selected)
                driver.atomic_json(work / 'frozen.json', row)
                reuse_tests = previous is not None and previous['record'].get('focused_tests') == sorted(selected)
                row['previous_focused_test_list_matches'] = reuse_tests
                for index, test in enumerate(sorted(selected)):
                    if fixture_receipt(root, driver) != fixtures:
                        raise RuntimeError('NIST fixtures changed during validation')
                    result = reusable_test(previous_root / item['directory'] / f'test-{index:03}.json',
                                           test, previous, driver) if reuse_tests else None
                    if result is None:
                        result = driver.run_attempt(binary, root, test, env, work / f'test-{index:03}')
                    driver.atomic_json(work / f'test-{index:03}.json', {'test': test, **result})
                    if result['status'] != 'ok':
                        raise RuntimeError(f'Focused test failed; stop: {test}: {result["status"]}')
                test = resolve_test(tests, 'corrected_production_public_api_fixture')
                result = reusable_test(previous_root / item['directory'] / 'full-correctness.json',
                                       test, previous, driver) if reuse_tests else None
                if result is None:
                    result = driver.run_attempt(binary, root, test, env, work / 'full-correctness')
                driver.atomic_json(work / 'full-correctness.json', result)
                if result['status'] != 'ok':
                    raise RuntimeError(f'Full c2048 correctness failed: {result["status"]}')
                if (source_receipt(root, driver) != before or driver.digest(binary) != row['binary_sha256']
                        or fixture_receipt(root, driver) != fixtures):
                    raise RuntimeError('Source or frozen binary changed during validation')
                row['status'] = 'validated'
                row['measurements'] = []
                driver.atomic_json(work / 'frozen.json', row)
                driver.atomic_json(output / 'receipt.json', receipt)
            # All selected snapshots must pass validation before the first measurement.
            receipt['phase'] = 'measurement'
            driver.atomic_json(output / 'receipt.json', receipt)
            rows = {row['directory']: row for row in receipt['snapshots']}
            for run in schedule:
                row = rows[run['directory']]
                root = Path(row['source'])
                work = output / run['directory']
                binary = Path(row['binary'])
                trial = run['trial']
                env['CARGO_TARGET_DIR'] = str(work / 'target')
                if (source_receipt(root, driver) != row['source_sha256'] or driver.digest(binary) != row['binary_sha256']
                        or fixture_receipt(root, driver) != row['fixture_receipt']):
                    raise RuntimeError('Source or frozen binary changed before measurement')
                event = {**run, 'status': 'running', 'started_unix_time': time.time(),
                         'output': str(work / ('measure-' + trial))}
                receipt['measurement_runs'].append(event)
                driver.atomic_json(output / 'receipt.json', receipt)
                # A single-trial driver invocation preserves fail-stop between global runs.
                previous_argv, previous_env = sys.argv, os.environ.copy()
                sys.argv = [str(output / 'bench_plonky3_upgrade.py'), '--test-bin', str(binary),
                            '--source-root', str(root), '--label', run['directory'] + '-' + trial,
                            '--output', event['output'], '--suite', 'full', '--warm-runs', '0',
                            '--build-flags', 'release opt-level=3 lto=thin codegen-units=1; no RUSTFLAGS; -j1',
                            '--toolchain-info', 'Rust 1.95.0']
                try:
                    os.environ.clear()
                    os.environ.update(env)
                    code = driver.main()
                except BaseException as error:
                    event.update(status='stopped', error={'type': type(error).__name__, 'message': str(error)})
                    raise
                finally:
                    sys.argv = previous_argv
                    os.environ.clear()
                    os.environ.update(previous_env)
                    event['finished_unix_time'] = time.time()
                    driver.atomic_json(output / 'receipt.json', receipt)
                if code:
                    event['status'] = 'failed'
                    raise RuntimeError(f'Full c2048 benchmark failed; stop: {run["directory"]} {trial}')
                if (source_receipt(root, driver) != row['source_sha256'] or driver.digest(binary) != row['binary_sha256']
                        or fixture_receipt(root, driver) != row['fixture_receipt']):
                    event['status'] = 'inputs_changed'
                    raise RuntimeError('Source or frozen binary changed during measurement')
                event['status'] = 'complete'
                row['measurements'].append(dict(event))
                row['status'] = 'complete' if trial == 'warm3' else 'measuring'
                driver.atomic_json(work / 'frozen.json', row)
                driver.atomic_json(output / 'receipt.json', receipt)
            receipt['status'] = 'complete'
        except BaseException as error:
            receipt.update(status='stopped', error={'type': type(error).__name__, 'message': str(error)})
            raise
        finally:
            driver.atomic_json(output / 'receipt.json', receipt)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
