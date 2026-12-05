#!/usr/bin/env python3
"""Build a frozen recovery benchmark executable with bounded resources and receipts."""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true', help='Permit bounded native compilation')
    parser.add_argument('--engine', choices=['plonky3', 'binius-spartan'], required=True)
    parser.add_argument('--output', type=Path, required=True, help='Fresh build receipt directory')
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--offline', action='store_true', help='Require dependencies already in the Cargo cache')
    args = parser.parse_args()
    if not args.execute:
        print('No native compilation; pass --execute after checking competing jobs.')
        return
    resources = load('recovery_build_resources', ROOT / 'scripts/bench_plonky3_upgrade.py')
    runner = load('recovery_build_runner', ROOT / 'docs/benchmarks/plonky3-circuit-runner.py')
    out = args.output.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with (out.parent / '.execution.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        out.mkdir(exist_ok=False)
        execute(args, out, resources, runner)


def execute(args, out, resources, runner):
    env = os.environ.copy()
    for key in list(env):
        if key in {'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_BUILD_TARGET'} or key.startswith('CARGO_PROFILE_'):
            env.pop(key)
    env.update(RUSTUP_TOOLCHAIN='1.99.0', CARGO_BUILD_JOBS='1')
    if args.target_dir:
        env['CARGO_TARGET_DIR'] = str(args.target_dir.resolve())
    if args.engine == 'plonky3':
        cwd = ROOT / 'libs/mopro'
        target = 'plonky3_adapter'
        paths = [cwd / 'Cargo.toml', cwd / 'Cargo.lock', cwd / 'rust-toolchain.toml',
                 cwd / 'plonky3-adapter/Cargo.toml', ROOT / 'scripts/recovery_profiles_bench.rs',
                 ROOT / 'scripts/recovery_proof_inspection.rs', ROOT / 'scripts/plonky3_upgrade_bench.rs']
        paths += sorted((cwd / 'plonky3-adapter/src').rglob('*.rs'))
        package = ['-p', 'plonky3-adapter']
    else:
        cwd = ROOT / 'libs/mopro/binius-recovery-experiment'
        target = 'binius_recovery_experiment'
        paths = [cwd / 'Cargo.toml', cwd / 'Cargo.lock', cwd / 'rust-toolchain.toml']
        paths += sorted((cwd / 'src').rglob('*.rs'))
        package = []
    identity = {str(p.relative_to(ROOT)): resources.digest(p) for p in paths}
    for name in identity:
        destination = out / 'frozen-source' / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, destination)
    shutil.copy2(Path(__file__), out / 'build-helper.py')
    command = ['cargo', '+1.99.0', 'test', *package, '--release', '--lib', '--locked',
               '--no-run', '--message-format=json', '-j', '1']
    if args.offline:
        command.append('--offline')
    stdout = runner.bounded(command, cwd, env, out / 'command', resources, 900)
    events = []
    for line in stdout.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    executables = [Path(event['executable']) for event in events
                   if event.get('executable') and event.get('target', {}).get('name') == target]
    assert len(executables) == 1, executables
    assert identity == {str(p.relative_to(ROOT)): resources.digest(p) for p in paths}, 'Source changed during build'
    binary = out / 'recovery-tests'
    shutil.copy2(executables[0], binary)
    receipt = {'engine': args.engine, 'executables': [str(binary)],
               'cargo_executable': str(executables[0]), 'binary_sha256': resources.digest(binary),
               'source_sha256': identity, 'builder_script_sha256': resources.digest(out / 'build-helper.py'),
               'command_receipt_sha256': resources.digest(out / 'command.receipt.json'),
               'command_stdout_sha256': resources.digest(out / 'command.stdout.log'),
               'command_stderr_sha256': resources.digest(out / 'command.stderr.log'),
               'environment': {key: env.get(key) for key in ['RUSTUP_TOOLCHAIN', 'CARGO_BUILD_JOBS',
                               'CARGO_TARGET_DIR', 'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS']}}
    resources.atomic_json(out / 'build.json', receipt)
    print(json.dumps({'test_bin': str(binary), 'build_receipt': str(out / 'build.json')}), flush=True)


if __name__ == '__main__':
    main()
