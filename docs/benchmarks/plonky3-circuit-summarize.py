#!/usr/bin/env python3
"""Summarize completed serial experiment runs; optionally verify saved artifacts."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys

TRIALS = ('cold', 'warm1', 'warm2', 'warm3')
STAGES = {
    'prove': ('stage_witness_seconds', 'stage_public_setup_seconds',
              'stage_prove_batch_seconds', 'stage_serialization_seconds'),
    'verify': ('stage_decode_seconds', 'stage_verifier_public_setup_seconds',
               'stage_verify_batch_seconds'),
}
HEX64 = re.compile(r'^[0-9a-f]{64}$')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def identity(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text())


def number(value, label, integer=False, positive=False):
    require(not isinstance(value, bool) and value is not None, f'Missing/invalid {label}')
    try:
        result = float(value)
    except (ValueError, TypeError):
        raise ValueError(f'Invalid {label}: {value!r}') from None
    require(math.isfinite(result) and result >= 0, f'Nonfinite/negative {label}')
    require(not positive or result > 0, f'Nonpositive {label}')
    if integer:
        require(result.is_integer(), f'Noninteger {label}')
        return int(result)
    return result


def checked_hash(value, label):
    require(isinstance(value, str) and HEX64.fullmatch(value), f'Invalid hash: {label}')
    return value


class Verifier:
    """Hash each unique saved proof once; also cache other verified file identities."""
    def __init__(self):
        self.checked = {}
        self.proofs = set()

    def file(self, path, expected, size=None, proof=False):
        path = Path(path).resolve()
        checked_hash(expected, str(path))
        if size is not None:
            require(path.stat().st_size == size, f'Size mismatch: {path}')
        if path not in self.checked:
            self.checked[path] = digest(path)
        require(self.checked[path] == expected, f'Hash mismatch: {path}')
        if proof:
            self.proofs.add(path)


def validate_attempt(row, phase):
    require(row.get('suite') == 'full' and row.get('count') == 2048
            and row.get('trial') == 'cold' and row.get('phase') == phase,
            f'Unexpected full-suite row: {phase}')
    require(row.get('status') == 'ok' and row.get('returncode') == 0
            and row.get('test_passed') is True and row.get('timing_valid') is True,
            f'Unsuccessful measurement: {phase}')
    metrics = row.get('metrics', {})
    values = {'api_seconds': number(metrics.get('api_seconds'), phase + ' API seconds'),
              'proof_bytes': number(row.get('artifact_bytes'), 'proof bytes', True, True),
              'maximum_rss_bytes': number(row.get('maximum_rss_bytes'), 'peak RSS', True),
              'peak_memory_footprint_bytes': number(row.get('peak_memory_footprint_bytes'), 'Darwin footprint', True),
              'observed_group_rss_bytes': number(row.get('observed_group_rss_bytes'), 'group RSS', True),
              'observed_group_physical_footprint_bytes': number(
                  row.get('observed_group_physical_footprint_bytes'), 'group footprint', True)}
    require(number(metrics.get('artifact_bytes'), 'API artifact bytes', True, True) == values['proof_bytes'],
            'API/receipt proof-size mismatch')
    for key in STAGES[phase]:
        values[key] = number(metrics.get(key), key)
    reference = row.get('expected_address_hex')
    require(isinstance(reference, str) and HEX64.fullmatch(reference), 'Missing independent expected address')
    if phase == 'verify':
        require(metrics.get('independent_address_checked') == 'true'
                and metrics.get('verification_accepted') == 'true'
                and metrics.get('address_hex') == reference,
                'Independent address check/verification was not accepted')
    return values


def summarize_run(run_root, verifier=None):
    root = Path(run_root).resolve()
    receipt_path = root / 'receipt.json'
    receipt = read_json(receipt_path)
    require(receipt.get('status') == 'complete', f'Run is not complete: {root}')
    snapshots = receipt.get('snapshots', [])
    names = [s.get('directory') for s in snapshots]
    require(names and len(set(names)) == len(names), 'Missing/duplicate snapshot directories')
    require(receipt.get('selected_snapshot_directories') == names, 'Selected snapshot list mismatch')
    for name in names:
        require(isinstance(name, str) and Path(name).name == name and name not in ('.', '..'),
                f'Invalid snapshot directory: {name}')
    events = receipt.get('measurement_runs', [])
    require(len(events) == 4 * len(names), 'Expected four measurement rounds for every snapshot')
    expected_order = []
    for round_index, trial in enumerate(TRIALS):
        order = names if round_index % 2 == 0 else names[::-1]
        for name in order:
            expected_order.append({'sequence': len(expected_order) + 1, 'round': round_index + 1,
                                   'trial': trial, 'directory': name})
    require(receipt.get('global_measurement_order') == expected_order, 'Planned alternating order mismatch')
    require([{k: e.get(k) for k in ('sequence', 'round', 'trial', 'directory')} for e in events]
            == expected_order, 'Actual measurement order differs from plan')
    require(all(e.get('status') == 'complete' for e in events), 'Incomplete measurement invocation')
    run_id = digest(receipt_path)
    rows, snapshot_summaries = [], []
    artifact_index = {}
    snapshot_by_name = dict(zip(names, snapshots))
    for name, snapshot in snapshot_by_name.items():
        require(snapshot.get('status') == 'complete', f'Snapshot not complete: {name}')
        frozen_path = root / name / 'frozen.json'
        frozen = read_json(frozen_path)
        for key in ('directory', 'source_sha256', 'binary_sha256', 'release_profile', 'fixture_receipt'):
            require(frozen.get(key) == snapshot.get(key), f'Frozen/receipt {key} mismatch: {name}')
        binary_hash = checked_hash(snapshot.get('binary_sha256'), name + ' binary')
        source_map = snapshot.get('source_sha256')
        require(isinstance(source_map, dict) and source_map, 'Missing scoped source hashes')
        for relative, expected in source_map.items():
            checked_hash(expected, name + '/' + relative)
        source_id = identity(source_map)
        fixture = snapshot.get('fixture_receipt', {})
        require(isinstance(fixture.get('files'), dict) and fixture['files'], 'Missing fixture identities')
        for relative, expected in fixture['files'].items():
            checked_hash(expected, name + '/' + relative)
        if verifier:
            verifier.file(root / name / 'frozen-test-binary', binary_hash)
            for relative, expected in source_map.items():
                verifier.file(Path(snapshot['source']) / relative, expected)
            for relative, expected in fixture['files'].items():
                verifier.file(Path(snapshot['source']) / relative, expected)
            verifier.file(fixture['provenance_path'], fixture['provenance_sha256'])
        config_id = None
        variant_rows = []
        for trial in TRIALS:
            measure = root / name / ('measure-' + trial)
            manifest_path = measure / 'manifest.json'
            manifest = read_json(manifest_path)
            require(manifest.get('suites') == ['full'] and manifest.get('warm_runs') == 0,
                    f'Unexpected measurement suite: {measure}')
            require(manifest.get('binary_sha256') == binary_hash, f'Measured binary mismatch: {measure}')
            for relative, expected in source_map.items():
                require(manifest.get('source_sha256', {}).get(relative) == expected,
                        f'Measured source mismatch: {measure}/{relative}')
            require(not manifest.get('suite_error') and not manifest.get('pending_artifacts'),
                    f'Incomplete/errored measurement manifest: {measure}')
            require(isinstance(manifest.get('configuration_declared'), dict)
                    and manifest['configuration_declared'], f'Missing configuration: {measure}')
            configuration = {'release_profile': snapshot['release_profile'],
                             'configuration_declared': manifest.get('configuration_declared'),
                             'build_flags': manifest.get('build_flags_supplied'),
                             'toolchain': manifest.get('toolchain_info_supplied'),
                             'environment': manifest.get('environment_flags')}
            current_config_id = identity(configuration)
            require(config_id in (None, current_config_id), f'Configuration changed between trials: {name}')
            config_id = current_config_id
            attempts = manifest.get('results', [])
            require(len(attempts) == 2 and [a.get('phase') for a in attempts] == ['prove', 'verify'],
                    f'Expected exactly one prove/verify pair: {measure}')
            if (measure / 'results.json').is_file():
                require(read_json(measure / 'results.json') == attempts, f'Result copies disagree: {measure}')
            values = [validate_attempt(a, phase) for a, phase in zip(attempts, ('prove', 'verify'))]
            require(attempts[0]['expected_address_hex'] == attempts[1]['expected_address_hex'],
                    'Prove/verify expected addresses differ')
            proof_hash = checked_hash(attempts[1].get('artifact_sha256'), 'proof')
            require(attempts[0].get('artifact_sha256') == proof_hash
                    and values[0]['proof_bytes'] == values[1]['proof_bytes'], 'Prove/verify artifacts differ')
            artifact_name = Path(attempts[1].get('artifact_path', '')).name
            require(artifact_name == 'full-2048-cold.bin', f'Missing/unexpected artifact path: {measure}')
            proof_path = measure / 'proofs' / artifact_name
            artifact_id = identity({'run': run_id, 'variant': name, 'trial': trial, 'sha256': proof_hash})
            artifact_index[artifact_id] = {'sha256': proof_hash, 'bytes': values[0]['proof_bytes'],
                'path': str(proof_path), 'relative_path': str(proof_path.relative_to(root))}
            if verifier:
                verifier.file(proof_path, proof_hash, values[0]['proof_bytes'], proof=True)
            for phase, attempt, measured in zip(('prove', 'verify'), attempts, values):
                if verifier:
                    for kind in ('stdout', 'stderr'):
                        log_name = Path(attempt.get(kind + '_log', '')).name
                        require(log_name == f'full-2048-cold-{phase}.{kind}.log', 'Unexpected saved log path')
                        verifier.file(measure / 'logs' / log_name, attempt.get('log_sha256', {}).get(kind))
                row = {'run_id': run_id, 'run': root.name, 'variant': name, 'outer_trial': trial,
                       'phase': phase, **measured, 'binary_sha256': binary_hash, 'source_id': source_id,
                       'config_id': config_id, 'run_receipt_sha256': digest(receipt_path),
                       'frozen_receipt_sha256': digest(frozen_path),
                       'measurement_receipt_sha256': digest(manifest_path), 'artifact_id': artifact_id,
                       'artifact_sha256': proof_hash, 'artifact_path': str(proof_path),
                       'artifact_relative_path': str(proof_path.relative_to(root)),
                       'independent_expected_address_hex': attempt['expected_address_hex'],
                       'verification_accepted': True}
                rows.append(row)
                variant_rows.append(row)
        phases = {}
        for phase in ('prove', 'verify'):
            warm = [r for r in variant_rows if r['phase'] == phase and r['outer_trial'] != 'cold']
            require(len(warm) == 3, 'Expected exactly warm1, warm2 and warm3')
            keys = ('api_seconds', 'proof_bytes', 'maximum_rss_bytes', 'peak_memory_footprint_bytes',
                    'observed_group_rss_bytes', 'observed_group_physical_footprint_bytes') + STAGES[phase]
            phases[phase] = {key: {'median': statistics.median(r[key] for r in warm),
                                  'min': min(r[key] for r in warm), 'max': max(r[key] for r in warm)}
                             for key in keys}
        snapshot_summaries.append({'variant': name, 'binary_sha256': binary_hash, 'source_id': source_id,
                                   'config_id': config_id, 'configuration': configuration, 'warm': phases,
                                   'cold': [r for r in variant_rows if r['outer_trial'] == 'cold']})
    return {'run_id': run_id, 'run': root.name, 'run_root': str(root),
            'receipt_sha256': digest(receipt_path), 'global_measurement_order': expected_order,
            'provenance_note': 'Source and configuration IDs summarize recorded inputs and declared settings; they are not runtime configuration introspection.',
            'snapshots': snapshot_summaries, 'artifacts': artifact_index, 'trials': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-root', action='append', nargs='+', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='New summary JSON path')
    parser.add_argument('--csv', type=Path, required=True, help='New compact trial CSV path')
    parser.add_argument('--verify-artifacts', action='store_true', help='Hash saved proofs/logs/sources/binaries after timed jobs')
    args = parser.parse_args()
    roots = [p.resolve() for group in args.run_root for p in group]
    require(len(set(roots)) == len(roots), 'Duplicate run roots')
    require(args.output.resolve() != args.csv.resolve(), 'JSON and CSV outputs must differ')
    require(not args.output.exists() and not args.csv.exists(), 'Output already exists; choose new paths')
    verifier = Verifier() if args.verify_artifacts else None
    runs = [summarize_run(root, verifier) for root in roots]
    result = {'schema_version': 1, 'aggregation': 'Each run separate; medians/ranges use warm1..warm3 only; cold retained separately.',
              'artifact_verification': {'performed': bool(verifier),
                  'unique_proofs_verified': len(verifier.proofs) if verifier else 0,
                  'scope': 'Saved identities and hashes; does not execute proof verification.'}, 'runs': runs}
    rows = [row for run in runs for row in run['trials']]
    fields = list(dict.fromkeys(key for row in rows for key in row))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write('\n')
    with args.csv.open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print(f'Summarized {len(runs)} separate runs, {len(rows)} phase rows.')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f'Summary rejected: {error}', file=sys.stderr)
        raise SystemExit(1)
