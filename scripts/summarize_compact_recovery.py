#!/usr/bin/env python3
"""Validate complete compact-recovery receipts and write the measured report."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import tomllib

ROOT = Path(__file__).resolve().parent.parent
P3_REV = '62b250308b405e4a03181f0884d55b504d1657f3'
BINIUS_REV = '487127b4af96f5d0c0bf2c960fcd0c706ef13b11'
TRIALS = ['initial', 'warm1', 'warm2', 'warm3']
KEYS = ['prove_api_seconds', 'verify_api_seconds', 'artifact_bytes',
        'peak_rss_bytes', 'physical_footprint_bytes']


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def checked_hash(path, expected):
    require(digest(path) == expected, f'Hash mismatch: {path}')


def number(value):
    value = float(value)
    require(math.isfinite(value) and value >= 0, f'Invalid measurement: {value}')
    return value


def aggregate(values):
    values = list(values)
    require(bool(values), 'Missing measurement samples')
    return {'median': statistics.median(values), 'minimum': min(values),
            'maximum': max(values), 'samples': len(values)}


def checked_row(row):
    require(row['status'] == 'ok' and row['test_passed'] and row['timing_valid'],
            f'Unsuccessful measurement: {row}')
    for channel in ['stdout', 'stderr']:
        checked_hash(row[channel + '_log'], row['log_sha256'][channel])
    metrics = dict(re.findall(r'\b([a-z][a-z0-9_]*)=([^\n]+)',
                             Path(row['stdout_log']).read_text(), re.M))
    require(metrics == row['metrics'], 'Metrics differ from retained stdout')
    return metrics


def checked_diagnostics(metrics, artifact_bytes):
    prefix = 'serialized_bytes_'
    values = {k[len(prefix):]: int(v) for k, v in metrics.items()
              if k.startswith(prefix) and not k.endswith('_reconciled')}
    for key, value in metrics.items():
        if key.startswith(prefix) and key.endswith('_reconciled'):
            require(value == 'true', f'Failed native reconciliation: {key}')

    def equal(name, parts):
        require(metrics.get(prefix + name + '_reconciled') == 'true',
                f'Missing native reconciliation: {name}')
        require(sum(parts) == values[name + '_total'], f'Size sum mismatch: {name}')

    def fields(names):
        return [values[name] for name in names.split()]

    equal('artifact', fields('artifact_magic artifact_format_version artifact_engine_profile '
                            'artifact_profile_tag artifact_path artifact_address '
                            'artifact_destination artifact_blockhash artifact_proof_vector'))
    require(values['artifact_total'] == artifact_bytes, 'Diagnostic artifact size mismatch')
    require(values['artifact_proof_vector'] == values['proof_total']
            + values['artifact_proof_length_prefix'], 'Artifact proof vector mismatch')
    equal('proof', fields('proof_commitments proof_opened_values proof_opening_proof '
                         'proof_lookup_terminals proof_degree_bits proof_lookup_pow_witness '
                         'proof_ood_pow_witness'))
    instances = sorted(int(m.group(1)) for k in values
                       if (m := re.fullmatch(r'ood_(\d+)_total', k)))
    require(instances == list(range(len(instances))) and instances, 'Missing OOD instances')
    for i in instances:
        equal(f'ood_{i}', [values[f'ood_{i}_{field}'] for field in [
            'trace_local', 'trace_next', 'preprocessed_local', 'preprocessed_next',
            'quotient_chunks', 'random', 'permutation_local', 'permutation_next']])
    equal('ood', [values['ood_instance_length_prefix']]
          + [values[f'ood_{i}_total'] for i in instances])
    require(values['ood_total'] == values['proof_opened_values'], 'OOD total mismatch')
    equal('fri', fields('fri_batch_pow_witness fri_commit_phase_commits fri_commit_pow_witnesses '
                       'fri_input_openings fri_commit_phase_openings fri_final_poly fri_query_pow_witness'))
    equal('pcs', fields('pcs_hiding_random_openings fri_total'))
    require(values['pcs_total'] == values['proof_opening_proof'], 'PCS total mismatch')
    for kind, plural, prefix_key in [('input', 'inputs', 'fri_input_batch_length_prefix'),
                                     ('phase', 'phases', 'fri_phase_length_prefix')]:
        indices = sorted(int(m.group(1)) for k in values
                         if (m := re.fullmatch(rf'fri_{kind}_(\d+)_total', k)))
        require(indices == list(range(len(indices))), f'Invalid {kind} indices')
        for i in indices:
            name = f'fri_{kind}_{i}'
            data = 'opened_values' if kind == 'input' else 'sibling_values'
            equal(name, [values[name + '_' + k] for k in [data, 'salts', 'merkle_paths']])
            if kind == 'input':
                rows = [v for k, v in values.items()
                        if re.fullmatch(rf'{name}_matrix_\d+_rows', k)]
                equal(name + '_rows', [values[name + '_row_container_prefixes']] + rows)
                require(values[name + '_rows_total'] == values[name + '_opened_values'],
                        'Input row total mismatch')
        equal('fri_' + plural, [values[prefix_key]]
              + [values[f'fri_{kind}_{i}_total'] for i in indices])
        field = 'fri_input_openings' if kind == 'input' else 'fri_commit_phase_openings'
        require(values['fri_' + plural + '_total'] == values[field], f'{kind} total mismatch')
    return values


def checked_run(run, engine):
    run = run.resolve()
    summary = read(run / 'summary.json')  # Deliberately refuse incomplete runs.
    identity = summary['identity']
    require(identity == read(run / 'identity.json'), 'Run identity mismatch')
    require(identity['engine'] == engine, 'Wrong engine directory')
    checked_hash(run / 'recovery-tests', identity['binary_sha256'])
    for name, expected in identity['source_sha256'].items():
        require(not Path(name).is_absolute() and '..' not in Path(name).parts, 'Unsafe source path')
        checked_hash(run / 'frozen-source' / name, expected)
        checked_hash(ROOT / name, expected)
    build_path = Path(identity['build_receipt'])
    checked_hash(build_path, identity['build_receipt_sha256'])
    build = read(build_path)
    for name, expected in build['source_sha256'].items():
        require(identity['source_sha256'].get(name) == expected, 'Build/source mismatch: ' + name)
    require(build['environment']['RUSTUP_TOOLCHAIN'] == '1.99.0', 'Unexpected Rust toolchain')
    require(build['environment'].get('RUSTFLAGS') is None, 'Unexpected RUSTFLAGS')
    require(build['environment'].get('CARGO_ENCODED_RUSTFLAGS') is None, 'Unexpected encoded RUSTFLAGS')
    require(identity['environment']['RAYON_NUM_THREADS'] == '1', 'Unexpected runtime thread count')
    build_command = read(build_path.parent / 'command.receipt.json')
    require(build_command['returncode'] == 0 and build_command['reason'] is None, 'Build failed')
    build_hashes = {name: digest(build_path.parent / name) for name in [
        'command.receipt.json', 'command.stdout.log', 'command.stderr.log']}
    command_fields = {'command_receipt_sha256': 'command.receipt.json',
                      'command_stdout_sha256': 'command.stdout.log',
                      'command_stderr_sha256': 'command.stderr.log'}
    for field, name in command_fields.items():
        if field in build:
            checked_hash(build_path.parent / name, build[field])
    for name, expected in build.get('receipt_sha256', {}).items():
        checked_hash(build_path.parent / name, expected)
    if 'binary_sha256' in build:
        expected = build['binary_sha256']
        if isinstance(expected, dict):
            require(identity['binary_sha256'] in expected.values(), 'Build binary hash mismatch')
        else:
            require(identity['binary_sha256'] == expected, 'Build binary hash mismatch')
    post_build = None
    sidecar_path = build_path.parent / 'post_build_provenance.json'
    if sidecar_path.exists():
        post_build = read(sidecar_path)
        require(post_build['binary_sha256'] == post_build['retained_binary_sha256']
                == identity['binary_sha256'], 'Post-build binary observation mismatch')
        require(post_build['build_receipt_sha256'] == identity['build_receipt_sha256'],
                'Post-build receipt mismatch')
        for field, name in command_fields.items():
            checked_hash(build_path.parent / name, post_build[field])
        post_build = {**post_build, 'sidecar_sha256': digest(sidecar_path),
                      'historical_compiler_completion_hash': False}
    manifest_path = ('libs/mopro/plonky3-adapter/Cargo.toml' if engine == 'plonky3'
                     else 'libs/mopro/binius-recovery-experiment/Cargo.toml')
    manifest = tomllib.loads((run / 'frozen-source' / manifest_path).read_text())
    relevant = {name: entry['rev'] for name, entry in manifest['dependencies'].items()
                if name.startswith('p3-' if engine == 'plonky3' else 'binius-')}
    revision = P3_REV if engine == 'plonky3' else BINIUS_REV
    require(relevant and set(relevant.values()) == {revision}, 'Unexpected engine revision')

    checks_path, results_path = run / 'checks/results.json', run / 'measurements/results.json'
    checked_hash(checks_path, summary['checks_sha256'])
    checked_hash(results_path, summary['results_sha256'])
    checks, results = read(checks_path), read(results_path)
    require(len(checks) == summary['checks_passed'] and checks, 'Missing correctness checks')
    require(len({row['test'] for row in checks}) == len(checks), 'Duplicate correctness checks')
    for row in checks:
        checked_row(row)
    reused = None
    if 'validation_reused_from' in identity:
        prior = Path(identity['validation_reused_from'])
        checked_hash(prior / 'identity.json', identity['validation_identity_sha256'])
        checked_hash(prior / 'checks/results.json', identity['validation_results_sha256'])
        previous_identity = read(prior / 'identity.json')
        require(previous_identity['engine'] == engine
                and previous_identity['binary_sha256'] == identity['binary_sha256']
                and previous_identity['operational_limits'] == identity['operational_limits']
                and previous_identity['environment'] == identity['environment'],
                'Reused checks have different native execution inputs')
        checked_hash(prior / 'recovery-tests', previous_identity['binary_sha256'])
        for name, expected in previous_identity['source_sha256'].items():
            checked_hash(prior / 'frozen-source' / name, expected)
            if name != 'scripts/bench_compact_recovery.py':
                require(identity['source_sha256'].get(name) == expected,
                        'Reused checks have different native source: ' + name)
        previous_checks = read(prior / 'checks/results.json')
        require(len(previous_checks) == len(checks), 'Reused check count mismatch')
        for old, current in zip(previous_checks, checks):
            # Only metric extraction changed; original absolute log paths and hashes persist.
            for channel in ['stdout', 'stderr']:
                checked_hash(old[channel + '_log'], old['log_sha256'][channel])
            revised = dict(old, metrics=current['metrics'])
            require(revised == current, 'Reused check differs beyond metric parsing')
        reused = {'from': str(prior), 'checks_reused': len(checks),
                  'reason': 'Metric parser fix; identical executable and native source inputs',
                  'identity_sha256': identity['validation_identity_sha256'],
                  'results_sha256': identity['validation_results_sha256']}
    profiles = (['slip10-seed', 'ed25519-seed', 'ed25519-seed-compact'] if engine == 'plonky3'
                else ['slip10-seed', 'ed25519-seed'])
    require(summary['profiles'] == profiles, 'Unexpected profiles')
    schedule = read(run / 'measurements/schedule.json')
    require(len(schedule) == 4 and all(sorted(p) == sorted(profiles) for p in schedule),
            'Invalid trial schedule')
    expected_order = [(trial, profile, phase) for trial, order in zip(TRIALS, schedule)
                      for profile in order for phase in (['prove', 'verify', 'inspect']
                      if engine == 'plonky3' and profile != 'slip10-seed' else ['prove', 'verify'])]
    require([(r['trial'], r['profile'], r['phase']) for r in results] == expected_order,
            'Missing or duplicated prove/verify/inspect rows')
    groups = {}
    for row in results:
        metrics = checked_row(row)
        key = (row['profile'], row['trial'])
        groups.setdefault(key, {})[row['phase']] = row
        if row['phase'] != 'inspect':
            require(metrics['artifact_bytes'] == str(row['artifact_bytes']), 'Artifact byte metric mismatch')
            checked_hash(row['artifact_path'], row['artifact_sha256'])
            require(Path(row['artifact_path']).stat().st_size == row['artifact_bytes'], 'Artifact stat mismatch')
            number(metrics['api_seconds'])
        if row['phase'] != 'prove':
            require(metrics['verification_accepted'] == 'true'
                    and metrics['independent_address_checked'] == 'true', 'Unverified statement')
            require(metrics['address_hex'] == summary['expected_address_hex'], 'Address mismatch')
    cases, diagnostic = [], {}
    hashes = set()
    for (profile, trial), rows in groups.items():
        prove, verify = rows['prove'], rows['verify']
        require(prove['artifact_sha256'] == verify['artifact_sha256']
                and prove['artifact_bytes'] == verify['artifact_bytes']
                and prove['artifact_path'] == verify['artifact_path'], 'Mismatched pipeline pair')
        hashes.add(prove['artifact_sha256'])
        cases.append({'profile': profile, 'trial': trial,
                      'prove_api_seconds': number(prove['metrics']['api_seconds']),
                      'verify_api_seconds': number(verify['metrics']['api_seconds']),
                      'artifact_bytes': prove['artifact_bytes'],
                      'peak_rss_bytes': number(prove['maximum_rss_bytes']),
                      'physical_footprint_bytes': number(prove['peak_memory_footprint_bytes']),
                      'artifact_sha256': prove['artifact_sha256']})
        if 'inspect' in rows:
            metrics = rows['inspect']['metrics']
            values = checked_diagnostics(metrics, prove['artifact_bytes'])
            require(metrics['cached_verify_repeats'] == '2', 'Expected two cached diagnostic repeats')
            stages = {key: number(metrics[key]) for key in ['artifact_decode_seconds',
                      'proof_decode_seconds', 'public_values_seconds', 'trusted_setup_seconds',
                      'verify_batch_seconds', 'cached_verify_batch_seconds_0', 'cached_verify_batch_seconds_1']}
            diagnostic[(profile, trial)] = {'serialized_bytes': values, 'stages': stages}
    require(len(hashes) == len(cases) == summary['fresh_pipeline_pairs'], 'Artifact randomness/pair count mismatch')
    require(summary['initial_excluded'] is True and summary['os_caches_cleared'] is False,
            'Unexpected sampling policy')
    require(cases == summary['cases'], 'Case summary differs from retained measurements')
    aggregates = {}
    for profile in profiles:
        warm = [c for c in cases if c['profile'] == profile and c['trial'] != 'initial']
        require(len(warm) == 3, 'Expected exactly three warm samples')
        aggregates[profile] = {key: aggregate(c[key] for c in warm) for key in KEYS}
        for key in KEYS:
            for field in ['median', 'minimum', 'maximum']:
                require(aggregates[profile][key][field] == summary['aggregates'][profile][key][field],
                        'Aggregate differs from retained samples')
    diagnostics = {}
    for profile in ['ed25519-seed', 'ed25519-seed-compact'] if engine == 'plonky3' else []:
        warm = [diagnostic[(profile, trial)] for trial in TRIALS[1:]]
        diagnostics[profile] = {
            'serialized_bytes': {key: aggregate(row['serialized_bytes'][key] for row in warm)
                                 for key in warm[0]['serialized_bytes']},
            'stages': {key: aggregate(row['stages'][key] for row in warm)
                       for key in warm[0]['stages']},
            'cached_verify_batch_seconds': aggregate(row['stages'][f'cached_verify_batch_seconds_{i}']
                                                      for row in warm for i in [0, 1])}
    binius_stages = {}
    if engine != 'plonky3':
        for profile in profiles:
            binius_stages[profile] = {phase: {key: aggregate(number(row['metrics'][key]) for row in results
                if row['profile'] == profile and row['phase'] == phase and row['trial'] != 'initial')
                for key in sorted({key for row in results if row['profile'] == profile
                                   and row['phase'] == phase for key in row['metrics']
                                   if key.startswith('stage_') and key.endswith('_seconds')})}
                for phase in ['prove', 'verify']}
    return {'raw_run': str(run), 'identity': identity, 'revision': revision,
            'build_command_hashes': build_hashes, 'build_binary_hash_recorded': 'binary_sha256' in build,
            'post_build_observation': post_build, 'validation_reused': reused,
            'checks_passed': len(checks), 'check_names': [r['test'] for r in checks],
            'fresh_pipeline_pairs': len(cases), 'cases': cases, 'aggregates': aggregates,
            'diagnostics': diagnostics, 'binius_stages': binius_stages,
            'checks_sha256': summary['checks_sha256'], 'results_sha256': summary['results_sha256'],
            'summary_sha256': digest(run / 'summary.json'), 'schedule': schedule,
            'expected_address_hex': summary['expected_address_hex'],
            'initial_excluded': True, 'os_caches_cleared': False}


def formatted(stats, divisor=1, digits=3):
    return (f"{stats['median']/divisor:.{digits}f} "
            f"[{stats['minimum']/divisor:.{digits}f}–{stats['maximum']/divisor:.{digits}f}]")


def checked_library_builds(directory):
    results = {}
    for engine, name in [('plonky3', 'plonky3'), ('binius-spartan', 'binius')]:
        build_dir = directory.resolve() / name
        receipt = read(build_dir / 'command.receipt.json')
        require(receipt['returncode'] == 0 and receipt['reason'] is None,
                f'Regular library build did not complete successfully: {engine}')
        command = receipt['command']
        require(command[:3] == ['cargo', '+1.99.0', 'build']
                and all(flag in command for flag in ['--release', '--lib', '--locked', '--offline'])
                and 'test' not in command and '--tests' not in command,
                f'Not a regular release library build: {engine}')
        stdout, stderr = build_dir / 'command.stdout.log', build_dir / 'command.stderr.log'
        for field, path in [('stdout_sha256', stdout), ('stderr_sha256', stderr)]:
            if field in receipt:
                checked_hash(path, receipt[field])
        require('Finished `release` profile' in stderr.read_text(),
                f'Missing completed release build log: {engine}')
        results[engine] = {'passed': True, 'directory': str(build_dir), 'receipt': receipt,
                           'receipt_sha256': digest(build_dir / 'command.receipt.json'),
                           'stdout_sha256': digest(stdout), 'stderr_sha256': digest(stderr)}
    return results


def render(report):
    p3, binius = report['engines']['plonky3'], report['engines']['binius-spartan']
    labels = {'slip10-seed': '64-byte SLIP-0010 seed, tag 10',
              'ed25519-seed': '32-byte Ed25519 seed, wide SHA, tag 11',
              'ed25519-seed-compact': '32-byte Ed25519 seed, compact SHA, tag 12'}
    reuse_notes = []
    for engine, name in [(p3, 'Plonky3'), (binius, 'Binius Spartan')]:
        if engine['validation_reused']:
            reused = engine['validation_reused']
            reuse_notes.append(f"{name} reused {reused['checks_reused']} passing correctness checks "
                               'after the harness metric-parser fix, with the identical executable '
                               'and native source inputs; all original check logs were rehashed.')
    host_note = ''
    if report.get('host_observation'):
        host = report['host_observation']['record']['commands']
        host_note = (f"The package-level host observation records {host['machdep.cpu.brand_string']}, "
                     f"{host['hw.ncpu']} CPU cores, {int(host['hw.memsize']) / 1024**3:.0f} GiB RAM "
                     f"and model `{host['hw.model']}`.")
    rows = []
    for engine in [p3, binius]:
        for profile, data in engine['aggregates'].items():
            label = (labels[profile] if engine is p3
                     else labels[profile].replace(', wide SHA', ''))
            rows.append('| ' + ('Plonky3' if engine is p3 else 'Binius Spartan') + ' | '
                        + label + ' | ' + ' | '.join(formatted(data[key], divisor, digits)
                        for key, divisor, digits in [('prove_api_seconds', 1, 3), ('verify_api_seconds', 1, 3),
                        ('artifact_bytes', 1, 0), ('peak_rss_bytes', 1e9, 3),
                        ('physical_footprint_bytes', 1e9, 3)]) + ' |')
    timing, components = [], []
    for profile, diagnostic in p3['diagnostics'].items():
        stages = diagnostic['stages']
        timing.append('| ' + labels[profile] + ' | ' + ' | '.join(formatted(stages[key]) for key in [
            'artifact_decode_seconds', 'proof_decode_seconds', 'public_values_seconds',
            'trusted_setup_seconds', 'verify_batch_seconds']) + ' | '
            + formatted(diagnostic['cached_verify_batch_seconds']) + ' |')
        data = diagnostic['serialized_bytes']
        for key in ['proof_commitments', 'proof_opened_values', 'proof_opening_proof',
                    'proof_lookup_terminals', 'proof_degree_bits', 'proof_lookup_pow_witness',
                    'proof_ood_pow_witness', 'proof_total', 'ood_0_trace_local', 'ood_0_trace_next',
                    'fri_input_openings', 'fri_commit_phase_openings', 'pcs_hiding_random_openings']:
            components.append(f"| {labels[profile]} | `{key}` | {formatted(data[key], digits=0)} |")
    budget_rows = []
    for engine, name in [(p3, 'Plonky3'), (binius, 'Binius Spartan')]:
        for profile, data in engine['aggregates'].items():
            label = (labels[profile] if engine is p3
                     else labels[profile].replace(', wide SHA', ''))
            time_ok = data['prove_api_seconds']['maximum'] <= 30
            memory_ok = data['physical_footprint_bytes']['maximum'] <= 3_000_000_000
            budget_rows.append(f"| {name} | {label} | {'met' if time_ok else 'not met'} | "
                               f"{'met' if memory_ok else 'not met'} |")
    wide, compact = [p3['aggregates'][name] for name in ['ed25519-seed', 'ed25519-seed-compact']]
    changes = []
    for key, label in [('artifact_bytes', 'artifact bytes'), ('prove_api_seconds', 'proving time'),
                       ('verify_api_seconds', 'full verification API time'),
                       ('physical_footprint_bytes', 'physical footprint')]:
        percent = 100 * (1 - compact[key]['median'] / wide[key]['median'])
        direction = 'reduced' if percent >= 0 else 'increased'
        changes.append(f"Compact SHA {direction} median {label} by {abs(percent):.2f}% relative to wide SHA.")
    library_note = ''
    if report.get('regular_library_builds'):
        library_note = ('Both engines also completed regular release library builds without test-only hooks; '
                        'their successful command receipts and log hashes are retained in the structured report.')
    return f'''# Compact recovery benchmark

This report contains completed native measurements whose retained source, executable, logs and proof artifacts passed the postprocessor checks.
The 32-byte seed statements prove SHA-512 expansion, clamping, Ed25519 multiplication and canonical account encoding.
The 64-byte seed statement additionally proves SLIP-0010 master and four hardened child derivations.
Neither statement proves mnemonic provenance or historical account ownership.
Both bind the account, destination and recent blockhash, and both engines verify against an independently computed fixture address.

## Measurement method

Plonky3 uses revision `{P3_REV}` and Binius uses revision `{BINIUS_REV}`.
Plonky3 uses BabyBear with prime 2,013,265,921, a degree-four extension, Keccak-256, 78 queries, FRI log blowup 3 (blowup 8), four random codewords, hiding and native masked lookups.
Its query proof-of-work difficulty is 24 bits, with commit and batch proof-of-work difficulties zero.
Binius Spartan uses SHA-256, `log_inv_rate=1` (inverse rate 2) and configured `SECURITY_BITS=96`; that parameter is not a post-quantum security rating.
The local harness ran both engines on the same host with Rust 1.99.0, no additional RUSTFLAGS and one Rayon thread.
{host_note}
Build environment receipts and before/after memory-state snapshots are retained.
Each engine/profile has one initial measured trial excluded from aggregates and three warm trials in separate fresh processes.
OS caches were not cleared, and profile order was rotated as recorded in the structured report.
Ranges cover those three samples and are not confidence intervals.
Setup is included in the public proving and verification API times.
Memory columns are process peak RSS and Darwin physical footprint in decimal GB, including the process cost of setup; they are not heap allocation sizes.
Seed preparation from the public synthetic mnemonic occurs outside the timed reduced proving APIs.

| Engine | Statement | Prove API seconds | Verify API seconds | Artifact bytes | Peak RSS GB | Physical footprint GB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(rows)}

{chr(10).join(changes)}

## Verifier stages

The following Plonky3 measurements come from a separate diagnostic process and do not replace the public API measurements above.
Canonical AIRs, heights and preprocessing are generated from verifier-owned profile definitions, without accepting prover-selected setup.
The first `verify_batch` time excludes decode and trusted setup.
Cached times reuse that same immutable canonical setup and decoded proof, with a fresh transcript per call; their six samples are two repeats in each of three warm diagnostic processes.
They do not measure cached verification in a deployed service.

| Plonky3 statement | Artifact decode seconds | Proof decode seconds | Public values seconds | Trusted setup seconds | First verify_batch seconds | Cached verify_batch seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(timing)}

Binius API verification includes artifact decode, circuit construction, verifier setup, transcript verification and transcript finalization.
Its separately logged stage timings are retained in the JSON record; these are not cached-verifier measurements.

## Actual serialized components

These are postcard-encoded byte counts, including vector lengths and option tags, rather than a field-count estimate using four bytes per field element.
The postprocessor recomputes the artifact, proof, PCS, FRI, OOD-instance, input-matrix and FRI-phase sums from the diagnostic logs and checks them against each artifact's measured size.
Top-level proof fields sum to `proof_total`; additional rows below are subdivisions and must not be added again.
OOD instance zero is SHA-512 in both Plonky3 profiles.
The full per-matrix row, salt and Merkle-path breakdown is in the JSON record.

| Plonky3 statement | Component | Serialized bytes, median [range] |
| --- | --- | ---: |
{chr(10).join(components)}

## Budgets and chain boundary

The acceptance budgets are at most 30 seconds for the proving API and about 3 GB, concretely 3,000,000,000 bytes of physical footprint.
A budget is marked met only when every warm sample meets it.
Operational timeouts and memory caps are retained separately in each run identity and are not acceptance results.

| Engine | Statement | 30-second proving budget | 3 GB physical-footprint budget |
| --- | --- | --- | --- |
{chr(10).join(budget_rows)}

The one-transaction recovery goal is not met by this experiment; these native measurements do not establish on-chain feasibility.
No on-chain verifier, complete recovery transaction, transaction encoding overhead, actual chain compute units or gas was measured.
Native proof bytes alone do not demonstrate that a proof can be verified and authorized within one transaction.

## Security and verification limits

The Binius Spartan hiding configuration uses its configured 96-bit parameter; this is not a claim of 96 post-quantum security bits.
An overall post-quantum security level is not established for the Plonky3 application either.
The two engines implement comparable seed relations with different proof systems and security configurations, so this is not a security-matched performance comparison.
The Plonky3 wide-to-compact comparison preserves the 32-byte seed relation within the pinned Plonky3 configuration.
The compact SHA trace has 2,552 main columns.
It uses 81 real rows padded to 256, eight preprocessed columns, no preprocessed next-row opening and maximum constraint degree four.
It declares 1,792 next-used column indices, but the pinned batch prover opens all 2,552 main columns whenever any next row is used, and the verifier requires that full width.
The declared subset is a possible future opening optimization, not a reduction used in these measured proofs.
The 64-byte and 32-byte statements prove different computations and should not be treated as equivalent-workload optimizations.
Passing native checks does not establish a formal soundness or zero-knowledge audit, deployed chain authorization, mobile performance or FFI correctness.

Plonky3 passed {p3['checks_passed']} selected correctness checks and {p3['fresh_pipeline_pairs']} fresh prove/verify pairs.
Binius Spartan passed {binius['checks_passed']} selected correctness checks and {binius['fresh_pipeline_pairs']} fresh prove/verify pairs.
{chr(10).join(reuse_notes)}
{library_note}
The exact check names and checked artifact hashes are retained in the [structured report](benchmarks/compact-recovery-summary.json).
All initial samples are retained in that record while excluded from the reported aggregates.
The postprocessor checks the retained build receipt and successful build command and rehashes the adjacent build logs.
The Plonky3 executable hash was confirmed in a later post-build observation; the Binius build receipt records its executable hash.
Raw run directories are `{p3['raw_run']}` and `{binius['raw_run']}`.
Recreate this report with `python3 scripts/summarize_compact_recovery.py --plonky3-run /path/to/complete-plonky3-run --binius-run /path/to/complete-binius-run`, optionally adding `--library-builds /path/to/library-builds`.
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plonky3-run', type=Path, required=True)
    parser.add_argument('--binius-run', type=Path, required=True)
    parser.add_argument('--library-builds', type=Path,
                        help='Directory containing successful plonky3/ and binius/ regular library builds')
    args = parser.parse_args()
    engines = {'plonky3': checked_run(args.plonky3_run, 'plonky3'),
               'binius-spartan': checked_run(args.binius_run, 'binius-spartan')}
    require(engines['plonky3']['expected_address_hex'] == engines['binius-spartan']['expected_address_hex'],
            'Engines used different fixture addresses')
    report = {'engines': engines, 'summarizer_sha256': digest(Path(__file__)),
              'engine_parameters': {
                  'plonky3': {'base_field': 'BabyBear', 'base_field_prime': 2013265921,
                              'extension_degree': 4, 'hash': 'Keccak-256', 'queries': 78,
                              'fri_log_blowup': 3, 'fri_blowup': 8, 'random_codewords': 4,
                              'hiding': True, 'native_masked_lookups': True,
                              'query_pow_bits': 24, 'commit_pow_bits': 0, 'batch_pow_bits': 0,
                              'compact_sha': {'main_width': 2552, 'declared_next_used_columns': 1792,
                                              'actual_next_opening_width': 2552,
                                              'preprocessed_width': 8, 'preprocessed_next_width': 0,
                                              'real_rows': 81, 'padded_rows': 256,
                                              'maximum_constraint_degree': 4},
                              'overall_post_quantum_security_bits': None},
                  'binius-spartan': {'hash': 'SHA-256', 'log_inv_rate': 1, 'inverse_rate': 2,
                                     'configured_security_bits': 96,
                                     'overall_post_quantum_security_bits': None}},
              'acceptance_budgets': {'prove_seconds': 30, 'physical_footprint_bytes': 3_000_000_000},
              'on_chain_transaction_measured': False, 'on_chain_compute_units_measured': False,
              'on_chain_gas_measured': False, 'one_transaction_goal_established': False}
    host_paths = [run.resolve().parent / 'host.json'
                  for run in [args.plonky3_run, args.binius_run]]
    if all(path.exists() for path in host_paths):
        require(digest(host_paths[0]) == digest(host_paths[1]), 'Host observation mismatch')
        report['host_observation'] = {'record': read(host_paths[0]),
                                      'sha256': digest(host_paths[0]),
                                      'scope': 'Package-level host observation'}
    if args.library_builds:
        report['regular_library_builds'] = checked_library_builds(args.library_builds)
    text = render(report)
    (ROOT / 'docs/benchmarks/compact-recovery-summary.json').write_text(json.dumps(report, indent=2) + '\n')
    (ROOT / 'docs/compact-recovery-benchmark.md').write_text(text)
    print(json.dumps({name: row['aggregates'] for name, row in engines.items()}, indent=2))


if __name__ == '__main__':
    main()
