#!/usr/bin/env python3
"""Verify retained recovery-profile results and render their portable report."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read(path):
    return json.loads(path.read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    args = parser.parse_args()
    run = args.run.resolve()
    summary = read(run / 'summary.json')
    assert digest(run / 'plonky3-recovery-profiles') == summary['identity']['binary_sha256']
    for name, expected in summary['identity']['source_sha256'].items():
        assert digest(run / 'frozen-source' / name) == expected, name
        assert digest(ROOT / name) == expected, name
    checks = read(run / 'checks/results.json')
    measurements = read(run / 'measurements/results.json')
    assert len(measurements) == 24 and len(checks) == summary['checks_passed']
    outcomes = {}
    for row in checks + measurements:
        assert row['status'] == 'ok' and row['test_passed'] and row['timing_valid']
        for channel in ['stdout', 'stderr']:
            assert digest(Path(row[channel + '_log'])) == row['log_sha256'][channel]
        if row.get('test', '').startswith('recovery_profiles_tests::'):
            for kind in re.findall(r'adversarial_rejection=(\w+)', Path(row['stdout_log']).read_text()):
                outcomes[kind] = outcomes.get(kind, 0) + 1
    assert sum(outcomes.values()) == 5
    proof_hashes = set()
    for row in measurements:
        assert digest(Path(row['artifact_path'])) == row['artifact_sha256']
        proof_hashes.add(row['artifact_sha256'])
    assert len(proof_hashes) == 12
    assert digest(run / 'checks/results.json') == summary['checks_sha256']
    assert digest(run / 'measurements/results.json') == summary['results_sha256']
    library = read(run / 'library-build/command.receipt.json')
    assert library['returncode'] == 0 and library['reason'] is None
    summary['production_library_build'] = {
        'passed': True, 'receipt_sha256': digest(run / 'library-build/command.receipt.json'),
        'elapsed_seconds': library['elapsed_seconds'],
        'stdout_sha256': digest(run / 'library-build/command.stdout.log'),
        'stderr_sha256': digest(run / 'library-build/command.stderr.log')}
    summary['adversarial_rejection_outcomes'] = outcomes
    summary['summarizer_sha256'] = digest(Path(__file__))
    common = Path(subprocess.check_output(
        ['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'], cwd=ROOT, text=True).strip())
    try:
        raw_label = str(run.relative_to(common.parent))
    except ValueError:
        raw_label = str(run)
    summary['raw_receipts'] = raw_label
    portable = ROOT / 'docs/benchmarks/recovery-profiles-summary.json'
    portable.write_text(json.dumps(summary, indent=2) + '\n')
    aggregates = summary['aggregates']

    def value(profile, key, divisor=1, digits=2):
        row = aggregates[profile][key]
        return f"{row['median']/divisor:.{digits}f} [{row['minimum']/divisor:.{digits}f}–{row['maximum']/divisor:.{digits}f}]"

    labels = {'full': 'Mnemonic / full chain', 'slip10-seed': '64-byte seed / SLIP-0010 + Ed25519', 'ed25519-seed': '32-byte Ed25519 seed'}
    table = []
    prep = []
    for profile in labels:
        table.append(f"| {labels[profile]} | {value(profile,'prove_api_seconds')} | {value(profile,'verify_api_seconds',digits=3)} | {value(profile,'proof_bytes',1024**2)} | {value(profile,'peak_rss_bytes',1024**3)} | {value(profile,'physical_footprint_bytes',1024**3)} |")
        prep.append(f"| {labels[profile]} | {value(profile,'host_witness_preparation_seconds',0.001,3)} |")
    wins = []
    for profile in ['slip10-seed', 'ed25519-seed']:
        baseline = aggregates['full']
        candidate = aggregates[profile]
        proving = 100 * (1 - candidate['prove_api_seconds']['median'] / baseline['prove_api_seconds']['median'])
        smaller = 100 * (1 - candidate['proof_bytes']['median'] / baseline['proof_bytes']['median'])
        memory = 100 * (1 - candidate['physical_footprint_bytes']['median'] / baseline['physical_footprint_bytes']['median'])
        wins.append(f"{labels[profile]} reduced median proving time by {proving:.2f}%, artifact bytes by {smaller:.2f}%, and physical footprint by {memory:.2f}% relative to the full-chain profile.")
    text = f"""# Experimental Solana recovery profiles

Both reduced proof statements are implemented alongside the unchanged production mnemonic profile.
They prove knowledge of a seed producing the account, not knowledge or provenance of mnemonic bytes.
The account, destination and blockhash remain bound into every proof.

## Statements

| Profile | Private witness | Proved computation | Real SHA-512 compression rows |
| --- | --- | --- | ---: |
| Full chain, artifact 9 | Mnemonic bytes | PBKDF2-2048, SLIP-0010 master and four hardened children, seed expansion, Ed25519 and canonical encoding. | 4,119 |
| SLIP-0010 seed, experimental tag 10 | 64-byte derivation seed | Master and `m/44'/501'/account'/change'` derivation, seed expansion, Ed25519 and canonical encoding. | 21 |
| Ed25519 seed, experimental tag 11 | 32-byte account seed | SHA-512 expansion, clamping, Ed25519 and canonical encoding. | 1 |

The Ed25519 profile makes no HD-path claim.
It retains the seed-to-scalar hash relation; it is not the legacy scalar-only component benchmark.
Both profiles keep all private intermediates on lookup buses and expose no seed or scalar in public values.
The existing production mnemonic verifier does not accept either experimental artifact.

## Measured results

All three profiles use the same frozen test executable, Rust 1.99.0, Plonky3 revision `62b250308b405e4a03181f0884d55b504d1657f3`, BabyBear quartic extension, Keccak, hiding, 78 queries, FRI blowup 8, four random codewords and the existing PoW/folding settings.
The fixture starts from the same public synthetic mnemonic, selects account/change zero, and binds identical destination and blockhash values.
Independent host PBKDF2/HMAC/Ed25519 calculations supply the seed witnesses and expected address.
Proving and verification run in separate fresh processes with no cached verifier setup.

The table gives medians and ranges from three warm trials per profile.
One initial measured trial per profile is excluded; validation precedes that trial, and OS caches are not cleared.
Warm trial order rotates so each profile occupies each position once.

| Profile | Prove seconds | Verify seconds | Artifact MiB | Peak RSS GiB | Physical footprint GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(table)}

{chr(10).join(wins)}

These are different proof statements, not equivalent-workload optimizations.
Three samples are a small sample, and proof-of-work search adds timing variation.
The small SHA traces in both reduced profiles still pad to 256 rows, and both retain a 65,536-row range table.
Therefore 21 versus one real compression does not imply a corresponding timing ratio.
Memory is measured as process-level peak RSS and Darwin physical footprint, including compressed memory; it is not a heap-allocation measurement.

### Work outside the proof

The reduced proving APIs accept ready seed bytes.
The following preparation times are outside their API timings and use Python `hashlib`/`hmac` on this host.
The SLIP seed requires PBKDF2; the Ed25519 seed additionally requires the five HD HMAC evaluations.
The full prover accepts the mnemonic directly, so no additional cryptographic witness preparation occurs outside its timed API.

| Profile | Host preparation milliseconds |
| --- | ---: |
{chr(10).join(prep)}

## Validation and API

All {summary['checks_passed']} selected checks and all 12 fresh prove/verify pairs passed.
The public Rust library also compiled successfully without test-only hooks.
The checks cover the unchanged full-chain private boundaries and canonical preprocessing, native lookup privacy controls, exact root-mode lookup declarations, independent default/nondefault SLIP fixtures, RFC 8032 account-seed vectors, malformed headers, public context/path tampering, cross-profile rejection, and wrong-seed target substitution.
Five regenerated-consumer boundary substitutions were rejected through these native paths: `{json.dumps(outcomes, sort_keys=True)}`.
Every retained pipeline artifact and original log passed hash verification, and all 12 artifact hashes are distinct.
Independent source review found no material defect in the two statements or root-mode wiring; native execution supplies separate acceptance/rejection evidence.

The experimental Rust entry points are `recovery_profiles::prove_slip10_seed`, `verify_slip10_seed`, `prove_ed25519_seed`, and `verify_ed25519_seed`.
The two verifier entry points independently fix the required statement.
They return `VerifiedRecovery` containing the verified public account, destination, blockhash, profile and optional raw account/change path.
Callers must compare the returned public statement with their intended recovery context.
These experiments do not change the production mnemonic API or add mobile bindings or UI.

The structured [result record](benchmarks/recovery-profiles-summary.json) includes individual cases, source/binary identities, checks, preparation times and aggregate measurements.
Raw receipts, a frozen source overlay, executable and proof artifacts are under `{raw_label}`.
To reproduce, start from merged base `13d691d`, apply this experiment's source changes, restore the two official NIST files according to `docs/benchmarks/plonky3-circuit-nist-fixtures.json`, and run `python3 scripts/bench_recovery_profiles.py --execute --output /path/to/fresh-results`.
The optional `--target-dir` selects an existing build cache.
Generate the portable report with `python3 scripts/summarize_recovery_profiles.py --run /path/to/fresh-results`.
The runner enforces serial 900-second builds and 600-second checks/proofs, with 10 GiB process-group RSS and physical-footprint limits.

Neither passing checks nor these benchmarks establish a formal zero-knowledge audit, an end-to-end post-quantum security level, historical ownership, or a deployable on-chain recovery policy.
Native lookup masking and its documented zero-challenge statistical exception remain unchanged.
No device or generated-language FFI tests were run.
See the [implementation spec](recovery-profiles-spec.md) and [decision record](recovery-profiles-decisions.md) for the exact experimental contracts.
"""
    (ROOT / 'docs/recovery-profiles-benchmark.md').write_text(text)
    print(json.dumps({'checks_passed': summary['checks_passed'], 'aggregates': aggregates, 'adversarial_outcomes': outcomes}, indent=2))


if __name__ == '__main__':
    main()
