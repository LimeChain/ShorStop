#!/usr/bin/env python3
"""Small runner tests; never build or invoke the Rust benchmark binary."""
import ctypes
import errno
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "bench_runner", Path(__file__).with_name("bench_plonky3_upgrade.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.binary = self.root / "fake-bench"
        self.binary.write_text(
            "#!" + sys.executable + "\n"
            "import os, pathlib, sys, time\n"
            "time.sleep(0.1)\n"
            "pathlib.Path(os.environ['SHORSTOP_PROOF_PATH']).write_bytes(b'proof')\n"
            "print('test result: ok. 1 passed; 0 failed;')\n")
        self.binary.chmod(0o755)

    def test_native_layout_and_time_parser(self):
        self.assertEqual(ctypes.sizeof(runner.RusageInfoV0), 96)
        self.assertEqual(runner.RusageInfoV0.ri_phys_footprint.offset, 72)
        result = runner.parse_time(
            ' 1.25 real 0.50 user 0.10 sys\n 123 maximum resident set size\n'
            ' 456 peak memory footprint\n 789 instructions retired\n')
        self.assertEqual(result, dict(real_seconds=1.25, user_seconds=0.5,
                                     sys_seconds=0.1, maximum_rss_bytes=123,
                                     peak_memory_footprint_bytes=456,
                                     instructions_retired=789))

    def test_group_sums_only_owned_members(self):
        ps = subprocess.CompletedProcess([], 0, '11 7 10\n12 7 20\n13 8 30\n', '')
        with patch.object(runner.sys, 'platform', 'darwin'), \
                patch.object(runner.subprocess, 'run', return_value=ps), \
                patch.object(runner, 'darwin_footprint', side_effect=[100, 200]) as query:
            self.assertEqual(runner.group_resources(7), (30 * 1024, 300))
            self.assertEqual([call.args[0] for call in query.call_args_list], [11, 12])

    def test_only_esrch_is_ignored(self):
        class Query:
            def __call__(self, *args):
                return -1
        library = type('Library', (), {'proc_pid_rusage': Query()})()
        with patch.object(runner.ctypes, 'CDLL', return_value=library):
            with patch.object(runner.ctypes, 'get_errno', return_value=errno.ESRCH):
                self.assertEqual(runner.darwin_footprint(1), 0)
            with patch.object(runner.ctypes, 'get_errno', return_value=errno.EPERM):
                with self.assertRaises(PermissionError):
                    runner.darwin_footprint(1)

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin native rusage and time -l')
    def test_native_capture_with_small_owned_process(self):
        self.assertGreater(runner.darwin_footprint(os.getpid()), 0)
        env = dict(os.environ, SHORSTOP_PROOF_PATH=str(self.root / 'proof'))
        result = runner.run_attempt(self.binary, self.root, 'fake', env, self.root / 'native')
        self.assertEqual(result['status'], 'ok', result)
        self.assertGreater(result['observed_group_rss_bytes'], 0)
        self.assertGreater(result['observed_group_physical_footprint_bytes'], 0)
        self.assertGreater(result['peak_memory_footprint_bytes'], 0)
        self.assertEqual(result['log_sha256']['stdout'], runner.digest(self.root / 'native.stdout.log'))

    def test_exception_and_interrupt_reap_owned_group(self):
        for exception in (KeyboardInterrupt(), RuntimeError('monitor broke')):
            launched = []
            real_popen = subprocess.Popen
            def launch(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                launched.append(process)
                return process
            with patch.object(runner.subprocess, 'Popen', side_effect=launch), \
                    patch.object(runner, 'group_resources', side_effect=exception):
                with self.assertRaises(type(exception)):
                    runner.run_attempt(self.binary, self.root, 'fake', os.environ.copy(),
                                       self.root / type(exception).__name__)
            self.assertIsNotNone(launched[0].returncode)
            with self.assertRaises(ProcessLookupError):
                os.killpg(launched[0].pid, 0)

    def test_completed_process_is_not_signalled_again(self):
        process = unittest.mock.Mock()
        process.poll.return_value = 0
        process.wait.return_value = 0
        with patch.object(runner.os, 'killpg') as kill:
            runner.cleanup_group(process)
        kill.assert_not_called()
        process.wait.assert_called_once()

    def run_suite(self, suites, attempt, reference='ab' * 32, warm_runs=0):
        output = self.root / 'results'
        arguments = ['runner', '--test-bin', str(self.binary), '--source-root', str(self.root),
                     '--label', 'fake', '--output', str(output), '--warm-runs', str(warm_runs)]
        for suite in suites:
            arguments.extend(['--suite', suite])
        with patch.object(sys, 'argv', arguments), \
                patch.object(runner, 'capture', return_value={'test_stub': True}), \
                patch.object(runner, 'host_snapshot', return_value={'test_snapshot': True}), \
                patch.object(runner, 'expected_address', return_value=reference), \
                patch.object(runner, 'run_attempt', side_effect=attempt) as attempts:
            status = runner.main()
        return status, json.loads((output / 'manifest.json').read_text()), attempts

    def test_smoke_counts_and_failed_verify_artifact_retention(self):
        def attempt(binary, cwd, test, env, prefix):
            if test.endswith('prove'):
                Path(env['SHORSTOP_PROOF_PATH']).write_bytes(b'proof-' + env['SHORSTOP_ITERATIONS'].encode())
                return {'status': 'ok'}
            return {'status': 'test_failure'}
        status, manifest, attempts = self.run_suite(['pipeline-smoke'], attempt)
        self.assertEqual(status, 1)
        self.assertEqual(attempts.call_count, 4)
        self.assertEqual([row['count'] for row in manifest['results']], [1, 1, 16, 16])
        retained = [Path(row['retained_artifact_path']) for row in manifest['results'][::2]]
        self.assertEqual([path.read_bytes() for path in retained], [b'proof-1', b'proof-16'])
        self.assertNotEqual(retained[0], retained[1])
        self.assertEqual(manifest['host_after'], {'test_snapshot': True})

    def test_interrupted_trial_artifact_is_preserved_and_recorded(self):
        def attempt(binary, cwd, test, env, prefix):
            Path(env['SHORSTOP_PROOF_PATH']).write_bytes(b'partial')
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.run_suite(['full'], attempt)
        manifest = json.loads((self.root / 'results' / 'manifest.json').read_text())
        self.assertEqual(manifest['suite_error']['type'], 'KeyboardInterrupt')
        receipt, = manifest['pending_artifacts']
        self.assertEqual(Path(receipt['path']).read_bytes(), b'partial')
        self.assertEqual(receipt['sha256'], runner.digest(Path(receipt['path'])))
        self.assertIn('host_after', manifest)

    def test_resource_failure_stops_later_attempts(self):
        status, manifest, attempts = self.run_suite(['full'], lambda *args: {'status': 'memory_limit'}, warm_runs=3)
        self.assertEqual(status, 1)
        self.assertEqual(attempts.call_count, 1)
        self.assertEqual(len(manifest['results']), 8)
        self.assertTrue(all(row['status'] == 'skipped_after_resource_limit_or_suspend'
                            for row in manifest['results'][1:]))

    def test_missing_independent_reference_never_launches(self):
        with self.assertRaisesRegex(RuntimeError, 'independent Ed25519 reference'):
            self.run_suite(['pipeline-smoke'], lambda *args: self.fail('must not launch'), reference=None)
        manifest = json.loads((self.root / 'results' / 'manifest.json').read_text())
        self.assertEqual(manifest['results'], [])
        self.assertIn('host_after', manifest)

    def test_footprint_budget_is_enforced_and_monitor_errors_fail_closed(self):
        for readings, expected in (((1, runner.RSS_LIMIT + 1), 'memory_limit'),
                                   (PermissionError('denied'), 'rss_monitor_failure')):
            kwargs = {'side_effect': readings} if isinstance(readings, Exception) else {'return_value': readings}
            with patch.object(runner, 'group_resources', **kwargs):
                result = runner.run_attempt(self.binary, self.root, 'fake', os.environ.copy(),
                                            self.root / expected)
            self.assertEqual(result['status'], expected)


if __name__ == '__main__':
    unittest.main()
