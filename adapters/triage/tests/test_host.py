import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('triage_host', Path(__file__).parents[1] / 'host.py')
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)


def encoded(value):
    return json.dumps(value).encode()


def pin(data):
    return hashlib.sha256(data).hexdigest()


def task(status='pending'):
    return {'format': 'detectr.triage-step/1', 'request_sha256': 'a'*64,
            'candidate_ids': ['b'*64], 'advice_status': status,
            'advice_result_sha256': None if status == 'pending' else 'c'*64}


class Contracts(unittest.TestCase):
    def test_disabled_is_lazy_and_bound(self):
        data = encoded({'format': 'detectr.triage-config/1', 'enabled': False})
        result = host.run(data, pin(data), lambda: self.fail('loaded task'), '/does/not/exist')
        self.assertEqual(result['outcome'], 'disabled')
        self.assertEqual(result['config_sha256'], pin(data))

    def test_disabled_still_checks_config_pin_and_schema(self):
        data = encoded({'format': 'detectr.triage-config/1', 'enabled': False})
        with self.assertRaisesRegex(host.TriageError, 'digest'):
            host.run(data, 'f'*64, lambda: b'', '/does/not/exist')
        data = encoded({'format': 'detectr.triage-config/1', 'enabled': False, 'native_fallback': True})
        with self.assertRaises(host.TriageError):
            host.run(data, pin(data), lambda: b'', '/does/not/exist')

    def test_bad_artifact_paths_are_typed_refusals(self):
        for path in ['/absolute/\x00x', '/absolute/\ud800']:
            config = {'format': 'detectr.triage-config/1', 'enabled': True,
                      'component': {'path': path, 'sha256': 'a'*64},
                      'runtime': {'path': '/runtime', 'sha256': 'b'*64},
                      'inspector': {'path': '/inspector', 'sha256': 'c'*64},
                      'limits': {'fuel': 100, 'memory_bytes': 65536, 'timeout_ms': 1000}}
            with self.subTest(path=repr(path)), self.assertRaises(host.TriageError):
                host.validate_config(config)

    def test_scratch_rejects_writable_ancestor(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            parent = Path(directory); parent.chmod(0o777)
            child = parent/'private'; child.mkdir(mode=0o700)
            with self.assertRaisesRegex(host.TriageError, 'scratch_owner'):
                host.owned_parent(child)

    def test_task_identity_status_and_bounds(self):
        host.validate_task(task())
        for change in [{'candidate_ids': ['b'*64]*2}, {'candidate_ids': ['x']},
                       {'request_sha256': ''}, {'advice_status': 'dismissed'},
                       {'advice_result_sha256': 'd'*64}, {'command': 'sh'}]:
            with self.subTest(change=change), self.assertRaises(host.TriageError):
                host.validate_task(dict(task(), **change))

    def test_proposal_cannot_dispatch_arbitrary_tools_or_drop_candidates(self):
        t = task()
        p = {'format': 'detectr.triage-proposal/1', 'request_sha256': t['request_sha256'],
             'candidate_ids': t['candidate_ids'], 'action': 'request_advice'}
        host.validate_proposal(p, t)
        for change in [{'action': 'shell'}, {'candidate_ids': []}, {'request_sha256': 'd'*64},
                       {'url': 'https://attacker.invalid'}, {'action': 'dismiss'}]:
            with self.subTest(change=change), self.assertRaises(host.TriageError):
                host.validate_proposal(dict(p, **change), t)
        with self.assertRaises(host.TriageError):
            host.validate_proposal(p, task('scored'))
        host.validate_proposal(dict(p, action='complete'), task('scored'))

    def test_decoder_refuses_duplicate_deep_and_large(self):
        for data in [b'{"a":1,"a":2}', b'['*33+b'0'+b']'*33,
                     b'"'+b'x'*host.MAX_TASK+b'"', b'{"a":NaN}']:
            with self.subTest(size=len(data)), self.assertRaises(host.TriageError):
                host.decode(data, host.MAX_TASK)

    def test_process_io_and_deadline_are_bounded(self):
        import sys
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            with self.assertRaisesRegex(host.TriageError, 'output_limit'):
                host.process([sys.executable, '-c', 'print("x"*10000)'], b'', directory, 2, 64)
            with self.assertRaisesRegex(host.TriageError, 'deadline'):
                host.process([sys.executable, '-c', 'import time; time.sleep(10)'], b'x'*100000, directory, .1, 64)
            out = host.process([sys.executable, '-c', 'import sys; print(sys.stdin.read())'], b'hello', directory, 2, 64)
            self.assertEqual(out, b'hello\n')

    def test_process_keeps_leader_waitable_until_group_cleanup(self):
        import sys
        from unittest.mock import patch
        original = os.killpg
        checks = []
        def signal_owned(pid, sig):
            # Raises ChildProcessError if the leader has already been reaped.
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            checks.append(pid)
            original(pid, sig)
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            with patch.object(host.os, 'killpg', signal_owned):
                host.process([sys.executable, '-c', 'pass'], b'', directory, 2, 64)
                with self.assertRaisesRegex(host.TriageError, 'deadline'):
                    host.process([sys.executable, '-c', 'import time; time.sleep(10)'], b'', directory, .1, 64)
        self.assertEqual(len(checks), 2)

    def test_scratch_creation_failure_is_typed(self):
        config = {'format': 'detectr.triage-config/1', 'enabled': True,
                  **{name: {'path': '/unused', 'sha256': 'a'*64}
                     for name in ['component', 'runtime', 'inspector']},
                  'limits': {'fuel': 100, 'memory_bytes': 65536, 'timeout_ms': 1000}}
        data = encoded(config); request = encoded(task())
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            parent = Path(directory); parent.chmod(0o500)
            try:
                with self.assertRaisesRegex(host.TriageError, 'scratch_unavailable') as failure:
                    host.run(data, pin(data), lambda: (request, pin(request)), directory)
                self.assertIsInstance(failure.exception.__cause__, PermissionError)
            finally:
                parent.chmod(0o700)

    def test_snapshot_rejects_symlink_digest_and_nonregular(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            root = Path(directory); source = root/'source'; source.write_bytes(b'wasm')
            ref = {'path': str(source), 'sha256': pin(b'wasm')}
            host.snapshot(ref, root/'copy', 8)
            self.assertEqual((root/'copy').read_bytes(), b'wasm')
            source.write_bytes(b'evil')
            self.assertEqual((root/'copy').read_bytes(), b'wasm')
            with self.assertRaisesRegex(host.TriageError, 'digest'):
                host.snapshot(ref, root/'bad', 8)
            source.unlink(); source.symlink_to(root/'copy')
            with self.assertRaisesRegex(host.TriageError, 'artifact_unavailable'):
                host.snapshot(ref, root/'symlink', 8)
            source.unlink(); os.mkfifo(source)
            with self.assertRaises(host.TriageError):
                host.snapshot(ref, root/'fifo', 8)


if __name__ == '__main__':
    unittest.main()
