"""Real WASI 0.3 qualification; explicitly provision the four artifact paths."""
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest

from test_host import host, encoded, pin, task

NAMES = ('COMPONENT', 'PROBE', 'RUNTIME', 'INSPECTOR')


@unittest.skipUnless(all(os.environ.get('DETECTR_TRIAGE_'+n) for n in NAMES),
                     'requires explicitly built WASIp3 component/probe and provisioned runtime/inspector')
class Wasip3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.refs = {}
        for name in NAMES:
            path = Path(os.environ['DETECTR_TRIAGE_'+name]).resolve(strict=True)
            cls.refs[name] = {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}

    def config(self, probe=False):
        return {'format': 'detectr.triage-config/1', 'enabled': True,
                'component': self.refs['PROBE' if probe else 'COMPONENT'],
                'runtime': self.refs['RUNTIME'], 'inspector': self.refs['INSPECTOR'],
                'limits': {'fuel': 100_000_000, 'memory_bytes': 64*1024*1024, 'timeout_ms': 30000}}

    def execute(self, t, config=None):
        config = self.config() if config is None else config
        raw, data = encoded(config), encoded(t)
        with tempfile.TemporaryDirectory(dir='/tmp/detectr', prefix='triage-test-') as directory:
            try:
                result = host.run(raw, pin(raw), lambda: (data, pin(data)), directory)
                self.assertEqual(result['task_sha256'], pin(data))
                self.assertEqual(result['component_sha256'], config['component']['sha256'])
                self.assertFalse(result['execution_authorized'])
                self.assertEqual(result['sandbox'], 'wasi-0.3')
                canonical = json.dumps(result['proposal'], sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
                self.assertEqual(result['proposal_sha256'], pin(canonical))
                return result
            finally:
                self.assertEqual(list(Path(directory).iterdir()), [], 'private scratch leaked')

    def test_reference_policy_request_then_complete_and_zero_matches(self):
        for status in ('pending', 'scored', 'unavailable'):
            result = self.execute(task(status))
            self.assertEqual(result['proposal']['action'], 'request_advice' if status == 'pending' else 'complete')
            self.assertEqual(result['proposal']['candidate_ids'], task()['candidate_ids'])
        self.assertEqual(self.execute(dict(task(), candidate_ids=[]))['proposal']['action'], 'complete')

    def test_filesystem_environment_and_network_denied(self):
        os.environ['DETECTR_TRIAGE_SECRET'] = 'must-not-be-inherited'
        try:
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0)); listener.listen(); listener.settimeout(.05)
                port = listener.getsockname()[1]
                for case in 'abc':
                    with self.subTest(case=case):
                        t = dict(task(), request_sha256=case*64, candidate_ids=[f'{port:04x}'+'b'*60])
                        self.assertEqual(self.execute(t, self.config(True))['proposal']['action'], 'complete')
                with self.assertRaises(TimeoutError):
                    listener.accept()
        finally:
            del os.environ['DETECTR_TRIAGE_SECRET']

    def test_fuel_memory_output_and_deadlines(self):
        for case, expected in [('d', 'runtime_failed'), ('e', 'output_limit'),
                               ('f', 'runtime_failed'), ('0', 'deadline|runtime_failed')]:
            config = self.config(True)
            if case == 'd': config['limits']['fuel'] = 100000
            if case == 'f': config['limits']['memory_bytes'] = 2*1024*1024
            if case == '0': config['limits']['timeout_ms'] = 1500
            with self.subTest(case=case), self.assertRaisesRegex(host.TriageError, expected) as failure:
                self.execute(dict(task(), request_sha256=case*64), config)
            if case in 'df':
                diagnostic = failure.exception.__cause__.stderr.decode()
                self.assertRegex(diagnostic, 'fuel|memory|grow')

    def test_malformed_proposal_never_accepted(self):
        with self.assertRaisesRegex(host.TriageError, 'shape'):
            self.execute(dict(task(), request_sha256='1'*64), self.config(True))

    def test_missing_runtime_or_wrong_digest_does_not_fallback(self):
        config = copy.deepcopy(self.config())
        config['runtime']['path'] = '/no-such-detectr-runtime'
        with self.assertRaisesRegex(host.TriageError, 'artifact_unavailable'):
            self.execute(task(), config)
        config = copy.deepcopy(self.config())
        config['component']['sha256'] = 'f'*64
        with self.assertRaisesRegex(host.TriageError, 'digest'):
            self.execute(task(), config)

    def test_type_only_wit_and_hidden_non_wit_import_are_rejected(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            root = Path(directory); text = root/'package.wit'; binary = root/'package.wasm'
            text.write_text('package root:component; world root { export wasi:cli/run@0.3.0; } '
                            'package wasi:cli@0.3.0 { interface run { run: async func() -> result; } }')
            tool = self.refs['INSPECTOR']['path']
            host.process([tool, 'component', 'wit', '--wasm', str(text), '-o', str(binary)], b'', directory, 5, 65536)
            config = self.config(); config['component'] = {'path': str(binary), 'sha256': pin(binary.read_bytes())}
            with self.assertRaisesRegex(host.TriageError, 'component_interface'):
                self.execute(task(), config)
            # Add a legal core-module import absent from extracted WIT; structural
            # subtyping must detect it. This bounded fixture is under 32 MiB.
            wat = host.process([tool, 'print', self.refs['COMPONENT']['path']], b'', directory, 10, 32*1024*1024)
            end = wat.rfind(b')')
            wat = wat[:end] + b'(import "foreign" (core module))\n' + wat[end:]
            source = root/'hidden.wat'; source.write_bytes(wat)
            host.process([tool, 'parse', str(source), '-o', str(binary)], b'', directory, 10, 65536)
            config['component']['sha256'] = pin(binary.read_bytes())
            with self.assertRaisesRegex(host.TriageError, 'component_interface'):
                self.execute(task(), config)

    def test_core_wasm_and_p2_component_are_rejected(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            root = Path(directory)
            cases = [('(module)', 'component_required'),
                     ('(component (instance $i) (export "wasi:cli/run@0.3.0" (instance $i)))', 'wasi_03_required'),
                     ('(component (type $run (instance (export "run" (func)))) '
                      '(import "wasi:cli/run@0.2.0" (instance $run (type $run))) '
                      '(export "wasi:cli/run@0.2.0" (instance $run)))', 'wasi_03_required')]
            for source, code in cases:
                text = root/'input.wat'; binary = root/'input.wasm'; text.write_text(source)
                host.process([self.refs['INSPECTOR']['path'], 'parse', str(text), '-o', str(binary)],
                             b'', directory, 5, 65536)
                config = self.config()
                config['component'] = {'path': str(binary), 'sha256': pin(binary.read_bytes())}
                with self.subTest(code=code), self.assertRaisesRegex(host.TriageError, code):
                    self.execute(task(), config)


if __name__ == '__main__':
    unittest.main()
