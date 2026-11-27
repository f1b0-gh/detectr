"""Guard-only qualification build selection; no detection engine is executed."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('spec_build', ROOT/'scripts/build-spec-component.py')
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class GuardBuild(unittest.TestCase):
    def test_experimental_build_options_are_refused_before_io(self):
        for option in [['--profile', 'runtime'], ['--measure-only'],
                       ['--component-profile', 'bounded-analysis-v1']]:
            result = subprocess.run([sys.executable, '-B', str(ROOT/'scripts/build-spec-component.py'),
                                     '--build-dir', '/tmp/detectr/nonexistent-guard-test',
                                     '--output', '/tmp/detectr/nonexistent-guard-test-output', *option],
                                    capture_output=True, text=True, timeout=10)
            with self.subTest(option=option):
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('unrecognized arguments', result.stderr)

    def test_pinned_toolchain_overrides_an_unrelated_shell_compiler(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as directory:
            env = dict(os.environ, CARGO_TARGET_DIR=directory, TMPDIR=directory,
                       RUSTC='/not/the/qualified/compiler')
            cargo = Path(directory)/'cargo fixture'
            rustc = Path(directory)/'rustc fixture'
            cargo.write_text('#!/bin/sh\nprintf "cargo fixture\\n"\n'); cargo.chmod(0o700)
            rustc.write_text('#!/bin/sh\nprintf "rustc nightly fixture\\n"\n'); rustc.chmod(0o700)
            with patch.object(builder.subprocess, 'check_output', side_effect=[str(cargo)+'\n', str(rustc)+'\n']):
                command = builder.pinned_toolchain(env)
            self.assertEqual(command, [str(cargo)])
            self.assertEqual(env['RUSTC'], str(rustc))
            self.assertEqual(subprocess.check_output(command+['--version'], env=env, text=True).strip(), 'cargo fixture')



if __name__ == '__main__':
    unittest.main()
