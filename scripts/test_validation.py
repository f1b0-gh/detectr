"""Validate evidence retention and deletion ownership using real subprocesses."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from validate import ValidationRun

class Lifecycle(unittest.TestCase):
    def test_success_failure_and_sibling_ownership(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr',prefix='validation-tests-') as directory:
            base=Path(directory); sibling=base/'sibling';sibling.mkdir();(sibling/'keep').write_text('owned elsewhere')
            for fail in (False,True):
                evidence=base/str(fail)
                with self.assertRaises(subprocess.CalledProcessError) if fail else self.subTest(success=True):
                    with ValidationRun(base,evidence) as run:
                        work=run.path
                        run.command('probe',[sys.executable,'-c',f'print("evidence");raise SystemExit({int(fail)})'])
                self.assertFalse(work.exists())
                self.assertIn('evidence',(evidence/'probe.log').read_text())
                self.assertEqual(json.loads((evidence/'summary.json').read_text())['success'],not fail)
            self.assertEqual((sibling/'keep').read_text(),'owned elsewhere')
    def test_replacement_directory_is_never_deleted(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr',prefix='validation-tests-') as directory:
            base=Path(directory)
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence') as run:
                    run.path.rename(base/'moved-owned-run')
                    run.path.mkdir()
                    (run.path/'keep').write_text('replacement')
            self.assertEqual((run.path/'keep').read_text(),'replacement')

    def test_rejects_nested_runs_and_evidence(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr',prefix='validation-tests-') as directory:
            base=Path(directory)
            with ValidationRun(base,base/'outer-evidence') as outer:
                with self.assertRaises(ValueError):
                    with ValidationRun(outer.path/'tests',base/'nested-evidence'): pass
                with self.assertRaises(ValueError):
                    with ValidationRun(base,outer.path/'foreign-evidence'): pass

    def test_retains_nested_failure_diagnostics(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr',prefix='validation-tests-') as directory:
            base=Path(directory)
            with self.assertRaises(subprocess.CalledProcessError):
                with ValidationRun(base,base/'evidence') as run:
                    data=run.path/'data'
                    code = 'from pathlib import Path; import sys; p=Path(sys.argv[1]); (p/"worker.stderr").write_text("actual worker failure"); (p/"receipts.json").write_text("[]"); raise SystemExit(1)'
                    run.command('failure',[sys.executable,'-c',code,data])
            self.assertEqual((base/'evidence'/'reports'/'worker.stderr').read_text(),'actual worker failure')
            self.assertEqual((base/'evidence'/'reports'/'receipts.json').read_text(),'[]')

    def test_retains_small_campaign_reports(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr',prefix='validation-tests-') as directory:
            base=Path(directory)
            with ValidationRun(base,base/'evidence') as run:
                (run.path/'data'/'report.json').write_text('{"status":"passed"}')
                (run.path/'data'/'unrelated.bin').write_bytes(b'not evidence')
            self.assertEqual(json.loads((base/'evidence'/'reports'/'report.json').read_text())['status'],'passed')
            self.assertFalse((base/'evidence'/'reports'/'unrelated.bin').exists())

    def test_rejects_symlink_parent_and_existing_evidence(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr',prefix='validation-tests-') as directory:
            base=Path(directory);alias=base/'link';alias.symlink_to(base,target_is_directory=True)
            with self.assertRaises(ValueError):
                with ValidationRun(alias,base/'evidence'): pass
            evidence=base/'evidence';evidence.mkdir();(evidence/'keep').write_text('keep')
            with self.assertRaises(FileExistsError):
                with ValidationRun(base,evidence): pass
            self.assertEqual((evidence/'keep').read_text(),'keep')

if __name__=='__main__':unittest.main()
