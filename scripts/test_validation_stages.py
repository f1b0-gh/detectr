"""Stage reuse, provenance and resource-policy contracts, using real processes."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from validate import ValidationRun

class Stages(unittest.TestCase):
    def test_stages_share_target_and_skip_identical_commands(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp); source=base/'source';source.mkdir();(source/'Cargo.lock').write_text('lock')
            with ValidationRun(base,base/'evidence',source_root=source) as run:
                run.stage='quick'
                cmd=[sys.executable,'-c','import os;print(os.environ["CARGO_TARGET_DIR"])']
                run.command('probe',cmd);run.stage='features';run.command('duplicate',cmd)
            record=json.loads((base/'evidence'/'summary.json').read_text())
            self.assertEqual(record['commands'][1]['status'],'reused')
            self.assertEqual(record['commands'][0]['stage'],'quick')
            self.assertIn('Cargo.lock',record['provenance']['before']['files'])
            self.assertEqual(record['provenance']['before'],record['provenance']['after'])
            self.assertIn('sha256',record['tools'][str(Path(sys.executable).resolve())])
    def test_source_drift_fails_and_retains_evidence(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp);source=base/'source';source.mkdir();(source/'Cargo.lock').write_text('old')
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence',source_root=source) as run:
                    run.command('change',[sys.executable,'-c','from pathlib import Path;import sys;Path(sys.argv[1]).write_text("new")',str(source/'Cargo.lock')])
            record=json.loads((base/'evidence'/'summary.json').read_text())
            self.assertFalse(record['success']);self.assertNotEqual(record['provenance']['before'],record['provenance']['after'])
            self.assertFalse(run.path.exists())
    def test_build_budget_is_separate_from_data_budget(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp)
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence',build_budget_bytes=8) as run:
                    run.command('build',[sys.executable,'-c','import os;from pathlib import Path;p=Path(os.environ["CARGO_TARGET_DIR"]);p.mkdir();(p/"data").write_bytes(b"x"*9)'])
            self.assertFalse(run.path.exists())
            self.assertFalse(json.loads((base/'evidence'/'summary.json').read_text())['success'])


class BoundInputs(unittest.TestCase):
    def test_external_asset_drift_invalidates_even_reused_command(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp);asset=base/'worker';asset.write_text('original')
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence',source_root=base/'empty',external_inputs={'worker':asset}) as run:
                    cmd=[sys.executable,'-c','pass'];run.command('first',cmd)
                    asset.write_text('changed');run.command('again',cmd)
            record=json.loads((base/'evidence/summary.json').read_text())
            self.assertFalse(record['success']);self.assertFalse(run.path.exists())
    def test_evidence_budget_includes_summary(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp)
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence',evidence_budget_bytes=1):pass
            self.assertFalse((base/'evidence/summary.json').exists())

class FailureAndAliases(unittest.TestCase):
    def test_failure_records_unrun_stages_and_cleans_owned_run(self):
        import subprocess
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp)
            with self.assertRaises(subprocess.CalledProcessError):
                with ValidationRun(base,base/'evidence') as run:
                    run.selected_stages=['quick','features'];run.stage='quick'
                    run.command('failure',[sys.executable,'-c','raise SystemExit(9)'])
                    self.fail('failed command continued')
            report=json.loads((base/'evidence/summary.json').read_text())
            self.assertEqual(report['unrun_stages'],['quick','features'])
            self.assertEqual(report['commands'][0]['exit'],9)
            self.assertFalse(run.path.exists())
    def test_repointing_supplied_executable_is_detected(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp);first=base/'one';second=base/'two';first.write_text('same');second.write_text('same')
            alias=base/'tool';alias.symlink_to(first)
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence',external_inputs={'tool':alias}) as run:
                    alias.unlink();alias.symlink_to(second)
            self.assertFalse(run.path.exists())


class ExternalStages(unittest.TestCase):
    def test_external_campaigns_each_receive_an_empty_data_directory(self):
        from argparse import Namespace
        from unittest.mock import patch
        import validate
        for profiles in [('lo-spec','integration'),('integration','lo-spec')]:
            with self.subTest(order=profiles),tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
                base=Path(tmp);source=base/'source';(source/'scripts').mkdir(parents=True)
                probe='''from pathlib import Path
import sys
key='--work' if '--work' in sys.argv else '--run'
path=Path(sys.argv[sys.argv.index(key)+1])
assert path.is_dir() and not any(path.iterdir()), 'stage needs an empty directory'
(path/'report.json').write_text('{"checked_empty":true}')
'''
                for name in ['check-specifications.py','qualify-conformance.py']:(source/'scripts'/name).write_text(probe)
                (source/'scripts/test_qualify_storage.py').write_text("import unittest\nfrom pathlib import Path\nclass Probe(unittest.TestCase):\n def test_entrypoint_present(self):self.assertTrue(Path('scripts/qualify-conformance.py').is_file())\n")
                args=Namespace(profile=None,detectr=Path(sys.executable),lo_spec=Path(sys.executable),worker=Path(sys.executable),assets=source,campaign='conformance',test_binary=Path(sys.executable),data_budget_bytes=1000000000)
                with patch.object(validate,'ROOT',source):
                    with ValidationRun(base,base/'evidence',source_root=source) as run:
                        for profile in profiles:
                            args.profile=profile;run.stage=profile;validate.execute(args,run)
                for profile in profiles:self.assertTrue((base/'evidence/reports'/profile/'report.json').is_file())
    def test_package_asset_changes_invalidate_reused_commands(self):
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp);source=base/'source';(source/'pipelines').mkdir(parents=True)
            asset=source/'pipelines/sysmon.yml';asset.write_text('first')
            with self.assertRaises(ValueError):
                with ValidationRun(base,base/'evidence',source_root=source) as run:
                    command=[sys.executable,'-c','pass'];run.command('first',command)
                    asset.write_text('changed');run.command('duplicate',command)
            self.assertFalse(run.path.exists())


class DependencyAliases(unittest.TestCase):
    def test_dependency_root_alias_is_bound_but_nested_links_are_refused(self):
        from validation_evidence import inventory
        with tempfile.TemporaryDirectory(dir='/tmp/detectr') as tmp:
            base=Path(tmp);source=base/'source';source.mkdir();one=base/'one';two=base/'two';one.mkdir();two.mkdir()
            for p in [one,two]:(p/'README.md').write_text('compiled asset')
            alias=base/'dependency';alias.symlink_to(one,target_is_directory=True)
            first=inventory(source,[('dependency',alias)])
            alias.unlink();alias.symlink_to(two,target_is_directory=True)
            self.assertNotEqual(first,inventory(source,[('dependency',alias)]))
            (two/'nested').symlink_to(one,target_is_directory=True)
            with self.assertRaises(ValueError):inventory(source,[('dependency',alias)])

if __name__=='__main__':unittest.main()
