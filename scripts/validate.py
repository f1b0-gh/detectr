#!/usr/bin/env python3
"""Run explicit Detectr validation profiles, retain evidence, then delete owned data."""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

from qualification_support import DEFAULT_DATA_BUDGET, RESERVATION_BYTES, owned_directory, require_budget, local_bytes
from validation_evidence import inventory, path_dependencies, tool_identity, versions

ROOT = Path(__file__).resolve().parents[1]

class ValidationRun:
    """Own only a newly created run; evidence must be created exclusively outside it."""
    def __init__(self, parent, evidence, *, source_root=ROOT, dependencies=(), external_inputs=None, build_budget_bytes=None, evidence_budget_bytes=16*1024*1024):
        self.parent = Path(parent).absolute()
        self.evidence = Path(evidence).absolute()
        self.commands = []
        self.path = None
        self.source_root = Path(source_root)
        self.dependencies = dependencies
        self.external_inputs = external_inputs or {}
        self.build_budget_bytes = build_budget_bytes
        self.evidence_budget_bytes = evidence_budget_bytes
        self.stage = 'unspecified'
        self.selected_stages = []
        self.completed_stages = []
        self.tools = {}
        self.tool_bindings = {}
        self.completed_commands = {}
        self.disk_usage = {}
        self.settings = {}

    def __enter__(self):
        if not self.parent.is_relative_to('/tmp/detectr'):
            raise ValueError('temporary parent must be under /tmp/detectr')
        owned_directory(self.parent)
        self.before = self.inventory()
        for path in [self.parent, self.evidence]:
            for ancestor in [path, *path.parents]:
                if (ancestor / '.detectr-validation-owner').exists():
                    raise ValueError('run parent/evidence cannot be inside another validation run')
        owned_directory(self.evidence.parent)
        self.evidence.mkdir()  # Never overwrite an existing evidence directory.
        owned_directory(self.evidence, empty=True)
        self.path = Path(tempfile.mkdtemp(prefix='validate-', dir=self.parent))
        metadata = self.path.stat()
        self.identity = (metadata.st_dev, metadata.st_ino)
        (self.path / '.detectr-validation-owner').write_text(str(os.getpid()))
        for name in ['logs', 'tmp', 'tests', 'data']:
            (self.path / name).mkdir()
        self.env = dict(os.environ, CARGO_TARGET_DIR=str(self.path / 'target'),
                        TMPDIR=str(self.path / 'tmp'), DETECTR_TEST_ROOT=str(self.path / 'tests'),
                        DETECTR_PUBLICATION_TEST_DIR=str(self.path / 'tests'),
                        PYTHONDONTWRITEBYTECODE='1')
        self.env.setdefault('CARGO_BUILD_JOBS', '2')
        return self

    def inventory(self):
        return inventory(self.source_root, self.dependencies, self.external_inputs)

    def check_inputs(self):
        if self.inventory() != self.before:
            raise ValueError('bound validation sources changed')
        for name, previous in self.tool_bindings.items():
            if tool_identity(name) != previous:
                raise ValueError('validation executable changed')

    def bind_tool(self, executable):
        name=str(executable)
        identity=tool_identity(name)
        if name in self.tool_bindings and self.tool_bindings[name] != identity:
            raise ValueError('validation executable changed')
        self.tool_bindings[name]=identity
        self.tools[identity[0]]=identity[1]

    def command(self, name, argv):
        if not name or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-_' for c in name):
            raise ValueError('invalid log name')
        argv = [str(x) for x in argv]
        name = self.stage + '-' + name if self.stage != 'unspecified' else name
        log = self.path / 'logs' / (name + '.log')
        identity = tuple(argv)
        self.check_inputs()
        if identity in self.completed_commands:
            self.commands.append({'name':name, 'argv':argv, 'exit':0, 'stage':self.stage,
                                  'status':'reused', 'original':self.completed_commands[identity]})
            return
        self.bind_tool(argv[0])
        print(name, flush=True)
        with log.open('x') as output:
            process = subprocess.Popen(argv, cwd=ROOT, env=self.env, stdout=output,
                                       stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = process.wait()
            finally:
                # Ensure cancellation cannot leave children using a directory being deleted.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
        self.commands.append({'name':name, 'argv':argv, 'exit':code, 'stage':self.stage, 'status':'executed'})
        self.disk_usage = {name:local_bytes(self.path/name) for name in ['target','data','logs']}
        if code:
            raise subprocess.CalledProcessError(code, argv)
        self.completed_commands[identity] = name
        if self.build_budget_bytes is not None:
            require_budget(self.disk_usage['target'], self.build_budget_bytes)
        self.check_inputs()

    def check_identity(self):
        owned_directory(self.path)
        metadata = self.path.stat()
        if (metadata.st_dev, metadata.st_ino) != self.identity:
            raise ValueError('owned validation directory was replaced')

    def __exit__(self, kind, error, traceback):
        after = None
        drift_error = None
        try:
            after = self.inventory()
            self.check_inputs()
        except (ValueError, OSError) as failure:
            drift_error = str(failure)
        drift = drift_error is not None
        try:
            self.check_identity()
            report_bytes = local_bytes(self.path / 'logs')
            require_budget(report_bytes, self.evidence_budget_bytes)
            for log in (self.path / 'logs').iterdir():
                shutil.copyfile(log, self.evidence / log.name)
            for source in (self.path / 'data').rglob('*'):
                if source.suffix not in ['.json', '.stdout', '.stderr', '.log']:
                    continue
                if source.is_symlink() or not source.is_file():
                    raise ValueError('invalid evidence report')
                report_bytes += source.stat().st_size
                require_budget(report_bytes, self.evidence_budget_bytes)
                destination = self.evidence / 'reports' / source.relative_to(self.path / 'data')
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
            summary = {'success':kind is None and not drift, 'commands':self.commands,
                       'selected_stages':self.selected_stages, 'completed_stages':self.completed_stages,
                       'unrun_stages':[s for s in self.selected_stages if s not in self.completed_stages],
                       'provenance':{'before':self.before,'after':after},
                       'tools':self.tools,'tool_bindings':self.tool_bindings,'settings':self.settings,'disk_bytes':self.disk_usage,
                       'build_budget_bytes':self.build_budget_bytes,'evidence_budget_bytes':self.evidence_budget_bytes,
                       'error':str(error) if error is not None else drift_error,
                       'data_budget_applies_to':'fixture data; compilation is additional'}
            encoded=(json.dumps(summary, indent=2) + '\n').encode()
            require_budget(report_bytes+len(encoded), self.evidence_budget_bytes)
            (self.evidence / 'summary.json').write_bytes(encoded)
        except BaseException:
            print(f'evidence retention failed; preserving {self.path}', file=sys.stderr)
            raise
        self.check_identity()
        shutil.rmtree(self.path)
        print(f'evidence: {self.evidence}', flush=True)
        if drift and kind is None:
            raise ValueError('bound validation sources changed')
        return False


def executable(path, label):
    if path is None or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f'{label}: supply an existing executable')


def prerequisites(args):
    require_budget(RESERVATION_BYTES, args.data_budget_bytes)
    if args.profile == 'lo-spec':
        for name in ['detectr', 'lo_spec', 'worker']:
            executable(getattr(args, name), name)
        if args.assets is None or not args.assets.is_dir():
            raise ValueError('lo-spec: supply existing --assets')
    if args.profile == 'integration':
        executable(args.test_binary, 'test-binary')
        if args.campaign == 'storage':
            executable(args.publication_binary, 'publication-binary')
        for name in ['ANTALYA_TEST_CONTAINER', 'RSIGMA_ICEBERG_CATALOG_URL', 'ANTALYA_TEST_URL', 'ANTALYA_TEST_TOKEN']:
            if not os.environ.get(name):
                raise ValueError(f'integration: missing owned fixture environment {name}')
        # Explicit caller-provisioned Python environment; no installation or silent skip.
        __import__('pyarrow')
        __import__('pyiceberg')


def execute(args, run):
    cargo = ['cargo']
    locked = ['--offline', '--locked', '-p', 'detectr']
    if args.profile == 'quick':
        run.command('fmt', cargo + ['fmt', '-p', 'detectr', '--', '--check'])
        run.command('tests', cargo + ['test'] + locked)
        run.command('python', [sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts', '-p', 'test_*support.py'])
        run.command('triage-contracts', [sys.executable, '-m', 'unittest', 'discover', '-s', 'adapters/triage/tests', '-p', 'test_host.py'])
        run.command('triage-fmt', ['cargo', 'fmt', '--manifest-path', ROOT / 'triage-guest/Cargo.toml', '--check'])
        for suite in ['test_validation.py', 'test_fixture_discovery.py', 'test_prepare_runtime_specs.py', 'test_validation_stages.py', 'test_conformance_report.py']:
            run.command(suite[:-3].replace('_','-'), [sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts', '-p', suite])
        run.command('clippy', cargo + ['clippy'] + locked + ['--all-targets', '--no-deps', '--', '-D', 'warnings'])
    elif args.profile == 'features':
        for label, flags in [('core', ['--no-default-features']),
                             ('authoring', ['--no-default-features', '--features', 'authoring']),
                             ('sql', ['--no-default-features', '--features', 'sql']),
                             ('publication', ['--no-default-features', '--features', 'publication']), ('default', [])]:
            run.command(label + '-tests', cargo + ['test'] + locked + flags)
            run.command(label + '-clippy', cargo + ['clippy'] + locked + flags + ['--all-targets', '--no-deps', '--', '-D', 'warnings'])
        run.command('guest', cargo + ['check', '--offline', '--locked', '--manifest-path', ROOT / 'spec-guest/Cargo.toml'])
        triage = ['--locked', '--offline', '--manifest-path', ROOT / 'triage-guest/Cargo.toml']
        run.command('triage-tests', cargo + ['test'] + triage)
        run.command('triage-clippy', cargo + ['clippy'] + triage + ['--all-targets', '--no-deps', '--', '-D', 'warnings'])
    elif args.profile == 'lo-spec':
        data=run.path/'data'/args.profile;data.mkdir()
        run.command('lo-spec', [sys.executable, ROOT/'scripts/check-specifications.py',
            '--detectr', args.detectr, '--lo-spec', args.lo_spec, '--worker', args.worker,
            '--assets', args.assets, '--run', data])
    else:
        data=run.path/'data'/args.profile;data.mkdir()
        run.command('table-contracts', [sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts', '-p', 'test_qualify_storage.py'])
        argv = [sys.executable, ROOT/f'scripts/qualify-{args.campaign}.py',
                '--work', data, '--test-binary', args.test_binary,
                '--data-budget-bytes', str(args.data_budget_bytes)]
        if args.campaign == 'storage':
            argv += ['--binary', args.publication_binary]
        run.command('integration', argv)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profiles', nargs='+', choices=['quick', 'features', 'lo-spec', 'integration'])
    parser.add_argument('--parent', type=Path, default=Path('/tmp/detectr'))
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--data-budget-bytes', type=int, default=DEFAULT_DATA_BUDGET)
    parser.add_argument('--campaign', choices=['storage','corpus','roles','conformance'], default='storage')
    for name in ['detectr','lo-spec','worker','assets','test-binary','publication-binary']:
        parser.add_argument('--'+name, type=lambda x:Path(x).absolute())
    parser.add_argument('--build-budget-bytes',type=int)
    parser.add_argument('--evidence-budget-bytes',type=int,default=16*1024*1024)
    args = parser.parse_args()
    for profile in args.profiles:
        args.profile=profile
        prerequisites(args)  # Missing external inputs fail before any build or fixture writes.
    def interrupted(signum, frame):
        raise KeyboardInterrupt(f'interrupted by signal {signum}')
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        dependencies = path_dependencies(ROOT)
        inputs={name:getattr(args,name) for name in
                ['detectr','lo_spec','worker','assets','test_binary','publication_binary']
                if getattr(args,name) is not None}
        with ValidationRun(args.parent, args.evidence, dependencies=dependencies, external_inputs=inputs,
                           build_budget_bytes=args.build_budget_bytes,
                           evidence_budget_bytes=args.evidence_budget_bytes) as run:
            run.bind_tool('cargo');run.bind_tool('rustc')
            run.selected_stages=list(dict.fromkeys(args.profiles))
            run.settings={'versions':versions(),'data_budget_bytes':args.data_budget_bytes,
                          'resource_check':'build budget checked between commands; not a filesystem quota'}
            for profile in run.selected_stages:
                run.stage=profile
                stage_args=copy.copy(args);stage_args.profile=profile
                execute(stage_args, run)
                run.completed_stages.append(profile)
    finally:
        signal.signal(signal.SIGTERM, previous)

if __name__ == '__main__':
    main()
