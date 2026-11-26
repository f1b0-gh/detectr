#!/usr/bin/env python3
"""Exercise real lo-spec execution, native parity and negative qualification controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def native_parity(command, binary, built, report, run):
    # The verifier's expanded inputs are authoritative. The scaffold's duplicate
    # native-cases.json must never stand in for edited Markdown/setup semantics.
    data = json.loads(report.read_text())
    for row in data['results']:
        evidence = row['evidence']
        if '/' in evidence or evidence in ['', '.', '..'] or '\\' in evidence:
            raise ValueError('invalid verifier evidence path')
        request = json.loads((report.parent / evidence / 'request.json').read_text())
        assert request['scenario'] == row['id']
        path = run / 'input.json'
        path.write_text(json.dumps(request['input']))
        observed = command('native-' + row['id'], [binary, 'spec-observe', path])
        assert observed == row['expected'] == row['observed'], row['id']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for option in ['detectr', 'lo-spec', 'worker', 'assets', 'run']:
        p.add_argument('--' + option, type=Path, required=True)
    args = p.parse_args()
    run = args.run.absolute()
    if not run.is_relative_to('/tmp/detectr') or '..' in run.parts:
        raise ValueError('run must be under /tmp/detectr')
    for ancestor in [*reversed(run.parents), run]:
        if ancestor.is_symlink():
            raise ValueError('symlink run ancestor')
    if not run.is_dir() or run.stat().st_uid != os.getuid() or any(run.iterdir()):
        raise ValueError('run must be an existing empty owned directory')
    env = dict(os.environ, TMPDIR=str(run))
    checks = []

    def command(name, argv, success=True):
        result = subprocess.run([str(x) for x in argv], capture_output=True, text=True,
                                timeout=180, env=env)
        (run / (name + '.stdout')).write_text(result.stdout)
        (run / (name + '.stderr')).write_text(result.stderr)
        if (result.returncode == 0) != success:
            raise AssertionError(f'{name}: exit {result.returncode}; inspect retained logs')
        checks.append({'check': name, 'expected_success': success, 'exit': result.returncode})
        print(name, 'OK', flush=True)
        return json.loads(result.stdout) if result.stdout.startswith('{') else None

    built = run / 'built'
    source = ROOT / 'examples/authoring/lsass'
    build_receipt = command('build', [args.detectr, 'build', source, built, '--lo-spec', args.lo_spec])
    accepted_build = build_receipt['package_lock_sha256']
    cases = json.loads((built / 'specs/references/native-cases.json').read_text())

    def verify(name, specs, success=True, worker=None):
        return command(name, [args.lo_spec, '--json', 'verify', specs, '--target', 'wasip3',
            '--worker', worker or args.worker, '--assets', args.assets, '--evidence', run / name], success)

    verify('verify', built / 'specs')
    reports = list((run / 'verify').glob('run-*/report.json'))
    assert len(reports) == 1
    report = reports[0]
    native_parity(command, args.detectr, built, report, run)
    data = json.loads(report.read_text())
    assert data['status'] == 'passed' and len(data['results']) == len(cases) == 10
    expected = {c['id']: c['expect'] for c in cases}
    assert all(r['status'] == 'passed' and r['observed'] == expected[r['id']] for r in data['results'])
    assert len({r['id'] for r in data['results']}) == len(cases)
    accepted = sha(report.read_bytes())
    association = command('qualify', [args.detectr, 'qualify', built, accepted_build, report, accepted])
    (run / 'qualification.json').write_text(json.dumps(association, indent=2) + '\n')
    command('wrong-report-pin', [args.detectr, 'qualify', built, accepted_build, report, '0' * 64], False)
    for kind in ['missing', 'extra', 'duplicate', 'failed', 'unknown', 'target', 'package', 'policy', 'component', 'expectation']:
        changed = json.loads(report.read_text())
        row = changed['results'][0]
        if kind == 'missing': changed['results'].pop()
        elif kind == 'extra':
            changed['results'].append(dict(row, id='unexpected'))
        elif kind == 'duplicate': changed['results'][-1] = dict(row)
        elif kind in ['failed', 'unknown']: row['status'] = kind
        elif kind == 'target': row['target'] = 'web'
        elif kind == 'component': row['artifact_digest'] = '0' * 64
        elif kind == 'expectation': row['expected']['disposition'] = 'escalate'
        else:
            row['observed'][kind + '_sha256'] = '0' * 64
            row['expected'] = row['observed'].copy()
        path = run / ('report-' + kind + '.json')
        path.write_text(json.dumps(changed))
        command('reject-' + kind, [args.detectr, 'qualify', built, accepted_build, path, sha(path.read_bytes())], False)

    # Retained files cannot change beneath an accepted report, even after
    # recomputing the authoring inventory to mimic a newly built package.
    for name in ['package.json', 'policies/0.json', 'specs/triage.md', 'specs/references/detectr-spec.wasm']:
        altered = run / ('altered-' + name.replace('/', '-'))
        shutil.copytree(built, altered)
        file = altered / name
        if name.endswith('.json'):
            document = json.loads(file.read_text()); document['revision'] = 'altered'
            file.write_text(json.dumps(document, sort_keys=True, separators=(',', ':')))
        else:
            file.write_bytes(file.read_bytes() + b'\n')
        lock_path = altered / 'package.lock'
        lock = json.loads(lock_path.read_text()); lock['artifacts'][name] = sha(file.read_bytes())
        lock_path.write_text(json.dumps(lock))
        command('reject-file-' + name.replace('/', '-'), [args.detectr, 'qualify', altered, sha(lock_path.read_bytes()), report, accepted], False)

    for kind in ['implementation', 'dependency-lock', 'baseline']:
        altered = run / ('altered-' + kind)
        shutil.copytree(built, altered)
        implementation = altered / 'specs/references/implementation.json'
        inventory = altered / 'specification.json'
        record = json.loads(implementation.read_text())
        metadata = json.loads(inventory.read_text())
        if kind == 'baseline':
            baseline = altered / 'specs/lo-spec.lock.json'
            value = json.loads(baseline.read_text())
            key = next(iter(value['coverage']))
            value['coverage'][key] = '0' * 64
            baseline.write_text(json.dumps(value))
            metadata['coverage'][key] = '0' * 64
            metadata['baseline_sha256'] = sha(baseline.read_bytes())
        else:
            if kind == 'implementation':
                record['toolchain'] = 'substituted'
            else:
                dependency = altered / 'specs/references/Cargo.lock'
                dependency.write_bytes(dependency.read_bytes() + b'\n# substituted\n')
                record['guest_lock_sha256'] = sha(dependency.read_bytes())
            implementation.write_text(json.dumps(record))
            metadata['implementation_sha256'] = sha(implementation.read_bytes())
        inventory.write_text(json.dumps(metadata))
        lock_path = altered / 'package.lock'
        lock = json.loads(lock_path.read_text())
        lock['artifacts'] = {str(f.relative_to(altered)): sha(f.read_bytes()) for f in altered.rglob('*')
                             if f.is_file() and f != lock_path}
        lock_path.write_text(json.dumps(lock))
        # Only a genuine upstream-checked build may supply a newly accepted lock.
        build_pin = accepted_build if kind == 'baseline' else sha(lock_path.read_bytes())
        command('reject-record-' + kind, [args.detectr, 'qualify', altered, build_pin, report, accepted], False)
        if kind == 'baseline':
            command('reject-forged-coverage', [args.lo_spec, '--json', 'check', altered / 'specs', '--target', 'wasip3'], False)

    boundary_source = run / 'boundary-source'
    shutil.copytree(source, boundary_source)
    for name in ['/'.join(['a'] * 8) + '/x.txt', 'a' * 200 + '/' + 'b' * 55]:
        file = boundary_source / 'specs' / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text('Retained non-Markdown input at the declared path/depth boundary.')
    boundary_built = run / 'boundary-built'
    boundary_receipt = command('boundary-build', [args.detectr, 'build', boundary_source, boundary_built, '--lo-spec', args.lo_spec])
    command('boundary-qualify', [args.detectr, 'qualify', boundary_built, boundary_receipt['package_lock_sha256'], report, accepted])

    stale = run / 'stale'
    shutil.copytree(built / 'specs', stale)
    (stale / 'triage.md').write_text((stale / 'triage.md').read_text() + '\nEdited explanation.\n')
    command('stale-baseline', [args.lo_spec, '--json', 'check', stale, '--target', 'wasip3'], False)
    verify('missing-worker', built / 'specs', False, run / 'no-worker')
    wrong = run / 'wrong-expectation'
    shutil.copytree(built / 'specs', wrong)
    path = wrong / 'triage.md'
    original = path.read_text()
    assert '"disposition": "dismiss"' in original
    path.write_text(original.replace('"disposition": "dismiss"', '"disposition": "escalate"', 1))
    # Explicit acceptance of a deliberately wrong development-only expectation.
    command('wrong-baseline', [args.lo_spec, '--json', 'baseline', wrong])
    verify('wrong-expectation-run', wrong, False)
    failures = json.loads(next((run / 'wrong-expectation-run').glob('run-*/report.json')).read_text())
    assert any(r['id'] == 'approved' and r['status'] == 'failed' for r in failures['results'])

    changed = run / 'changed-component'
    shutil.copytree(built / 'specs', changed)
    path = changed / 'references/detectr-spec.wasm'
    original = path.read_bytes()
    assert original.count(b'dismiss') == 1
    # Equal-length mutation in the serialized label; remains a valid executable
    # component. No native or WASI guard logic is copied for this negative control.
    path.write_bytes(original.replace(b'dismiss', b'escalat'))
    subprocess.run(['wasm-tools', 'validate', '--features', 'all', str(path)], check=True, timeout=30, env=env)
    verify('changed-component-run', changed, False)
    failures = json.loads(next((run / 'changed-component-run').glob('run-*/report.json')).read_text())
    assert any(r['id'] == 'approved' and r['status'] == 'failed' for r in failures['results'])
    mismatch = run / 'native-mismatch'
    shutil.copytree(built / 'specs', mismatch)
    triage = mismatch / 'triage.md'
    triage.write_text(triage.read_text().split('## missing-process')[0])
    setup = mismatch / 'setup.md'
    first = data['results'][0]
    request = json.loads((report.parent / first['evidence'] / 'request.json').read_text())
    image = request['input']['batch']['events'][0]['fields']['TargetImage']
    before = setup.read_text()
    marker = '"TargetImage": ' + json.dumps(image)
    assert marker in before
    setup.write_text(before.replace(marker, '"TargetImage": "not-lsass.exe"'))
    command('mismatch-baseline', [args.lo_spec, '--json', 'baseline', mismatch])
    verify('native-mismatch-run', mismatch)
    mismatch_report = next((run / 'native-mismatch-run').glob('run-*/report.json'))
    mismatched = json.loads(mismatch_report.read_text())
    assert len(mismatched['results']) == 1 and mismatched['results'][0]['status'] == 'passed'
    def require_native_refusal(name, argv):
        command('mismatch-native-refusal', argv, False)
        raise ValueError('native rejected the actual verifier input')
    try:
        native_parity(require_native_refusal, args.detectr, built, mismatch_report, run)
    except ValueError as error:
        assert str(error) == 'native rejected the actual verifier input'
    else:
        raise AssertionError('native parity ignored changed verifier input')

    (run / 'summary.json').write_text(json.dumps({'checks': checks, 'native_cases': len(cases),
        'lo_spec_cases': len(data['results']), 'report_sha256': accepted,
        'scope': association['profile']}, indent=2) + '\n')


if __name__ == '__main__':
    main()
