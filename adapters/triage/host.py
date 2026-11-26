"""Finite, fail-closed WASI 0.3 agentic step. Never executes proposed tools."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

MAX_TASK = 64 * 1024
MAX_COMPONENT = 8 * 1024 * 1024
MAX_TOOL = 128 * 1024 * 1024
MAX_OUTPUT = 64 * 1024


class TriageError(Exception):
    """Refusal with a stable code; underlying failures retain their cause."""


def require(condition, code):
    if not condition:
        raise TriageError(code)


def shape(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()), 'shape')


def sha(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def verify(data, pin):
    require(sha(pin) and hashlib.sha256(data).hexdigest() == pin, 'digest')


def decode(data, limit):
    require(len(data) <= limit, 'input_limit')

    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'duplicate_key')
            value[key] = item
        return value

    def constant(_):
        raise TriageError('nonfinite_json')

    try:
        source = data.decode('utf-8')
        depth, quoted, escaped = 0, False, False
        for char in source:
            if quoted:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in '[{':
                depth += 1
                require(depth <= 16, 'json_depth')
            elif char in ']}':
                depth -= 1
        return json.loads(source, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise TriageError('json') from error


def validate_task(task):
    shape(task, 'format request_sha256 candidate_ids advice_status advice_result_sha256')
    require(task['format'] == 'detectr.triage-step/1' and sha(task['request_sha256']), 'task_identity')
    ids = task['candidate_ids']
    require(type(ids) is list and len(ids) <= 128 and all(sha(i) for i in ids)
            and len(set(ids)) == len(ids), 'candidate_ids')
    status, result = task['advice_status'], task['advice_result_sha256']
    require((status == 'pending' and result is None)
            or (status in ('scored', 'unavailable') and sha(result)), 'advice_state')


def validate_proposal(proposal, task):
    shape(proposal, 'format request_sha256 candidate_ids action')
    require(proposal['format'] == 'detectr.triage-proposal/1'
            and proposal['request_sha256'] == task['request_sha256']
            and proposal['candidate_ids'] == task['candidate_ids'], 'proposal_binding')
    action = proposal['action']
    require(action == 'complete' or (action == 'request_advice'
            and task['advice_status'] == 'pending' and bool(task['candidate_ids'])), 'proposal_action')


def safe_path(value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        return False
    try:
        return len(value.encode('utf-8')) <= 4096 and not any(ord(c) < 32 for c in value)
    except UnicodeError:
        return False


def validate_config(config):
    require(type(config) is dict and type(config.get('enabled')) is bool, 'config')
    keys = 'format enabled'
    if config['enabled']:
        keys += ' component runtime inspector limits'
    shape(config, keys)
    require(config['format'] == 'detectr.triage-config/1', 'config_format')
    if not config['enabled']:
        return
    for name in ('component', 'runtime', 'inspector'):
        ref = config[name]
        shape(ref, 'path sha256')
        require(safe_path(ref['path'])
                and sha(ref['sha256']), 'artifact_reference')
    limits = config['limits']
    shape(limits, 'fuel memory_bytes timeout_ms')
    for name, low, high in [('fuel', 1, 100_000_000), ('memory_bytes', 65536, 128*1024*1024),
                            ('timeout_ms', 100, 30000)]:
        require(type(limits[name]) is int and low <= limits[name] <= high, 'budget')


def owned_parent(parent):
    parent = Path(parent).absolute()
    require('..' not in parent.parts and parent.is_relative_to('/tmp/detectr'), 'scratch_path')
    try:
        for path in (parent, *parent.parents):
            require(not path.is_symlink(), 'scratch_symlink')
            if path.is_relative_to('/tmp/detectr'):
                require(path.is_dir() and path.stat().st_uid == os.getuid()
                        and path.stat().st_mode & 0o022 == 0, 'scratch_owner')
        return parent
    except OSError as error:
        raise TriageError('scratch_unavailable') from error


def snapshot(ref, destination, limit, executable=False):
    """Hash and copy the same bounded stream; execute only the private snapshot."""
    try:
        fd = os.open(ref['path'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            metadata = os.fstat(source.fileno())
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= limit, 'artifact_limit')
            hasher, size = hashlib.sha256(), 0
            with destination.open('xb') as target:
                while chunk := source.read(min(65536, limit + 1 - size)):
                    size += len(chunk)
                    require(size <= limit, 'artifact_limit')
                    hasher.update(chunk)
                    target.write(chunk)
            require(sha(ref['sha256']) and hasher.hexdigest() == ref['sha256'], 'digest')
            destination.chmod(0o500 if executable else 0o400)
    except OSError as error:
        raise TriageError('artifact_unavailable') from error


def process(argv, data, directory, timeout, output_limit):
    """Drain both pipes and feed stdin under one wall deadline; always kill/reap."""
    require(timeout > 0, 'deadline')
    deadline = time.monotonic() + timeout
    try:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, cwd=directory, env={}, start_new_session=True)
    except OSError as error:
        raise TriageError('runtime_unavailable') from error
    output, errors, offset = bytearray(), bytearray(), 0
    try:
        with selectors.DefaultSelector() as selector:
            for stream in (child.stdin, child.stdout, child.stderr):
                os.set_blocking(stream.fileno(), False)
            selector.register(child.stdout, selectors.EVENT_READ, output)
            selector.register(child.stderr, selectors.EVENT_READ, errors)
            if data:
                selector.register(child.stdin, selectors.EVENT_WRITE, None)
            else:
                child.stdin.close()
            exited = None
            while selector.get_map() or exited is None:
                # Observe without reaping: keep our PID reserved until group cleanup.
                exited = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                remaining = deadline - time.monotonic()
                require(remaining > 0, 'deadline')
                for key, _ in selector.select(min(remaining, .05)):
                    if key.fileobj is child.stdin:
                        try:
                            offset += os.write(child.stdin.fileno(), data[offset:offset+4096])
                        except BrokenPipeError:
                            offset = len(data)
                        if offset == len(data):
                            selector.unregister(child.stdin)
                            child.stdin.close()
                    else:
                        chunk = os.read(key.fd, 4096)
                        if not chunk:
                            selector.unregister(key.fileobj)
                        else:
                            require(len(output) + len(errors) + len(chunk) <= output_limit, 'output_limit')
                            key.data.extend(chunk)
            if exited.si_code != os.CLD_EXITED or exited.si_status != 0:
                code = exited.si_status if exited.si_code == os.CLD_EXITED else -exited.si_status
                raise TriageError('runtime_failed') from subprocess.CalledProcessError(
                    code, argv, bytes(output), bytes(errors))
            return bytes(output)
    except OSError as error:
        raise TriageError('runtime_io') from error
    finally:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()
        for stream in (child.stdin, child.stdout, child.stderr):
            stream.close()


def check_component(inspector, component, directory, timeout):
    deadline = time.monotonic() + timeout
    with component.open('rb') as source:
        require(source.read(8) == b'\0asm\x0d\0\x01\0', 'component_required')
    raw = process([str(inspector), 'component', 'wit', '--json', str(component)],
                  b'', directory, timeout, MAX_OUTPUT)
    wit = decode(raw, MAX_OUTPUT)
    try:
        require(len(wit['worlds']) == 1, 'wasi_03_required')
        world = wit['worlds'][0]

        def interface(key, item):
            index = item['interface']['id']
            require(key == f'interface-{index}', 'component_interface')
            value = wit['interfaces'][index]
            return value, wit['packages'][value['package']]['name']

        require(len(world['exports']) == 1, 'wasi_03_required')
        key, item = next(iter(world['exports'].items()))
        value, package = interface(key, item)
        require(package == 'wasi:cli@0.3.0' and value['name'] == 'run'
                and value['types'] == {} and set(value['functions']) == {'run'}, 'wasi_03_required')
        function = value['functions']['run']
        require(function['kind'] == 'async-freestanding' and function['params'] == []
                and wit['types'][function['result']]['kind'] == {'result': {'ok': None, 'err': None}},
                'wasi_03_required')
        for key, item in world['imports'].items():
            _, package = interface(key, item)
            require(package in {'wasi:cli@0.3.0', 'wasi:clocks@0.3.0', 'wasi:filesystem@0.3.0',
                                'wasi:random@0.3.0', 'wasi:sockets@0.3.0'}, 'component_import')
    except (KeyError, IndexError, TypeError, StopIteration) as error:
        raise TriageError('component_interface') from error

    # WIT extraction omits non-WIT imports and also accepts type-only packages.
    # Validate the actual binary against the admitted world before instantiation.
    text = process([str(inspector), 'component', 'wit', str(component)], b'', directory,
                   deadline - time.monotonic(), MAX_OUTPUT)
    world_path = Path(directory) / 'admitted.wit'
    with world_path.open('xb') as destination:
        destination.write(text)
    try:
        process([str(inspector), 'component', 'targets', str(world_path), str(component)],
                b'', directory, deadline - time.monotonic(), MAX_OUTPUT)
    except TriageError as error:
        if str(error) == 'runtime_failed':
            raise TriageError('component_interface') from error
        raise


def execute(config, task_bytes, directory):
    started = time.monotonic()
    budget = config['limits']['timeout_ms'] / 1000
    paths = {name: Path(directory)/name for name in ('component', 'runtime', 'inspector')}
    for name, path in paths.items():
        snapshot(config[name], path, MAX_COMPONENT if name == 'component' else MAX_TOOL,
                 executable=name != 'component')
    remaining = lambda: budget - (time.monotonic() - started)
    check_component(paths['inspector'], paths['component'], directory, remaining())
    limits = config['limits']
    wasm = (f"fuel={limits['fuel']},max-memory-size={limits['memory_bytes']},"
            f"timeout={limits['timeout_ms']}ms,max-memories=1,max-tables=8,"
            "max-table-elements=16384,max-instances=32,trap-on-grow-failure=y,"
            "unknown-imports-trap=n,unknown-imports-default=n")
    wasi = ('p3=y,cli=y,http=n,nn=n,threads=n,config=n,keyvalue=n,tls=n,'
            'inherit-network=n,allow-ip-name-lookup=n,tcp=n,udp=n,inherit-env=n,'
            'max-resources=128,max-component-handles=256,hostcall-fuel=1048576')
    return process([str(paths['runtime']), 'run', '-C', 'cache=n,parallel-compilation=n',
                    '-W', wasm, '-S', wasi, str(paths['component'])],
                   task_bytes, directory, remaining(), MAX_OUTPUT)


def run(config_bytes, config_pin, load_task, scratch_parent):
    config = decode(config_bytes, 16384)
    verify(config_bytes, config_pin)
    validate_config(config)
    result = {'format': 'detectr.triage-result/1', 'config_sha256': config_pin,
              'outcome': 'disabled', 'execution_authorized': False}
    if not config['enabled']:
        return result
    require(sys.platform == 'linux', 'unsupported_host')
    task_bytes, task_pin = load_task()
    task = decode(task_bytes, MAX_TASK)
    verify(task_bytes, task_pin)
    validate_task(task)
    try:
        with tempfile.TemporaryDirectory(prefix='triage-', dir=owned_parent(scratch_parent)) as directory:
            output = execute(config, task_bytes, directory)
    except OSError as error:
        raise TriageError('scratch_unavailable') from error
    proposal = decode(output, MAX_OUTPUT)
    validate_proposal(proposal, task)
    result.update(outcome='proposed', task_sha256=task_pin, component_sha256=config['component']['sha256'],
                  sandbox='wasi-0.3', proposal_sha256=hashlib.sha256(
                      json.dumps(proposal, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest(), proposal=proposal)
    return result


def read_file(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), 'input_file')
            data = source.read(limit + 1)
        require(len(data) <= limit, 'input_limit')
        return data
    except OSError as error:
        raise TriageError('input_unavailable') from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--config-sha256', required=True)
    parser.add_argument('--task')
    parser.add_argument('--task-sha256')
    parser.add_argument('--scratch-parent', default='/tmp/detectr')
    args = parser.parse_args()
    try:
        def load_task():
            require(args.task is not None and args.task_sha256 is not None, 'task_required')
            return read_file(args.task, MAX_TASK), args.task_sha256
        result = run(read_file(args.config, 16384), args.config_sha256, load_task, args.scratch_parent)
        print(json.dumps(result, separators=(',', ':'), allow_nan=False))
        return 0
    except TriageError as error:
        print(json.dumps({'format': 'detectr.triage-error/1', 'code': str(error)}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
