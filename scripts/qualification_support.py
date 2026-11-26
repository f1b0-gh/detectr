"""Owned qualification fixture helpers. No services are started at import time."""
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

DEFAULT_DATA_BUDGET = 1_000_000_000
RESERVATION_BYTES = 16 * 1024 * 1024

def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180, **kwargs)
    if result.returncode:
        raise RuntimeError(f"qualification command failed: {args[0]}: {result.stderr[-4000:]}\n{result.stdout[-4000:]}")
    return result.stdout


def require_budget(used, budget):
    if used < 0 or budget <= 0 or used > budget:
        raise ValueError('fixture exceeds declared data budget')


def owned_s3_host(catalog_url):
    """Resolve only the network attached to this invocation's Antalya fixture."""
    owner = os.environ['ANTALYA_TEST_CONTAINER']
    if not owner.startswith('antalya-rs-') or not all(c.isalnum() or c == '-' for c in owner):
        raise ValueError('expected owned Antalya fixture')
    host = urlsplit(catalog_url).hostname
    if not host:
        raise ValueError('missing fixture catalog host')

    def networks(name):
        return json.loads(run(['docker', 'inspect', name, '--format',
                               '{{json .NetworkSettings.Networks}}']))

    candidates = [name for name in networks(owner) if name.startswith('rsigma-ice-')]
    if len(candidates) != 1:
        raise ValueError('ambiguous owned fixture network')
    network = candidates[0]
    if networks(network + '-catalog').get(network, {}).get('IPAddress') != host:
        raise ValueError('catalog does not belong to owned fixture')
    storage = networks(network + '-s3')
    if set(storage) != {network} or not storage[network].get('IPAddress'):
        raise ValueError('S3 does not belong to owned fixture network')
    return storage[network]['IPAddress']



def owned_directory(path, *, empty=False):
    path = Path(path).absolute()
    if '..' in path.parts:
        raise ValueError('parent traversal in work directory')
    for parent in [*reversed(path.parents), path]:
        if parent.is_symlink():
            raise ValueError('symlinked work directory or ancestor')
    if not path.is_dir() or path.stat().st_uid != os.getuid():
        raise ValueError('expected existing owned directory')
    if empty and any(path.iterdir()):
        raise ValueError('expected empty work directory')
    return path


def local_bytes(path):
    total = 0
    for entry in Path(path).rglob('*'):
        if entry.is_symlink():
            raise ValueError('symlink in fixture data')
        if entry.is_file():
            total += entry.stat().st_size
    return total


def catalog_fixture(catalog_url):
    # Installed by the caller's external qualification environment, not by us.
    import pyarrow.fs as fs
    from pyiceberg.catalog import load_catalog
    host = owned_s3_host(catalog_url)
    os.environ['NO_PROXY'] = '*'
    os.environ['no_proxy'] = '*'
    catalog = load_catalog('qualification', type='rest', uri=catalog_url.split('/v1/')[0],
        token='rsigma-fixture-token', warehouse='s3://warehouse',
        **{'s3.endpoint':f'http://{host}:9000','s3.access-key-id':'rsigmaprobe',
           's3.secret-access-key':'rsigmaprobe-secret','s3.region':'us-east-1'})
    storage = fs.S3FileSystem(access_key='rsigmaprobe',secret_key='rsigmaprobe-secret',
        endpoint_override=f'{host}:9000',scheme='http',region='us-east-1')
    return catalog, storage


def fixture_bytes(storage, work):
    import pyarrow.fs as fs
    return local_bytes(work) + sum(f.size for f in storage.get_file_info(
        fs.FileSelector('warehouse',recursive=True)) if f.type == fs.FileType.File)
