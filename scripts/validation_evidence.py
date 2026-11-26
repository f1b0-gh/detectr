"""Bounded identity inventory for validation; hashes contents without retaining them."""
import hashlib
import json
import os
import tomllib
from pathlib import Path
import shutil
import subprocess

ROOT_FILES = ('Cargo.toml','Cargo.lock','rust-toolchain.toml','build.rs')
EXCLUDED = {'target','local','.git','__pycache__'}

def file_identity(path):
    digest=hashlib.sha256()
    with Path(path).open('rb') as stream:
        while chunk := stream.read(1024*1024):
            digest.update(chunk)
    return {'sha256':digest.hexdigest(),'bytes':Path(path).stat().st_size}

def tree_files(folder):
    if folder.is_symlink():raise ValueError(f'symlinked source: {folder}')
    for directory, dirs, names in os.walk(folder, followlinks=False):
        dirs[:]=sorted(d for d in dirs if d not in EXCLUDED)
        for name in dirs+sorted(names):
            path=Path(directory)/name
            if path.is_symlink():raise ValueError(f'symlinked source: {path}')
        for name in sorted(names):yield Path(directory)/name

def inventory(root, dependencies=(), external_inputs=None):
    files={}
    def add(key,path):
        if path.is_symlink():raise ValueError(f'symlinked source: {path}')
        if not path.is_file():return
        if len(files)>=16384:raise ValueError('source inventory file limit exceeded')
        if key in files:raise ValueError('duplicate inventory identity')
        files[key]=file_identity(path)
    for label,base in [('detectr',Path(root)),*dependencies]:
        prefix='' if label=='detectr' else f'dependencies/{label}/'
        if label!='detectr':
            files[prefix+'resolved']={'path':str(base.resolve())}
            base=base.resolve()
        # Include package assets used by include_str!/include_bytes!, not just src.
        for path in tree_files(base):add(prefix+str(path.relative_to(base)),path)
        # Path crates may inherit dependency versions/lints from a sibling workspace.
        for parent in base.parents:
            manifest=parent/'Cargo.toml'
            if manifest.is_file():
                with manifest.open('rb') as stream:document=tomllib.load(stream)
                if 'workspace' in document:
                    for name in ROOT_FILES:add(prefix+'workspace/'+name,parent/name)
                    break
    for label,path in (external_inputs or {}).items():
        path=Path(path)
        if not path.exists():raise ValueError(f'missing bound input: {label}')
        files[f'inputs/{label}/resolved']={'path':str(path.resolve())}
        path=path.resolve()
        if path.is_dir():
            for child in tree_files(path):add(f'inputs/{label}/{child.relative_to(path)}',child)
        else:add(f'inputs/{label}',path)
    encoded=json.dumps(files,sort_keys=True,separators=(',',':')).encode()
    return {'sha256':hashlib.sha256(encoded).hexdigest(),'files':files}

def path_dependencies(root):
    command=['cargo','metadata','--offline','--locked','--format-version','1','--manifest-path',str(Path(root)/'Cargo.toml')]
    metadata=json.loads(subprocess.check_output(command,timeout=120))
    own=(Path(root)/'Cargo.toml').resolve()
    return [(p['name']+'-'+p['version'],Path(p['manifest_path']).parent) for p in metadata['packages']
            if p['source'] is None and Path(p['manifest_path']).resolve()!=own]

def tool_identity(executable):
    path=Path(shutil.which(str(executable)) or executable).resolve()
    return str(path),file_identity(path)

def versions():
    result={}
    for tool in ['cargo','rustc']:
        result[tool]=subprocess.check_output([tool,'--version'],text=True,timeout=30).strip()
    return result
