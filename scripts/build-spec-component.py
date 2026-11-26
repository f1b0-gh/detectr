#!/usr/bin/env python3
"""Build the shared Detectr WASI qualification adapter and record declared sources."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = "nightly-2026-10-29"
TARGET = "wasm32-unknown-unknown"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def owned_directory(path):
    path = path.absolute()
    if ".." in path.parts or not path.is_relative_to("/tmp/detectr"):
        raise ValueError("build directory must be under /tmp/detectr")
    for parent in [*reversed(path.parents), path]:
        if parent.is_symlink():
            raise ValueError("symlink build ancestor")
    if not path.is_dir() or path.stat().st_uid != os.getuid():
        raise ValueError("build directory must already exist and belong to this user")
    return path


def sources(metadata):
    result = {}
    for package in metadata["packages"]:
        if package["source"] is not None:
            continue  # Registry packages are retained by lock identity/checksum.
        manifest = Path(package["manifest_path"])
        directory = manifest.parent
        paths = [manifest]
        paths += [p for p in (directory / "src").rglob("*") if p.is_file()]
        for target in package["targets"]:
            path = Path(target["src_path"])
            if path.is_file():
                paths.append(path)
        for name in ["build.rs", "guest.rs", "Cargo.lock"]:
            if (directory / name).is_file():
                paths.append(directory / name)
        for path in paths:
            if path.is_symlink():
                raise ValueError("symlink source")
            key = package["name"] + "/" + str(path.relative_to(directory))
            result[key] = digest(path.read_bytes())
    return dict(sorted(result.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=["guard", "runtime"], default="guard")
    parser.add_argument("--component-profile", choices=["standard-v1", "bounded-analysis-v1"], default="standard-v1",
                        help="artifact size contract to check; execution still needs explicit host approval")
    parser.add_argument("--measure-only", action="store_true",
                        help="retain the component for measurement even if it exceeds the current worker artifact limit")
    args = parser.parse_args()
    build = owned_directory(args.build_dir)
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("output must not exist")
    compiler_tmp = build / "compiler-tmp"
    compiler_tmp.mkdir(mode=0o700, exist_ok=True)
    owned_directory(compiler_tmp)
    env = dict(os.environ, CARGO_TARGET_DIR=str(build / "guest"),
               CARGO_BUILD_JOBS="4", TMPDIR=str(compiler_tmp))
    command = ["cargo", "+" + TOOLCHAIN]
    manifest = str(ROOT / "spec-guest/Cargo.toml")
    features = ["--features", "runtime-profiles"] if args.profile == "runtime" else []
    raw = subprocess.check_output(command + ["metadata", "--locked", "--format-version", "1",
                                  "--manifest-path", manifest, "--filter-platform", TARGET] + features,
                                  env=env, timeout=120)
    metadata = json.loads(raw)
    before = sources(metadata)
    (build / f"{args.profile}-sources-before.json").write_text(json.dumps(before, indent=2) + "\n")
    started = time.monotonic()
    subprocess.run(command + ["build", "--locked", "--release", "--target", TARGET,
                               "--manifest-path", manifest] + features, env=env, check=True, timeout=1200)
    build_seconds = time.monotonic() - started
    after = sources(metadata)
    if after != before:
        (build / f"{args.profile}-source-drift.json").write_text(json.dumps({
            "changed": [name for name in sorted(set(before) | set(after))
                        if before.get(name) != after.get(name)],
            "before": before, "after": after,
        }, indent=2) + "\n")
        raise ValueError("declared source changed while building")
    artifact = build / "guest" / TARGET / "release/detectr_spec_guest.wasm"
    # The lo-spec target is the async component ABI. No WASI system imports are
    # needed: the shared matcher/guard is a finite computation over supplied data.
    component = build / "detectr-spec.wasm"
    subprocess.run(["wasm-tools", "component", "new", str(artifact), "-o", str(component)],
                   env=env, check=True, timeout=120)
    subprocess.run(["wasm-tools", "validate", "--features", "all", str(component)],
                   env=env, check=True, timeout=120)
    data = component.read_bytes()
    artifact_limit = (2 if args.component_profile == "standard-v1" else 4) * 1024 * 1024
    within_artifact_limit = len(data) <= artifact_limit
    if not within_artifact_limit and not args.measure_only:
        raise ValueError(f"component exceeds {args.component_profile}'s {artifact_limit}-byte artifact limit")
    record = {
        "format": "detectr.spec-implementation/1",
        "profile": "detectr.guard-spec-observation/1" if args.profile == "guard" else "detectr.runtime-specification/1",
        "target": TARGET, "lo_spec_target": "wasip3", "toolchain": TOOLCHAIN,
        "component_encoder": subprocess.check_output(["wasm-tools", "--version"], text=True).strip(), "component_sha256": digest(data),
        "guest_lock_sha256": digest((ROOT / "spec-guest/Cargo.lock").read_bytes()),
        "sources": before,
        "dependency_lock_scope": "Registry identities/checksums come from the guest lock; local declared source hashes are recorded. This is not hermetic build attestation.",
    }
    args.output.mkdir(mode=0o700)
    (args.output / "detectr-spec.wasm").write_bytes(data)
    (args.output / "implementation.json").write_text(json.dumps(record, indent=2) + "\n")
    shutil.copyfile(ROOT / "spec-guest/Cargo.lock", args.output / "Cargo.lock")
    (args.output / "measurement.json").write_text(json.dumps({
        "profile": args.profile, "cargo_build_seconds": build_seconds,
        "component_profile": args.component_profile, "artifact_limit_bytes": artifact_limit,
        "component_bytes": len(data), "within_current_artifact_limit": within_artifact_limit,
        "execution_measured": False, "qualification_claimed": False,
    }, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "component_sha256": record["component_sha256"],
                      "bytes": len(data)}))


if __name__ == "__main__":
    main()
