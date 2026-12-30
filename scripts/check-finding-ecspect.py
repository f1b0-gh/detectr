"""Qualify emitted finding documents with ECSpect-next's native dataset validator."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

DATASET = "datasets/detect/native_matches"
SELECTION = "sigma_match"
SOURCE = Path(__file__).resolve().parents[1] / "finding-contract/native_matches.ncl"
MAX_ITEMS = 4096
MAX_BYTES = MAX_ITEMS * (8192 + 1) + 2


def unique_fields(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate publication field: {name!r}")
        result[name] = value
    return result


def extend_catalogue(source, stage):
    # Keep Nickel's existing relative imports and the SDK's source fingerprints.
    for area in ("catalogue", "reference", "correspondences", "crates/ecspect-core/reference"):
        shutil.copytree(source / area, stage / area, symlinks=True)
    catalogue = stage / "catalogue"
    manifest = catalogue / "manifest.ncl"
    original = catalogue / "detectr-original-manifest.ncl"
    dataset = catalogue / "datasets/detect/native_matches.ncl"
    if original.exists() or dataset.exists():
        raise ValueError("the selected catalogue already defines the qualification input")
    manifest.rename(original)
    shutil.copyfile(SOURCE, dataset)
    manifest.write_text(
        'let base = import "detectr-original-manifest.ncl" in\n'
        'base & { entries | force = base.entries @ [{\n'
        f'  id = "{DATASET}", kind = "dataset_config",\n'
        '  module = "datasets/detect/native_matches.ncl",\n'
        '}] }\n',
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("publications", type=Path, help="nonempty finding-publications output")
    parser.add_argument("--catalogue", type=Path, required=True, help="trusted ecspect-next checkout")
    parser.add_argument("--ecspect", type=Path, required=True, help="CLI built from that checkout")
    args = parser.parse_args()
    scratch = Path("/tmp/detectr")
    scratch.mkdir(mode=0o700, exist_ok=True)
    if scratch != scratch.resolve() or scratch.stat().st_uid != os.getuid():
        parser.error("scratch root must be owned and free of symlinks")
    with args.publications.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        parser.error("publication input exceeds the delivery limit")
    rows = json.loads(data, object_pairs_hook=unique_fields)
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ITEMS:
        parser.error("expected 1–4096 published findings")
    with tempfile.TemporaryDirectory(prefix="ecspect-findings-", dir=scratch) as path:
        stage = Path(path)
        events = stage / "events.ndjson"
        with events.open("w", encoding="utf-8") as out:
            for row in rows:
                if row["format"] != "detectr.finding-publication/1" or row["kind"] != "finding":
                    parser.error("expected a native finding publication")
                print(json.dumps(row["event"], ensure_ascii=False, allow_nan=False), file=out)
        extend_catalogue(args.catalogue.resolve(strict=True), stage)
        return subprocess.run([
            args.ecspect.resolve(strict=True), "check-data", stage, "release", DATASET, SELECTION, events,
        ], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
