#!/usr/bin/env python3
"""Prepare an unqualified lo-spec draft from independently declared examples.

Does not run Detectr, record a baseline or accept a report. The generated binding
requires explicit bounded-analysis-v1 approval from the lo-spec host.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path, limit=8 * 1024 * 1024):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file: {path}")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file too large: {path}")
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("output must not exist")
    component = read(args.component / "detectr-spec.wasm")
    record_bytes = read(args.component / "implementation.json")
    lock = read(args.component / "Cargo.lock")
    record = json.loads(record_bytes)
    if (record.get("format") != "detectr.spec-implementation/1"
            or record.get("profile") != "detectr.runtime-specification/1"
            or record.get("component_sha256") != digest(component)
            or record.get("guest_lock_sha256") != digest(lock)):
        raise ValueError("runtime component, lock or implementation record mismatch")
    base = ROOT / "examples/specification-profiles"
    inventory = json.loads(read(base / "cases.json", 65536))
    names = inventory.get("cases")
    if (set(inventory) != {"format", "cases"}
            or inventory["format"] != "detectr.specification-examples/1"
            or not isinstance(names, list) or not 1 <= len(names) <= 128
            or any(not isinstance(name, str) or not re.fullmatch(r"[a-z0-9-]+", name) for name in names)
            or len(set(names)) != len(names)):
        raise ValueError("invalid runtime example inventory")
    available = {path.name.removesuffix(".expected.json") for path in base.glob("*.expected.json")}
    if set(names) != available:
        raise ValueError("runtime example inventory differs from retained expectations")
    cases = []
    for name in names:
        value = json.loads(read(base / (name + ".json"), 65536))
        expected = json.loads(read(base / (name + ".expected.json"), 131072))
        if (expected["input_sha256"] != digest(canonical(value))
                or expected["implementation_sha256"] != value["implementation_sha256"]):
            raise ValueError(f"fixture drift: {name}; review its declared expectations")
        # Only provenance fields change. All semantic expectations stay authored.
        value["implementation_sha256"] = digest(record_bytes)
        expected["implementation_sha256"] = digest(record_bytes)
        expected["input_sha256"] = digest(canonical(value))
        cases.append({"id": name, "targets": {"wasip3": {
            "binding": "detectr.runtime", "input": value, "expect": expected}}})
    args.output.mkdir(mode=0o700)
    references = args.output / "references"
    references.mkdir()
    for name, data in [("detectr-spec.wasm", component), ("implementation.json", record_bytes), ("Cargo.lock", lock)]:
        (references / name).write_bytes(data)
    (args.output / "index.md").write_text('---\nokf_version: "0.2"\n---\n\n# Runtime specification draft\n\n'
        'Review the declared expectations, then explicitly select bounded-analysis-v1 when recording the baseline and verifying. This draft is not a qualification report.\n\n'
        '- [Declared cases](cases.md)\n')
    markdown = '---\ntype: Specification\ntitle: "Detectr runtime examples"\n---\n\n'
    expanded = []
    for case in cases:
        markdown += '## ' + case['id'] + '\n\n'
        expanded.append({**case['targets']['wasip3'], "id": case['id'], "target": "wasip3",
                         "source": "cases.md", "line": markdown.count('\n') + 1})
        # lo-spec preserves JSON object order when serializing component input.
        # Emit canonical key order so the guest sees the bytes pinned above.
        markdown += '```lo-spec\n' + json.dumps(case, indent=2, sort_keys=True, ensure_ascii=False) + '\n```\n\n'
    (references / "cases.json").write_text(json.dumps({"format": "detectr.runtime-cases/1", "cases": expanded}, indent=2) + "\n")
    (args.output / "cases.md").write_text(markdown)
    (args.output / "bindings.json").write_text(json.dumps({"format": 1, "bindings": {
        "detectr.runtime": {"target": "wasip3", "component": "references/detectr-spec.wasm", "export": "evaluate", "component_profile": "bounded-analysis-v1"}
    }}, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "cases": len(cases),
                      "baseline_accepted": False, "qualification_claimed": False}))


if __name__ == "__main__":
    main()
