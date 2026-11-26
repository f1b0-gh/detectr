#!/usr/bin/env python3
"""Test draft provenance only; does not execute or qualify the runtime component.

Run: python3 -B -m unittest discover -s scripts -p 'test_prepare_runtime_specs.py'
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def preserved_json(value):
    # Deliberately preserve the object order read from the emitted fence. Sorting
    # here would hide the regression: the component receives that emitted order.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def owned_directory(path):
    metadata = path.lstat()
    if path.is_symlink() or not path.is_dir() or metadata.st_uid != os.getuid():
        raise ValueError(f"expected owned nonsymlink directory: {path}")


class RuntimeDraftProvenance(unittest.TestCase):
    def test_emitted_input_bytes_and_expanded_manifest_retain_authored_cases(self):
        parent = Path(os.environ.get("DETECTR_TEST_ROOT", "/tmp/detectr"))
        parent.mkdir(exist_ok=True)
        owned_directory(parent)
        with tempfile.TemporaryDirectory(prefix="runtime-draft-test-", dir=parent) as directory:
            run = Path(directory)
            owned_directory(run)
            component = run / "component"
            component.mkdir()
            # These bytes exercise generator custody only, never worker execution.
            component_bytes = b"synthetic test component; not executable WASM"
            lock_bytes = b"synthetic test guest lock"
            (component / "detectr-spec.wasm").write_bytes(component_bytes)
            (component / "Cargo.lock").write_bytes(lock_bytes)
            record_bytes = preserved_json({
                "format": "detectr.spec-implementation/1",
                "profile": "detectr.runtime-specification/1",
                "component_sha256": sha(component_bytes),
                "guest_lock_sha256": sha(lock_bytes),
            })
            (component / "implementation.json").write_bytes(record_bytes)
            output = run / "specs"
            result = subprocess.run([
                sys.executable, "-B", str(ROOT / "scripts/prepare-runtime-specs.py"),
                "--component", str(component), "--output", str(output),
            ], capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertFalse(summary["baseline_accepted"])
            self.assertFalse(summary["qualification_claimed"])
            fixtures = ROOT / "examples/specification-profiles"
            names = json.loads((fixtures / "cases.json").read_text())["cases"]
            self.assertEqual(summary["cases"], len(names))
            manifest = json.loads((output / "references/cases.json").read_text())
            self.assertEqual(manifest["format"], "detectr.runtime-cases/1")
            markdown = (output / "cases.md").read_text()
            # Inspect this generator's literal fence template, not general
            # Markdown interpretation. lo-spec remains the execution authority.
            fences = list(re.finditer(r"^```lo-spec\n(.*?)\n```$", markdown,
                                      flags=re.MULTILINE | re.DOTALL))
            self.assertEqual(len(fences), len(names))
            expanded = []
            actual_names = []
            for fence in fences:
                case = json.loads(fence.group(1))
                name = case["id"]
                actual_names.append(name)
                target = case["targets"]["wasip3"]
                expanded.append({**target, "id": name, "target": "wasip3",
                                 "source": "cases.md", "line": markdown.count("\n", 0, fence.start()) + 1})
                with self.subTest(case=name):
                    observed_input = target["input"]
                    expected = target["expect"]
                    self.assertEqual(sha(preserved_json(observed_input)), expected["input_sha256"],
                                     "emitted input order differs from the declared byte identity")
                    self.assertEqual(observed_input["implementation_sha256"], sha(record_bytes))
                    self.assertEqual(expected["implementation_sha256"], sha(record_bytes))
                    authored_input = json.loads((fixtures / (name + ".json")).read_text())
                    authored_expected = json.loads((fixtures / (name + ".expected.json")).read_text())
                    # The only permitted changes are the declared provenance.
                    authored_input["implementation_sha256"] = sha(record_bytes)
                    authored_expected["implementation_sha256"] = sha(record_bytes)
                    authored_expected["input_sha256"] = expected["input_sha256"]
                    self.assertEqual(observed_input, authored_input)
                    self.assertEqual(expected, authored_expected)
            self.assertEqual(actual_names, names)
            self.assertEqual(manifest["cases"], expanded,
                             "retained cases must match the emitted cases and actual fence locations")
            self.assertEqual((output / "references/implementation.json").read_bytes(), record_bytes)
            self.assertEqual((output / "references/detectr-spec.wasm").read_bytes(), component_bytes)
            self.assertEqual((output / "references/Cargo.lock").read_bytes(), lock_bytes)


if __name__ == "__main__":
    unittest.main()
