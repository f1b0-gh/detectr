"""Contract tests run without optional model dependencies."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import subprocess
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import worker

FIXTURES = Path(__file__).parent / "fixtures"


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((FIXTURES / "deployment.json").read_bytes())
        self.manifest["checkpoint"]["path"] = str(FIXTURES / "checkpoint.fixture")
        self.wire = json.loads((FIXTURES / "wire.json").read_bytes())

    def engine(self, manifest, payload, checkpoint):
        self.assertEqual(checkpoint.read(), b"not a model\n")
        self.assertEqual(payload["query"][0]["cmdline_len"], 8)
        return {"task": "classification", "columns": ["benign", "suspicious"],
                "predictions": [[0.25, 0.75]], "rows": 1, "elapsed_ms": 2.5,
                "device": "cpu", "model_size": "small"}

    def run_wire(self, wire=None, engine=None, **kwargs):
        return worker.execute(json.dumps(wire or self.wire).encode(), self.manifest,
                              engine or self.engine, **kwargs)

    def test_bound_response(self):
        result = json.loads(self.run_wire())
        self.assertEqual(result["format"], "detectr.advice-response/2")
        self.assertEqual(result["candidate_ids"], ["c" * 64])
        self.assertEqual(result["request_sha256"], "a" * 64)
        self.assertEqual(result["profile_sha256"], "b" * 64)
        self.assertEqual(result["model_revision"], "fixture-revision")
        self.assertEqual(result["result"]["predictions"], [[0.25, 0.75]])

    def test_identity_and_schema_rejected_before_engine(self):
        for key, value in [("device", "cuda"), ("model_size", "large"),
                           ("model_revision", "other"), ("profile_sha256", "d" * 64),
                           ("resource_server", "other"), ("format", "detectr.advice-wire/1"),
                           ("candidate_ids", ["c" * 64, "c" * 64]),
                           ("execution_authorized", True), ("extra", 1)]:
            with self.subTest(key=key):
                wire = copy.deepcopy(self.wire)
                wire[key] = value
                with self.assertRaises(worker.AdapterError):
                    self.run_wire(wire, lambda *_: self.fail("engine invoked"))

    def test_no_candidates_never_loads_model(self):
        self.wire.update(payload=None, candidate_ids=[], outcome="no_candidates")
        with self.assertRaisesRegex(worker.AdapterError, "no_candidates"):
            self.run_wire(engine=lambda *_: self.fail("engine invoked"))

    def test_features_and_labels_rejected(self):
        for key, value in [("cmdline_len", True), ("n_args", 9),
                           ("cmdline_entropy", 5), ("is_office", 1),
                           ("is_script_host", None), ("extra", 0)]:
            with self.subTest(key=key):
                wire = copy.deepcopy(self.wire)
                wire["payload"]["query"][0][key] = value
                with self.assertRaises(worker.AdapterError):
                    self.run_wire(wire, lambda *_: self.fail("engine invoked"))
        self.wire["payload"]["context"][1]["label"] = "benign"
        with self.assertRaises(worker.AdapterError):
            self.run_wire(engine=lambda *_: self.fail("engine invoked"))

    def test_strict_json_and_bounds(self):
        for raw in [b'{"x":1,"x":2}', b'{"x":NaN}', b'{} {}',
                    b'[' * 40 + b'0' + b']' * 40, b'\xff']:
            with self.subTest(raw=raw):
                with self.assertRaises(worker.AdapterError):
                    worker.decode(raw, 1024)
        with self.assertRaises(worker.AdapterError):
            worker.read_bounded(io.BytesIO(b"12345"), 4)
        with self.assertRaises(worker.AdapterError):
            self.run_wire(max_output_bytes=10)

    def test_large_numeric_and_surrogate_input_fail_as_contract_errors(self):
        for value in (10 ** 1000, "\ud800"):
            self.wire["payload"]["query"][0]["cmdline_entropy"] = value
            with self.assertRaises(worker.AdapterError):
                self.run_wire()
        self.wire["classes"][0] = "\ud800"
        with self.assertRaises(worker.AdapterError):
            self.run_wire()

    def test_target_with_spaces_is_valid(self):
        self.wire["payload"]["target"] = "risk label"
        for row in self.wire["payload"]["context"]:
            row["risk label"] = row.pop("label")
        self.assertEqual(json.loads(self.run_wire())["result"]["rows"], 1)

    def test_control_and_blank_text_is_refused(self):
        for value in ("  ", "risk\u0085label"):
            self.wire["classes"][0] = value
            self.wire["payload"]["context"][0]["label"] = value
            def with_label(*args):
                result = self.engine(*args)
                result["columns"][0] = value
                return result
            with self.subTest(value=value), self.assertRaises(worker.AdapterError):
                self.run_wire(engine=with_label)

    def test_row_limits_fail_before_engine(self):
        for field, count in (("context", 513), ("query", 129)):
            wire = copy.deepcopy(self.wire)
            wire["payload"][field] = [wire["payload"][field][0]] * count
            with self.subTest(field=field), self.assertRaises(worker.AdapterError):
                self.run_wire(wire, lambda *_: self.fail("engine invoked"))

    def test_order_is_preserved_for_two_candidates(self):
        self.wire["candidate_ids"] = ["d" * 64, "c" * 64]
        row = self.wire["payload"]["query"][0]
        self.wire["payload"]["query"] = [dict(row, cmdline_len=24), dict(row)]

        def two(manifest, payload, checkpoint):
            self.assertEqual(checkpoint.read(), b"not a model\n")
            probabilities = [row["cmdline_len"] / 32 for row in payload["query"]]
            return {"task": "classification", "columns": ["benign", "suspicious"],
                    "predictions": [[p, 1 - p] for p in probabilities],
                    "rows": len(probabilities), "elapsed_ms": 2.5,
                    "device": "cpu", "model_size": "small"}

        result = json.loads(self.run_wire(engine=two))
        self.assertEqual(result["candidate_ids"], ["d" * 64, "c" * 64])
        self.assertEqual(list(zip(result["candidate_ids"], result["result"]["predictions"])),
                         [("d" * 64, [0.75, 0.25]), ("c" * 64, [0.25, 0.75])])

    def test_bad_checkpoint_prevents_inference(self):
        self.manifest["checkpoint"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(worker.AdapterError, "checkpoint"):
            self.run_wire(engine=lambda *_: self.fail("engine invoked"))

    def test_model_errors_preserve_cause(self):
        def failed(*_):
            raise RuntimeError("inference failed")
        with self.assertRaises(worker.AdapterError) as failure:
            self.run_wire(engine=failed)
        self.assertIsInstance(failure.exception.__cause__, RuntimeError)

    def test_engine_io_error_is_not_mislabeled_as_checkpoint_io(self):
        streams = []
        def failed(manifest, payload, checkpoint):
            streams.append(checkpoint)
            raise FileNotFoundError("inference scratch unavailable")
        with self.assertRaises(worker.AdapterError) as failure:
            self.run_wire(engine=failed)
        self.assertEqual(str(failure.exception), "inference_failed")
        self.assertIsInstance(failure.exception.__cause__, FileNotFoundError)
        self.assertTrue(streams[0].closed)

    def test_invalid_model_result_is_not_emitted(self):
        for key, value in [("predictions", [[0.4, 0.7]]), ("rows", 0),
                           ("columns", ["benign", "benign"]), ("device", "cuda"),
                           ("elapsed_ms", float("nan"))]:
            def bad(*args):
                result = self.engine(*args)
                result[key] = value
                return result
            with self.subTest(key=key), self.assertRaises(worker.AdapterError):
                self.run_wire(engine=bad)

    def test_manifest_pin_and_software_drift(self):
        raw = json.dumps(self.manifest).encode()
        accepted = hashlib.sha256(raw).hexdigest()
        self.assertEqual(worker.admit_manifest(raw, accepted), self.manifest)
        with self.assertRaises(worker.AdapterError):
            worker.admit_manifest(raw + b" ", accepted)
        inventory = self.manifest["software"]["distributions"]
        worker.verify_software(self.manifest, inventory, "3.12.0")
        with self.assertRaises(worker.AdapterError):
            worker.verify_software(self.manifest, dict(inventory, torch="different"), "3.12.0")
        with self.assertRaises(worker.AdapterError):
            worker.verify_software(self.manifest, dict(inventory, unexpected="1"), "3.12.0")

    def test_cli_rejects_manifest_without_emitting_response(self):
        completed = subprocess.run(
            [sys.executable, str(Path(worker.__file__)), "--manifest",
             str(FIXTURES / "deployment.json"), "--manifest-sha256", "0" * 64],
            input=b"{}", capture_output=True, timeout=5, check=False)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")
        self.assertEqual(json.loads(completed.stderr)["error"], "manifest_pin")


if __name__ == "__main__":
    unittest.main()
