"""Finite optional Kumo worker. Contracts and CLI require only Python stdlib."""
import argparse
import contextlib
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import re
import stat
import sys
import time
import unicodedata

MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
FEATURES = ("cmdline_len", "cmdline_entropy", "n_args", "is_lolbin",
            "is_script_host", "is_office", "is_system_user", "integrity_level")


class AdapterError(Exception):
    """Finite contract or inference failure with the original cause retained."""


def require(condition, code):
    if not condition:
        raise AdapterError(code)


def shape(value, keys, code):
    require(type(value) is dict and set(value) == set(keys.split() if isinstance(keys, str) else keys), code)


def text(value, limit=256):
    try:
        return (isinstance(value, str) and bool(value.strip())
                and len(value.encode("utf-8")) <= limit
                and not any(unicodedata.category(c) == "Cc" for c in value))
    except UnicodeError:
        return False


def sha(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value) is not None


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def number(value, low, high):
    return type(value) in (int, float) and low <= value <= high and math.isfinite(value)


def read_bounded(stream, limit):
    data = stream.read(limit + 1)
    require(len(data) <= limit, "input_limit")
    return data


def decode(data, limit):
    require(len(data) <= limit, "input_limit")

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_key")
            result[key] = value
        return result

    def constant(_):
        raise AdapterError("nonfinite_json")

    try:
        source = data.decode("utf-8")
        depth, quoted, escaped = 0, False, False
        for char in source:
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in "[{":
                depth += 1
                require(depth <= 16, "json_depth")
            elif char in "]}":
                depth -= 1
        return json.loads(source, object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise AdapterError("invalid_json") from error


def validate_manifest(manifest):
    shape(manifest, "format resource_server profile_sha256 model_revision device "
          "model_size checkpoint software threads interop_threads", "manifest_shape")
    require(manifest["format"] == "detectr.kumo-deployment/1", "manifest_format")
    require(text(manifest["resource_server"]) and text(manifest["model_revision"])
            and sha(manifest["profile_sha256"]), "manifest_identity")
    require(manifest["device"] in ("cpu", "cuda")
            and manifest["model_size"] in ("small", "medium", "large"), "manifest_backend")
    require(integer(manifest["threads"], 1, 64)
            and integer(manifest["interop_threads"], 1, 64), "manifest_threads")
    checkpoint = manifest["checkpoint"]
    shape(checkpoint, "path sha256 bytes", "checkpoint_shape")
    require(text(checkpoint["path"], 4096) and Path(checkpoint["path"]).is_absolute()
            and sha(checkpoint["sha256"])
            and integer(checkpoint["bytes"], 1, 1024 ** 3), "checkpoint_manifest")
    software = manifest["software"]
    shape(software, "python distributions", "software_shape")
    pins = software["distributions"]
    require(text(software["python"], 64) and type(pins) is dict and len(pins) <= 512,
            "software_manifest")
    require(all(text(k, 128) and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", k)
                and text(v, 128) for k, v in pins.items()), "software_pins")
    require({"structured-data-models", "torch", "pandas"} <= pins.keys()
            and pins["structured-data-models"] == "0.2.1",
            "unsupported_software")


def admit_manifest(data, accepted_sha256):
    require(sha(accepted_sha256) and hashlib.sha256(data).hexdigest() == accepted_sha256,
            "manifest_pin")
    manifest = decode(data, MAX_MANIFEST_BYTES)
    validate_manifest(manifest)
    return manifest


def verify_software(manifest, inventory=None, python_version=None):
    if inventory is None:
        inventory = {}
        for dist in importlib.metadata.distributions():
            name = re.sub(r"[-_.]+", "-", dist.metadata["Name"]).lower()
            require(name not in inventory, "duplicate_distribution")
            inventory[name] = dist.version
    require((python_version or platform.python_version()) == manifest["software"]["python"]
            and inventory == manifest["software"]["distributions"], "software_drift")


def validate_features(row, target=None):
    shape(row, set(FEATURES) | ({target} if target is not None else set()), "feature_shape")
    for key in FEATURES:
        value = row[key]
        if value is None:
            continue
        if key == "cmdline_entropy":
            valid = number(value, 0, 18)
        else:
            maximum = 262144 if key in ("cmdline_len", "n_args") else (4 if key == "integrity_level" else 1)
            valid = integer(value, 0, maximum)
        require(valid, "feature_range")
    for group in (("cmdline_len", "cmdline_entropy", "n_args"),
                  ("is_lolbin", "is_script_host", "is_office")):
        require(len({row[key] is None for key in group}) == 1, "feature_missingness")
    length = row["cmdline_len"]
    if length is not None:
        require(row["n_args"] <= length
                and row["cmdline_entropy"] <= math.log2(max(length, 1)) + 0.00005
                and (length != 0 or row["cmdline_entropy"] == 0), "feature_consistency")
    require(sum(row[key] == 1 for key in ("is_lolbin", "is_script_host", "is_office")) <= 1,
            "feature_consistency")
    if target is None:
        require(any(row[key] is not None for key in FEATURES), "unobserved_query")


def validate_wire(wire, manifest):
    shape(wire, "format resource_server profile_sha256 request_sha256 model_revision "
          "device model_size classes candidate_ids execution_authorized outcome payload", "wire_shape")
    require(wire["format"] == "detectr.advice-wire/2" and sha(wire["request_sha256"])
            and wire["execution_authorized"] is False, "wire_identity")
    for key in ("resource_server", "profile_sha256", "model_revision", "device", "model_size"):
        require(wire[key] == manifest[key], "deployment_mismatch")
    classes = wire["classes"]
    require(type(classes) is list and 2 <= len(classes) <= 16
            and all(text(c, 64) for c in classes) and len(set(classes)) == len(classes), "classes")
    ids = wire["candidate_ids"]
    require(type(ids) is list and len(ids) <= 128 and all(sha(c) for c in ids)
            and len(set(ids)) == len(ids), "candidate_ids")
    if wire["payload"] is None:
        require(not ids and wire["outcome"] == "no_candidates", "empty_wire")
        raise AdapterError("no_candidates")
    require(ids and wire["outcome"] == "prepared", "wire_outcome")
    payload = wire["payload"]
    shape(payload, "task target num_estimators context query", "payload_shape")
    target = payload["target"]
    require(payload["task"] == "classification" and text(target)
            and target not in FEATURES
            and integer(payload["num_estimators"], 1, 32), "payload")
    require(type(payload["context"]) is list and 2 <= len(payload["context"]) <= 512
            and type(payload["query"]) is list and len(payload["query"]) == len(ids), "row_bounds")
    labels = set()
    for row in payload["context"]:
        validate_features(row, target)
        require(type(row[target]) is str and row[target] in classes, "label")
        labels.add(row[target])
    require(labels == set(classes), "missing_classes")
    for row in payload["query"]:
        validate_features(row)


@contextlib.contextmanager
def verified_checkpoint(manifest):
    checkpoint = manifest["checkpoint"]
    with contextlib.ExitStack() as cleanup:
        try:
            stream = cleanup.enter_context(open(checkpoint["path"], "rb"))
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size == checkpoint["bytes"], "checkpoint_size")
            digest = hashlib.sha256()
            remaining = checkpoint["bytes"]
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                require(bool(chunk), "checkpoint_truncated")
                digest.update(chunk)
                remaining -= len(chunk)
            require(not stream.read(1) and digest.hexdigest() == checkpoint["sha256"], "checkpoint_sha256")
            stream.seek(0)
        except OSError as error:
            raise AdapterError("checkpoint_io") from error
        yield stream


def validate_result(result, wire, manifest):
    shape(result, "task columns predictions rows elapsed_ms device model_size", "result_shape")
    columns = result["columns"]
    require(type(columns) is list and all(type(c) is str for c in columns)
            and len(columns) == len(wire["classes"])
            and set(columns) == set(wire["classes"]), "result_classes")
    require(result["task"] == "classification"
            and integer(result["rows"], 1, 128) and result["rows"] == len(wire["candidate_ids"])
            and number(result["elapsed_ms"], 0, sys.float_info.max)
            and result["device"] == manifest["device"]
            and result["model_size"] == manifest["model_size"], "result_metadata")
    rows = result["predictions"]
    require(type(rows) is list and len(rows) == result["rows"], "result_rows")
    for row in rows:
        require(type(row) is list and len(row) == len(columns)
                and all(number(p, 0, 1) for p in row) and abs(sum(row) - 1) <= 0.01,
                "result_probabilities")


def execute(data, manifest, engine, max_output_bytes=MAX_OUTPUT_BYTES):
    validate_manifest(manifest)
    wire = decode(data, MAX_INPUT_BYTES)
    validate_wire(wire, manifest)
    try:
        with verified_checkpoint(manifest) as checkpoint:
            result = engine(manifest, wire["payload"], checkpoint)
    except AdapterError:
        raise
    except Exception as error:
        raise AdapterError("inference_failed") from error
    validate_result(result, wire, manifest)
    response = {"format": "detectr.advice-response/2", "request_sha256": wire["request_sha256"],
                "profile_sha256": manifest["profile_sha256"], "model_revision": manifest["model_revision"],
                "candidate_ids": wire["candidate_ids"], "result": result}
    encoded = json.dumps(response, allow_nan=False, separators=(",", ":")).encode() + b"\n"
    require(len(encoded) <= min(max_output_bytes, MAX_OUTPUT_BYTES), "output_limit")
    return encoded


def kumo_engine(manifest, payload, checkpoint):
    """Load SDM 0.2.1 explicitly from the already verified open checkpoint."""
    verify_software(manifest)
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    import pandas as pd
    import torch
    import sdm

    torch.set_num_threads(manifest["threads"])
    torch.set_num_interop_threads(manifest["interop_threads"])
    if manifest["device"] == "cuda":
        require(torch.cuda.is_available(), "cuda_unavailable")
    device = torch.device("cuda:0" if manifest["device"] == "cuda" else "cpu")
    model = sdm.models.KumoTabular(task="classification", size=manifest["model_size"],
                                   pretrained=False, device="meta")
    state = torch.load(checkpoint, map_location=device, weights_only=True)
    model.models[sdm.Task.classification].load_state_dict(state, strict=True, assign=True)
    del state
    model.to(device)
    model.eval()
    parameters = list(model.parameters())
    require(parameters and all(p.device == device for p in parameters)
            and all(b.device == device for b in model.buffers()), "model_device")
    del parameters
    context = pd.DataFrame.from_records(payload["context"])
    query = pd.DataFrame.from_records(payload["query"])
    target = payload["target"]
    # Explicit numerical types keep all-null feature columns numerical too.
    rows = pd.concat([context[list(FEATURES)], query[list(FEATURES)]], ignore_index=True)
    x = sdm.TableTensor.from_pandas(df=rows,
                                   stypes={key: "numerical" for key in FEATURES}, device=device)
    y = sdm.TableTensor.from_pandas(df=context[[target]],
                                   stypes={target: "categorical"}, device=device)
    started = time.monotonic()
    with torch.inference_mode():
        prediction = model(x_context=x[:len(context)], y_context=y, x_query=x[len(context):],
                           num_estimators=payload["num_estimators"])
    frame = prediction.to_pandas().astype("float64")
    elapsed_ms = (time.monotonic() - started) * 1000
    return {"task": "classification", "columns": [str(c) for c in frame.columns],
            "predictions": [[float(v) for v in row] for row in frame.itertuples(index=False)],
            "rows": len(frame), "elapsed_ms": elapsed_ms,
            "device": manifest["device"], "model_size": manifest["model_size"]}


@contextlib.contextmanager
def quiet_inference():
    """Keep Python and native dependency output off the bounded protocol pipes."""
    sys.stdout.flush()
    sys.stderr.flush()
    saved = [os.dup(1), os.dup(2)]
    try:
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
            try:
                yield
            finally:
                sys.stdout.flush()
                sys.stderr.flush()
    finally:
        for fd, backup in zip((1, 2), saved):
            os.dup2(backup, fd)
            os.close(backup)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        with open(args.manifest, "rb") as stream:
            manifest = admit_manifest(read_bounded(stream, MAX_MANIFEST_BYTES), args.manifest_sha256)
        data = read_bounded(sys.stdin.buffer, MAX_INPUT_BYTES)
        with quiet_inference():
            response = execute(data, manifest, kumo_engine)
        sys.stdout.buffer.write(response)
        sys.stdout.buffer.flush()
        return 0
    except Exception as error:
        code = str(error) if isinstance(error, AdapterError) else "worker_failed"
        causes = []
        cause = error.__cause__
        while cause is not None and len(causes) < 4:
            causes.append(type(cause).__name__[:64])
            cause = cause.__cause__
        sys.stderr.write(json.dumps({"format": "detectr.kumo-error/1", "error": code[:128],
                                     "causes": causes}) + "\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
