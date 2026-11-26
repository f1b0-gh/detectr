#!/usr/bin/env python3
"""Scaffold actual lo-spec LSASS examples from independently authored expectations.

This prepares a new bundle. It does not evaluate Detectr, accept a baseline or
claim verification. Edit the resulting Markdown and use the maintained lo-spec CLI.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 2 * 1024 * 1024


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file: {path}")
    with path.open("rb") as source:
        data = source.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError(f"file exceeds 2 MiB: {path}")
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def doc(title, body):
    return f"---\ntype: Specification\ntitle: {json.dumps(title)}\n---\n\n{body}"


def fence(kind, value):
    return "```" + kind + "\n" + json.dumps(value, indent=2, ensure_ascii=False) + "\n```\n\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--built", type=Path, required=True)
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("output must not exist")
    package_bytes = read(args.built / "package.json")
    policy_bytes = read(args.built / "policies/0.json")
    package, policy = json.loads(package_bytes), json.loads(policy_bytes)
    package_pin, policy_pin = digest(package_bytes), digest(policy_bytes)
    if digest(compact(package).encode()) != package_pin or digest(compact(policy).encode()) != policy_pin:
        raise ValueError("expected canonical detectr build artifacts")
    if policy["package_sha256"] != package_pin or policy["profile"] != "approved_diagnostic_process_v1":
        raise ValueError("expected the prepared LSASS process diagnostic policy")
    component = read(args.component / "detectr-spec.wasm")
    implementation_bytes = read(args.component / "implementation.json")
    implementation = json.loads(implementation_bytes)
    if implementation["component_sha256"] != digest(component):
        raise ValueError("component differs from declared build record")
    batch_bytes = read(ROOT / "examples/process-pivot-batch.json")
    snapshot_bytes = read(ROOT / "examples/decision-snapshots.json")
    cases = json.loads(read(ROOT / "examples/guidance/lsass/cases.json"))
    if cases["batch_sha256"] != digest(batch_bytes) or cases["snapshots_sha256"] != digest(snapshot_bytes):
        raise ValueError("fixture inputs drifted from authored expectations")
    base = {"format": "detectr.spec-case/1", "implementation_sha256": digest(implementation_bytes), "package": package, "policy": policy,
            "batch": json.loads(batch_bytes)}
    setup = "# Shared package and case inputs\n\n" + fence("lo-spec-setup", {"id": "base", "input": base})
    triage = "# LSASS evidence obligations\n\nEach example invokes the shared Detectr guard through the async component ABI. Expected decisions and complete requests are authored independently of the observed result.\n\n"
    native_cases = []
    for case in cases["cases"]:
        snapshots = copy.deepcopy(json.loads(snapshot_bytes))
        batch = copy.deepcopy(base["batch"])
        change = case["change"]
        kind = change["kind"]
        source = next((s for s in snapshots if s["source"] == change.get("source")), None)
        if kind == "missing":
            snapshots = [s for s in snapshots if s["source"] != change["source"]]
        elif kind == "expired":
            source["records"][0]["expires_at"] = batch["evaluated_at"]
        elif kind == "wrong_subject":
            source["records"][0]["subject"]["value"] = "another-" + change["source"]
        elif kind == "unapproved_binary":
            next(s for s in snapshots if s["source"] == "binary")["records"][0]["value"]["value"] = "benign"
        elif kind == "denied_activity":
            next(s for s in snapshots if s["source"] == "activity")["records"][0]["value"]["value"] = False
        elif kind == "expired_review":
            # Exercise the exact built policy at expiry; keep otherwise usable evidence.
            batch["evaluated_at"] = policy["review"]["valid_until"]
        elif kind != "none":
            raise ValueError(f"unsupported fixture change: {kind}")
        additions = {"snapshots": snapshots, "batch": batch}
        setup += fence("lo-spec-setup", {"id": case["id"], "use": ["setup.md#base"], "input": additions})
        expected = {"format": "detectr.guard-spec-observation/1", "implementation_sha256": digest(implementation_bytes), "package_sha256": package_pin,
                    "policy_sha256": policy_pin, "disposition": case["expected"],
                    "requests": case["expected_requests"]}
        triage += "## " + case["id"] + "\n\n" + fence("lo-spec", {
            "id": case["id"], "setup": ["setup.md#" + case["id"]],
            "targets": {"wasip3": {"binding": "detectr.decision", "input": {}, "expect": expected}},
        })
        full_input = dict(base, **additions)
        if len(compact(full_input).encode()) > 8192 or len(compact(expected).encode()) > 4096:
            raise ValueError("case exceeds lo-spec executor limits")
        native_cases.append({"id": case["id"], "input": full_input, "expect": expected})
    provenance = ("# Declared implementation inputs\n\nThis qualification adapter calls the shared Detectr guard. Sigma matching and package admission are tested natively, outside this component. It exposes disposition and exact remaining requests; other citation and SQL integration obligations retain native tests.\n\n"
                  + "Component SHA-256: `" + digest(component) + "`.\n\n"
                  + "Build record SHA-256: `" + digest(implementation_bytes) + "`.\n\n"
                  + "These declared source/lock identities are not a hermetic build attestation or deployment approval.\n")
    args.output.mkdir(mode=0o700)
    references = args.output / "references"
    references.mkdir()
    (references / "detectr-spec.wasm").write_bytes(component)
    (references / "implementation.json").write_bytes(implementation_bytes)
    (references / "Cargo.lock").write_bytes(read(args.component / "Cargo.lock"))
    (references / "native-cases.json").write_text(json.dumps(native_cases, indent=2) + "\n")
    (args.output / "index.md").write_text('---\nokf_version: "0.2"\n---\n\n# Detectr LSASS qualification\n\n- [Cases](triage.md)\n- [Inputs](setup.md)\n- [Implementation](implementation.md)\n')
    (args.output / "setup.md").write_text(doc("LSASS inputs", setup))
    (args.output / "triage.md").write_text(doc("LSASS executable decisions", triage))
    (args.output / "implementation.md").write_text(doc("Shared implementation", provenance))
    (args.output / "bindings.json").write_text(json.dumps({"format": 1, "bindings": {
        "detectr.decision": {"target": "wasip3", "component": "references/detectr-spec.wasm", "export": "evaluate"}
    }}, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "cases": len(native_cases), "baseline_accepted": False,
                      "verification_performed": False}))


if __name__ == "__main__":
    main()
