"""Refresh only this synthetic example's pins and generated SKILL.md.

This is an author-invoked fixture helper, never executed by Detectr. Updating
digests does not authenticate a real package, review, provider or policy.
"""
import hashlib
import json
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    data = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()
    path.write_bytes(data)
    return data


def main():
    directory = Path(__file__).resolve().parent
    examples = directory.parent.parent
    cases = json.loads((directory / "cases.json").read_text())
    cases["batch_sha256"] = digest((examples / "process-pivot-batch.json").read_bytes())
    cases["snapshots_sha256"] = digest((examples / "decision-snapshots.json").read_bytes())
    write_json(directory / "cases.json", cases)
    guide = json.loads((directory / "guide.json").read_text())
    files = {"rationale": "rationale.md", "qualification": "qualification.md", "cases": "cases.json"}
    for reference in guide["references"]:
        reference["sha256"] = digest((directory / files[reference["id"]]).read_bytes())
    guide_bytes = write_json(directory / "guide.json", guide)
    package = json.loads((directory / "package.json").read_text())
    package["guidance"] = [{"rule_id": "lsass", "guide_sha256": digest(guide_bytes)}]
    package_bytes = write_json(directory / "package.json", package)
    policy = json.loads((directory / "policy.json").read_text())
    policy["package_sha256"] = digest(package_bytes)
    write_json(directory / "policy.json", policy)
    quote = lambda value: json.dumps(value, ensure_ascii=False)
    skill = (
        f'---\nname: {quote(guide["name"])}\ndescription: {quote(guide["description"])}\n'
        f'type: {guide["type"]}\nversion: {quote(guide["version"])}\n---\n{guide["body"]}'
    )
    (directory / "SKILL.md").write_text(skill)


if __name__ == "__main__":
    main()
