"""Match a real Git Trace2 log from this checkout and apply a fixture policy."""

import argparse
import json
import os
import subprocess
import tempfile
from datetime import datetime
from hashlib import sha256
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent
POLICY_SHA = "a280987613c6b956376f0cf2dce30a982194c0a4a7e2bbd549ba8bb749a45efa"


def archive_event():
    trace = subprocess.run(
        ["git", "archive", "--format=tar", "HEAD", "README.md"],
        cwd=EXAMPLES.parent,
        env=dict(os.environ, GIT_TRACE2_EVENT="2"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True,
        timeout=30,
    )
    for line in trace.stderr.splitlines():
        record = json.loads(line)
        if record["event"] == "cmd_name" and record["thread"] == "main":
            return {
                "id": sha256(line).hexdigest(),
                "at": int(datetime.fromisoformat(record["time"]).timestamp()),
                "logsource": {"product": "git", "category": "trace2"},
                "fields": {"event": record["event"], "name": record["name"]},
            }
    raise ValueError("Git emitted no Trace2 command name")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("detectr", type=Path, help="path to the compiled worker")
    args = parser.parse_args()
    root = Path("/tmp/detectr")
    root.mkdir(mode=0o700, exist_ok=True)
    if root.resolve() != root or root.stat().st_uid != os.getuid():
        parser.error("scratch root must be owned and free of symlinks")
    event = archive_event()
    batch = {
        "format": "detectr.batch/1",
        "tenant": "local-demo",
        "evaluated_at": event["at"],
        "events": [event],
    }
    with tempfile.TemporaryDirectory(dir=root, prefix="git-archive-") as run:
        path = Path(run) / "batch.json"
        path.write_text(json.dumps(batch), encoding="utf-8")
        subprocess.run(
            [
                args.detectr.resolve(strict=True),
                "decide",
                EXAMPLES / "git-archive-package.json",
                path,
                "git-archive",
                event["id"],
                EXAMPLES / "git-archive-policy.json",
                POLICY_SHA,
            ],
            check=True,
            timeout=30,
        )


if __name__ == "__main__":
    main()
