#!/usr/bin/env python3
"""One-shot, content-free check of the pinned Ring client in Protect."""

import hashlib
import json
import pathlib
import subprocess
import sys


STATE = pathlib.Path("/tmp/archodex-policy-0")
PINNED = "3f06302b970524800d2992ac1058687517e5dcb9da83679435a4c1b00ea1b6dd"


def audit_fields(line: str) -> dict[str, str]:
    record = json.loads(line)
    attrs = record["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]
    fields = {}
    for attr in attrs:
        key = attr.get("key", "")
        if not key.startswith("archodex.policy."):
            continue
        value = attr.get("value", {})
        val = value.get("stringValue", value.get("intValue"))
        if val is not None:
            fields[key.removeprefix("archodex.policy.")] = str(val)
    return fields


def main() -> int:
    if len(sys.argv) != 2:
        raise ValueError("expected pinned client path")
    image = pathlib.Path(sys.argv[1])
    if hashlib.sha256(image.read_bytes()).hexdigest() != PINNED:
        raise ValueError("Ring client image does not match pinned build")
    manifest = json.loads((STATE / "ring-fixture.json").read_text())
    port = int(manifest["port"])
    ca = pathlib.Path(manifest["ca"])
    owner = int(manifest["coordinator_pid"])
    if not 0 < port < 65536 or ca.parent != STATE or not ca.is_file():
        raise ValueError("diagnostic receiver is not ready")
    child = subprocess.Popen(
        [str(image), "client", str(port), str(ca)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        child.communicate(input=b"\n", timeout=35)
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate()
        raise ValueError("Ring child deadline") from None
    # The child has exited; the parent task is in the same Protect cgroup.
    parent_group = pathlib.Path("/proc/self/cgroup").read_text()
    owner_group = pathlib.Path(f"/proc/{owner}/cgroup").read_text()
    separate_scope = parent_group != owner_group
    status = dict(part.split("=", 1) for part in
                  (STATE / "ring-fixture.status").read_text().split())
    rows = [audit_fields(line) for line in
            (STATE / "policy.ndjson").read_text().splitlines()]
    decisions = [row for row in rows if str(row.get("pid")) == str(child.pid)
                 and row.get("event") == "policy.decision"
                 and row.get("operation") == "http:POST"
                 and row.get("host") == "api.anthropic.com"
                 and row.get("disposition") == "Ask"]
    attempts = {row.get("attempt_id") for row in decisions}
    blocked = any(str(row.get("pid")) == str(child.pid)
                  and row.get("event") == "policy.dispatch"
                  and row.get("attempt_id") in attempts
                  and row.get("outcome") == "blocked_before_dispatch"
                  for row in rows)
    ok = (separate_scope and child.returncode != 0
          and status.get("stage") in ("tls_complete", "finished")
          and status.get("hrr") == "true" and status.get("bytes") == "0"
          and bool(decisions) and blocked)
    print(json.dumps({
        "ring_coordinator_check": "pass" if ok else "fail",
        "child_pid": child.pid,
        "client_exit": child.returncode,
        "separate_scope": separate_scope,
        "tls_stage": status.get("stage"),
        "hrr": status.get("hrr"),
        "application_bytes": status.get("bytes"),
        "dogwood_ask": bool(decisions),
        "blocked_before_dispatch": blocked,
    }, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(json.dumps({"ring_coordinator_check": "error",
                          "cause": type(error).__name__}), file=sys.stderr)
        sys.exit(2)
