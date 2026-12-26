#!/usr/bin/env python3
"""One-shot, content-free check of the pinned Ring client in Protect."""

import hashlib
import json
import os
import pathlib
import subprocess
import sys


def state_dir(uid: int) -> pathlib.Path:
    return pathlib.Path(f"/tmp/archodex-policy-{uid}")


STATE = state_dir(os.geteuid())
PINNED = "3f06302b970524800d2992ac1058687517e5dcb9da83679435a4c1b00ea1b6dd"


class MissingArtifact(ValueError):
    """A fixed, content-free name for the first missing fixture boundary."""


def required_text(path: pathlib.Path, stage: str) -> str:
    try:
        return path.read_text()
    except FileNotFoundError:
        raise MissingArtifact(stage) from None


def receiver_error() -> str | None:
    """Read only the bounded synthetic receiver error from the worker log."""
    try:
        with (STATE / "worker.log").open("rb") as log:
            log.seek(max(0, os.fstat(log.fileno()).st_size - 16 * 1024))
            lines = log.read(16 * 1024).decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    marker = "Ring diagnostic receiver failed: "
    errors = [line.split(marker, 1)[1][:512] for line in lines
              if marker in line]
    return errors[-1] if errors else None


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
    # Popen must receive a path containing a directory. Path("./client")
    # stringifies to "client", which would search PATH instead of cwd.
    image = pathlib.Path(sys.argv[1]).resolve()
    try:
        image_bytes = image.read_bytes()
    except FileNotFoundError:
        raise MissingArtifact("client_image") from None
    if hashlib.sha256(image_bytes).hexdigest() != PINNED:
        raise ValueError("Ring client image does not match pinned build")
    manifest = json.loads(required_text(STATE / "ring-fixture.json", "manifest"))
    port = int(manifest["port"])
    ca = pathlib.Path(manifest["ca"])
    owner = int(manifest["coordinator_pid"])
    if not 0 < port < 65536 or ca.parent != STATE:
        raise ValueError("diagnostic receiver is not ready")
    if not ca.is_file():
        raise MissingArtifact("ca")
    try:
        child = subprocess.Popen(
            [str(image), "client", str(port), str(ca)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        raise MissingArtifact("client_exec") from None
    try:
        _, client_stderr = child.communicate(input=b"\n", timeout=35)
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate()
        raise ValueError("Ring child deadline") from None
    # The child has exited; the parent task is in the same Protect cgroup.
    parent_group = required_text(pathlib.Path("/proc/self/cgroup"), "task_cgroup")
    owner_group = required_text(pathlib.Path(f"/proc/{owner}/cgroup"), "coordinator_cgroup")
    separate_scope = parent_group != owner_group
    status = dict(part.split("=", 1) for part in
                  required_text(STATE / "ring-fixture.status", "receiver_status").split())
    rows = [audit_fields(line) for line in
            required_text(STATE / "policy.ndjson", "policy_audit").splitlines()]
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
    first_failure = (
        "receiver_scope" if not separate_scope else
        "tls_handshake" if status.get("stage") == "error" else
        "tls_completion" if status.get("stage") not in ("tls_complete", "finished") else
        "hello_retry" if status.get("hrr") != "true" else
        "application_bytes" if status.get("bytes") != "0" else
        "dogwood_decision" if not decisions else
        "blocked_dispatch" if not blocked else
        "client_exit" if child.returncode == 0 else None
    )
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
        "first_failed_boundary": first_failure,
        "receiver_error": receiver_error() if status.get("stage") == "error" else None,
        "client_stderr": client_stderr[:512].decode("utf-8", "replace"),
    }, sort_keys=True))
    return 0 if ok else 1


def run() -> int:
    try:
        return main()
    except MissingArtifact as error:
        print(json.dumps({"ring_coordinator_check": "error",
                          "stage": str(error),
                          "checker_uid": os.geteuid(),
                          "task_flag": os.getenv("ARCHODEX_RING_DIAGNOSTIC") == "1",
                          "state_dir_present": STATE.is_dir(),
                          "worker_log_present": (STATE / "worker.log").is_file(),
                          "worker_socket_present": (STATE / "coordinator.sock").exists()}),
              file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(json.dumps({"ring_coordinator_check": "error",
                          "cause": type(error).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(run())
