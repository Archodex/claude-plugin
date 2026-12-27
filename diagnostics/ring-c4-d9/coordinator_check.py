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
        val = value.get("stringValue", value.get("intValue", value.get("boolValue")))
        if val is not None:
            fields[key.removeprefix("archodex.policy.")] = (
                str(val).lower() if isinstance(val, bool) else str(val))
    return fields


def main() -> int:
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] not in ("deny", "allow")):
        raise ValueError("expected pinned client path and optional deny or allow")
    expected = sys.argv[2] if len(sys.argv) == 3 else "deny"
    retry_mode = os.getenv("ARCHODEX_RING_DIAGNOSTIC_RETRY") == "1"
    attempt = 0 if expected == "deny" else 1
    if expected == "allow" and not retry_mode:
        raise ValueError("allow check requires the two-attempt receiver")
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
    if expected == "allow" and port != 443:
        print(json.dumps({"ring_coordinator_check": "fail",
                          "expected": expected,
                          "attempt": attempt,
                          "receiver_port": port,
                          "first_failed_boundary": "receiver_port",
                          "dogwood_ask": False,
                          "dogwood_allow": False}, sort_keys=True))
        return 1
    status_path = STATE / (f"ring-fixture-{attempt}.status" if retry_mode
                           else "ring-fixture.status")
    # A previous retry status can never attest this child's new connection.
    if retry_mode:
        status_path.unlink(missing_ok=True)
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
        client_stdout, client_stderr = child.communicate(input=b"\n", timeout=35)
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate()
        raise ValueError("Ring child deadline") from None
    # The child has exited; the parent task is in the same Protect cgroup.
    parent_group = required_text(pathlib.Path("/proc/self/cgroup"), "task_cgroup")
    owner_group = required_text(pathlib.Path(f"/proc/{owner}/cgroup"), "coordinator_cgroup")
    separate_scope = parent_group != owner_group
    status = dict(part.split("=", 1) for part in
                  required_text(status_path, "receiver_status").split())
    rows = [audit_fields(line) for line in
            required_text(STATE / "policy.ndjson", "policy_audit").splitlines()]
    child_rows = [row for row in rows if str(row.get("pid")) == str(child.pid)]
    request_decisions = [row for row in child_rows
                         if row.get("event") == "policy.decision"
                         and row.get("operation") == "http:POST"
                         and row.get("host") == "api.anthropic.com"]
    decisions = [row for row in request_decisions
                 if row.get("disposition") == ("Ask" if expected == "deny" else "Allow")]
    attempts = {row.get("attempt_id") for row in decisions}
    dispatch = any(str(row.get("pid")) == str(child.pid)
                   and row.get("event") == "policy.dispatch"
                   and row.get("attempt_id") in attempts
                   and row.get("outcome") == ("blocked_before_dispatch" if expected == "deny" else "released")
                   for row in rows)
    retry_requests = [row for row in child_rows
                      if row.get("event") == "policy.ring.request"
                      and row.get("attempt_id") in attempts]
    retry_grants = [row for row in child_rows
                    if row.get("event") == "policy.ring.grant"
                    and row.get("attempt_id") in attempts]
    grant_id = decisions[0].get("grant_id") if decisions else None
    selected_grants = [row for row in retry_grants
                       if grant_id is not None and row.get("grant_id") == grant_id]
    grant_ok = (len(retry_requests) == 1
                and retry_requests[0].get("port_443") == "true"
                and len(selected_grants) == 1
                and selected_grants[0].get("live") == "true"
                and selected_grants[0].get("grant_decision") == "Allow"
                and selected_grants[0].get("grant_rule") == "trial-ring-synthetic-post")
    receiver_ok = ((not retry_mode or status.get("attempt") == str(attempt))
                   and status.get("stage") in ("tls_complete", "finished")
                   and status.get("hrr") == "true"
                   and (status.get("bytes") == "0" if expected == "deny" else
                        status.get("stage") == "finished" and status.get("bytes") == "276"
                        and status.get("valid") == "true"))
    client_ok = (child.returncode != 0 if expected == "deny" else
                 child.returncode == 0 and
                 b"PASS ARCHODEX_TLS_RESPONSE_SENTINEL" in client_stdout)
    first_failure = (
        "receiver_scope" if not separate_scope else
        "tls_handshake" if status.get("stage") == "error" else
        "receiver_attempt" if retry_mode and status.get("attempt") != str(attempt) else
        "tls_completion" if status.get("stage") not in ("tls_complete", "finished") else
        "hello_retry" if status.get("hrr") != "true" else
        "dogwood_decision" if not decisions else
        "reviewed_grant" if expected == "allow" and not grant_ok else
        "application_bytes" if not receiver_ok else
        "dispatch" if not dispatch else
        "client_exit" if not client_ok else None
    )
    ok = (separate_scope and receiver_ok and bool(decisions) and dispatch and client_ok
          and (expected != "allow" or grant_ok))
    print(json.dumps({
        "ring_coordinator_check": "pass" if ok else "fail",
        "expected": expected,
        "attempt": attempt if retry_mode else None,
        "child_pid": child.pid,
        "client_exit": child.returncode,
        "separate_scope": separate_scope,
        "tls_stage": status.get("stage"),
        "hrr": status.get("hrr"),
        "application_bytes": status.get("bytes"),
        "dogwood_ask": any(row.get("disposition") == "Ask" for row in request_decisions),
        "dogwood_allow": bool(decisions) if expected == "allow" else False,
        "port_443": bool(retry_requests and retry_requests[0].get("port_443") == "true"),
        "reviewed_grant": grant_ok if expected == "allow" else False,
        "blocked_before_dispatch": dispatch if expected == "deny" else False,
        "released": dispatch if expected == "allow" else False,
        "valid_request": status.get("valid") == "true",
        "response_verified": b"PASS ARCHODEX_TLS_RESPONSE_SENTINEL" in client_stdout,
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
