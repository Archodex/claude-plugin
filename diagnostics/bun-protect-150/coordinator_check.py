#!/usr/bin/env python3
"""One bounded Bun child and one coordinator-owned synthetic TLS result."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

PINNED_BUN = "323303f7f3d43ff465f76d452a6a3a4a95c1493f76a4441b3f819f9a4e197f63"
STATE = Path(f"/tmp/archodex-policy-{os.geteuid()}")
HOST = "api.anthropic.com"


def audit_fields(line):
    span = json.loads(line)["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    fields = {}
    for attr in span.get("attributes", []):
        key = attr.get("key", "")
        if not key.startswith("archodex.policy."):
            continue
        value = attr.get("value", {})
        result = value.get("stringValue", value.get("intValue", value.get("boolValue")))
        if result is not None:
            fields[key.removeprefix("archodex.policy.")] = (
                str(result).lower() if isinstance(result, bool) else str(result)
            )
    return fields


def result_for(mode, pid, rows, status, peer, response, exit_code, separate,
               tls_error=None):
    """Require independent TLS, policy and receiver proof for one child PID."""
    child = [row for row in rows if row.get("pid") == str(pid)]
    decisions = [row for row in child if row.get("event") == "policy.decision"
                 and row.get("operation") == "http:POST" and row.get("host") == HOST]
    expected = "Ask" if mode == "deny" else "Allow"
    decision = decisions[0] if len(decisions) == 1 and decisions[0].get("disposition") == expected else None
    attempt = decision.get("attempt_id") if decision else None
    dispatches = [row for row in child if attempt and row.get("event") == "policy.dispatch"
                  and row.get("attempt_id") == attempt
                  and row.get("outcome") == ("blocked_before_dispatch" if mode == "deny" else "released")]
    request_probes = [row for row in child if attempt and row.get("event") == "policy.ring.request"
                      and row.get("attempt_id") == attempt]
    grant_id = decision.get("grant_id") if decision else None
    grants = [row for row in child if attempt and grant_id and row.get("event") == "policy.ring.grant"
              and row.get("attempt_id") == attempt and row.get("grant_id") == grant_id]
    grant_ok = (bool(grant_id) and len(request_probes) == 1
                and request_probes[0].get("scheme_https") == "true"
                and request_probes[0].get("port_443") == "true"
                and request_probes[0].get("path_messages") == "true"
                and request_probes[0].get("method_post") == "true"
                and len(grants) == 1 and grants[0].get("live") == "true"
                and grants[0].get("grant_decision") == "Allow"
                and bool(decision.get("rule_id"))
                and grants[0].get("grant_rule") == decision.get("rule_id")) if decision else False
    receiver = (status.get("attempt") == ("0" if mode == "deny" else "1")
                and status.get("bytes") == ("0" if mode == "deny" else "276")
                and status.get("stage") in ("error", "tls_complete", "finished"))
    tls = (peer and receiver and
           (status.get("hrr") == "true" if status.get("stage") != "error" else mode == "deny"))
    if mode == "allow":
        receiver = receiver and status.get("stage") == "finished" and status.get("valid") == "true"
    client_ok = exit_code != 0 if mode == "deny" else exit_code == 0 and response
    first_failure = (
        "receiver_scope" if not separate else
        "client_peer" if not peer else
        "receiver_status" if not receiver else
        "tls_handshake" if not tls else
        "dogwood_decision" if decision is None or not attempt else
        "dispatch" if len(dispatches) != 1 else
        "reviewed_grant" if mode == "allow" and not grant_ok else
        "client_result" if not client_ok else None
    )
    return {
        "check": "pass" if first_failure is None else "fail",
        "mode": mode, "child_pid": pid, "client_exit": exit_code,
        "separate_coordinator_cgroup": separate, "verified_peer": peer,
        "receiver_stage": status.get("stage"), "hrr": status.get("hrr"),
        "receiver_bytes": status.get("bytes"), "receiver_valid": status.get("valid"),
        "client_tls_error": tls_error,
        "decision_count": len(decisions), "decision": decision.get("disposition") if decision else None,
        "attempt_id": attempt, "dispatch_count": len(dispatches),
        "grant_id": grant_id, "reviewed_grant": grant_ok if mode == "allow" else False,
        "response_verified": response, "first_failed_boundary": first_failure,
    }


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("deny", "allow"):
        raise ValueError("expected Bun path and deny or allow")
    bun = Path(sys.argv[1]).resolve()
    mode = sys.argv[2]
    if sha256_file(bun) != PINNED_BUN:
        raise ValueError("Bun SHA-256 mismatch")
    manifest = json.loads((STATE / "ring-fixture.json").read_text())
    port = int(manifest["port"])
    ca = Path(manifest["ca"])
    owner = int(manifest["coordinator_pid"])
    if port != 443 or ca.parent != STATE or not ca.is_file():
        raise ValueError("receiver manifest invalid")
    attempt = 0 if mode == "deny" else 1
    status_path = STATE / f"ring-fixture-{attempt}.status"
    status_path.unlink(missing_ok=True)
    child = subprocess.Popen(
        [str(bun), str(Path(__file__).with_name("client.js")), str(port), str(ca), mode],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        stdout, _stderr = child.communicate(timeout=35)
    except subprocess.TimeoutExpired:
        child.kill()
        child.communicate()
        raise ValueError("Bun child deadline") from None
    separate = (Path("/proc/self/cgroup").read_text() !=
                Path(f"/proc/{owner}/cgroup").read_text())
    status = dict(part.split("=", 1) for part in status_path.read_text().split()) if status_path.exists() else {}
    rows = [audit_fields(line) for line in (STATE / "policy.ndjson").read_text().splitlines() if line]
    labels = stdout.splitlines()
    tls_errors = [label.removeprefix("tls_error=") for label in labels
                  if label.startswith("tls_error=")]
    tls_error = tls_errors[0][:48] if len(tls_errors) == 1 else None
    report = result_for(mode, child.pid, rows, status,
                        labels.count("verified_peer") == 1,
                        labels.count("response_verified") == 1,
                        child.returncode, separate, tls_error)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["check"] == "pass" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print(json.dumps({"check": "error", "cause": type(error).__name__}), file=sys.stderr)
        sys.exit(2)
