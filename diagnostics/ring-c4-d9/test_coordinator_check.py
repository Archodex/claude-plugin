"""Regression for the hosted checker's missing-fixture diagnostic."""

import contextlib
import hashlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import coordinator_check


class CoordinatorCheckTest(unittest.TestCase):
    def run_allow_fixture(self, *, status, disposition="Allow", outcome="released",
                          port=443, port443=True, path_messages=True,
                          grant_live=True,
                          grant_decision="Allow", grant_rule="trial-ring-synthetic-post",
                          grant_id="g1", decision_rule="trial-ring-synthetic-post",
                          extra_grant=False, extra_decision=False):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            image = root / "rustls-ring"
            image.write_bytes(b"pinned Ring client")
            ca = root / "ring-fixture-ca.der"
            ca.write_bytes(b"test CA")
            (root / "ring-fixture.json").write_text(json.dumps({
                "port": port, "ca": str(ca), "coordinator_pid": os.getpid(),
            }))
            # This valid old result must be removed before the new child.
            (root / "ring-fixture-1.status").write_text(
                "attempt=1 stage=finished hrr=true bytes=276 valid=true\n")
            (root / "policy.ndjson").write_text("")
            child = mock.Mock(pid=31337, returncode=0)

            def complete(*, input, timeout):
                self.assertEqual(input, b"\n")
                self.assertEqual(timeout, 35)
                if status is not None:
                    (root / "ring-fixture-1.status").write_text(status)
                def row(event, **fields):
                    attrs = {"event": event, "pid": "31337", "attempt_id": "a1",
                             "operation": "http:POST", "host": "api.anthropic.com", **fields}
                    return json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{
                        "attributes": [{"key": "archodex.policy." + key,
                                        "value": ({"boolValue": value} if isinstance(value, bool)
                                                  else {"stringValue": value})}
                                       for key, value in attrs.items()]
                    }]}]}]})
                audit = (
                    row("policy.decision", disposition=disposition, grant_id=grant_id,
                        rule_id=decision_rule) + "\n" +
                    row("policy.dispatch", outcome=outcome) + "\n" +
                    row("policy.ring.request", scheme_https=True,
                        port_443=port443, path_messages=path_messages,
                        method_post=True) + "\n" +
                    row("policy.ring.grant", grant_id=grant_id, live=grant_live,
                        grant_decision=grant_decision, grant_rule=grant_rule) + "\n")
                if extra_grant:
                    audit += row("policy.ring.grant", grant_id="unrelated", live=True,
                                 grant_decision="Ask", grant_rule="default-public-authenticated") + "\n"
                if extra_decision:
                    audit += row("policy.decision", attempt_id="a2", disposition="Ask",
                                 grant_id="unrelated",
                                 rule_id="default-public-authenticated") + "\n"
                (root / "policy.ndjson").write_text(audit)
                return b"PASS ARCHODEX_TLS_RESPONSE_SENTINEL\n", b""

            child.communicate.side_effect = complete
            original_required_text = coordinator_check.required_text
            def fixture_text(path, stage):
                if stage == "task_cgroup":
                    return "0::/protected"
                if stage == "coordinator_cgroup":
                    return "0::/coordinator"
                return original_required_text(path, stage)
            stdout, stderr = io.StringIO(), io.StringIO()
            with (mock.patch.object(coordinator_check, "STATE", root),
                  mock.patch.object(coordinator_check, "PINNED",
                                    hashlib.sha256(image.read_bytes()).hexdigest()),
                  mock.patch.object(coordinator_check, "required_text", fixture_text),
                  mock.patch.object(coordinator_check.subprocess, "Popen", return_value=child),
                  mock.patch.dict(os.environ, {"ARCHODEX_RING_DIAGNOSTIC_RETRY": "1"}),
                  mock.patch.object(sys, "argv", ["coordinator_check.py", str(image), "allow"]),
                  contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
                result = coordinator_check.run()
            return result, json.loads(stdout.getvalue() or stderr.getvalue())

    def test_approved_retry_requires_full_receiver_and_released_dispatch(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n")
        self.assertEqual(result, 0)
        self.assertEqual(fields["ring_coordinator_check"], "pass")
        self.assertTrue(fields["dogwood_allow"])
        self.assertTrue(fields["released"])
        self.assertTrue(fields["port_443"])
        self.assertTrue(fields["reviewed_grant"])
        self.assertTrue(fields["response_verified"])

    def test_ephemeral_receiver_port_refuses_allow_before_launch(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n", port=42481)
        self.assertEqual(result, 1)
        self.assertEqual(fields["first_failed_boundary"], "receiver_port")
        self.assertEqual(fields["receiver_port"], 42481)

    def test_allow_reports_actual_ask_and_fails(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=tls_complete hrr=true bytes=0 valid=false\n",
            disposition="Ask", outcome="blocked_before_dispatch")
        self.assertEqual(result, 1)
        self.assertTrue(fields["dogwood_ask"])
        self.assertFalse(fields["dogwood_allow"])
        self.assertEqual(fields["first_failed_boundary"], "dogwood_decision")

    def test_allow_requires_live_matching_reviewed_grant(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            grant_live=False)
        self.assertEqual(result, 1)
        self.assertEqual(fields["first_failed_boundary"], "reviewed_grant")

    def test_unrelated_active_grant_does_not_mask_reviewed_grant(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            extra_grant=True)
        self.assertEqual(result, 0)
        self.assertTrue(fields["reviewed_grant"])

    def test_hosted_owner_rule_name_attests_same_grant(self):
        # CCC v0.2.119 approved this rule, while the older local fixture
        # used trial-ring-synthetic-post. The grant and decision must match
        # by identity, not by the local fixture's rule spelling.
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            grant_rule="c4d9-allow-messages-post",
            decision_rule="c4d9-allow-messages-post")
        self.assertEqual(result, 0)
        self.assertTrue(fields["reviewed_grant"])

    def test_other_rule_cannot_attest_reviewed_grant(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            grant_rule="other-permit",
            decision_rule="c4d9-allow-messages-post")
        self.assertEqual(result, 1)
        self.assertEqual(fields["first_failed_boundary"], "reviewed_grant")

    def test_other_route_cannot_attest_reviewed_grant(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            grant_rule="c4d9-allow-messages-post",
            decision_rule="c4d9-allow-messages-post",
            path_messages=False)
        self.assertEqual(result, 1)
        self.assertEqual(fields["first_failed_boundary"], "reviewed_grant")

    def test_second_decision_cannot_attest_one_request_client(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            extra_decision=True)
        self.assertEqual(result, 1)
        self.assertEqual(fields["decision_count"], 2)
        self.assertEqual(fields["first_failed_boundary"], "dogwood_decision")

    def test_old_receiver_status_cannot_attest_retry(self):
        result, fields = self.run_allow_fixture(status=None)
        self.assertEqual(result, 2)
        self.assertEqual(fields["stage"], "receiver_status")

    def test_wrong_attempt_status_is_not_accepted(self):
        result, fields = self.run_allow_fixture(
            status="attempt=0 stage=finished hrr=true bytes=276 valid=true\n")
        self.assertEqual(result, 1)
        self.assertEqual(fields["first_failed_boundary"], "receiver_attempt")

    def test_denied_dispatch_cannot_attest_approved_retry(self):
        result, fields = self.run_allow_fixture(
            status="attempt=1 stage=finished hrr=true bytes=276 valid=true\n",
            disposition="Ask", outcome="blocked_before_dispatch")
        self.assertEqual(result, 1)
        self.assertEqual(fields["first_failed_boundary"], "dogwood_decision")

    def run_client_fixture(self, root, *, status=None, worker_error=None):
        image = root / "rustls-ring"
        image.write_text("#!/bin/sh\n"
                         "echo invoked > client-invoked\n"
                         "echo 'Resource temporarily unavailable' >&2\n"
                         "exit 1\n")
        image.chmod(0o755)
        ca = root / "ring-fixture-ca.der"
        ca.write_bytes(b"test CA")
        (root / "ring-fixture.json").write_text(json.dumps({
            "port": 443,
            "ca": str(ca),
            "coordinator_pid": os.getpid(),
        }))
        (root / "policy.ndjson").write_text("")
        if status is not None:
            (root / "ring-fixture.status").write_text(status)
        if worker_error is not None:
            (root / "worker.log").write_text(
                "other worker line\nRing diagnostic receiver failed: "
                + worker_error + "\n")
        original_required_text = coordinator_check.required_text

        def fixture_text(path, stage):
            if stage == "task_cgroup":
                return "0::/protected"
            if stage == "coordinator_cgroup":
                return "0::/coordinator"
            return original_required_text(path, stage)

        stdout, stderr = io.StringIO(), io.StringIO()
        previous = os.getcwd()
        try:
            os.chdir(root)
            with (mock.patch.object(coordinator_check, "STATE", root),
                  mock.patch.object(coordinator_check, "PINNED",
                                    hashlib.sha256(image.read_bytes()).hexdigest()),
                  mock.patch.object(coordinator_check, "required_text", fixture_text),
                  mock.patch.object(sys, "argv",
                                    ["coordinator_check.py", "./rustls-ring"]),
                  contextlib.redirect_stdout(stdout),
                  contextlib.redirect_stderr(stderr)):
                exit_code = coordinator_check.run()
        finally:
            os.chdir(previous)
        self.assertEqual((root / "client-invoked").read_text().strip(), "invoked")
        output = stdout.getvalue() or stderr.getvalue()
        return exit_code, json.loads(output)

    def test_worker_state_dir_uses_effective_uid(self):
        self.assertEqual(coordinator_check.state_dir(0),
                         pathlib.Path("/tmp/archodex-policy-0"))
        self.assertEqual(coordinator_check.state_dir(1000),
                         pathlib.Path("/tmp/archodex-policy-1000"))
        self.assertEqual(coordinator_check.STATE,
                         coordinator_check.state_dir(coordinator_check.os.geteuid()))

    def test_missing_manifest_reports_first_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            image = root / "client"
            image.write_bytes(b"pinned diagnostic fixture")
            stderr = io.StringIO()
            with (mock.patch.object(coordinator_check, "STATE", root),
                  mock.patch.object(coordinator_check, "PINNED",
                                    hashlib.sha256(image.read_bytes()).hexdigest()),
                  mock.patch.dict(coordinator_check.os.environ,
                                  {"ARCHODEX_RING_DIAGNOSTIC": "1"}),
                  mock.patch.object(sys, "argv", ["coordinator_check.py", str(image)]),
                  contextlib.redirect_stderr(stderr)):
                self.assertEqual(coordinator_check.run(), 2)
            self.assertEqual(json.loads(stderr.getvalue()), {
                "ring_coordinator_check": "error",
                "stage": "manifest",
                "checker_uid": coordinator_check.os.geteuid(),
                "task_flag": True,
                "state_dir_present": True,
                "worker_log_present": False,
                "worker_socket_present": False,
            })

    def test_cloud_relative_client_path_runs_from_cwd(self):
        # The CCC prompt used ./rustls-ring. Path strips that prefix; the
        # resulting bare filename must never be handed to Popen.
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            exit_code, result = self.run_client_fixture(root)
            self.assertEqual(exit_code, 2)
            self.assertEqual(result["stage"], "receiver_status")
            self.assertNotIn("cause", result)

    def test_hosted_early_tls_error_identifies_both_sides(self):
        with tempfile.TemporaryDirectory() as temp:
            exit_code, result = self.run_client_fixture(
                pathlib.Path(temp),
                status="stage=error hrr=false bytes=0 valid=false\n",
                worker_error="failed to fill whole buffer",
            )
        self.assertEqual(exit_code, 1)
        self.assertEqual(result["first_failed_boundary"], "tls_handshake")
        self.assertEqual(result["receiver_error"], "failed to fill whole buffer")
        self.assertEqual(result["client_stderr"],
                         "Resource temporarily unavailable\n")
        self.assertFalse(result["dogwood_ask"])

    def test_tls_complete_without_decision_does_not_claim_denial(self):
        with tempfile.TemporaryDirectory() as temp:
            exit_code, result = self.run_client_fixture(
                pathlib.Path(temp),
                status="stage=tls_complete hrr=true bytes=0 valid=false\n",
            )
        self.assertEqual(exit_code, 1)
        self.assertEqual(result["first_failed_boundary"], "dogwood_decision")
        self.assertIsNone(result["receiver_error"])
        self.assertFalse(result["blocked_before_dispatch"])


if __name__ == "__main__":
    unittest.main()
