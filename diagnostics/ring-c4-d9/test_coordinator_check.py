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
