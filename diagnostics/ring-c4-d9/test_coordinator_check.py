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
            image = root / "rustls-ring"
            image.write_text("#!/bin/sh\necho invoked > client-invoked\nexit 7\n")
            image.chmod(0o755)
            ca = root / "ring-fixture-ca.der"
            ca.write_bytes(b"test CA")
            (root / "ring-fixture.json").write_text(json.dumps({
                "port": 443,
                "ca": str(ca),
                "coordinator_pid": os.getpid(),
            }))
            original_required_text = coordinator_check.required_text

            def fixture_text(path, stage):
                if stage == "task_cgroup":
                    return "0::/protected"
                if stage == "coordinator_cgroup":
                    return "0::/coordinator"
                return original_required_text(path, stage)

            stderr = io.StringIO()
            previous = os.getcwd()
            try:
                os.chdir(root)
                with (mock.patch.object(coordinator_check, "STATE", root),
                      mock.patch.object(coordinator_check, "PINNED",
                                        hashlib.sha256(image.read_bytes()).hexdigest()),
                      mock.patch.object(coordinator_check, "required_text", fixture_text),
                      mock.patch.object(sys, "argv",
                                        ["coordinator_check.py", "./rustls-ring"]),
                      contextlib.redirect_stderr(stderr)):
                    self.assertEqual(coordinator_check.run(), 2)
            finally:
                os.chdir(previous)
            self.assertEqual((root / "client-invoked").read_text().strip(), "invoked")
            result = json.loads(stderr.getvalue())
            self.assertEqual(result["stage"], "receiver_status")
            self.assertNotIn("cause", result)


if __name__ == "__main__":
    unittest.main()
