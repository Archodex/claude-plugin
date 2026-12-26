"""Regression for the hosted checker's missing-fixture diagnostic."""

import contextlib
import hashlib
import io
import json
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


if __name__ == "__main__":
    unittest.main()
