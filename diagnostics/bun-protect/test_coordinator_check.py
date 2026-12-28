import unittest

from coordinator_check import result_for


PID = 20908
ATTEMPT = "attempt-synthetic"


def rows(mode):
    allow = mode == "allow"
    out = [
        {"pid": str(PID), "event": "policy.decision", "operation": "http:POST",
         "host": "api.anthropic.com", "disposition": "Allow" if allow else "Ask",
         "attempt_id": ATTEMPT, "rule_id": "trial-bun-post" if allow else "default-public-authenticated",
         "grant_id": "grant-synthetic" if allow else ""},
        {"pid": str(PID), "event": "policy.dispatch", "attempt_id": ATTEMPT,
         "outcome": "released" if allow else "blocked_before_dispatch"},
    ]
    if allow:
        out.extend([
            {"pid": str(PID), "event": "policy.ring.request", "attempt_id": ATTEMPT,
             "scheme_https": "true", "port_443": "true", "path_messages": "true",
             "method_post": "true"},
            {"pid": str(PID), "event": "policy.ring.grant", "attempt_id": ATTEMPT,
             "grant_id": "grant-synthetic", "live": "true",
             "grant_decision": "Allow", "grant_rule": "trial-bun-post"},
        ])
    return out


class ResultTests(unittest.TestCase):
    def test_deny_requires_verified_peer_zero_bytes_and_bound_dispatch(self):
        status = {"attempt": "0", "stage": "error", "hrr": "false", "bytes": "0"}
        report = result_for("deny", PID, rows("deny"), status,
                            True, False, 1, True, "EACCES")
        self.assertEqual(report["check"], "pass")
        self.assertEqual(report["client_tls_error"], "EACCES")
        for changed, peer, audit in [
            ({**status, "bytes": "1"}, True, rows("deny")),
            (status, False, rows("deny")),
            (status, True, rows("deny")[:1]),
            (status, True, []),
        ]:
            self.assertEqual(result_for("deny", PID, audit, changed,
                                        peer, False, 1, True)["check"], "fail")

    def test_allow_requires_exact_live_review_and_complete_receiver(self):
        status = {"attempt": "1", "stage": "finished", "hrr": "true",
                  "bytes": "276", "valid": "true"}
        self.assertEqual(result_for("allow", PID, rows("allow"), status,
                                    True, True, 0, True)["check"], "pass")
        stale = rows("allow")
        stale[-1]["live"] = "false"
        self.assertEqual(result_for("allow", PID, stale, status,
                                    True, True, 0, True)["first_failed_boundary"],
                         "reviewed_grant")
        self.assertEqual(result_for("allow", PID, rows("allow"),
                                    {**status, "bytes": "275"},
                                    True, True, 0, True)["check"], "fail")
        self.assertEqual(result_for("allow", PID, rows("allow"), status,
                                    True, True, 0, False)["check"], "fail")


if __name__ == "__main__":
    unittest.main()
