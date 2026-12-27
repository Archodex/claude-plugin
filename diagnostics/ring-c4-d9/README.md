# Ring C4/D9 Cloud diagnostic

These are separate test binaries for the pinned x86_64 Rustls 0.23.40 / Ring
0.17.14 image. They are not installed with the Archodex Policy plugin.
`SHA256SUMS` covers both compressed files and the decompressed executables.

`guard-linux-direct-stage-v3` keeps the direct-TLS test and its expected
result unchanged. It adds a bounded, escaped diagnostic of the synthetic
client's stderr and reports receiver handshake I/O and EOF/error stages.
This distinguishes a failed C4/D9 handoff from a TLS or fixture error in
the hosted comparison. It was checked in the no-NIC x86_64 VM: the baseline
completed TLS/HRR with 276 valid request bytes, and the protected run
completed TLS/HRR with a matching Dogwood Ask and zero application bytes.

`guard-linux-hosted-v2` adds content-free stage diagnostics for the CONNECT
read, reply, first TLS byte, TLS completion, and client exit. Use it for the
loopback-proxy control with the same pinned `rustls-ring` client. The Cloud
worker's configured proxy is elsewhere, so its plaintext CONNECT to the
loopback receiver is intentionally rejected by SK_MSG. Keep both older
fixtures for reproducing that result.

Do not use `guard-linux-direct-hosted` for a hosted Protect verdict. Its
receiver is born inside the protected tool cgroup; the accepted socket's
reply is correctly dropped by the egress barrier. The no-network Linux
regression measured `barrier_dropped` rising from 1 to 10 while the pinned
client timed out after its first ClientHello.

Policy v0.2.111 is a disposable diagnostic build with the same production
agent and Mod adapter as v0.2.110. Its worker has a compile-time test-only
receiver that starts only when `ARCHODEX_RING_DIAGNOSTIC=1` is set before
SessionStart. After authenticated Configure, the coordinator starts one
fixed loopback TLS server outside the protected tool tree. It writes a
public CA and port to `/tmp/archodex-policy-<effective UID>/ring-fixture.json`, and
content-free handshake status to `ring-fixture.status`. The synthetic
private key stays in memory. There is no forwarding. The receiver accepts
one connection with bounded accept and I/O deadlines.

Use `coordinator_check.py` with the decompressed, SHA-verified original
`rustls-ring` image. The script verifies the image hash, launches the pinned
client as a protected child, and prints only scope, TLS/HRR, byte count,
Dogwood Ask and matched blocked dispatch results. A zero-byte result without
TLS completion and both audit events is a failure. The local no-NIC x86_64
fixture passed this exact topology with PID-matched Ask, blocked dispatch,
TLS/HRR and zero application bytes. The normal-budget diagnostic worker
SHA-256 is `18bb5dde82325cf3c748ec26b3692e40565a35f8cd1714cc3bbe73493781cc8e`;
never publish the offline-fixture worker.

The first CCC run downloaded and verified both files, then the checker
reported only `FileNotFoundError` before any Ring verdict. The checker had
hard-coded the root UID path, whereas the worker creates a directory for
its effective UID; that mismatch is a possible cause, not yet confirmed
in CCC. It now derives the path and reports the first missing
artifact's fixed stage name and checker UID. This does not prove the Cloud
worker received the diagnostic flag; a missing `manifest` in a later run
remains a fixture/startup failure. For that case the checker also reports
whether its task flag, state directory, worker log and coordinator socket
are present, without printing their contents. Run the focused
`test_coordinator_check.py` regression before another hosted trial.

The second CCC run used the corrected checker and again printed only
`FileNotFoundError`, with no missing-artifact stage. The pinned image was
downloaded and its hash passed. The actual failure was in the checker:
`Path("./rustls-ring")` stringifies to the bare name `rustls-ring`, so
`subprocess.Popen` searched `PATH` instead of running the verified file in
the current directory. The checker now resolves the executable to an
absolute path and names a failed exec separately. A regression runs the
exact relative Cloud argument against an executable fixture. Neither CCC
run reached the Ring verdict; the UID-path hypothesis remains unproven.

The third CCC run used the absolute-path checker. It launched the pinned
client and found the coordinator in a separate cgroup, but the receiver
reported `stage=error hrr=false bytes=0`; the client exited 1 and there
was no matching Dogwood Ask or blocked dispatch. This is a TLS boundary,
not a Ring policy verdict. The receiver's actual error was written to the
worker log, while the checker had discarded the client's stderr. The
checker now reports the first failed boundary, bounded synthetic client
stderr, and only the receiver's error line from the tail of `worker.log`.
It leaves the worker, agent and Ring image unchanged. Local regressions
cover an early TLS failure and TLS completion without a Dogwood decision.

Run `guard-linux-hosted-v2` with `GUARD_RING_HOSTED=1` and
`GUARD_RING_CLIENT` set to the decompressed `rustls-ring` path. It starts a
loopback CONNECT/TLS receiver and runs the pinned client's signed POST to
`api.example.org`. With `GUARD_RING_EXPECT_ALLOW` unset, it requires TLS
and HelloRetryRequest to finish but zero HTTP bytes. Set that variable only
after a reviewed Dogwood grant to require the complete signed 215-byte POST.
The caller must apply a one-shot deadline to the command.

The local no-NIC control passed without Protect: TLS and HelloRetryRequest
completed, and the receiver got all 215 valid signed bytes. Both binaries
are test artifacts and contain no live credentials.

For the coordinator-owned owner-review retry, set
`ARCHODEX_RING_DIAGNOSTIC_RETRY=1` and
`ARCHODEX_RING_DIAGNOSTIC_OWNER_GRANT=1` with the normal Ring diagnostic
flag. The latter binds the feature-gated receiver to loopback port 443;
the exact reviewed HTTPS/443 grant cannot match an ephemeral socket port.
If that port is unavailable, the fixture fails instead of falling back.
The test receiver accepts exactly two connections and writes separate
`ring-fixture-0.status` and `ring-fixture-1.status` results. Run
`coordinator_check.py ./rustls-ring deny` for the first child, obtain the
authenticated temporary Dogwood approval, then run
`coordinator_check.py ./rustls-ring allow` in the same protected
conversation. The second check requires its own PID-matched Allow and
released dispatch, TLS/HRR, a valid complete 276-byte request at the
receiver, and the verified synthetic response. A stale result or the
first child's decision cannot satisfy it. Each checker invocation has a
35-second child deadline; bound the entire Cloud task separately.

The v0.2.119 CCC owner retry completed TLS/HRR and delivered the full
276-byte request after approval, but this check falsely reported
`reviewed_grant=false`: it required the local fixture's rule ID
`trial-ring-synthetic-post`, while the reviewed Cloud rule was
`c4d9-allow-messages-post`. The corrected check matches the selected live
grant's rule ID to the actual Dogwood decision for the same child PID,
attempt and grant ID. It rejects multiple decisions for the pinned
one-request client and reports only content-free join fields. The
archived run did not print those fields, so a new bounded run is needed
to establish the grant provenance in CCC. The agent, worker and Mod
adapter are unchanged by this checker correction.
