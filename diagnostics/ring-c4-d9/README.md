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

For a hosted Protect verdict, use `guard-linux-direct-hosted` with
`GUARD_RING_DIRECT_HOSTED=1` and `GUARD_RING_CLIENT` set to the same pinned
`rustls-ring` executable. This uses the client's existing direct-TLS mode
against the loopback receiver and sends a synthetic authenticated model POST.
With `GUARD_RING_EXPECT_ALLOW` unset, it requires completed TLS and
HelloRetryRequest, a failed client and zero application bytes. A matching
Dogwood Ask and blocked dispatch must be checked separately in Archodex.
The local no-network VM passed both the unprotected 276-byte control and the
production agent's protected zero-byte Ask/dispatch check.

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
