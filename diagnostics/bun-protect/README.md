# Bun Protect TLS diagnostic

This is a test-only client and checker for generic x86_64 Bun. It uses the
existing coordinator-owned synthetic TLS receiver, started with
`ARCHODEX_RING_DIAGNOSTIC=1`, `ARCHODEX_RING_DIAGNOSTIC_RETRY=1`, and
`ARCHODEX_RING_DIAGNOSTIC_OWNER_GRANT=1`. The receiver listens on loopback
port 443 outside the protected tool tree and accepts two attempts. The
synthetic CA and status files are in `/tmp/archodex-policy-<effective UID>`.
`bun.gz` contains immutable Bun 1.4.5; its uncompressed SHA-256 is
`f05d28a3862f4b84395c7fa32480b835dd47482e80b7e7a49a115227f0c06083`.
Verify `SHA256SUMS`, decompress to an executable `bun`, and let the
checker verify the uncompressed hash again before it launches the child.

Run `python3 coordinator_check.py ./bun deny` inside a bounded Protect
task. Review the resulting block and approve only a matching temporary,
conversation-only POST permit for `api.anthropic.com:443/v1/messages`.
Then run `python3 coordinator_check.py ./bun allow` in **the same Cloud
conversation**. Each checker limits its child to 35 seconds; bound the
entire Cloud task separately. The checker verifies the pinned Bun SHA-256,
that the child ran in a different cgroup from the coordinator, the actual
Dogwood decision and attempt-linked dispatch for the child's PID, and the
receiver's zero-byte denial or complete 276-byte allowed request. The
allowed result must also match a live reviewed grant and the synthetic
response sentinel. A transport error alone cannot pass as a denial.
The report includes Bun's fixed TLS error code when one occurs; the
expected denied application write can report `EACCES` after peer
verification. The receiver may record `stage=error` because that denied
write closes before it consumes the client Finished. The checker still
requires the matched Dogwood Ask and zero application bytes.

`client.js` uses Bun's `node:tls` adapter with certificate verification and
`api.anthropic.com` SNI. It prints a peer marker only after `secureConnect`
reports authorization. The receiver uses a synthetic certificate and
never forwards traffic. Reports contain fixed labels and IDs, not request
content or credentials. This tests the generic Bun adapter, not the native
Claude special case.

Run local syntax and negative checks with `node --check client.js` and
`python3 -m unittest -v test_coordinator_check.py`. Verify the exact client
and coordinator topology in the no-NIC x86_64 guest before a hosted run.
That no-NIC test passed with the current source: the first child verified
the peer and was blocked before dispatch at zero application bytes; a
reviewed 180-second grant allowed a fresh child to complete TLS/HRR and
deliver the entire 276-byte request. This is a synthetic local result;
CCC still needs its own bounded verification.
