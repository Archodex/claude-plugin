# Bun 1.5.0 Protect diagnostic

This is the Bun 1.5.0 input for the unchanged Policy v0.2.123
production agent, worker and Mod adapter. The historical Bun 1.4.5
diagnostic remains in `diagnostics/bun-protect/`.

`bun-linux-x64.zip` is the official Linux x86_64 Bun 1.5.0 release.
Its SHA-256 matches the release's `SHASUMS256.txt`. The executable in
`bun-linux-x64/bun` has SHA-256
`323303f7f3d43ff465f76d452a6a3a4a95c1493f76a4441b3f819f9a4e197f63`.
Verify the included `SHA256SUMS`, extract only that executable, make it
executable and let `coordinator_check.py` verify its hash again before
each child launch. The checker and `client.js` are copied unchanged
from the Bun 1.4.5 diagnostic except for the executable hash.

Use a disposable Limited CCC environment with the policy service, its
WebSocket host and `raw.githubusercontent.com`. Configure the existing
synthetic coordinator receiver with `ARCHODEX_RING_DIAGNOSTIC=1`,
`ARCHODEX_RING_DIAGNOSTIC_RETRY=1` and
`ARCHODEX_RING_DIAGNOSTIC_OWNER_GRANT=1`. The receiver listens on
loopback port 443 outside the protected tool tree and forwards nothing.
The client uses Bun's real `node:tls` path with certificate verification
and `api.anthropic.com` SNI.

In one bounded Cloud conversation, run:

```sh
python3 coordinator_check.py ./bun deny
```

A pass requires a verified TLS peer, the child's PID-linked
Dogwood Ask and `blocked_before_dispatch`, and zero application bytes.
Review and approve only a matching temporary, conversation-only HTTPS
POST grant to `api.anthropic.com:443/v1/messages`. Then run:

```sh
python3 coordinator_check.py ./bun allow
```

This must run in that same conversation. A pass
requires a fresh child's PID-linked Allow, `released` dispatch, a live
reviewed grant, complete 276-byte synthetic request and verified
response. The checker bounds each child to 35 seconds; bound the whole
Cloud task separately. A transport failure or missing Stage 8 arm is
not a Dogwood denial.

Local checks: `node --check client.js`,
`python3 -m unittest -v test_coordinator_check.py`,
`sha256sum -c SHA256SUMS`, and verify the
extracted executable hash. The no-NIC x86_64 QEMU test with a
test-hooks-only 15-second hold passed both attempts; native CCC must
test the production five-second hold separately.
