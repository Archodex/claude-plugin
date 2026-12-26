# Ring C4/D9 Cloud diagnostic

These are separate test binaries for the pinned x86_64 Rustls 0.23.40 / Ring
0.17.14 image. They are not installed with the Archodex Policy plugin.
`SHA256SUMS` covers both compressed files and the decompressed executables.

`guard-linux-hosted-v2` adds content-free stage diagnostics for the CONNECT
read, reply, first TLS byte, TLS completion, and client exit. Use it for the
hosted pre-TLS comparison with the same pinned `rustls-ring` client. Keep the
original fixture for reproducing the first hosted result.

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
