# SK_MSG preparation diagnostic

`archodex-agent-test.gz` is an x86_64 musl Rust test executable built
locally from the current Archodex agent source. The ignored
`pause_primitive::primitive::tests::sk_msg_prepare_only_cloud` test calls
the production `PausePrimitive::prepare` sequence with SK_MSG selected.
It loads the BPF object, seeds recognized binaries, and checks the
mapped-file iterators. It drops the prepared state before base attach,
cgroup enrollment, or process freeze.

Compressed SHA-256:
`f13e17e33cf09ab487247e90d476e0b651c3a988446818bc8ee408a37c072b21`.

Uncompressed SHA-256:
`25f476e4f5c9f992470834edf5ceb04097d0f0195fafd7b261035d3c22fbc5b2`.

Run the uncompressed executable as root in an isolated Linux VM:

```sh
timeout -k 2s 25s ./archodex-agent-test \
  pause_primitive::primitive::tests::sk_msg_prepare_only_cloud \
  --exact --ignored --nocapture --test-threads=1
```
