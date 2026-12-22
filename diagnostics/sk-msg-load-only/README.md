# SK_MSG load-only diagnostic

`archodex-agent-test.gz` is an x86_64 musl Rust test executable built
locally from the current Archodex agent source. It runs the ignored
`pause_primitive::bpf::tests::sk_msg_load_only_cloud` test. The test selects
the SK_MSG BPF object variant, calls `BpfLayer::load_for_sk_msg`, and drops
the result. It performs no attach or process enrollment.

Compressed SHA-256:
`8a383038c11dcb5b67f49862f60b9d72e2860e26687d99426e1cd6efcdc1195a`.

Uncompressed SHA-256:
`38c9925bdba57b450f65d07a10163fce5e9c1624bb0080f44539a650b8e1b4bb`.

Run the uncompressed executable as root in an isolated Linux VM:

```sh
timeout -k 5s 20s ./archodex-agent-test \
  pause_primitive::bpf::tests::sk_msg_load_only_cloud \
  --exact --ignored --nocapture --test-threads=1
```
