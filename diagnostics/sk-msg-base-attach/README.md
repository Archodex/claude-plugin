# SK_MSG base attachment diagnostic

`archodex-agent-test.gz` is an x86_64 musl Rust test executable built
locally from the current Archodex agent source. Its ignored
`pause_primitive::bpf::tests::sk_msg_base_attach_only_cloud` test loads
the SK_MSG BPF object, calls the production base `BpfLayer::attach`,
checks the required mmap and Rustls receive links, and drops the layer.
It does not activate the SK_MSG backend, enroll a cgroup, or freeze a
process. The base links exist only for this test process's lifetime.

Compressed SHA-256:
`9af8f48df9926469b4cf023840f013ca9e6862a3a125db64a238e49674b06534`.

Uncompressed SHA-256:
`0e0775137a3c21378135ccf5a681908d5cb1f7cacf64463120756f8b24615f23`.

Run the uncompressed executable as root in an isolated Linux VM:

```sh
timeout -k 2s 25s ./archodex-agent-test \
  pause_primitive::bpf::tests::sk_msg_base_attach_only_cloud \
  --exact --ignored --nocapture --test-threads=1
```
