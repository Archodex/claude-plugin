# Current SK_MSG load-only diagnostic

`archodex-agent-test.gz` is the locally cross-built x86_64 musl library
test from the optimized Policy v0.2.51 agent source and current BPF
object. It runs the ignored
`pause_primitive::bpf::tests::sk_msg_load_only_cloud` case. The case
loads the production SK_MSG BPF object and drops it. It does not attach
hooks, enroll a process, freeze Claude, or evaluate policy.

Compressed SHA-256:
`ed8983adf2f803512f5d0a9fbccf51254ffe18c55864cc6652ffc0e041f4e4b4`

Executable SHA-256:
`d7e6ef754442390783ecdf6b84fa019bc4d2b6b0a17c8fb8d154873052b75b97`

In an isolated x86_64 Linux guest, run as root with a 40-second command
deadline. The test prints `sk_msg_load_result` with elapsed milliseconds,
or the first load error. Its `ARCHODEX_BPF_LOAD` line reports verifier
time when the kernel accepts the object. `timeout` exit 124 means the
bounded diagnostic did not finish; it does not by itself identify why.
