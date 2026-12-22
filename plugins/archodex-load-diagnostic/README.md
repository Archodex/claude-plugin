# Archodex startup diagnostic

Version 0.1.3 tests the Claude Mod process bridge without running the
Archodex agent or BPF. A local shell writes stderr after five and twelve
seconds, then writes a final stdout marker at fifteen seconds. The Mod
records only the stream name and elapsed time. This distinguishes stderr
delivery from a silent Mod method timeout in a bounded Cloud task. It
uses no credentials, network connection, or policy changes. Remove it
after the test.

Version 0.1.2 runs the production agent binary during a Claude Code
Cloud `SessionStart` hook. It verifies the agent's hash, then launches
it with a worker-like Unix coordinator channel, a cleared child
environment, and a synthetic `sleep` process as its only root. It
stops at the `bpf-kernel-loaded` marker, or after 23 seconds. It may
briefly attach BPF programs before that stop, but cannot enroll the
synthetic root as native Claude. The diagnostic prints fixed startup
markers, never request data. It uses no credentials or service
connection. Run it only in an isolated, time-limited Cloud task and
remove it afterward.

Versions 0.1.0 and 0.1.1's scripts remain bundled for comparison but
are no longer called by the startup hook.
