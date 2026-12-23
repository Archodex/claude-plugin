# Archodex startup diagnostic

Version 0.1.5 runs the existing SHA-256-checked `freeze-root-network`
binary directly from a `SessionStart` Mod. It clears proxy variables
for that child, then reports only fixed HTTPS exit-code labels before,
during, and after a six-second-watchdog-protected freeze of the native
Claude process. It makes no BPF or policy change and uses no credentials.
The plugin runs only for an isolated, time-limited Cloud trial and is
removed afterward. The bundled binary matches the source under
`diagnostics/freeze-root-network/v1` at SHA-256
`b7f43b253da3b057fd7d790bcfe62a92cdc01608ceae6a941d51991a5cde1381`.

Version 0.1.4 records fixed labels before and after each Mod read and
records the child process's lifetime separately in a temporary guest
file. The shell writes stderr at five and twelve seconds, then a final
stdout marker at fifteen seconds. This distinguishes a rejected read,
hook interruption, and child termination from a missing UI log. It runs
no Archodex agent or BPF, uses no credentials or network connection,
and makes no policy change. Remove it after the bounded Cloud test.

Version 0.1.3 tested the first stderr read but its single visible label
did not establish why later labels were absent.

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
