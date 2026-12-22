# Archodex SK_MSG startup diagnostic

Version 0.1.1 runs the production agent binary during a Claude Code
Cloud `SessionStart` hook. It verifies the agent's hash, then gives
Protect a synthetic `sleep` process as its only root. The agent may
briefly attach BPF programs and act on that synthetic process; it
never enrolls Claude. The hook stops the agent after 25 seconds and
prints fixed startup markers and its exit status. It uses a synthetic
local policy with no credentials or service connection. Run it only
in an isolated, time-limited Cloud task and remove it afterward.

Version 0.1.0's load-only binary and script remain bundled for
comparison but are no longer called by the startup hook.
