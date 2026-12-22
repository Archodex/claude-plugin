# Archodex SK_MSG startup diagnostic

This disposable plugin runs one load-only check during a Claude Code
Cloud `SessionStart` hook. It unpacks the hash-pinned diagnostic binary
bundled in this plugin, loads the current SK_MSG BPF object, records the
load time and result, then drops the object. It does not attach BPF
programs, move or freeze processes, read credentials, call an Archodex
service, or enforce any policy. Use it only in an isolated, time-limited
Cloud task. Its command hook prints fixed result lines for inspection.
Remove the plugin after the diagnostic task.
