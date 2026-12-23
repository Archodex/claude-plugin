# Claude root freezer network diagnostic

One bounded diagnostic for the CCC Protect startup investigation. The
executable moves only its `claude` ancestor into a temporary frozen cgroup,
checks an independent HTTPS request, and restores the ancestor. A separate
six-second watchdog restores it if the diagnostic parent exits. No BPF,
policy, account credential, or persistent plugin setting is used.

- Source SHA-256: `4e76ee107f0b817a640003d703fdf35ee209620bc6ebf1cbdf51596467833543`
- ELF SHA-256: `b7f43b253da3b057fd7d790bcfe62a92cdc01608ceae6a941d51991a5cde1381`
- Target: static x86_64 Linux musl

Expected output has `before_https`, `frozen_https`, and `after_https` curl
exit codes followed by `diagnostic=complete`. A failed stage exits 1 and
prints a fixed diagnostic step. A `watchdog_restored` line indicates the
fallback ran.
