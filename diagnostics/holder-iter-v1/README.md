# One-shot task-file iterator check

This local fixture tests whether a Linux guest can load and attach an
`iter/task_file` BPF program while `/proc/<pid>/fd` link reads return
`EACCES`. It holds a loopback TCP connection, traverses socket file
records once, and prints only aggregate counts. It does not change
network policy or the Archodex agent.

The loader also passes one TCP descriptor to a child that disables
ptrace access. It requires `/proc/<child>/fd/0` to return `EACCES` and
the BPF iterator to find that child's socket by inode. This checks
the actual permission boundary that blocks Protect's `/proc` scan.

The BPF program is compiled from `holder_iter.bpf.c`; the Rust loader
reads the resulting `holder_iter.bpf.o` beside its binary. The loader
must see both of its own socket inodes or it exits nonzero.
