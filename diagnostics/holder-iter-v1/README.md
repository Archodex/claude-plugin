# One-shot task-file iterator check

This local fixture tests whether a Linux guest can load and attach an
`iter/task_file` BPF program while `/proc/<pid>/fd` link reads return
`EACCES`. It holds a loopback TCP connection, traverses socket file
records once, and prints only aggregate counts. It does not change
network policy or the Archodex agent.

The loader also passes one TCP descriptor to a child that disables
ptrace access and requires the BPF iterator to find that child's held
socket by inode. It reports whether that child's proc FD link is
denied, and counts the intersection of iterator-visible socket holders
with processes whose proc FD links actually return `EACCES` in the VM.

The BPF program is compiled from `holder_iter.bpf.c`; the Rust loader
reads the resulting `holder_iter.bpf.o` beside its binary. The loader
must see both of its own socket inodes or it exits nonzero.
