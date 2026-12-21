#include "vmlinux-x86_64.h"
#include "bpf_helpers.h"
#include "bpf_core_read.h"

char LICENSE[] SEC("license") = "GPL";

SEC("iter/task_file")
int count_socket_holders(struct bpf_iter__task_file *ctx)
{
    struct task_struct *task = ctx->task;
    struct file *file = ctx->file;
    if (!task || !file)
        return 0;

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    unsigned short mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & 0170000) != 0140000)
        return 0;

    unsigned long long ino = BPF_CORE_READ(inode, i_ino);
    unsigned int pid = BPF_CORE_READ(task, tgid);
    BPF_SEQ_PRINTF(ctx->meta->seq, "%u %llu\n", pid, ino);
    return 0;
}
