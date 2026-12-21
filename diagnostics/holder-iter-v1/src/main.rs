use anyhow::{Context, Result, ensure};
use libbpf_rs::{Iter, IterOpts, ObjectBuilder};
use std::{
    collections::HashSet,
    fs,
    io::Read,
    net::{TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
};

fn main() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    let own_inodes: HashSet<u64> = [&client, &server]
        .into_iter()
        .map(|stream| {
            fs::metadata(format!("/proc/self/fd/{}", stream.as_raw_fd()))
                .map(|metadata| metadata.ino())
        })
        .collect::<std::io::Result<_>>()?;

    let mut denied_links = 0usize;
    for process in fs::read_dir("/proc")? {
        let process = process?;
        if !process.file_name().to_string_lossy().bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds {
            let fd = fd?;
            if let Err(error) = fs::read_link(fd.path())
                && error.raw_os_error() == Some(libc::EACCES)
            {
                denied_links += 1;
            }
        }
    }

    let mut object = ObjectBuilder::default()
        .open_file("holder_iter.bpf.o")
        .context("open local iterator object")?
        .load()
        .context("load task_file iterator")?;
    let program = object.progs_mut().next().context("iterator program missing")?;
    let link = program
        .attach_iter_with_opts(IterOpts::None)
        .context("attach task_file iterator")?;
    let mut iterator = Iter::new(&link).context("create task_file iterator")?;
    let mut output = Vec::new();
    iterator
        .take(1_000_001)
        .read_to_end(&mut output)
        .context("read task_file iterator")?;
    ensure!(output.len() <= 1_000_000, "iterator output exceeded bound");

    let own_pid = std::process::id();
    let mut socket_records = 0usize;
    let mut own_sockets_seen = HashSet::new();
    let mut socket_processes = HashSet::new();
    for line in std::str::from_utf8(&output)?.lines() {
        let mut parts = line.split_ascii_whitespace();
        let pid: u32 = parts.next().context("missing iterator pid")?.parse()?;
        let inode: u64 = parts.next().context("missing iterator inode")?.parse()?;
        ensure!(parts.next().is_none(), "unexpected iterator record");
        socket_records += 1;
        socket_processes.insert(pid);
        if pid == own_pid && own_inodes.contains(&inode) {
            own_sockets_seen.insert(inode);
        }
    }
    ensure!(
        own_sockets_seen.len() == own_inodes.len(),
        "iterator missed a held loopback socket"
    );
    println!(
        "iterator_ok=1 euid={} proc_eacces={} socket_records={} socket_processes={} own_sockets_seen={}",
        unsafe { libc::geteuid() },
        denied_links,
        socket_records,
        socket_processes.len(),
        own_sockets_seen.len()
    );
    Ok(())
}
