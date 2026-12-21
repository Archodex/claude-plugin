use anyhow::{Context, Result, ensure};
use libbpf_rs::{Iter, IterOpts, ObjectBuilder};
use std::{
    collections::HashSet,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::{fd::{AsRawFd, OwnedFd}, unix::fs::MetadataExt},
    process::{Command, Stdio},
};

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--holder-child") {
        // Hold an inherited TCP descriptor behind the same ptrace gate
        // that denied the real CCC /proc descriptor-link census.
        ensure!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == 0);
        println!("ready");
        std::io::stdin().read_exact(&mut [0])?;
        return Ok(());
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    let own_inodes: HashSet<u64> = [&client, &server]
        .into_iter()
        .map(|stream| {
            fs::metadata(format!("/proc/self/fd/{}", stream.as_raw_fd()))
                .map(|metadata| metadata.ino())
        })
        .collect::<std::io::Result<_>>()?;
    let server_inode = fs::metadata(format!("/proc/self/fd/{}", server.as_raw_fd()))?.ino();
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--holder-child")
        .stdin(Stdio::from(OwnedFd::from(server.try_clone()?)))
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    BufReader::new(child.stdout.take().context("child stdout missing")?)
        .read_line(&mut ready)?;
    ensure!(ready == "ready\n", "holder child did not become ready");
    let child_fd_denied = fs::read_link(format!("/proc/{}/fd/0", child.id()))
        .is_err_and(|error| error.raw_os_error() == Some(libc::EACCES));

    let mut denied_links = 0usize;
    let mut denied_processes = HashSet::new();
    for process in fs::read_dir("/proc")? {
        let process = process?;
        let Ok(pid) = process.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for fd in fds {
            let fd = fd?;
            if let Err(error) = fs::read_link(fd.path())
                && error.raw_os_error() == Some(libc::EACCES)
            {
                denied_links += 1;
                denied_processes.insert(pid);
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
    let mut child_holder_seen = false;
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
        if pid == child.id() && inode == server_inode {
            child_holder_seen = true;
        }
    }
    ensure!(
        own_sockets_seen.len() == own_inodes.len(),
        "iterator missed a held loopback socket"
    );
    ensure!(
        child_holder_seen,
        "iterator missed an external socket holder"
    );
    let denied_socket_processes = socket_processes.intersection(&denied_processes).count();
    client.write_all(&[1])?;
    ensure!(child.wait()?.success(), "holder child failed");
    println!(
        "iterator_ok=1 euid={} proc_eacces={} denied_processes={} denied_socket_processes={} socket_records={} socket_processes={} own_sockets_seen={} child_holder_seen=1 child_fd_denied={}",
        unsafe { libc::geteuid() },
        denied_links,
        denied_processes.len(),
        denied_socket_processes,
        socket_records,
        socket_processes.len(),
        own_sockets_seen.len(),
        usize::from(child_fd_denied)
    );
    Ok(())
}
