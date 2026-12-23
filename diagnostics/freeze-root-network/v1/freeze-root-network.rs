// Disposable CCC diagnostic: does a frozen Claude root interrupt an
// independent HTTPS request? No BPF, policy, credentials, or telemetry.
use std::{
    ffi::{CString, c_char, c_int, c_ulong, c_void},
    fs, io,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

unsafe extern "C" {
    fn unshare(flags: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        kind: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn kill(pid: c_int, signal: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

const CLONE_NEWNS: c_int = 0x0002_0000;
const MS_PRIVATE: c_ulong = 1 << 18;
const MS_REC: c_ulong = 16_384;
const MS_NOSUID: c_ulong = 2;
const MS_NODEV: c_ulong = 4;
const MS_NOEXEC: c_ulong = 8;
const SIGTERM: c_int = 15;
const ENDPOINT: &str = "https://policy-mcp.chase.dev.servicearch.com/";

fn parent(pid: u32) -> io::Result<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_ascii_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad process stat"))
}

fn claude_root() -> io::Result<u32> {
    let mut pid = parent(std::process::id())?;
    for _ in 0..16 {
        if pid <= 1 {
            break;
        }
        let exe = fs::read_link(format!("/proc/{pid}/exe"))?;
        if exe.file_name().is_some_and(|name| name == "claude") {
            return Ok(pid);
        }
        pid = parent(pid)?;
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "Claude ancestor absent",
    ))
}

fn start_ticks(pid: u32) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(") ")
        .and_then(|(_, tail)| tail.split_ascii_whitespace().nth(19))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad process birth"))
}

fn checked(value: c_int, step: &'static str) -> io::Result<()> {
    if value == 0 {
        Ok(())
    } else {
        Err(io::Error::new(io::Error::last_os_error().kind(), step))
    }
}

fn private_cgroup_mount() -> io::Result<()> {
    let root = CString::new("/").unwrap();
    let target = CString::new("/sys/fs/cgroup").unwrap();
    let none = CString::new("none").unwrap();
    let cgroup2 = CString::new("cgroup2").unwrap();
    unsafe {
        checked(unshare(CLONE_NEWNS), "unshare mount namespace")?;
        checked(
            mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                MS_REC | MS_PRIVATE,
                std::ptr::null(),
            ),
            "make mounts private",
        )?;
        let mounted = checked(
            mount(
                none.as_ptr(),
                target.as_ptr(),
                cgroup2.as_ptr(),
                MS_NOSUID | MS_NODEV | MS_NOEXEC,
                std::ptr::null(),
            ),
            "mount cgroup2",
        );
        if mounted
            .as_ref()
            .is_err_and(|err| err.kind() == io::ErrorKind::ResourceBusy)
            && fs::read_to_string("/proc/mounts")?
                .lines()
                .any(|line| line.contains(" /sys/fs/cgroup cgroup2 "))
        {
            Ok(())
        } else {
            mounted
        }
    }
}

fn original_group(pid: u32) -> io::Result<PathBuf> {
    let membership = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let path = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cgroup2 membership absent"))?;
    fs::canonicalize(Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')))
}

struct Restore {
    root: u32,
    birth: u64,
    prior: PathBuf,
    scope: PathBuf,
    armed: bool,
}
impl Restore {
    fn finish(&mut self) -> io::Result<()> {
        if self.armed {
            fs::write(self.scope.join("cgroup.freeze"), "0")?;
            if start_ticks(self.root).ok() == Some(self.birth) {
                fs::write(self.prior.join("cgroup.procs"), self.root.to_string())?;
            }
            self.armed = false;
        }
        // A populated or concurrently cleaned directory is left for the
        // watchdog; never keep Claude frozen just to remove test metadata.
        let _ = fs::remove_dir(&self.scope);
        Ok(())
    }
}
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn https_check() -> String {
    let result = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--connect-timeout",
            "2",
            "--max-time",
            "3",
            "--output",
            "/dev/null",
            ENDPOINT,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match result {
        Ok(status) => status.code().map_or_else(
            || format!("signal-{}", status.signal().unwrap_or(0)),
            |code| code.to_string(),
        ),
        Err(_) => "spawn-failed".into(),
    }
}

fn run() -> io::Result<()> {
    let root = claude_root()?;
    let birth = start_ticks(root)?;
    private_cgroup_mount()?;
    let prior = original_group(root)?;
    let scope = prior.join(format!("archodex-freeze-diag-{}", std::process::id()));
    fs::create_dir(&scope)?;
    let mut restore = Restore {
        root,
        birth,
        prior,
        scope,
        armed: false,
    };
    println!("before_https={}", https_check());
    let watchdog = unsafe { fork() };
    if watchdog < 0 {
        return Err(io::Error::last_os_error());
    }
    if watchdog == 0 {
        // This child remains outside the test cgroup. If the parent dies,
        // it thaws Claude and returns it to its original cgroup at six seconds.
        unsafe { setsid() };
        restore.armed = true;
        thread::sleep(Duration::from_secs(6));
        let recovered = restore.finish().is_ok();
        println!("watchdog_restored={recovered}");
        unsafe { _exit(0) }
    }
    let outcome = (|| -> io::Result<()> {
        fs::write(restore.scope.join("cgroup.freeze"), "1")?;
        restore.armed = true;
        if start_ticks(root)? != birth {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Claude root changed",
            ));
        }
        fs::write(restore.scope.join("cgroup.procs"), root.to_string())?;
        thread::sleep(Duration::from_millis(200));
        if std::env::var_os("ARCHODEX_FREEZE_DIAG_KILL_PARENT").is_some() {
            unsafe { _exit(77) }
        }
        println!("frozen_https={}", https_check());
        restore.finish()?;
        println!("after_https={}", https_check());
        Ok(())
    })();
    let _ = restore.finish();
    unsafe {
        kill(watchdog, SIGTERM);
        waitpid(watchdog, std::ptr::null_mut(), 0);
    }
    outcome
}

fn main() {
    match run() {
        Ok(()) => println!("diagnostic=complete"),
        Err(err) => {
            eprintln!("diagnostic=failed kind={:?} step={err}", err.kind());
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_uses_stat_tail_after_comm() {
        let stat = "7 (a process) name) S 42 1 2 3";
        let ppid = stat.rsplit_once(") ").unwrap().1.split_whitespace().nth(1);
        assert_eq!(ppid, Some("42"));
    }
}
