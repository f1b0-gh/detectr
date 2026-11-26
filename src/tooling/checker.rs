//! Bounded host checker I/O; the explicitly selected executable remains trusted.
use super::{BuildError, invalid};
use std::{path::Path, process::ExitStatus, time::Duration};

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox"
    ))
))]
pub(super) fn run(
    executable: &Path,
    root: &Path,
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), BuildError> {
    use super::io;
    use rustix::{
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid},
    };
    use std::{
        io::{ErrorKind, Read},
        os::{fd::AsFd, unix::process::CommandExt},
        process::{Child, Command, Stdio},
        time::Instant,
    };

    struct OwnedChild {
        child: Child,
        pid: Pid,
        reaped: bool,
    }
    impl OwnedChild {
        fn finish(&mut self) -> std::io::Result<ExitStatus> {
            // NOWAIT keeps the leader's PID reserved until group termination.
            // Never signal this numeric group ID after reaping the leader.
            let group = kill_process_group(self.pid, Signal::KILL);
            if group.is_err() {
                let _ = self.child.kill();
            }
            // Keep cleanup ownership even after the checking deadline. Kernel
            // termination/reaping is not a hard real-time operation. Hosts must
            // not reap this child independently or disable zombie retention.
            let status = self.child.wait()?;
            self.reaped = true;
            match group {
                Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(status),
                Err(e) => Err(e.into()),
            }
        }
    }
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if !self.reaped {
                let _ = self.finish();
            }
        }
    }
    fn nonblocking(fd: &impl AsFd) -> std::io::Result<()> {
        fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
        Ok(())
    }
    fn read_chunk(reader: &mut impl Read, bytes: &mut Vec<u8>) -> Result<bool, BuildError> {
        let mut chunk = [0; 8192];
        match reader.read(&mut chunk) {
            Ok(0) => Ok(true),
            Ok(count) if bytes.len() + count <= 65_536 => {
                bytes.extend_from_slice(&chunk[..count]);
                Ok(false)
            }
            Ok(_) => Err(invalid("lo-spec", "checker output exceeds 64 KiB")),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(e) => Err(io(Path::new("lo-spec output"), e)),
        }
    }

    let deadline = Instant::now() + timeout;
    let child = Command::new(executable)
        .args(["--json", "check"])
        .arg(root)
        .args(["--target", "wasip3"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| io(executable, e))?;
    let mut owned = OwnedChild {
        pid: Pid::from_child(&child),
        child,
        reaped: false,
    };
    let result = (|| {
        let mut stdout = owned
            .child
            .stdout
            .take()
            .ok_or_else(|| invalid("lo-spec", "stdout unavailable"))?;
        let mut stderr = owned
            .child
            .stderr
            .take()
            .ok_or_else(|| invalid("lo-spec", "stderr unavailable"))?;
        nonblocking(&stdout).map_err(|e| io(executable, e))?;
        nonblocking(&stderr).map_err(|e| io(executable, e))?;
        let (mut output, mut errors) = (Vec::new(), Vec::new());
        let (mut out_eof, mut err_eof) = (false, false);
        loop {
            if Instant::now() >= deadline {
                return Err(invalid("lo-spec", "checker deadline exceeded"));
            }
            // One chunk per pipe per iteration: neither can starve the deadline.
            if !out_eof {
                out_eof = read_chunk(&mut stdout, &mut output)?;
            }
            if !err_eof {
                err_eof = read_chunk(&mut stderr, &mut errors)?;
            }
            if out_eof && err_eof {
                match waitid(
                    WaitId::Pid(owned.pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                ) {
                    Ok(Some(_)) => return Ok((output, errors)),
                    Ok(None) | Err(rustix::io::Errno::INTR) => {}
                    Err(e) => return Err(io(executable, e.into())),
                }
            }
            std::thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    })();
    // Cleanup runs on success and every ordinary error, with RAII as a fallback.
    let status = owned.finish().map_err(|e| io(executable, e))?;
    let (output, errors) = result?;
    Ok((status, output, errors))
}

#[cfg(not(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox"
    ))
)))]
pub(super) fn run(
    _executable: &Path,
    _root: &Path,
    _timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), BuildError> {
    Err(invalid(
        "lo-spec",
        "bounded checker requires Unix nonblocking pipes and waitid NOWAIT support",
    ))
}
