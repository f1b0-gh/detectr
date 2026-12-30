//! One-shot, trusted host tools with bounded pipes and a common deadline.
use std::{
    process::{Command, ExitStatus},
    time::Duration,
};

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error("child process I/O failed")]
    Io(#[from] std::io::Error),
    #[error("child process deadline exceeded")]
    Deadline,
    #[error("child process output exceeded its byte limit")]
    OutputLimit,
    #[error("child process pipe unavailable")]
    MissingPipe,
}

#[cfg(all(
    unix,
    not(any(
        target_os = "cygwin",
        target_os = "horizon",
        target_os = "openbsd",
        target_os = "redox"
    ))
))]
pub(crate) fn run(
    command: &mut Command,
    mut input: &[u8],
    output_limit: usize,
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), ProcessError> {
    use rustix::{
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid},
    };
    use std::{
        io::{ErrorKind, Read, Write},
        os::{fd::AsFd, unix::process::CommandExt},
        process::{Child, Stdio},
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
    fn read_chunk(
        reader: &mut impl Read,
        bytes: &mut Vec<u8>,
        limit: usize,
    ) -> Result<bool, ProcessError> {
        let mut chunk = [0; 8192];
        match reader.read(&mut chunk) {
            Ok(0) => Ok(true),
            Ok(count) if bytes.len() + count <= limit => {
                bytes.extend_from_slice(&chunk[..count]);
                Ok(false)
            }
            Ok(_) => Err(ProcessError::OutputLimit),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    let deadline = Instant::now() + timeout;
    let child = command
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let mut owned = OwnedChild {
        pid: Pid::from_child(&child),
        child,
        reaped: false,
    };
    let result = (|| -> Result<_, ProcessError> {
        let mut stdout = owned.child.stdout.take().ok_or(ProcessError::MissingPipe)?;
        let mut stderr = owned.child.stderr.take().ok_or(ProcessError::MissingPipe)?;
        let mut stdin = owned.child.stdin.take();
        if let Some(writer) = &stdin {
            nonblocking(writer)?;
        }
        nonblocking(&stdout)?;
        nonblocking(&stderr)?;
        let (mut output, mut errors) = (Vec::new(), Vec::new());
        let (mut out_eof, mut err_eof) = (false, false);
        loop {
            if Instant::now() >= deadline {
                return Err(ProcessError::Deadline);
            }
            // One chunk per pipe per iteration: neither can starve the deadline.
            if !input.is_empty() {
                let writer = stdin.as_mut().ok_or(ProcessError::MissingPipe)?;
                match writer.write(input) {
                    Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero).into()),
                    Ok(n) => input = &input[n..],
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    Err(e) => return Err(e.into()),
                }
                if input.is_empty() {
                    drop(stdin.take());
                }
            }
            if !out_eof {
                out_eof = read_chunk(&mut stdout, &mut output, output_limit)?;
            }
            if !err_eof {
                err_eof = read_chunk(&mut stderr, &mut errors, 65_536)?;
            }
            if input.is_empty() && out_eof && err_eof {
                match waitid(
                    WaitId::Pid(owned.pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                ) {
                    Ok(Some(_)) => return Ok((output, errors)),
                    Ok(None) | Err(rustix::io::Errno::INTR) => {}
                    Err(e) => return Err(ProcessError::Io(e.into())),
                }
            }
            std::thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    })();
    // Cleanup runs on success and every ordinary error, with RAII as a fallback.
    let status = owned.finish()?;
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
pub(crate) fn run(
    _command: &mut Command,
    _input: &[u8],
    _output_limit: usize,
    _timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), ProcessError> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "bounded child execution requires Unix nonblocking pipes and waitid NOWAIT support",
    )
    .into())
}
