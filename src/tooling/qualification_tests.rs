use super::*;
use std::{os::unix::fs::PermissionsExt, path::PathBuf, sync::Mutex, time::Instant};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
// Serialize executable fixture writes against forks: a concurrent child can
// briefly inherit a writer and make exec fail with ETXTBSY before CLOEXEC runs.
static SCRIPTS: Mutex<()> = Mutex::new(());

struct Script(crate::test_support::OwnedDir);
impl Script {
    fn new(body: &str) -> Result<Self> {
        let script = Self(crate::test_support::OwnedDir::new()?);
        fs::write(script.path(), format!("#!/bin/sh\n{body}\n"))?;
        fs::set_permissions(script.path(), fs::Permissions::from_mode(0o700))?;
        Ok(script)
    }
    fn path(&self) -> PathBuf {
        self.0.join("checker")
    }
    fn check(&self, timeout: Duration) -> std::result::Result<Value, BuildError> {
        check_with_timeout(&self.path(), &self.0, timeout)
    }
}
#[test]
fn inherited_pipes_obey_checker_deadline() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let script = Script::new("sleep 2 &\nexit 1")?;
    let start = Instant::now();
    let result = script.check(Duration::from_millis(100));
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(elapsed >= Duration::from_millis(100));
    assert!(result.is_err_and(|e| e.to_string().contains("deadline")));
    Ok(())
}

#[test]
fn closed_pipes_do_not_bypass_process_deadline() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let script = Script::new("exec 1>&- 2>&-\nexec sleep 2")?;
    let start = Instant::now();
    let result = script.check(Duration::from_millis(100));
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(start.elapsed() >= Duration::from_millis(100), "{result:?}");
    assert!(result.is_err_and(|e| e.to_string().contains("deadline")));
    Ok(())
}

#[test]
fn timeout_reaps_leader_and_stops_group() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let script = Script::new(
        "echo $$ > \"$(dirname \"$0\")/leader\"\nsleep 10 &\necho $! > \"$(dirname \"$0\")/descendant\"\nwait",
    )?;
    let result = script.check(Duration::from_millis(300));
    assert!(
        matches!(&result, Err(e) if e.to_string().contains("deadline")),
        "{result:?}"
    );
    let leader: u32 = fs::read_to_string(script.0.join("leader"))?
        .trim()
        .parse()?;
    let descendant: u32 = fs::read_to_string(script.0.join("descendant"))?
        .trim()
        .parse()?;
    assert!(!Path::new(&format!("/proc/{leader}")).exists());
    assert_stopped(descendant)
}

fn assert_stopped(descendant: u32) -> Result {
    // Grandchildren are reaped by their new parent. They must no longer execute.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match fs::read_to_string(format!("/proc/{descendant}/stat")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Ok(stat) if stat.contains(") Z ") || stat.contains(") X ") => break,
            _ if Instant::now() >= deadline => return Err("descendant still active".into()),
            _ => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    Ok(())
}

#[test]
fn successful_checker_stops_quiet_descendants() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let script = Script::new(
        "sleep 10 </dev/null >/dev/null 2>&1 &\necho $! > \"$(dirname \"$0\")/descendant\"\nprintf '%s' '{\"format\":\"lo-spec-cli/1\",\"status\":\"ok\",\"code\":\"ok\"}'",
    )?;
    assert_eq!(script.check(Duration::from_secs(1))?["status"], "ok");
    let descendant = fs::read_to_string(script.0.join("descendant"))?
        .trim()
        .parse()?;
    assert_stopped(descendant)
}

#[test]
fn output_limits_cover_both_pipes() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    for redirect in ["", " >&2"] {
        let script = Script::new(&format!("head -c 65537 /dev/zero{redirect}\nsleep 2"))?;
        let start = Instant::now();
        let result = script.check(Duration::from_secs(1));
        assert!(result.is_err_and(|e| e.to_string().contains("exceeds 64 KiB")));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    Ok(())
}

#[test]
fn valid_reply_failure_and_protocol_errors_remain_distinct() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let reply = r#"{"format":"lo-spec-cli/1","status":"ok","code":"ok"}"#;
    let script = Script::new(&format!("printf '%s' '{reply}'"))?;
    assert_eq!(script.check(Duration::from_secs(1))?["status"], "ok");
    let script = Script::new("printf rejected >&2\nexit 7")?;
    assert!(
        matches!(script.check(Duration::from_secs(1)), Err(BuildError::Checker { reason }) if reason == "rejected")
    );
    let script = Script::new("printf '{}' ")?;
    assert!(
        script
            .check(Duration::from_secs(1))
            .is_err_and(|e| e.to_string().contains("known successful"))
    );
    Ok(())
}

#[test]
fn exact_output_limit_is_accepted_and_both_pipes_are_drained() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let reply = r#"{"format":"lo-spec-cli/1","status":"ok","code":"ok"}"#;
    let script = Script::new(&format!(
        "head -c 65536 /dev/zero >&2\nprintf '%s' '{reply}'\nhead -c {} /dev/zero | tr '\\000' ' '",
        65_536 - reply.len()
    ))?;
    assert_eq!(script.check(Duration::from_secs(2))?["status"], "ok");
    Ok(())
}

#[test]
fn partial_output_does_not_restart_the_deadline() -> Result {
    let _serial = SCRIPTS.lock().map_err(|_| "checker test lock poisoned")?;
    let script = Script::new("while :; do printf x; sleep 0.02; done")?;
    let start = Instant::now();
    let result = script.check(Duration::from_millis(100));
    assert!(start.elapsed() >= Duration::from_millis(100), "{result:?}");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(result.is_err_and(|e| e.to_string().contains("deadline")));
    Ok(())
}
