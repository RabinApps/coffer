#[cfg(unix)]
use libc;

pub(super) fn owner_pid_from_state_filename(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("coffer-processes")?;
    let rest = rest.strip_suffix(".json")?;
    let pid_str = rest.strip_prefix('-')?;
    if pid_str.is_empty() {
        return None;
    }
    let pid: u32 = pid_str.parse().ok()?;
    if pid == 0 || pid == 1 {
        return None;
    }
    Some(pid)
}

#[cfg(unix)]
pub(super) fn broker_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    // kill(pid, 0) succeeds (or EPERM) only if the process exists.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            return false;
        }
        // EPERM means the process exists but we cannot signal it: treat alive.
        return true;
    }
    // Exclude zombies: a dead broker that has not been reaped yet. Reading
    // /proc avoids spawning a `ps` process for every state file.
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            // Field 3 (after the comm field) is the state character.
            if let Some(rest) = stat.rsplit(')').next() {
                if rest.trim_start().starts_with('Z') {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(not(unix))]
pub(super) fn broker_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let output = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {}", pid), "/NH"])
        .output();
    match output {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            text.split_whitespace()
                .any(|token| token == pid.to_string())
        }
        Err(_) => true,
    }
}

pub(super) async fn kill_process_group(pid: u32) {
    // Never signal pid 0 or 1: `kill -9 -0` targets the caller's process group.
    if pid <= 1 {
        return;
    }
    #[cfg(unix)]
    {
        // Only signal a group this pid leads. A reused pid that is not a group
        // leader is skipped, so we never signal the broker's or runner's group.
        let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
        if pgid != pid as libc::pid_t {
            return;
        }
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F", "/T"])
            .status()
            .await;
    }
}
pub(super) async fn kill_owned_process_group(pgid: u32) {
    // Trusted records know the group id they created. Signal it even if the
    // leader has exited and getpgid can no longer verify it, so surviving
    // workers are still cleaned up.
    if pgid <= 1 {
        return;
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(-(pgid as libc::pid_t), libc::SIGKILL);
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::process::Command::new("taskkill")
            .args(["/PID", &pgid.to_string(), "/F", "/T"])
            .status()
            .await;
    }
}
