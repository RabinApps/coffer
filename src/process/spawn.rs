use super::cleanup::kill_owned_process_group;
use super::output::capture_output;
use crate::config::{validate_env_entries, ActionSpec, EnvEntry, ProcessLimits};
use crate::redact::Redactor;
use crate::render::{render, Encoding};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::time::sleep;

#[allow(clippy::too_many_arguments)]
pub(super) async fn spawn_long_lived(
    action: &ActionSpec,
    fields: &BTreeMap<String, serde_json::Value>,
    params: &BTreeMap<String, serde_json::Value>,
    limits: ProcessLimits,
    output: Arc<Mutex<VecDeque<String>>>,
    output_total: Arc<AtomicUsize>,
    output_tx: tokio::sync::broadcast::Sender<(usize, String)>,
    redactor: Arc<Redactor>,
) -> Result<tokio::process::Child> {
    let ActionSpec::Exec {
        command,
        allow_params,
        env,
        long_lived,
        ..
    } = action
    else {
        bail!("process start requires an exec action");
    };
    if !long_lived {
        bail!("exec action is not marked long_lived");
    }

    validate_env_entries(env)?;

    let program = command
        .first()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("missing command"))?;
    let args: Vec<String> = command[1..]
        .iter()
        .map(|argument| render(argument, fields, params, *allow_params, true, Encoding::Raw))
        .collect::<Result<_>>()?;

    let env_entries: Vec<(String, String)> = env
        .iter()
        .map(|entry: &EnvEntry| {
            let value = render(&entry.template, fields, params, false, true, Encoding::Raw)?;
            Ok((entry.name.clone(), value))
        })
        .collect::<Result<_>>()?;

    let mut cmd = Command::new(&program);
    cmd.args(&args);
    cmd.env_clear();
    cmd.env(
        "PATH",
        "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    );
    cmd.env(
        "HOME",
        std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()),
    );
    cmd.env("LANG", "en_US.UTF-8");
    cmd.envs(env_entries);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(false);
    #[cfg(unix)]
    cmd.process_group(0);

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(move || {
            let cpu = libc::rlimit {
                rlim_cur: limits.cpu_seconds as libc::rlim_t,
                rlim_max: limits.cpu_seconds as libc::rlim_t,
            };
            if libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            {
                let mem = libc::rlimit {
                    rlim_cur: limits.memory_bytes as libc::rlim_t,
                    rlim_max: limits.memory_bytes as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &mem) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().context("spawn long-lived process")?;
    let pid = child.id();

    // Drain stdout/stderr into the ring buffer while the process runs. Taking
    // the handles here also keeps the pipes from filling during startup.
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(capture_output(
            stdout,
            "stdout",
            output.clone(),
            output_total.clone(),
            output_tx.clone(),
            redactor.clone(),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(capture_output(
            stderr,
            "stderr",
            output.clone(),
            output_total.clone(),
            output_tx.clone(),
            redactor.clone(),
        ));
    }

    let wait_for = Duration::from_millis(limits.startup_timeout_ms);
    let deadline = Instant::now() + wait_for;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = child.kill().await;
                if let Some(pid) = pid {
                    kill_owned_process_group(pid).await;
                }
                bail!("process exited during startup: {status}");
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
            Err(error) => {
                let _ = child.kill().await;
                if let Some(pid) = pid {
                    kill_owned_process_group(pid).await;
                }
                return Err(error.into());
            }
        }
    }

    Ok(child)
}
