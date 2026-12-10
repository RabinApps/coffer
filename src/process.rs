use crate::config::{validate_env_entries, ActionSpec, EnvEntry, ProcessLimits};
use crate::redact::Redactor;
use crate::render::{render, Encoding};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::sleep;

/// Maximum number of lines kept in a process output ring buffer.
const OUTPUT_BUFFER_LINES: usize = 500;
/// Maximum bytes accumulated for a single line before it is flushed.
const MAX_OUTPUT_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub id: String,
    pub pid: u32,
    pub status: String,
    pub started_at_unix: u64,
    pub exit_code: Option<i32>,
    /// Generation of the committed child. A rollback stops the process only
    /// when this generation is still current.
    pub launch_generation: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedProcess {
    pid: u32,
    #[serde(default)]
    process_group: u32,
}

struct ProcessRecord {
    id: String,
    agent: String,
    secret_name: String,
    action_name: String,
    action: ActionSpec,
    fields: BTreeMap<String, Value>,
    params: BTreeMap<String, serde_json::Value>,
    pid: u32,
    /// Process group id used for cleanup. For these children it is the child
    /// pid, because they are spawned as group leaders.
    process_group: u32,
    started_at_unix: u64,
    status: String,
    exit_code: Option<i32>,
    max_restarts: u32,
    restart_backoff: Duration,
    restart_count: u32,
    last_restart: Option<Instant>,
    /// Bumped by every stop. A restart captures it before it spawns and only
    /// commits the replacement when it is unchanged, so a stop that arrives
    /// during the spawn wins.
    stop_generation: u64,
    launch_generation: u64,
    monitor_active: bool,
    limits: ProcessLimits,
    child: Arc<Mutex<Option<Child>>>,
    /// Bounded ring buffer of redacted stdout/stderr lines.
    output: Arc<Mutex<VecDeque<String>>>,
    /// Monotonic count of lines ever pushed (including dropped ones).
    output_total: Arc<AtomicUsize>,
    /// Broadcast channel for live tailing of the output buffer.
    output_tx: tokio::sync::broadcast::Sender<(usize, String)>,
    /// Redactor built from the secret fields of this process.
    redactor: Arc<Redactor>,
}

#[derive(Debug)]
pub enum RestartError {
    BackoffNotElapsed {
        remaining_ms: u64,
    },
    RestartLimitReached,
    ProcessLimitReached,
    /// Another start or restart holds this record.
    Busy,
    /// An automatic restart found the process no longer `exited`.
    NotExited,
    /// A stop invalidated the restart before it could commit.
    Stopped,
    NotFound,
}

impl std::fmt::Display for RestartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BackoffNotElapsed { .. } => write!(f, "restart backoff not elapsed"),
            Self::RestartLimitReached => write!(f, "restart limit reached"),
            Self::ProcessLimitReached => write!(f, "per-agent process limit reached"),
            Self::Busy => write!(f, "process is busy"),
            Self::NotExited => write!(f, "process is not exited"),
            Self::Stopped => write!(f, "process was stopped"),
            Self::NotFound => write!(f, "unknown process"),
        }
    }
}

impl std::error::Error for RestartError {}

struct InFlightGuard {
    inner: Arc<ProcessManagerInner>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inner.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct ProcessManager {
    inner: Arc<ProcessManagerInner>,
}

struct ProcessManagerInner {
    records: Mutex<BTreeMap<String, ProcessRecord>>,
    state_file: PathBuf,
    state_lock: Mutex<()>,
    counter: Mutex<u64>,
    /// Starts that have spawned a child but not committed or discarded it.
    /// Shutdown waits for this to reach zero so no child is left unrecorded.
    in_flight: AtomicUsize,
    monitor_handles: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    shutting_down: std::sync::atomic::AtomicBool,
}

impl ProcessManager {
    pub fn new(state_file: PathBuf) -> Self {
        Self {
            inner: Arc::new(ProcessManagerInner {
                records: Mutex::new(BTreeMap::new()),
                state_file,
                state_lock: Mutex::new(()),
                counter: Mutex::new(0),
                in_flight: AtomicUsize::new(0),
                monitor_handles: std::sync::Mutex::new(Vec::new()),
                shutting_down: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    pub async fn cleanup_orphans(&self) -> Result<()> {
        let directory = self
            .inner
            .state_file
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut entries = match tokio::fs::read_dir(directory).await {
            Ok(entries) => entries,
            Err(_) => return Ok(()),
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            let name = match path.file_name().and_then(|value| value.to_str()) {
                Some(name) => name,
                None => continue,
            };
            if !name.starts_with("coffer-processes") || !name.ends_with(".json") {
                continue;
            }
            // Only clean up a plain file this user wrote. A symlink, a
            // directory, or a file we cannot stat is not ours to act on, so it
            // is skipped rather than trusted.
            let metadata = match std::fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            if !metadata.file_type().is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.uid() != unsafe { libc::getuid() } {
                    continue;
                }
            }
            // A file that does not name its owner in the expected form cannot
            // be attributed to a broker run, so cleanup leaves it alone.
            let Some(owner_pid) = owner_pid_from_state_filename(name) else {
                continue;
            };
            // Skip state files owned by a broker that is still running, so parallel
            // brokers do not kill each other's long-lived processes.
            if broker_pid_alive(owner_pid) {
                continue;
            }
            let text = match tokio::fs::read_to_string(&path).await {
                Ok(text) => text,
                Err(_) => continue,
            };
            let groups: Vec<u32> = serde_json::from_str::<Vec<PersistedProcess>>(&text)
                .unwrap_or_default()
                .into_iter()
                .map(|item| {
                    if item.process_group == 0 {
                        item.pid
                    } else {
                        item.process_group
                    }
                })
                .collect();
            for group in groups {
                kill_process_group(group).await;
            }
            let _ = tokio::fs::remove_file(&path).await;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        agent: &str,
        action: ActionSpec,
        fields: BTreeMap<String, Value>,
        params: BTreeMap<String, serde_json::Value>,
        limits: ProcessLimits,
        secret_name: &str,
        action_name: &str,
    ) -> Result<ProcessInfo> {
        // Count in-flight starts so shutdown can wait for their children. A
        // drop guard keeps the counter correct if this future is cancelled.
        self.inner.in_flight.fetch_add(1, Ordering::SeqCst);
        let _in_flight = InFlightGuard {
            inner: self.inner.clone(),
        };
        self.start_inner(
            agent,
            action,
            fields,
            params,
            limits,
            secret_name,
            action_name,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_inner(
        &self,
        agent: &str,
        action: ActionSpec,
        fields: BTreeMap<String, Value>,
        params: BTreeMap<String, serde_json::Value>,
        limits: ProcessLimits,
        secret_name: &str,
        action_name: &str,
    ) -> Result<ProcessInfo> {
        let ActionSpec::Exec { .. } = &action else {
            bail!("process start requires an exec action");
        };

        let ActionSpec::Exec {
            max_restarts: action_max_restarts,
            restart_backoff_ms: action_restart_backoff_ms,
            ..
        } = &action
        else {
            bail!("process start requires an exec action");
        };
        let action_max_restarts = *action_max_restarts;
        let action_restart_backoff = Duration::from_millis(*action_restart_backoff_ms);

        let id = self.next_id().await;
        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Reserve a per-agent slot before spawning so concurrent starts cannot
        // exceed the limit.
        {
            let mut guard = self.inner.records.lock().await;
            for record in guard
                .values_mut()
                .filter(|r| r.agent == agent && r.status == "running")
            {
                let mut child_guard = record.child.lock().await;
                if let Some(child) = child_guard.as_mut() {
                    if let Ok(Some(status)) = child.try_wait() {
                        record.status = "exited".to_string();
                        record.exit_code = status.code();
                    }
                }
            }
            let in_flight = guard
                .values()
                .filter(|r| r.agent == agent && (r.status == "running" || r.status == "starting"))
                .count();
            if in_flight >= limits.max_processes as usize {
                return Err(RestartError::ProcessLimitReached.into());
            }
            let placeholder_child = Arc::new(Mutex::new(None));
            let output = Arc::new(Mutex::new(VecDeque::with_capacity(OUTPUT_BUFFER_LINES)));
            let output_total = Arc::new(AtomicUsize::new(0));
            let (output_tx, _) = tokio::sync::broadcast::channel(1024);
            let redactor = Arc::new(Redactor::from_fields(&fields));
            let record = ProcessRecord {
                id: id.clone(),
                agent: agent.to_string(),
                secret_name: secret_name.to_string(),
                action_name: action_name.to_string(),
                action: action.clone(),
                fields: fields.clone(),
                params: params.clone(),
                pid: 0,
                process_group: 0,
                started_at_unix,
                status: "starting".to_string(),
                exit_code: None,
                max_restarts: action_max_restarts,
                restart_backoff: action_restart_backoff,
                restart_count: 0,
                last_restart: None,
                stop_generation: 0,
                launch_generation: 0,
                monitor_active: false,
                limits,
                child: placeholder_child,
                output: output.clone(),
                output_total: output_total.clone(),
                output_tx: output_tx.clone(),
                redactor: redactor.clone(),
            };
            guard.insert(id.clone(), record);
        }

        // Fetch the output buffer and redactor stored in the placeholder record.
        let (start_output, start_output_total, start_output_tx, start_redactor) = {
            let guard = self.inner.records.lock().await;
            let record = guard.get(&id).unwrap();
            (
                record.output.clone(),
                record.output_total.clone(),
                record.output_tx.clone(),
                record.redactor.clone(),
            )
        };
        let mut child = match spawn_long_lived(
            &action,
            &fields,
            &params,
            limits,
            start_output,
            start_output_total,
            start_output_tx,
            start_redactor,
        )
        .await
        {
            Ok(child) => child,
            Err(error) => {
                self.inner.records.lock().await.remove(&id);
                return Err(error);
            }
        };
        let pid = match child.id() {
            Some(pid) => pid,
            None => {
                self.inner.records.lock().await.remove(&id);
                return Err(anyhow::anyhow!("missing pid"));
            }
        };

        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let child = Arc::new(Mutex::new(Some(child)));

        {
            let mut guard = self.inner.records.lock().await;
            match guard.get_mut(&id) {
                Some(record) if record.status == "starting" => {
                    record.pid = pid;
                    record.process_group = pid;
                    record.status = "running".to_string();
                    record.child = child.clone();
                    record.launch_generation = record.launch_generation.wrapping_add(1);
                }
                // `stop` was called during startup: discard the new child.
                _ => {
                    drop(guard);
                    let child = child.lock().await.take();
                    if let Some(mut child) = child {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                    }
                    kill_process_group(pid).await;
                    bail!("process was stopped during startup");
                }
            }
        }
        self.persist_pid(pid, pid).await;

        // Capture redacted stdout/stderr into the process ring buffer.
        {
            let guard = self.inner.records.lock().await;
            if let Some(record) = guard.get(&id) {
                let output = record.output.clone();
                let output_total = record.output_total.clone();
                let output_tx = record.output_tx.clone();
                let redactor = record.redactor.clone();
                if let Some(stdout) = child_stdout {
                    tokio::spawn(capture_output(
                        stdout,
                        "stdout",
                        output.clone(),
                        output_total.clone(),
                        output_tx.clone(),
                        redactor.clone(),
                    ));
                }
                if let Some(stderr) = child_stderr {
                    tokio::spawn(capture_output(
                        stderr,
                        "stderr",
                        output,
                        output_total,
                        output_tx,
                        redactor,
                    ));
                }
            }
        }

        if action_max_restarts > 0 {
            self.spawn_monitor(agent.to_string(), id.clone());
        }

        let launch_generation = self
            .inner
            .records
            .lock()
            .await
            .get(&id)
            .map(|record| record.launch_generation)
            .unwrap_or(0);

        Ok(ProcessInfo {
            id,
            pid,
            status: "running".to_string(),
            started_at_unix,
            exit_code: None,
            launch_generation,
        })
    }

    pub async fn stop(&self, agent: &str, id: &str) -> Result<()> {
        self.stop_inner(agent, id, None).await
    }

    /// Stop only when the committed launch generation still matches. Used to
    /// roll back a request without killing a replacement another request made.
    pub async fn stop_if_launch_generation(
        &self,
        agent: &str,
        id: &str,
        launch_generation: u64,
    ) -> Result<()> {
        self.stop_inner(agent, id, Some(launch_generation)).await
    }

    async fn stop_inner(
        &self,
        agent: &str,
        id: &str,
        launch_generation: Option<u64>,
    ) -> Result<()> {
        let mut guard = self.inner.records.lock().await;
        let record = guard
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("unknown process"))?;
        if record.agent != agent {
            bail!("process not owned by this agent");
        }
        if let Some(expected) = launch_generation {
            if record.launch_generation != expected {
                // The replacement this request started is no longer current;
                // leave the newer process running.
                return Ok(());
            }
        }
        // Invalidate any restart that is in flight, so it cannot commit a
        // replacement after this stop reports success.
        record.stop_generation = record.stop_generation.wrapping_add(1);
        // A record still starting has no committed pid yet. Mark it stopped;
        // `start` sees the changed status and kills the child before it
        // commits.
        if record.status == "starting" {
            record.status = "stopped".to_string();
            return Ok(());
        }
        let pid = record.pid;
        let process_group = record.process_group;
        if let Some(child) = record.child.lock().await.take() {
            let mut child = child;
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        kill_owned_process_group(process_group).await;
        record.status = "stopped".to_string();
        drop(guard);
        self.remove_pid(pid).await;
        Ok(())
    }

    /// Manual restart from the API. Allowed for a running, exited, stopped, or
    /// failed process.
    pub async fn restart(&self, agent: &str, id: &str) -> Result<ProcessInfo> {
        self.restart_inner(agent, id, false).await
    }

    /// Automatic restart from the supervisor. Only restarts a process that is
    /// still observed as `exited`, so a stop or a manual restart that wins the
    /// race is not overridden.
    async fn auto_restart(&self, agent: &str, id: &str) -> Result<ProcessInfo> {
        self.restart_inner(agent, id, true).await
    }

    async fn restart_inner(&self, agent: &str, id: &str, automatic: bool) -> Result<ProcessInfo> {
        // Count in-flight restarts too, so shutdown waits for a replacement
        // that is still in its startup window. A drop guard keeps the counter
        // correct if this future is cancelled.
        self.inner.in_flight.fetch_add(1, Ordering::SeqCst);
        let _in_flight = InFlightGuard {
            inner: self.inner.clone(),
        };
        self.restart_body(agent, id, automatic).await
    }

    async fn restart_body(&self, agent: &str, id: &str, automatic: bool) -> Result<ProcessInfo> {
        if self.inner.shutting_down.load(Ordering::SeqCst) {
            return Err(RestartError::Stopped.into());
        }
        let mut guard = self.inner.records.lock().await;
        {
            let record = guard.get(id).ok_or(RestartError::NotFound)?;
            if record.agent != agent {
                return Err(RestartError::NotFound.into());
            }
            match record.status.as_str() {
                "starting" | "restarting" => return Err(RestartError::Busy.into()),
                "exited" => {}
                "stopped" if automatic => return Err(RestartError::Stopped.into()),
                "running" | "stopped" | "failed" if !automatic => {}
                _ => return Err(RestartError::NotExited.into()),
            }
            if record.restart_count >= record.max_restarts {
                return Err(RestartError::RestartLimitReached.into());
            }
            // A stopped, exited, or failed record does not occupy a slot, so a
            // restart that brings it back must respect the per-agent limit.
            if record.status != "running" {
                let others = guard
                    .values()
                    .filter(|other| {
                        other.id != id
                            && other.agent == agent
                            && (other.status == "running" || other.status == "starting")
                    })
                    .count();
                if others >= record.limits.max_processes as usize {
                    return Err(RestartError::ProcessLimitReached.into());
                }
            }
            // Exponential backoff: each restart waits twice as long as the
            // last, capped at 30 seconds.
            let effective_backoff = record
                .restart_backoff
                .saturating_mul(1u32 << record.restart_count.min(5))
                .min(Duration::from_secs(30));
            if let Some(last) = record.last_restart {
                let elapsed = last.elapsed();
                if elapsed < effective_backoff {
                    let remaining = effective_backoff - elapsed;
                    return Err(RestartError::BackoffNotElapsed {
                        remaining_ms: remaining.as_millis() as u64,
                    }
                    .into());
                }
            }
        }
        // Reserve the restart before spawning: the status and counters reject
        // a second concurrent restart, and the generation detects a stop that
        // arrives during the spawn.
        let (cleanup, spawn) = {
            let record = guard.get_mut(id).ok_or(RestartError::NotFound)?;
            let generation = record.stop_generation;
            record.status = "restarting".to_string();
            record.restart_count += 1;
            record.last_restart = Some(Instant::now());
            (
                (record.pid, record.process_group, record.child.clone()),
                (
                    record.action.clone(),
                    record.fields.clone(),
                    record.params.clone(),
                    record.limits,
                    generation,
                ),
            )
        };
        let (old_pid, old_process_group, old_child) = cleanup;
        let (action, fields, params, record_limits, generation) = spawn;
        drop(guard);

        // Stop the old child before the replacement starts.
        if let Some(mut child) = old_child.lock().await.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        kill_owned_process_group(old_process_group).await;
        self.remove_pid(old_pid).await;

        let restart_output = Arc::new(Mutex::new(VecDeque::with_capacity(OUTPUT_BUFFER_LINES)));
        let restart_output_total = Arc::new(AtomicUsize::new(0));
        let (restart_output_tx, _) = tokio::sync::broadcast::channel(1024);
        let restart_redactor = Arc::new(Redactor::from_fields(&fields));
        let mut child = match spawn_long_lived(
            &action,
            &fields,
            &params,
            record_limits,
            restart_output.clone(),
            restart_output_total.clone(),
            restart_output_tx.clone(),
            restart_redactor.clone(),
        )
        .await
        {
            Ok(child) => child,
            Err(error) => {
                let mut guard = self.inner.records.lock().await;
                if let Some(record) = guard.get_mut(id) {
                    if record.stop_generation == generation && record.status == "restarting" {
                        record.status = "failed".to_string();
                    }
                }
                return Err(error);
            }
        };
        let new_pid = child.id().ok_or_else(|| anyhow::anyhow!("missing pid"))?;
        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let restart_stdout = child.stdout.take();
        let restart_stderr = child.stderr.take();
        let child = Arc::new(Mutex::new(Some(child)));

        let mut committed_launch_generation = 0;
        let accepted = {
            let mut guard = self.inner.records.lock().await;
            match guard.get_mut(id) {
                Some(record)
                    if record.stop_generation == generation && record.status == "restarting" =>
                {
                    record.pid = new_pid;
                    record.process_group = new_pid;
                    record.status = "running".to_string();
                    record.exit_code = None;
                    record.started_at_unix = started_at_unix;
                    record.child = child.clone();
                    record.output = restart_output.clone();
                    record.output_total = restart_output_total.clone();
                    record.output_tx = restart_output_tx.clone();
                    record.redactor = restart_redactor.clone();
                    record.launch_generation = record.launch_generation.wrapping_add(1);
                    committed_launch_generation = record.launch_generation;
                    true
                }
                _ => false,
            }
        };
        if !accepted {
            // A stop won the race: discard the replacement.
            if let Some(mut child) = child.lock().await.take() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            kill_process_group(new_pid).await;
            return Err(RestartError::Stopped.into());
        }
        self.persist_pid(new_pid, new_pid).await;

        // Capture redacted stdout/stderr into the process ring buffer.
        if let Some(stdout) = restart_stdout {
            let output = restart_output.clone();
            let output_total = restart_output_total.clone();
            let output_tx = restart_output_tx.clone();
            let redactor = restart_redactor.clone();
            tokio::spawn(capture_output(
                stdout,
                "stdout",
                output,
                output_total,
                output_tx,
                redactor,
            ));
        }
        if let Some(stderr) = restart_stderr {
            let output = restart_output.clone();
            let output_total = restart_output_total.clone();
            let output_tx = restart_output_tx.clone();
            let redactor = restart_redactor.clone();
            tokio::spawn(capture_output(
                stderr,
                "stderr",
                output,
                output_total,
                output_tx,
                redactor,
            ));
        }

        let should_spawn_monitor = {
            let guard = self.inner.records.lock().await;
            guard
                .get(id)
                .map(|record| record.max_restarts > 0 && !record.monitor_active)
                .unwrap_or(false)
        };
        if should_spawn_monitor {
            self.spawn_monitor(agent.to_string(), id.to_string());
        }

        Ok(ProcessInfo {
            id: id.to_string(),
            pid: new_pid,
            status: "running".to_string(),
            started_at_unix,
            exit_code: None,
            launch_generation: committed_launch_generation,
        })
    }

    pub async fn status(&self, agent: &str, id: &str) -> Result<ProcessInfo> {
        let mut guard = self.inner.records.lock().await;
        let record = guard
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("unknown process"))?;
        if record.agent != agent {
            bail!("process not owned by this agent");
        }
        if record.status == "running" {
            let mut child_guard = record.child.lock().await;
            if let Some(child) = child_guard.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    record.status = "exited".to_string();
                    record.exit_code = status.code();
                }
            }
        }
        Ok(ProcessInfo {
            id: record.id.clone(),
            pid: record.pid,
            status: record.status.clone(),
            started_at_unix: record.started_at_unix,
            exit_code: record.exit_code,
            launch_generation: record.launch_generation,
        })
    }

    pub async fn ready(&self, agent: &str, id: &str) -> Result<bool> {
        let info = self.status(agent, id).await?;
        Ok(info.status == "running")
    }

    /// Return the bounded, redacted output ring buffer for a process.
    pub async fn logs(&self, agent: &str, id: &str) -> Result<Vec<String>> {
        let guard = self.inner.records.lock().await;
        let record = guard
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown process"))?;
        if record.agent != agent {
            bail!("process not owned by this agent");
        }
        let output = record.output.lock().await;
        Ok(output.iter().cloned().collect())
    }

    /// Return the handles needed to tail a process output stream live.
    pub async fn output_stream_handles(
        &self,
        agent: &str,
        id: &str,
    ) -> Result<(
        Arc<Mutex<VecDeque<String>>>,
        Arc<AtomicUsize>,
        tokio::sync::broadcast::Receiver<(usize, String)>,
    )> {
        let guard = self.inner.records.lock().await;
        let record = guard
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown process"))?;
        if record.agent != agent {
            bail!("process not owned by this agent");
        }
        Ok((
            record.output.clone(),
            record.output_total.clone(),
            record.output_tx.subscribe(),
        ))
    }

    pub async fn effective_restart_backoff(&self, id: &str) -> Option<Duration> {
        let guard = self.inner.records.lock().await;
        let record = guard.get(id)?;
        Some(
            record
                .restart_backoff
                .saturating_mul(1u32 << record.restart_count.min(5))
                .min(Duration::from_secs(30)),
        )
    }

    pub async fn stop_all(&self) -> Result<()> {
        // Stop accepting restarts and wait for monitor tasks to settle before
        // taking the process snapshot.
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        // Wait for starts that are still in their startup window, so their
        // children are committed or killed before we take the snapshot. This
        // also lets any monitor they spawn register its handle.
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.inner.in_flight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            sleep(Duration::from_millis(10)).await;
        }
        let handles = std::mem::take(&mut *self.inner.monitor_handles.lock().unwrap());
        for handle in handles {
            let _ = handle.await;
        }
        let ids: Vec<(String, String)> = {
            let guard = self.inner.records.lock().await;
            guard
                .iter()
                .map(|(id, record)| (record.agent.clone(), id.clone()))
                .collect()
        };
        for (agent, id) in ids {
            let _ = self.stop(&agent, &id).await;
        }
        Ok(())
    }

    /// The secret and action names a process was started from. The API uses
    /// them to re-check the current policy before a restart.
    pub async fn action_identity(&self, agent: &str, id: &str) -> Result<(String, String)> {
        let guard = self.inner.records.lock().await;
        let record = guard
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown process"))?;
        if record.agent != agent {
            bail!("process not owned by this agent");
        }
        Ok((record.secret_name.clone(), record.action_name.clone()))
    }

    async fn set_monitor_active(&self, agent: &str, id: &str, active: bool) {
        let mut guard = self.inner.records.lock().await;
        if let Some(record) = guard.get_mut(id) {
            if record.agent == agent {
                record.monitor_active = active;
            }
        }
    }

    fn spawn_monitor(&self, agent: String, id: String) {
        let manager = self.clone();
        let handle = tokio::spawn(async move {
            let _ = manager.set_monitor_active(&agent, &id, true).await;
            loop {
                if manager.inner.shutting_down.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
                let status = match manager.status(&agent, &id).await {
                    Ok(value) => value,
                    Err(_) => break,
                };
                if status.status == "stopped" || status.status == "failed" {
                    break;
                }
                if status.status == "exited" {
                    let backoff = manager
                        .effective_restart_backoff(&id)
                        .await
                        .unwrap_or(Duration::from_secs(1));
                    tokio::time::sleep(backoff).await;
                    let status = match manager.status(&agent, &id).await {
                        Ok(value) => value,
                        Err(_) => break,
                    };
                    if status.status == "stopped" || status.status == "failed" {
                        break;
                    }
                    if status.status != "exited" {
                        continue;
                    }
                    match manager.auto_restart(&agent, &id).await {
                        Ok(_) => {}
                        Err(error) => {
                            let retry = matches!(
                                error.downcast_ref::<RestartError>(),
                                Some(RestartError::Busy)
                                    | Some(RestartError::NotExited)
                                    | Some(RestartError::BackoffNotElapsed { .. })
                                    | Some(RestartError::ProcessLimitReached)
                            );
                            if !retry {
                                break;
                            }
                        }
                    }
                }
            }
            let _ = manager.set_monitor_active(&agent, &id, false).await;
        });
        self.inner.monitor_handles.lock().unwrap().push(handle);
    }

    /// The saved action definition a process was started from. The API uses it
    /// to refuse a restart after an operator changes the action.
    pub async fn action_spec(&self, agent: &str, id: &str) -> Result<ActionSpec> {
        let guard = self.inner.records.lock().await;
        let record = guard
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("unknown process"))?;
        if record.agent != agent {
            bail!("process not owned by this agent");
        }
        Ok(record.action.clone())
    }

    async fn next_id(&self) -> String {
        let mut counter = self.inner.counter.lock().await;
        *counter += 1;
        format!("proc-{}-{}", std::process::id(), *counter)
    }

    async fn persist_pid(&self, pid: u32, process_group: u32) {
        let _guard = self.inner.state_lock.lock().await;
        let mut pids = self.read_pids_unlocked().await;
        pids.push(PersistedProcess { pid, process_group });
        self.write_pids_unlocked(&pids).await;
    }

    async fn remove_pid(&self, pid: u32) {
        let _guard = self.inner.state_lock.lock().await;
        let mut pids = self.read_pids_unlocked().await;
        pids.retain(|item| item.pid != pid);
        self.write_pids_unlocked(&pids).await;
    }

    async fn read_pids_unlocked(&self) -> Vec<PersistedProcess> {
        match tokio::fs::read_to_string(&self.inner.state_file).await {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    async fn write_pids_unlocked(&self, pids: &[PersistedProcess]) {
        use tokio::io::AsyncWriteExt;
        if let Ok(text) = serde_json::to_string(pids) {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let tmp = self
                .inner
                .state_file
                .with_extension(format!("json.{unique}.tmp"));
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            // The file lists child process groups. Keep it readable only by
            // the broker's user, so another local user cannot learn the PIDs.
            #[cfg(unix)]
            options.mode(0o600);
            let opened = options.open(&tmp).await;
            if let Ok(mut file) = opened {
                let written = match file.write_all(text.as_bytes()).await {
                    Ok(()) => file.flush().await.is_ok(),
                    Err(_) => false,
                };
                drop(file);
                if written {
                    let _ = tokio::fs::rename(&tmp, &self.inner.state_file).await;
                } else {
                    let _ = tokio::fs::remove_file(&tmp).await;
                }
            }
        }
    }
}

fn owner_pid_from_state_filename(name: &str) -> Option<u32> {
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
fn broker_pid_alive(pid: u32) -> bool {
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
fn broker_pid_alive(pid: u32) -> bool {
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

async fn kill_process_group(pid: u32) {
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
async fn kill_owned_process_group(pgid: u32) {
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

#[allow(clippy::too_many_arguments)]
async fn spawn_long_lived(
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

/// Read a child stream until EOF, redacting each completed line and storing
/// it in the bounded output ring buffer. Also broadcasts each stored line on
/// `output_tx` so streaming callers can tail the buffer without polling.
async fn capture_output<R>(
    mut reader: R,
    stream: &'static str,
    output: Arc<Mutex<VecDeque<String>>>,
    output_total: Arc<AtomicUsize>,
    output_tx: tokio::sync::broadcast::Sender<(usize, String)>,
    redactor: Arc<Redactor>,
) where
    R: AsyncRead + Unpin,
{
    // Keep a tail of the accumulated (unflushed) bytes unemitted so that a
    // secret straddling a flush boundary is never split across two redaction
    // passes. Carry over twice the longest variant so neither the prefix nor
    // the suffix of a straddling secret is emitted unredacted.
    let overlap = (2 * redactor.max_variant_len())
        .saturating_sub(1)
        .clamp(1, MAX_OUTPUT_LINE_BYTES / 2);
    let mut buf = [0u8; 4096];
    let mut pending = String::new();
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                if !pending.is_empty() {
                    let redacted = redactor.redact(&pending);
                    push_output(
                        &output,
                        &output_total,
                        &output_tx,
                        format!("[{stream}] {redacted}"),
                    );
                }
                break;
            }
            Ok(n) => {
                pending.push_str(&String::from_utf8_lossy(&buf[..n]));
                // Flush complete lines.
                while let Some(idx) = pending.find('\n') {
                    let line = pending[..idx].to_string();
                    pending = pending[idx + 1..].to_string();
                    let redacted = redactor.redact(&line);
                    push_output(
                        &output,
                        &output_total,
                        &output_tx,
                        format!("[{stream}] {redacted}"),
                    );
                }
                // Flush a chunk only when enough bytes have accumulated, keeping
                // `overlap` bytes behind so secrets crossing the boundary stay
                // in `pending` and are redacted with later data.
                while pending.len() >= MAX_OUTPUT_LINE_BYTES + overlap {
                    let emit_len = pending.len() - overlap;
                    let chunk = pending[..emit_len].to_string();
                    pending = pending[emit_len..].to_string();
                    let redacted = redactor.redact(&chunk);
                    push_output(
                        &output,
                        &output_total,
                        &output_tx,
                        format!("[{stream}] {redacted}"),
                    );
                }
            }
            Err(_) => break,
        }
    }
}

fn push_output(
    output: &Arc<Mutex<VecDeque<String>>>,
    output_total: &Arc<AtomicUsize>,
    output_tx: &tokio::sync::broadcast::Sender<(usize, String)>,
    line: String,
) {
    // Best-effort: if the lock is held, drop the line rather than block the
    // reader. Output capture is best-effort debugging data.
    let idx = if let Ok(mut guard) = output.try_lock() {
        if guard.len() >= OUTPUT_BUFFER_LINES {
            guard.pop_front();
        }
        guard.push_back(line.clone());
        // Increment the counter while holding the buffer lock so readers that
        // snapshot under the same lock see a consistent (buffer, total) pair.
        output_total.fetch_add(1, Ordering::SeqCst)
    } else {
        output_total.fetch_add(1, Ordering::SeqCst)
    };
    let _ = output_tx.send((idx, line));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pid that no process holds right now. The test looks for one instead of
    /// assuming a fixed number is free, so it cannot flake on a busy host.
    #[cfg(unix)]
    fn dead_pid() -> u32 {
        let start = std::process::id().saturating_add(10_000);
        let mut candidate = start;
        for _ in 0..1_000 {
            if candidate > 1 && !broker_pid_alive(candidate) {
                return candidate;
            }
            candidate = candidate.saturating_add(1);
        }
        panic!("no unused pid found near {start}");
    }

    #[test]
    fn state_filename_owner_is_parsed_or_refused() {
        assert_eq!(
            owner_pid_from_state_filename("coffer-processes-4242.json"),
            Some(4242)
        );
        // An unusable or absent owner is refused, so cleanup skips the file
        // instead of guessing whose process groups it lists.
        assert_eq!(owner_pid_from_state_filename("coffer-processes.json"), None);
        assert_eq!(
            owner_pid_from_state_filename("coffer-processes-.json"),
            None
        );
        assert_eq!(
            owner_pid_from_state_filename("coffer-processes-0.json"),
            None
        );
        assert_eq!(
            owner_pid_from_state_filename("coffer-processes-1.json"),
            None
        );
        assert_eq!(owner_pid_from_state_filename("other-4242.json"), None);
        assert_eq!(
            owner_pid_from_state_filename("coffer-processes-4242.json.tmp"),
            None
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn cleanup_orphans_rejects_symlinks_and_dirs() {
        use crate::process::ProcessManager;
        use std::os::unix::fs::symlink;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("unused-state.json");
        let manager = ProcessManager::new(state.clone());

        // A symlink named like a state file is not a plain file and must be
        // skipped. Note: the symlink may be broken (target does not exist),
        // so we check via symlink_metadata rather than .exists().
        let symlink_path = tmp.path().join("coffer-processes-1111.json");
        symlink(tmp.path().join("does-not-matter"), &symlink_path).unwrap();
        let symlink_meta = std::fs::symlink_metadata(&symlink_path).unwrap();
        assert!(symlink_meta.file_type().is_symlink());

        // A directory named like a state file is skipped too.
        let dir = tmp.path().join("coffer-processes-2222.json");
        std::fs::create_dir(&dir).unwrap();

        let result = manager.cleanup_orphans().await;
        assert!(result.is_ok());
        // The symlink should still exist (as a symlink).
        let after_meta = std::fs::symlink_metadata(&symlink_path).unwrap();
        assert!(
            after_meta.file_type().is_symlink(),
            "symlink should have been skipped by cleanup"
        );
        assert!(dir.is_dir(), "directory should have been skipped");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn cleanup_orphans_skips_unreadable_files() {
        use crate::process::ProcessManager;
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("unused-state.json");
        let manager = ProcessManager::new(state.clone());

        // Root can read a 0o000 file, so the read failure this test needs
        // cannot happen. Skip the test in that case.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        // The file is a plain file this user owns and its owner pid is dead,
        // so every earlier guard passes. Only the read fails, and cleanup must
        // skip the file without an error. This does not cover the stat-failure
        // branch: `symlink_metadata` needs no read permission on the file.
        let unreadable = tmp
            .path()
            .join(format!("coffer-processes-{}.json", dead_pid()));
        std::fs::write(&unreadable, "[]").unwrap();
        let _ = std::fs::set_permissions(&unreadable, Permissions::from_mode(0o000));

        let result = manager.cleanup_orphans().await;
        // No error: unreadable files are skipped rather than surfaced.
        assert!(result.is_ok());
        assert!(
            unreadable.exists(),
            "unreadable file should have been skipped"
        );

        // Restore perms so TempDir cleanup can remove the unreadable file.
        let _ = std::fs::set_permissions(&unreadable, Permissions::from_mode(0o600));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn cleanup_orphans_skips_alive_broker_pid() {
        use crate::process::ProcessManager;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("unused-state.json");
        let manager = ProcessManager::new(state.clone());

        // A file whose owner pid is the current process is skipped, because
        // that broker is still alive.
        let alive = tmp
            .path()
            .join(format!("coffer-processes-{}.json", std::process::id()));
        std::fs::write(&alive, "[]").unwrap();

        let result = manager.cleanup_orphans().await;
        assert!(result.is_ok());
        assert!(
            alive.exists(),
            "alive broker's state file should have been skipped"
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn cleanup_orphans_kills_owned_stale_pid() {
        use crate::process::ProcessManager;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("unused-state.json");
        let manager = ProcessManager::new(state.clone());

        // A stale file owned by us whose owner pid no process holds: cleanup
        // should remove the file. The list is empty, so this also checks that
        // cleanup of an empty file kills nothing.
        let stale = tmp
            .path()
            .join(format!("coffer-processes-{}.json", dead_pid()));
        std::fs::write(&stale, "[]").unwrap();

        let result = manager.cleanup_orphans().await;
        assert!(result.is_ok());
        // The stale file should be gone.
        assert!(!stale.exists(), "stale orphan state file was not removed");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn write_pids_unlocked_uses_0o600_mode() {
        use crate::process::ProcessManager;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state.json");
        let manager = ProcessManager::new(state.clone());

        // Persist one pid via the public API. `start` calls `persist_pid` after
        // spawning, but we avoid spawning a real child here. Instead, persist
        // directly through the inner helper that is the code under test.
        manager.persist_pid(4242, 4242).await;

        let meta = std::fs::metadata(&state).unwrap();
        let mode = meta.permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o600,
            "state file should be owner-readable/writable only (0o600), got {:o}",
            mode
        );
    }
}
