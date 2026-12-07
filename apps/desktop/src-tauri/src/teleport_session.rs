//! Teleport login sessions driven by `tsh`.
//!
//! This module owns one interactive login at a time, the verification URL that
//! `tsh login --browser=none` prints, and the password/OTP/MFA prompts the
//! process asks on standard input. Answers exist only in memory, are never
//! appended to the raw output shown in the UI, and are zeroized once written to
//! the child process.
//!
//! Every command requires the `teleport.enabled` toggle and the tsh binary from
//! `teleport`. The vault lock cancellation token already held by `Services` is
//! reused: an in-flight login is killed and `tsh logout` runs in the background
//! when the vault starts locking.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::Duration,
};

use selai_domain::{ErrorCode, HostId};
use selai_ssh::TeleportRoute;
use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::{mpsc, Mutex as AsyncMutex},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    dto::CommandError,
    service::Services,
    teleport::{self, TeleportService, TshResolution},
    AppState,
};

/// A single SSO/MFA flow must not keep the process alive forever.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// After `tsh` exits, its output readers can still hold the final chunk. Both
/// the success path and the non-zero exit path wait at most this long for the
/// queued events so a reader stuck behind a pipe that outlives `tsh` cannot
/// hang the login.
const LOGIN_EVENT_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;
const MAX_DETAILS_CHARS: usize = 8 * 1024;
const MAX_PENDING_CHARS: usize = 4 * 1024;
const MAX_PROMPT_CHARS: usize = 512;
const MAX_URL_CHARS: usize = 2048;
const MAX_ANSWER_BYTES: usize = 8192;
/// `ETXTBSY` can outlive the stage-and-rename of a freshly installed `tsh`, so
/// each spawn gets three attempts 50 ms apart. Every other spawn error is
/// returned at once.
const SPAWN_ATTEMPTS: u32 = 3;
const SPAWN_RETRY_DELAY: Duration = Duration::from_millis(50);

// ---- views ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Starting,
    Waiting,
    Prompt,
    Active,
    Expired,
    Error,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Starting => "starting",
            Self::Waiting => "waiting",
            Self::Prompt => "prompt",
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeleportSessionView {
    enabled: bool,
    state: &'static str,
    verification_url: Option<String>,
    prompt: Option<TeleportPromptView>,
    active: Option<TeleportActiveView>,
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeleportPromptView {
    id: String,
    kind: &'static str,
    text: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeleportActiveView {
    username: String,
    cluster: String,
    roles: Vec<String>,
    logins: Vec<String>,
    valid_until: String,
    expired: bool,
    /// The proxy from `tsh status` as `host:port`. `profile_url` is an HTTPS
    /// URL, which `teleport_profile_save` does not accept.
    proxy: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeleportNodeView {
    id: String,
    hostname: String,
    addr: String,
    sub_kind: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TeleportLoginInput {
    proxy: String,
    user: String,
    auth_connector: Option<String>,
}

#[derive(Debug)]
struct LoginParams {
    proxy: String,
    user: String,
    connector: Option<String>,
}

impl LoginParams {
    fn parse(input: TeleportLoginInput) -> Result<Self, CommandError> {
        let proxy = validate_value(
            &input.proxy,
            "proxy",
            255,
            ".:-[]",
            "Enter the Teleport proxy hostname before signing in.",
            "The Teleport proxy may contain only letters, digits, dots, dashes, colons, and brackets.",
        )?;
        let user = validate_value(
            &input.user,
            "user",
            128,
            "._@-",
            "Enter the Teleport username before signing in.",
            "The Teleport username may contain only letters, digits, dots, dashes, underscores, and @.",
        )?;
        let connector = match input.auth_connector {
            Some(raw) if !raw.trim().is_empty() => Some(validate_value(
                &raw,
                "connector",
                128,
                "._-",
                "Enter the authentication connector name or leave it empty.",
                "The authentication connector may contain only letters, digits, dots, dashes, and underscores.",
            )?),
            _ => None,
        };
        Ok(Self {
            proxy,
            user,
            connector,
        })
    }

    fn args(&self) -> Vec<&str> {
        let mut args = vec![
            "login",
            "--proxy",
            self.proxy.as_str(),
            "--user",
            self.user.as_str(),
            "--browser=none",
        ];
        if let Some(connector) = &self.connector {
            args.push("--auth");
            args.push(connector);
        }
        args
    }
}

fn validate_value(
    raw: &str,
    field: &str,
    max: usize,
    extra: &str,
    empty_message: &str,
    invalid_message: &str,
) -> Result<String, CommandError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(invalid(empty_message));
    }
    if value.chars().count() > max {
        return Err(invalid(format!(
            "The Teleport {field} is longer than {max} characters."
        )));
    }
    if value.starts_with('-')
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    {
        return Err(invalid(invalid_message));
    }
    Ok(value.to_owned())
}

// ---- pending prompts --------------------------------------------------------

struct PendingPrompt {
    id: String,
    kind: &'static str,
    text: String,
    reply: mpsc::UnboundedSender<Zeroizing<String>>,
}

struct Inner {
    phase: Phase,
    generation: u64,
    verification_url: Option<String>,
    prompt: Option<PendingPrompt>,
    active: Option<TeleportActiveView>,
    error: Option<String>,
    details: String,
    login: Option<CancellationToken>,
    logging_out: bool,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            generation: 0,
            verification_url: None,
            prompt: None,
            active: None,
            error: None,
            details: String::new(),
            login: None,
            logging_out: false,
        }
    }
}

#[derive(Clone, Default)]
pub struct TeleportSessionService {
    inner: Arc<StdMutex<Inner>>,
    login_gate: Arc<AsyncMutex<()>>,
    watcher: Arc<StdMutex<Option<Watcher>>>,
}

struct Watcher {
    drain: CancellationToken,
    active: Arc<AtomicBool>,
    binary: Arc<StdMutex<PathBuf>>,
}

#[derive(Debug)]
struct Prepared {
    binary: PathBuf,
    drain: CancellationToken,
}

impl TeleportSessionService {
    /// Resolves the tsh binary through the module 1 discovery order and starts
    /// watching the vault cancellation token. No service lease is retained.
    fn prepare(
        &self,
        services: &Services,
        teleport: &TeleportService,
    ) -> Result<Prepared, CommandError> {
        let binary = match teleport.resolve_tsh(services)? {
            TshResolution::Disabled => {
                return Err(invalid(
                    "Enable SSH via Teleport before managing a Teleport session.",
                ))
            }
            TshResolution::Missing => {
                return Err(invalid(
                    "Install the tsh client before managing a Teleport session.",
                ))
            }
            TshResolution::Found(binary) => binary,
        };
        let drain = services.agent.drain.clone();
        self.watch_lock(drain.clone(), binary.clone());
        Ok(Prepared { binary, drain })
    }

    /// Arms the lock watcher for a freshly opened vault. The vault calls this
    /// on unlock. It takes no lease and never awaits, so the unlock path does
    /// not wait for `tsh`.
    pub(crate) fn arm(&self, services: &Services, teleport: &TeleportService) {
        if let Ok(TshResolution::Found(binary)) = teleport.resolve_tsh(services) {
            self.watch_lock(services.agent.drain.clone(), binary);
        }
    }

    /// One watcher per unlock generation. It never holds a lease or the vault
    /// mutex; the vault lock path only cancels the token. A token from the
    /// previous unlock is already cancelled, so a new unlock replaces that
    /// watcher instead of being skipped. Within one unlock, a later prepare
    /// replaces the binary that the watcher will log out with.
    fn watch_lock(&self, drain: CancellationToken, binary: PathBuf) {
        let mut watcher = self
            .watcher
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(current) = watcher.as_mut() {
            if current.active.load(Ordering::SeqCst) && !current.drain.is_cancelled() {
                *current
                    .binary
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = binary;
                return;
            }
        }
        let active = Arc::new(AtomicBool::new(true));
        let stored_binary = Arc::new(StdMutex::new(binary));
        *watcher = Some(Watcher {
            drain: drain.clone(),
            active: active.clone(),
            binary: stored_binary.clone(),
        });
        drop(watcher);
        let service = self.clone();
        tauri::async_runtime::spawn(async move {
            drain.cancelled().await;
            active.store(false, Ordering::SeqCst);
            let binary = stored_binary
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let _ = service.logout(&binary).await;
        });
    }

    async fn login(&self, prepared: &Prepared, params: LoginParams) -> TeleportSessionView {
        let _gate = self.login_gate.lock().await;
        if prepared.drain.is_cancelled() {
            self.apply_phase(Phase::Idle);
            return self.snapshot();
        }
        let cancel = prepared.drain.child_token();
        let generation = {
            let mut inner = self.lock_inner();
            if let Some(previous) = inner.login.take() {
                previous.cancel();
            }
            inner.generation = inner.generation.wrapping_add(1);
            let generation = inner.generation;
            inner.login = Some(cancel.clone());
            inner.phase = Phase::Starting;
            inner.verification_url = None;
            inner.prompt = None;
            inner.error = None;
            inner.details.clear();
            generation
        };
        self.append_details("$ tsh login --browser=none\n");
        self.run_login(&prepared.binary, params, cancel, generation)
            .await;
        let mut inner = self.lock_inner();
        inner.login = None;
        inner.prompt = None;
        drop(inner);
        self.snapshot()
    }

    async fn run_login(
        &self,
        binary: &Path,
        params: LoginParams,
        cancel: CancellationToken,
        generation: u64,
    ) {
        let mut command = tsh_command(binary);
        command.args(params.args());
        command.stdin(Stdio::piped());
        let mut child = match spawn_with_busy_retry(&mut command).await {
            Ok(child) => child,
            Err(_) => {
                self.fail_if(
                    generation,
                    "Could not start tsh; check the Teleport binary path.",
                );
                return;
            }
        };
        let (Some(stdout), Some(stderr), Some(mut stdin)) =
            (child.stdout.take(), child.stderr.take(), child.stdin.take())
        else {
            let _ = child.kill().await;
            let _ = child.wait().await;
            self.fail_if(
                generation,
                "Could not connect to the tsh process; start the sign-in again.",
            );
            return;
        };

        let (events_tx, mut events) = mpsc::channel::<StreamEvent>(64);
        tokio::spawn(read_stream(stdout, StreamKind::Stdout, events_tx.clone()));
        tokio::spawn(read_stream(stderr, StreamKind::Stderr, events_tx.clone()));
        drop(events_tx);

        let (answer_tx, mut answers) = mpsc::unbounded_channel::<Zeroizing<String>>();
        let mut scan = LoginScan::default();
        let mut readers_open = true;

        let timeout = tokio::time::sleep(LOGIN_TIMEOUT);
        tokio::pin!(timeout);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    self.apply_phase_if(generation, Phase::Idle);
                    return;
                }
                _ = &mut timeout => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    self.fail_if(generation, "tsh login timed out; start the sign-in again.");
                    return;
                }
                maybe = answers.recv() => {
                    let Some(answer) = maybe else { continue };
                    let write = async {
                        stdin.write_all(answer.as_bytes()).await?;
                        stdin.write_all(b"\n").await?;
                        stdin.flush().await
                    };
                    if write.await.is_err() {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        self.fail_if(
                            generation,
                            "tsh stopped accepting the response; start the sign-in again.",
                        );
                        return;
                    }
                }
                maybe = events.recv(), if readers_open => {
                    let Some(event) = maybe else {
                        readers_open = false;
                        continue;
                    };
                    self.handle_stream_event(&mut scan, event, generation, &answer_tx);
                }
                status = child.wait() => {
                    match status {
                        Ok(status) if status.success() => {
                            // `child.wait()` can become ready before the output
                            // readers deliver the final chunk. Drain what they
                            // already queued so the verification URL and prompt
                            // state match the output the process produced.
                            self.drain_queued_stream_events(
                                &mut events,
                                &mut scan,
                                generation,
                                &answer_tx,
                            )
                            .await;
                            if self.verification_url().is_none() {
                                if let Some(url) = extract_trailing_url(&scan.url_buffer) {
                                    self.set_verification_url_if(generation, url);
                                }
                            }
                            self.finish_login_success(binary, generation).await;
                        }
                        Ok(_) if cancel.is_cancelled() => {
                            self.apply_phase_if(generation, Phase::Idle)
                        }
                        Ok(_) => {
                            // The failure path keeps the process output too:
                            // `fail_if` only moves the phase, and the details
                            // view is built from these queued events.
                            self.drain_queued_stream_events(
                                &mut events,
                                &mut scan,
                                generation,
                                &answer_tx,
                            )
                            .await;
                            self.fail_if(
                                generation,
                                "tsh login failed; open the technical details for the last output.",
                            );
                        }
                        Err(_) => self.fail_if(generation, "Could not read the tsh login result."),
                    }
                    return;
                }
            }
        }
    }

    /// Applies one chunk of `tsh` output to the login state. The select branch
    /// and the post-exit drain branch both call this so their handling cannot
    /// drift apart.
    fn handle_stream_event(
        &self,
        scan: &mut LoginScan,
        event: StreamEvent,
        generation: u64,
        answer_tx: &mpsc::UnboundedSender<Zeroizing<String>>,
    ) {
        let pending = match event.kind {
            StreamKind::Stdout => &mut scan.stdout_pending,
            StreamKind::Stderr => &mut scan.stderr_pending,
        };
        let text = String::from_utf8_lossy(&event.bytes);
        self.append_details(&text);
        let prompt = feed_pending(pending, &text);
        scan.url_buffer.push_str(&text);
        cap_chars(&mut scan.url_buffer, MAX_PENDING_CHARS);
        if let Some(url) = extract_terminated_url(&scan.url_buffer) {
            self.set_verification_url_if(generation, url);
        }
        if let Some(kind) = prompt {
            // The raw tsh line stays in the backend details; the UI
            // receives only a fixed sentence for the prompt kind.
            pending.clear();
            self.set_prompt_if(generation, kind, answer_tx);
        }
    }

    /// Handles every event that is already queued or still arrives before the
    /// readers close. The caller bounds this with `LOGIN_EVENT_DRAIN_TIMEOUT`.
    async fn drain_stream_events(
        &self,
        events: &mut mpsc::Receiver<StreamEvent>,
        scan: &mut LoginScan,
        generation: u64,
        answer_tx: &mpsc::UnboundedSender<Zeroizing<String>>,
    ) {
        while let Some(event) = events.recv().await {
            self.handle_stream_event(scan, event, generation, answer_tx);
        }
    }

    /// Bounds `drain_stream_events` so a reader stuck behind a pipe that
    /// outlives `tsh` cannot hang the login. Both the success path and the
    /// non-zero exit path use this, so their final output handling matches.
    async fn drain_queued_stream_events(
        &self,
        events: &mut mpsc::Receiver<StreamEvent>,
        scan: &mut LoginScan,
        generation: u64,
        answer_tx: &mpsc::UnboundedSender<Zeroizing<String>>,
    ) {
        let _ = tokio::time::timeout(
            LOGIN_EVENT_DRAIN_TIMEOUT,
            self.drain_stream_events(events, scan, generation, answer_tx),
        )
        .await;
    }

    async fn finish_login_success(&self, binary: &Path, generation: u64) {
        if self.generation() != generation {
            return;
        }
        match run_capture(
            binary,
            &["status", "--format=json", "--client"],
            STATUS_TIMEOUT,
        )
        .await
        {
            Ok(captured) => {
                self.append_details("\n$ tsh status --format=json --client\n");
                self.append_details(&captured.stdout);
                self.append_details("\n");
                self.apply_status_if(generation, parse_status(&captured.stdout));
            }
            Err(err) => self.fail_if(generation, err.message),
        }
    }

    async fn status(&self, binary: &Path) -> TeleportSessionView {
        // Read the busy flag and the generation under one lock: a logout that
        // starts after this point bumps the generation and invalidates the
        // result, and one that started before makes the poll a no-op.
        let generation = {
            let inner = self.lock_inner();
            if inner.login.is_some() || inner.logging_out {
                None
            } else {
                Some(inner.generation)
            }
        };
        let Some(generation) = generation else {
            return self.snapshot();
        };
        match run_capture(
            binary,
            &["status", "--format=json", "--client"],
            STATUS_TIMEOUT,
        )
        .await
        {
            Ok(captured) => {
                self.append_details("\n$ tsh status --format=json --client\n");
                self.append_details(&captured.stdout);
                self.append_details("\n");
                self.apply_status_if(generation, parse_status(&captured.stdout));
            }
            Err(err) => self.fail_if(generation, err.message),
        }
        self.snapshot()
    }

    async fn logout(&self, binary: &Path) -> TeleportSessionView {
        let generation = {
            let mut inner = self.lock_inner();
            inner.logging_out = true;
            inner.generation = inner.generation.wrapping_add(1);
            if let Some(login) = &inner.login {
                login.cancel();
            }
            inner.generation
        };
        match run_capture(binary, &["logout"], LOGOUT_TIMEOUT).await {
            Ok(captured) => {
                self.append_details("\n$ tsh logout\n");
                self.append_details(&captured.stdout);
                self.append_details(&captured.stderr);
                self.append_details("\n");
                if captured.success {
                    let mut inner = self.lock_inner();
                    if inner.generation == generation {
                        inner.phase = Phase::Idle;
                        inner.prompt = None;
                        inner.active = None;
                        inner.verification_url = None;
                        inner.error = None;
                    }
                } else {
                    self.fail_if(
                        generation,
                        "tsh logout failed; open the technical details for the last output.",
                    );
                }
            }
            Err(err) => self.fail_if(generation, err.message),
        }
        self.lock_inner().logging_out = false;
        self.snapshot()
    }

    fn answer(
        &self,
        id: &str,
        answer: Zeroizing<String>,
    ) -> Result<TeleportSessionView, CommandError> {
        if answer.len() > MAX_ANSWER_BYTES
            || answer.contains(['\r', '\n', '\0'])
            || answer.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err(invalid(
                "The Teleport response contains an invalid character; type it again.",
            ));
        }
        let mut inner = self.lock_inner();
        let pending = inner
            .prompt
            .as_ref()
            .filter(|pending| pending.id == id)
            .ok_or_else(|| {
                invalid("This Teleport prompt expired; check the session status and try again.")
            })?;
        let reply = pending.reply.clone();
        inner.prompt = None;
        inner.phase = Phase::Waiting;
        drop(inner);
        reply
            .send(answer)
            .map_err(|_| invalid("The Teleport login is no longer running."))?;
        Ok(self.snapshot())
    }

    fn generation(&self) -> u64 {
        self.lock_inner().generation
    }

    fn verification_url(&self) -> Option<String> {
        self.lock_inner().verification_url.clone()
    }

    fn set_verification_url_if(&self, generation: u64, url: String) {
        let mut inner = self.lock_inner();
        if inner.generation != generation {
            return;
        }
        inner.verification_url = Some(url);
        if inner.phase == Phase::Starting {
            inner.phase = Phase::Waiting;
        }
    }

    fn set_prompt_if(
        &self,
        generation: u64,
        kind: &'static str,
        reply: &mpsc::UnboundedSender<Zeroizing<String>>,
    ) {
        let mut inner = self.lock_inner();
        if inner.generation != generation || inner.login.is_none() || inner.prompt.is_some() {
            return;
        }
        inner.prompt = Some(PendingPrompt {
            id: HostId::new().to_string(),
            kind,
            text: prompt_text(kind).to_owned(),
            reply: reply.clone(),
        });
        inner.phase = Phase::Prompt;
    }

    fn apply_status_if(&self, generation: u64, active: Option<TeleportActiveView>) {
        let mut inner = self.lock_inner();
        if inner.generation != generation {
            return;
        }
        inner.prompt = None;
        inner.error = None;
        inner.phase = match &active {
            Some(active) if active.expired => Phase::Expired,
            Some(_) => Phase::Active,
            None => Phase::Idle,
        };
        inner.active = active;
    }

    fn apply_phase(&self, phase: Phase) {
        let mut inner = self.lock_inner();
        inner.phase = phase;
        inner.prompt = None;
    }

    fn apply_phase_if(&self, generation: u64, phase: Phase) {
        let mut inner = self.lock_inner();
        if inner.generation != generation {
            return;
        }
        inner.phase = phase;
        inner.prompt = None;
    }

    fn fail_if(&self, generation: u64, message: impl Into<String>) {
        let mut inner = self.lock_inner();
        if inner.generation != generation {
            return;
        }
        inner.phase = Phase::Error;
        inner.prompt = None;
        inner.error = Some(message.into());
    }

    fn append_details(&self, text: &str) {
        let text = sanitize_output(text);
        let mut inner = self.lock_inner();
        inner.details.push_str(&text);
        cap_chars(&mut inner.details, MAX_DETAILS_CHARS);
    }

    /// Raw output stays on the backend. The explicit details command asks for
    /// it and receives a redacted copy, never the normal session view.
    fn redacted_details(&self) -> Option<String> {
        let inner = self.lock_inner();
        if inner.details.trim().is_empty() {
            return None;
        }
        let mut redacted = redact_details(&inner.details);
        cap_chars(&mut redacted, MAX_DETAILS_CHARS);
        Some(redacted)
    }

    fn snapshot(&self) -> TeleportSessionView {
        let inner = self.lock_inner();
        let prompt = inner.prompt.as_ref().map(|pending| TeleportPromptView {
            id: pending.id.clone(),
            kind: pending.kind,
            text: pending.text.clone(),
        });
        TeleportSessionView {
            enabled: true,
            state: inner.phase.as_str(),
            verification_url: inner.verification_url.clone(),
            prompt,
            active: inner.active.clone(),
            error: inner.error.clone(),
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

// ---- output scanning --------------------------------------------------------

#[derive(Clone, Copy)]
enum StreamKind {
    Stdout,
    Stderr,
}

struct StreamEvent {
    kind: StreamKind,
    bytes: Vec<u8>,
}

/// The per-login output state shared by the select branch and the drain branch.
#[derive(Default)]
struct LoginScan {
    stdout_pending: String,
    stderr_pending: String,
    url_buffer: String,
}

async fn read_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    kind: StreamKind,
    tx: mpsc::Sender<StreamEvent>,
) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx
                    .send(StreamEvent {
                        kind,
                        bytes: chunk[..n].to_vec(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn read_capped<R: AsyncRead + Unpin>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < limit {
                    let take = n.min(limit - captured.len());
                    captured.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    captured
}

struct Captured {
    stdout: String,
    stderr: String,
    success: bool,
}

async fn run_capture(
    binary: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<Captured, CommandError> {
    let mut command = tsh_command(binary);
    command.args(args);
    command.stdin(Stdio::null());
    let mut child = spawn_with_busy_retry(&mut command)
        .await
        .map_err(|_| error("Could not start tsh; check the Teleport binary path."))?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(error("Could not read the tsh output."));
    };
    let stdout_task = tokio::spawn(read_capped(stdout, MAX_CAPTURE_BYTES));
    let stderr_task = tokio::spawn(read_capped(stderr, MAX_CAPTURE_BYTES));
    let waited = tokio::time::timeout(timeout, child.wait()).await;
    let status = match waited {
        Ok(Ok(status)) => status,
        Ok(Err(_)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = stdout_task.await;
            let _ = stderr_task.await;
            return Err(error("Could not read the tsh result."));
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = stdout_task.await;
            let _ = stderr_task.await;
            return Err(error("tsh did not respond in time; try again."));
        }
    };
    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();
    Ok(Captured {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        success: status.success(),
    })
}

/// Runs one `tsh` spawn, retrying only while the kernel reports the binary is
/// still open for writing. Attempts are bounded so a real `ETXTBSY` becomes an
/// error instead of a hang.
async fn spawn_with_busy_retry(command: &mut Command) -> std::io::Result<tokio::process::Child> {
    spawn_with_retry(|| command.spawn()).await
}

/// The retry loop behind `spawn_with_busy_retry`. The spawn call is a parameter
/// so a test can count attempts and return its own error without a real `tsh`.
async fn spawn_with_retry<F>(mut spawn: F) -> std::io::Result<tokio::process::Child>
where
    F: FnMut() -> std::io::Result<tokio::process::Child>,
{
    let mut attempt = 1;
    loop {
        match spawn() {
            Ok(child) => return Ok(child),
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt < SPAWN_ATTEMPTS =>
            {
                attempt += 1;
                tokio::time::sleep(SPAWN_RETRY_DELAY).await;
            }
            Err(error) => return Err(error),
        }
    }
}

fn tsh_command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
}

/// Keeps the unfinished tail of one stream so a prompt split across reads is
/// still recognised. Complete lines are classified before they are dropped: a
/// prompt can arrive with its newline and would otherwise never reach the UI.
fn feed_pending(pending: &mut String, text: &str) -> Option<&'static str> {
    pending.push_str(text);
    cap_chars(pending, MAX_PENDING_CHARS);
    let mut found = None;
    while let Some(position) = pending.find('\n') {
        let line = pending[..position].to_owned();
        if let Some(kind) = take_prompt(&line) {
            found = Some(kind);
        }
        pending.drain(..=position);
    }
    if let Some(kind) = take_prompt(pending) {
        found = Some(kind);
    }
    found
}

/// Returns the kind of the last prompt-like tail. A prompt normally has no
/// trailing newline because tsh is waiting for input.
fn take_prompt(pending: &str) -> Option<&'static str> {
    let tail = pending.trim_end();
    let line = tail.rsplit('\n').next()?.trim();
    if line.is_empty() || !line.ends_with(':') || line.chars().count() > MAX_PROMPT_CHARS {
        return None;
    }
    prompt_kind(line)
}

fn prompt_text(kind: &str) -> &'static str {
    match kind {
        "password" => "Enter your Teleport password.",
        "otp" => "Enter your Teleport one-time code.",
        _ => "Confirm with your security key.",
    }
}

fn prompt_kind(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("password") {
        return Some("password");
    }
    if lower.contains("otp")
        || lower.contains("verification code")
        || lower.contains("one-time")
        || lower.contains("authenticator")
    {
        return Some("otp");
    }
    if lower.contains("mfa")
        || lower.contains("multi-factor")
        || lower.contains("webauthn")
        || lower.contains("security key")
        || lower.contains("touch your")
    {
        return Some("mfa");
    }
    None
}

fn extract_terminated_url(text: &str) -> Option<String> {
    let mut best = None;
    let mut rest = text;
    while let Some(start) = rest.find("https://") {
        let tail = &rest[start..];
        let Some(end) = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
        else {
            break;
        };
        if let Some(url) = validate_url(&tail[..end]) {
            // tsh can print the proxy URL before the actual SSO launch URL.
            if url.contains("/web/launch/") {
                return Some(url);
            }
            best = Some(url);
        }
        rest = &tail[end..];
    }
    best
}

fn extract_trailing_url(text: &str) -> Option<String> {
    let start = text.rfind("https://")?;
    validate_url(text[start..].trim())
}

fn validate_url(raw: &str) -> Option<String> {
    if raw.len() > MAX_URL_CHARS || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let url = reqwest::Url::parse(raw).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    Some(url.into())
}

fn sanitize_output(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' || c == '\t' {
                c
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn sanitize_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Raw output is redacted before it leaves the backend for the details view.
/// The surrounding text stays so a failure is still diagnosable.
fn redact_details(text: &str) -> String {
    let sanitized = sanitize_output(text);
    let mut redacted = String::with_capacity(sanitized.len());
    for line in sanitized.split_inclusive('\n') {
        redacted.push_str(&redact_line(line));
    }
    redacted
}

fn redact_line(line: &str) -> String {
    let (body, ending) = match line.strip_suffix('\n') {
        Some(body) => (body, "\n"),
        None => (line, ""),
    };
    let body = redact_urls(body);
    let body = redact_bearer_tokens(&body);
    let body = redact_labeled_values(&body);
    let mut redacted = redact_free_tokens(&body);
    redacted.push_str(ending);
    redacted
}

fn redact_urls(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0;
    while cursor < text.len() {
        let Some((start, scheme_len)) = next_scheme_url(&lower, cursor) else {
            output.push_str(&text[cursor..]);
            break;
        };
        output.push_str(&text[cursor..start]);
        let tail = &text[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .unwrap_or(tail.len());
        if end > scheme_len {
            output.push_str("[redacted-url]");
            cursor = start + end;
        } else {
            output.push_str(&text[start..start + end]);
            cursor = start + end;
        }
    }
    output
}

/// Finds the start of any `scheme://` URL. The login URL is always HTTPS, but
/// a diagnostic line can carry a credential in another scheme such as
/// `ftp://user:password@host`, so every scheme is treated as secret.
fn next_scheme_url(lower: &str, from: usize) -> Option<(usize, usize)> {
    let mut search = from;
    while let Some(offset) = lower[search..].find("://") {
        let separator = search + offset;
        let mut start = separator;
        while start > 0 {
            let byte = lower.as_bytes()[start - 1];
            if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.') {
                start -= 1;
            } else {
                break;
            }
        }
        // The backward walk can stop on leading punctuation, as in `...https`
        // or `9.http`. The scheme starts at the first ASCII letter in the span.
        if let Some(letter) = lower.as_bytes()[start..separator]
            .iter()
            .position(u8::is_ascii_alphabetic)
        {
            let scheme_start = start + letter;
            return Some((scheme_start, separator - scheme_start + "://".len()));
        }
        search = separator + "://".len();
    }
    None
}

fn redact_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut output = String::with_capacity(line.len());
    let mut cursor = 0;
    while let Some(offset) = lower[cursor..].find("bearer") {
        let start = cursor + offset;
        let end = start + "bearer".len();
        output.push_str(&line[cursor..end]);
        if !word_boundary(&lower, start, end) {
            cursor = end;
            continue;
        }
        let mut position = skip_spaces(line.as_bytes(), end);
        // `Bearer:: VALUE` puts more than one separator between the scheme and
        // the value, so every separator is skipped instead of only the first.
        while line
            .as_bytes()
            .get(position)
            .is_some_and(|byte| matches!(byte, b':' | b'='))
        {
            position = skip_spaces(line.as_bytes(), position + 1);
        }
        let value_end = line[position..]
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
            .map(|offset| position + offset)
            .unwrap_or(line.len());
        if value_end > position {
            output.push_str(&line[end..position]);
            output.push_str("[redacted]");
            cursor = value_end;
        } else {
            output.push_str(&line[end..position]);
            cursor = position;
        }
    }
    output.push_str(&line[cursor..]);
    output
}

const SECRET_LABELS: &[&str] = &[
    "one-time code",
    "one time code",
    "one_time_code",
    "verification code",
    "verification_code",
    "access token",
    "access_token",
    "refresh token",
    "refresh_token",
    "session token",
    "session_token",
    "private key",
    "private_key",
    "api key",
    "api_key",
    "passphrase",
    "password",
    "passwd",
    "authorization",
    "secret",
    "token",
    "otp",
    "cookie",
];

fn redact_labeled_values(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut output = String::with_capacity(line.len());
    let mut cursor = 0;
    while cursor < line.len() {
        let Some((start, end)) = first_labeled_value(&lower, cursor) else {
            output.push_str(&line[cursor..]);
            break;
        };
        output.push_str(&line[cursor..start]);
        output.push_str("[redacted]");
        cursor = end;
    }
    output
}

fn first_labeled_value(lower: &str, from: usize) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for label in SECRET_LABELS {
        let mut search = from;
        while let Some(offset) = lower[search..].find(label) {
            let start = search + offset;
            let end = start + label.len();
            if word_boundary(lower, start, end) {
                if let Some((value_start, value_end)) = value_after_separator(lower, end) {
                    if best.is_none_or(|(best_start, _)| value_start < best_start) {
                        best = Some((value_start, value_end));
                    }
                    break;
                }
            }
            search = end;
        }
    }
    best
}

fn word_boundary(text: &str, start: usize, end: usize) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    !text[..start].chars().next_back().is_some_and(is_word)
        && !text[end..].chars().next().is_some_and(is_word)
}

fn value_after_separator(line: &str, label_end: usize) -> Option<(usize, usize)> {
    let separator = line[label_end..]
        .find([':', '='])
        .map(|offset| label_end + offset)?;
    let bytes = line.as_bytes();
    let position = skip_spaces(bytes, separator + 1);
    if position >= line.len() {
        return None;
    }
    // Once a label and its separator match, the rest of the line is secret.
    // This also covers prose such as `Password for alice: changeme`.
    Some((position, line.len()))
}

fn skip_spaces(bytes: &[u8], mut position: usize) -> usize {
    while bytes
        .get(position)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        position += 1;
    }
    position
}

fn redact_free_tokens(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut token_start: Option<usize> = None;
    for (index, character) in text.char_indices() {
        let delimiter = character.is_whitespace()
            || matches!(
                character,
                ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\''
            );
        if delimiter {
            if let Some(start) = token_start.take() {
                output.push_str(&redact_token(&text[start..index]));
            }
            output.push(character);
        } else if token_start.is_none() {
            token_start = Some(index);
        }
    }
    if let Some(start) = token_start {
        output.push_str(&redact_token(&text[start..]));
    }
    output
}

fn redact_token(token: &str) -> String {
    let trimmed = token.trim_end_matches(|c: char| c.is_ascii_punctuation());
    if is_one_time_code(trimmed) {
        return "[redacted-code]".into();
    }
    if is_launch_url_token(token) {
        return "[redacted-url]".into();
    }
    // Only sentence punctuation is trimmed here. `+`, `/`, `=`, `_`, and `-`
    // belong to the base64 and base64url alphabets, so a token that ends in
    // one of them is still checked in full.
    let secret_candidate = token.trim_end_matches(|c: char| {
        c.is_ascii_punctuation() && !matches!(c, '+' | '/' | '=' | '_' | '-')
    });
    if is_secret_like_token(secret_candidate) {
        return "[redacted-token]".into();
    }
    token.to_owned()
}

fn is_one_time_code(token: &str) -> bool {
    let token = token.trim_end_matches(|c: char| c.is_ascii_punctuation());
    (6..=8).contains(&token.len()) && token.chars().all(|c| c.is_ascii_digit())
}

fn is_launch_url_token(token: &str) -> bool {
    let Some((host, _)) = token.split_once("/web/launch/") else {
        return false;
    };
    !host.is_empty()
}

fn is_secret_like_token(token: &str) -> bool {
    let jwt = token.starts_with("eyJ") && token.contains('.');
    // A keyed token such as `id_token=eyJ...` is one whitespace-delimited
    // token, so the JWT after a separator is checked inside the token. Every
    // separator counts, as in `a=b=eyJ...` or `foo:bar=eyJ...`; a padded JWT
    // has more `=` signs but always starts right after the first one.
    let labeled_jwt = token.match_indices(['=', ':']).any(|(index, separator)| {
        let value = &token[index + separator.len()..];
        value.starts_with("eyJ") && value.contains('.')
    });
    let allowed = token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'));
    let mixed =
        token.chars().any(|c| c.is_ascii_digit()) && token.chars().any(|c| c.is_ascii_alphabetic());
    jwt || labeled_jwt || (allowed && token.len() >= 32 && mixed)
}

fn truncate_chars(text: String, max: usize) -> String {
    if text.chars().count() <= max {
        return text;
    }
    text.chars().take(max).collect()
}

fn cap_chars(text: &mut String, max: usize) {
    let count = text.chars().count();
    if count <= max {
        return;
    }
    let skip = count - max;
    let cut = text
        .char_indices()
        .nth(skip)
        .map(|(index, _)| index)
        .unwrap_or(text.len());
    text.drain(..cut);
}

// ---- status parsing ---------------------------------------------------------

#[derive(Deserialize)]
struct RawStatus {
    active: Option<RawActive>,
}

#[derive(Deserialize)]
struct RawActive {
    cluster: String,
    username: String,
    roles: Vec<String>,
    logins: Vec<String>,
    valid_until: String,
    #[serde(default)]
    profile_url: String,
}

fn parse_status(bytes: &str) -> Option<TeleportActiveView> {
    let raw: RawStatus = serde_json::from_str(bytes).ok()?;
    let active = raw.active?;
    let username = clean_identity(&active.username)?;
    let cluster = clean_identity(&active.cluster)?;
    let valid_until = active.valid_until.trim().to_owned();
    let expires_ms = parse_rfc3339_ms(&valid_until)?;
    Some(TeleportActiveView {
        username,
        cluster,
        roles: clean_list(active.roles),
        logins: clean_list(active.logins),
        valid_until,
        expired: expires_ms <= crate::service::now_ms(),
        proxy: proxy_from_profile_url(&active.profile_url),
    })
}

/// Converts the HTTPS proxy URL from `tsh status` into the `host:port` that
/// `TeleportRoute::validate_proxy` accepts. An absent port means 443, which is
/// the default Teleport web proxy port.
fn proxy_from_profile_url(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix("https://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return None;
    }
    let has_port = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')
            .is_some_and(|(_, tail)| tail.starts_with(':'))
    } else {
        authority.contains(':')
    };
    let candidate = if has_port {
        authority.to_owned()
    } else {
        format!("{authority}:443")
    };
    TeleportRoute::validate_proxy(&candidate).ok()
}

// ---- node list --------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct RawNode {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    sub_kind: String,
    #[serde(default)]
    metadata: RawNodeMetadata,
    #[serde(default)]
    spec: RawNodeSpec,
}

#[derive(Debug, Default, Deserialize)]
struct RawNodeMetadata {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawNodeSpec {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    addr: String,
}

fn parse_nodes(stdout: &str) -> Option<Vec<TeleportNodeView>> {
    let raw: Vec<RawNode> = serde_json::from_str(stdout).ok()?;
    let mut nodes = Vec::new();
    for node in raw {
        if !(node.kind.is_empty() || node.kind.eq_ignore_ascii_case("node")) {
            continue;
        }
        let Some(id) = clean_identity(&node.metadata.name) else {
            continue;
        };
        let Some(hostname) = clean_identity(&node.spec.hostname) else {
            continue;
        };
        // ponytail: cap the list at 2000 nodes so a huge cluster cannot flood
        // the IPC payload and the drawer; no cluster in use comes close.
        if nodes.len() >= 2000 {
            break;
        }
        nodes.push(TeleportNodeView {
            id,
            hostname,
            addr: truncate_chars(sanitize_text(&node.spec.addr), 255),
            sub_kind: truncate_chars(sanitize_text(&node.sub_kind), 255),
        });
    }
    Some(nodes)
}

/// Lists the cluster nodes for the host migration flow. A failed command is an
/// expired session, and raw stderr never reaches the UI.
async fn node_list(binary: &Path) -> Result<Vec<TeleportNodeView>, CommandError> {
    let captured = run_capture(binary, &["ls", "--format=json"], STATUS_TIMEOUT)
        .await
        .map_err(|_| invalid(SESSION_EXPIRED_MESSAGE))?;
    if !captured.success {
        return Err(invalid(SESSION_EXPIRED_MESSAGE));
    }
    parse_nodes(&captured.stdout).ok_or_else(|| error("Could not read the Teleport server list."))
}

pub(crate) const SESSION_EXPIRED_MESSAGE: &str =
    "Your Teleport session expired; sign in again in Settings.";

/// A Teleport route needs a live session. `tsh status` is the source of truth:
/// a failed or timed-out status check, no active block, unreadable status, a
/// past `valid_until`, or another cluster's session all count as expired so the
/// route never starts with stale or misplaced credentials.
pub(crate) async fn require_active_session(
    binary: &Path,
    cluster: &str,
) -> Result<(), CommandError> {
    require_active_session_with_timeout(binary, cluster, STATUS_TIMEOUT).await
}

/// `require_active_session` with the status timeout as a parameter, so a test
/// can reach the timeout branch without waiting for the production 10 seconds.
async fn require_active_session_with_timeout(
    binary: &Path,
    cluster: &str,
    status_timeout: Duration,
) -> Result<(), CommandError> {
    let captured = run_capture(
        binary,
        &["status", "--format=json", "--client"],
        status_timeout,
    )
    .await
    .map_err(|_| invalid(SESSION_EXPIRED_MESSAGE))?;
    match parse_status(&captured.stdout) {
        Some(active) if !active.expired && active.cluster == cluster.trim() => Ok(()),
        _ => Err(invalid(SESSION_EXPIRED_MESSAGE)),
    }
}

fn clean_identity(value: &str) -> Option<String> {
    let value = sanitize_text(value);
    if value.is_empty() || value.chars().count() > 255 {
        None
    } else {
        Some(value)
    }
}

fn clean_list(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .take(64)
        .map(|value| sanitize_text(&value))
        .filter(|value| !value.is_empty())
        .map(|value| truncate_chars(value, 128))
        .collect()
}

/// Exact RFC 3339 timestamps in UTC or with a numeric offset. Fractional
/// seconds keep millisecond precision.
fn parse_rfc3339_ms(value: &str) -> Option<i64> {
    let (date, rest) = value.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (time, offset_minutes) = if let Some(time) = rest.strip_suffix('Z') {
        (time, 0)
    } else {
        let position = rest.rfind(['+', '-'])?;
        let (time, offset) = rest.split_at(position);
        let sign = if offset.starts_with('-') { -1 } else { 1 };
        let (hours, minutes) = offset[1..].split_once(':')?;
        let hours: i64 = hours.parse().ok()?;
        let minutes: i64 = minutes.parse().ok()?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        (time, sign * (hours * 60 + minutes))
    };
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let seconds = time_parts.next()?;
    if time_parts.next().is_some() {
        return None;
    }
    let (second, fraction) = match seconds.split_once('.') {
        Some((second, fraction)) => (second, fraction),
        None => (seconds, ""),
    };
    let second: i64 = second.parse().ok()?;
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    if !fraction.chars().all(|c| c.is_ascii_digit()) || fraction.len() > 9 {
        return None;
    }
    let millis = if fraction.is_empty() {
        0
    } else {
        fraction
            .chars()
            .chain(std::iter::repeat('0'))
            .take(3)
            .collect::<String>()
            .parse::<i64>()
            .ok()?
    };
    let days = teleport::days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second.min(59) - offset_minutes * 60;
    Some(seconds * 1_000 + millis)
}

// ---- Tauri commands ---------------------------------------------------------

#[tauri::command]
pub async fn teleport_session_status(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
) -> Result<TeleportSessionView, CommandError> {
    let prepared = {
        let services = state.services()?;
        session.prepare(&services, &teleport)?
    };
    Ok(session.status(&prepared.binary).await)
}

#[tauri::command]
pub async fn teleport_node_list(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
) -> Result<Vec<TeleportNodeView>, CommandError> {
    let prepared = {
        let services = state.services()?;
        session.prepare(&services, &teleport)?
    };
    node_list(&prepared.binary).await
}

#[tauri::command]
pub async fn teleport_session_login(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
    input: TeleportLoginInput,
) -> Result<TeleportSessionView, CommandError> {
    let params = LoginParams::parse(input)?;
    let prepared = {
        let services = state.services()?;
        session.prepare(&services, &teleport)?
    };
    Ok(session.login(&prepared, params).await)
}

#[tauri::command]
pub async fn teleport_session_answer(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
    id: String,
    answer: String,
) -> Result<TeleportSessionView, CommandError> {
    {
        // Every session command requires the toggle, even though answering does
        // not need the binary path.
        let services = state.services()?;
        if matches!(teleport.resolve_tsh(&services)?, TshResolution::Disabled) {
            return Err(invalid(
                "Enable SSH via Teleport before managing a Teleport session.",
            ));
        }
    }
    session.answer(&id, Zeroizing::new(answer))
}

#[tauri::command]
pub async fn teleport_session_logout(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
) -> Result<TeleportSessionView, CommandError> {
    let prepared = {
        let services = state.services()?;
        session.prepare(&services, &teleport)?
    };
    Ok(session.logout(&prepared.binary).await)
}

/// Returns the redacted raw output only when the user opens the details
/// section. Normal session status never carries this text.
#[tauri::command]
pub async fn teleport_session_details(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
) -> Result<Option<String>, CommandError> {
    let services = state.services()?;
    session_details(&services, &teleport, &session)
}

/// The command body without Tauri state, so the disabled guard is testable.
fn session_details(
    services: &Services,
    teleport: &TeleportService,
    session: &TeleportSessionService,
) -> Result<Option<String>, CommandError> {
    if matches!(teleport.resolve_tsh(services)?, TshResolution::Disabled) {
        return Err(invalid(
            "Enable SSH via Teleport before managing a Teleport session.",
        ));
    }
    Ok(session.redacted_details())
}

#[tauri::command]
pub async fn teleport_session_open_url(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    session: State<'_, TeleportSessionService>,
) -> Result<(), CommandError> {
    {
        let services = state.services()?;
        if matches!(teleport.resolve_tsh(&services)?, TshResolution::Disabled) {
            return Err(invalid(
                "Enable SSH via Teleport before managing a Teleport session.",
            ));
        }
    }
    let url = session
        .verification_url()
        .ok_or_else(|| invalid("There is no Teleport sign-in page to open."))?;
    tauri::async_runtime::spawn_blocking(move || webbrowser::open(&url))
        .await
        .map_err(|_| error("Could not open your browser; try again."))?
        .map_err(|_| error("Could not open your browser; check the default browser and try again."))
}

// ---- errors -----------------------------------------------------------------

fn error(message: impl Into<String>) -> CommandError {
    CommandError::new(ErrorCode::Internal, message)
}

fn invalid(message: impl Into<String>) -> CommandError {
    CommandError::new(ErrorCode::InvalidInput, message)
}

// ---- tests ------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use selai_secrets::MemoryStore;
    use std::fs;
    use tempfile::TempDir;

    fn write_script(directory: &Path, body: &str) -> PathBuf {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let path = directory.join("tsh");
        let mut staged = tempfile::NamedTempFile::new_in(directory).expect("create fake tsh");
        staged
            .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
            .expect("write fake tsh");
        staged.flush().expect("flush fake tsh");
        // Close the file, set the mode, then rename into place so another
        // process can never exec a half-written or non-executable script.
        let staged = staged.into_temp_path();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).expect("chmod fake tsh");
        staged.persist(&path).expect("install fake tsh");
        path
    }

    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
    }

    fn status_json(cluster: &str, username: &str, valid_until: &str) -> String {
        format!(
            "{{\"active\":{{\"cluster\":\"{cluster}\",\"username\":\"{username}\",\
             \"roles\":[\"access\",\"editor\"],\"logins\":[\"{username}\"],\
             \"valid_until\":\"{valid_until}\"}},\"profiles\":[]}}"
        )
    }

    fn status_branch(json: &str) -> String {
        format!("if [ \"$1\" = \"status\" ]; then\n  printf '%s' '{json}'\n  exit 0\nfi")
    }

    fn params() -> LoginParams {
        LoginParams::parse(TeleportLoginInput {
            proxy: "teleport.example.com:443".into(),
            user: "alice".into(),
            auth_connector: None,
        })
        .expect("valid login input")
    }

    #[tokio::test]
    async fn login_emits_a_verification_url_and_reaches_active_status() {
        let directory = TempDir::new().expect("temp dir");
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let body = format!(
            "if [ \"$1\" = \"login\" ]; then\n  echo 'https://teleport.example.com:3080/web/launch/abc123'\n  exit 0\nfi\n{}",
            status_branch(&json)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };

        let view = service.login(&prepared, params()).await;

        assert_eq!(
            view.verification_url.as_deref(),
            Some("https://teleport.example.com:3080/web/launch/abc123")
        );
        assert_eq!(view.state, "active");
        assert!(view.error.is_none());
        let active = view.active.expect("active session");
        assert_eq!(active.username, "alice");
        assert_eq!(active.cluster, "teleport.example.com");
        assert_eq!(active.roles, vec!["access", "editor"]);
        assert_eq!(active.logins, vec!["alice"]);
        assert_eq!(active.valid_until, "2999-01-01T00:00:00Z");
        assert!(!active.expired);
    }

    #[tokio::test]
    async fn post_exit_drain_delivers_a_url_written_after_login_exits() {
        let directory = TempDir::new().expect("temp dir");
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        // The background subshell inherits the stdout pipe, waits until the
        // direct `tsh login` child has been reaped, sleeps, and only then
        // writes the URL. The URL cannot be read before `child.wait()` is
        // ready, so it can only reach the view through the post-exit drain.
        let body = format!(
            "if [ \"$1\" = \"login\" ]; then\n  ( while kill -0 \"$$\" 2>/dev/null; do sleep 0.01; done; sleep 0.05; printf '%s\\n' 'https://teleport.example.com:3080/web/launch/drained' ) &\n  exit 0\nfi\n{}",
            status_branch(&json)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };

        let view = service.login(&prepared, params()).await;

        assert_eq!(
            view.verification_url.as_deref(),
            Some("https://teleport.example.com:3080/web/launch/drained")
        );
        assert_eq!(view.state, "active");
        assert!(view.error.is_none());
    }

    #[tokio::test]
    async fn prompt_answers_reach_the_process_and_are_not_reported() {
        let directory = TempDir::new().expect("temp dir");
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let body = format!(
            r#"if [ "$1" = "login" ]; then
  printf 'Enter password for Teleport user alice:'
  IFS= read -r answer || exit 9
  expected=$(printf 'aHVudGVyMg==' | base64 -d)
  [ "$answer" = "$expected" ] || exit 7
  echo
  exit 0
fi
{}"#,
            status_branch(&json)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };
        let runner = {
            let service = service.clone();
            tokio::spawn(async move { service.login(&prepared, params()).await })
        };

        let mut prompt = None;
        for _ in 0..3000 {
            let view = service.snapshot();
            if let Some(candidate) = view.prompt {
                prompt = Some(candidate);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let prompt = prompt.expect("password prompt");
        assert_eq!(prompt.kind, "password");
        assert_eq!(prompt.text, "Enter your Teleport password.");

        service
            .answer(&prompt.id, Zeroizing::new("hunter2".into()))
            .expect("answer accepted");
        let view = runner.await.expect("login task");
        assert_eq!(view.state, "active");
        assert!(view.prompt.is_none());
        assert!(view.error.is_none());
        assert!(!serde_json::to_string(&view)
            .expect("view json")
            .contains("hunter2"));

        let mut files = Vec::new();
        for entry in fs::read_dir(directory.path()).expect("read dir") {
            let entry = entry.expect("entry");
            if entry.path().is_file() {
                files.push(fs::read_to_string(entry.path()).unwrap_or_default());
            }
        }
        assert!(!files.iter().any(|contents| contents.contains("hunter2")));
    }

    #[tokio::test]
    async fn a_prompt_line_that_arrives_complete_is_classified_and_answered() {
        let directory = TempDir::new().expect("temp dir");
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let body = format!(
            r#"if [ "$1" = "login" ]; then
  printf 'Enter password for Teleport user alice:\n'
  IFS= read -r answer || exit 9
  expected=$(printf 'aHVudGVyMg==' | base64 -d)
  [ "$answer" = "$expected" ] || exit 7
  exit 0
fi
{}"#,
            status_branch(&json)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };
        let runner = {
            let service = service.clone();
            tokio::spawn(async move { service.login(&prepared, params()).await })
        };

        let mut prompt = None;
        for _ in 0..3000 {
            if let Some(candidate) = service.snapshot().prompt {
                prompt = Some(candidate);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let prompt = prompt.expect("complete password prompt line");
        assert_eq!(prompt.kind, "password");
        service
            .answer(&prompt.id, Zeroizing::new("hunter2".into()))
            .expect("answer accepted");
        let view = runner.await.expect("login task");
        assert_eq!(view.state, "active");
        assert!(view.error.is_none());
    }

    #[tokio::test]
    async fn malformed_status_json_yields_no_active_session() {
        let directory = TempDir::new().expect("temp dir");
        let binary = write_script(
            directory.path(),
            "if [ \"$1\" = \"status\" ]; then\n  echo '{not json'\n  exit 0\nfi\nexit 1",
        );
        let service = TeleportSessionService::default();

        let view = service.status(&binary).await;

        assert_eq!(view.state, "idle");
        assert!(view.active.is_none());
        assert!(view.error.is_none());
        assert!(service.redacted_details().is_some());
    }

    #[tokio::test]
    async fn normal_session_view_never_serializes_raw_tsh_output() {
        let directory = TempDir::new().expect("temp dir");
        let body = r#"if [ "$1" = "login" ]; then
  printf 'ZZ_TSH_STDERR_SENTINEL\n' >&2
  printf 'Enter OTP token: 654321\n' >&2
  printf 'password: changeme' >&2
  printf '%s' 'https://alice:changeme@teleport.example.com:3080/web/launch/ZZLOGINURL' >&2
  exit 1
fi
exit 1"#;
        let binary = write_script(directory.path(), body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };

        let view = service.login(&prepared, params()).await;
        let serialized = serde_json::to_string(&view).expect("view json");

        assert_eq!(view.state, "error");
        assert!(view.verification_url.is_none());
        for secret in [
            "ZZ_TSH_STDERR_SENTINEL",
            "654321",
            "hunter2",
            "ZZLOGINURL",
            "teleport.example.com",
        ] {
            assert!(
                !serialized.contains(secret),
                "the normal session view leaked {secret:?}"
            );
        }

        let details = service.redacted_details().expect("backend details");
        for secret in ["654321", "hunter2", "ZZLOGINURL", "teleport.example.com"] {
            assert!(
                !details.contains(secret),
                "the details view leaked {secret:?}"
            );
        }
    }

    #[tokio::test]
    async fn failed_login_keeps_the_tsh_error_in_the_redacted_details_only() {
        let directory = TempDir::new().expect("temp dir");
        let body = r#"if [ "$1" = "login" ]; then
  printf 'Your Teleport credentials have expired.\n' >&2
  exit 1
fi
exit 1"#;
        let binary = write_script(directory.path(), body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };

        let view = service.login(&prepared, params()).await;

        assert_eq!(view.state, "error");
        let serialized = serde_json::to_string(&view).expect("view json");
        assert!(
            !serialized.contains("credentials have expired"),
            "the normal session view leaked the raw tsh error: {serialized}"
        );
        let details = service.redacted_details().expect("backend details");
        assert!(
            details.contains("Your Teleport credentials have expired."),
            "the redacted details lost the tsh error: {details}"
        );
    }

    #[tokio::test]
    async fn failed_login_drain_delivers_a_stderr_line_written_after_the_child_exits() {
        let directory = TempDir::new().expect("temp dir");
        // The background subshell inherits the stderr pipe, waits until the
        // direct `tsh login` child has been reaped, then writes the sentence.
        // The sentence can reach the backend only through the post-exit drain
        // on the non-zero exit branch.
        let body = "if [ \"$1\" = \"login\" ]; then\n  ( while kill -0 \"$$\" 2>/dev/null; do sleep 0.01; done; sleep 0.05; printf '%s\\n' 'The Teleport proxy rejected this login.' >&2 ) &\n  exit 1\nfi\nexit 1";
        let binary = write_script(directory.path(), body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary,
            drain: CancellationToken::new(),
        };

        let view = service.login(&prepared, params()).await;

        assert_eq!(view.state, "error");
        assert!(view.error.is_some());
        let serialized = serde_json::to_string(&view).expect("view json");
        assert!(
            !serialized.contains("The Teleport proxy rejected this login."),
            "the normal session view leaked the drained tsh error: {serialized}"
        );
        let details = service.redacted_details().expect("backend details");
        assert!(
            details.contains("The Teleport proxy rejected this login."),
            "the failure-branch drain lost the post-exit tsh error: {details}"
        );
    }

    #[tokio::test]
    async fn spawn_retry_fails_a_missing_binary_without_the_retry_delay() {
        let directory = TempDir::new().expect("temp dir");
        let missing = directory.path().join("missing-tsh");
        let mut command = tsh_command(&missing);
        let started = std::time::Instant::now();

        let error = spawn_with_busy_retry(&mut command)
            .await
            .expect_err("a missing binary must fail");

        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(
            started.elapsed() < SPAWN_RETRY_DELAY,
            "a missing binary waited for the busy retry: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn async_spawn_retry_calls_spawn_three_times_while_the_binary_is_busy() {
        let calls = std::cell::Cell::new(0);
        let error = spawn_with_retry(|| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::new(
                std::io::ErrorKind::ExecutableFileBusy,
                "binary is busy",
            ))
        })
        .await
        .expect_err("every attempt stays busy");
        assert_eq!(calls.get(), SPAWN_ATTEMPTS);
        assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
    }

    #[tokio::test]
    async fn async_spawn_retry_returns_the_busy_error_from_the_third_call() {
        let calls = std::cell::Cell::new(0);
        let error = spawn_with_retry(|| {
            let attempt = calls.get() + 1;
            calls.set(attempt);
            Err(std::io::Error::new(
                std::io::ErrorKind::ExecutableFileBusy,
                format!("busy attempt {attempt}"),
            ))
        })
        .await
        .expect_err("every attempt stays busy");
        assert_eq!(calls.get(), SPAWN_ATTEMPTS);
        assert_eq!(error.to_string(), "busy attempt 3");
    }

    #[tokio::test]
    async fn async_spawn_retry_calls_spawn_once_for_a_non_busy_error() {
        let calls = std::cell::Cell::new(0);
        let error = spawn_with_retry(|| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "binary is missing",
            ))
        })
        .await
        .expect_err("a non-busy error is not retried");
        assert_eq!(calls.get(), 1);
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn details_redaction_removes_tokens_codes_passwords_and_urls() {
        let raw = "$ tsh login --browser=none\n\
            Visit https://teleport.example.com:3080/web/launch/abc?token=secret\n\
            access_token=eyJhbGci.fake.sig\n\
            password: changeme\n\
            password: <REDACTED> horse battery\n\
            Enter your verification code: 123 456\n\
            Your code is 654321.\n\
            Your code is 87654321.\n\
            Your code is 123456789.\n\
            Password for alice: changeme2\n\
            teleport.example.com:3080/web/launch/ZZLOGINURL\n\
            localhost/web/launch/SECRET\n\
            eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl\n\
            AbCdEf0123456789AbCdEf0123456789AbCdEf01\n\
            AbCdEf0123456789AbCdEf0123456789AbCdEf01.\n\
            Got AbCdEf0123456789AbCdEf0123456789AbCdEf01: retrying\n\
            Bearer: BEARERCOLON\n\
            Bearer:: BEARERDOUBLECOLON\n\
            a=b=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2ln\n\
            foo:bar=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYXJvbCJ9.c2ln\n\
            id_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln\n\
            id_token=eyJhbGciOiJub25lIn0=.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl\n\
            Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P+\n\
            Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P/\n\
            Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P=\n\
            Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P_\n\
            Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P-\n\
            see ...https://user:placeholder-one@host.invalid/file\n\
            see +https://user:placeholder-two@host.invalid/file\n\
            9.http://user:placeholder-three@host.invalid/file\n\
            open ...ftp://user:placeholder-four@host.invalid/file\n\
            Visit ftp://user:ftp-password@host/file\n\
            Authorization: Bearer abcdef123456\n";
        let redacted = redact_details(raw);
        for secret in [
            "https://",
            "eyJhbGci",
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJhbGciOiJub25lIn0",
            "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P+",
            "changeme",
            "changeme2",
            "horse battery",
            "123 456",
            "654321",
            "87654321",
            "ZZLOGINURL",
            "teleport.example.com",
            "localhost",
            "SECRET",
            "AbCdEf0123456789AbCdEf0123456789AbCdEf01",
            "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P/",
            "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P=",
            "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P_",
            "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0P-",
            "placeholder-one",
            "placeholder-two",
            "placeholder-three",
            "placeholder-four",
            "host.invalid",
            "BEARERCOLON",
            "BEARERDOUBLECOLON",
            "eyJzdWIiOiJib2IifQ",
            "eyJzdWIiOiJjYXJvbCJ9",
            "ftp-password",
            "ftp://",
            "abcdef123456",
        ] {
            assert!(
                !redacted.contains(secret),
                "{secret:?} survived redaction: {redacted}"
            );
        }
        assert!(redacted.contains("$ tsh login"));
        for url in [
            "see ...https://user:placeholder-one@host.invalid/file",
            "see +https://user:placeholder-two@host.invalid/file",
            "9.http://user:placeholder-three@host.invalid/file",
            "open ...ftp://user:placeholder-four@host.invalid/file",
        ] {
            assert!(
                !redacted.contains(url),
                "{url:?} survived redaction: {redacted}"
            );
        }
        for prefix in [
            "see ...[redacted-url]",
            "see +[redacted-url]",
            "9.[redacted-url]",
            "open ...[redacted-url]",
        ] {
            assert!(
                redacted.contains(prefix),
                "the text before the scheme was lost: {redacted}"
            );
        }
        assert!(redacted.contains("password:"));
        assert!(redacted.contains("Bearer:"));
        assert!(redacted.contains("Bearer::"));
        assert!(redacted.contains("Got "));
        assert!(redacted.contains(" retrying"));
        assert!(redacted.contains("Visit "));
        assert!(
            redacted.contains("123456789"),
            "a 9-digit number is not a one-time code: {redacted}"
        );
        assert!(is_one_time_code("87654321"));
        assert!(!is_one_time_code("123456789"));
        assert_eq!(redact_token("654321."), "[redacted-code]");
        assert_eq!(redact_token("123456789."), "123456789.");
        assert_eq!(
            redact_token("localhost/web/launch/SECRET"),
            "[redacted-url]"
        );
    }

    #[tokio::test]
    async fn active_session_checks_reject_expired_missing_and_inactive_sessions() {
        let directory = TempDir::new().expect("temp dir");
        let expired = status_json("teleport.example.com", "alice", "2000-01-01T00:00:00Z");
        for output in [r#"{"active":null}"#.to_owned(), "{}".to_owned(), expired] {
            let binary = write_script(directory.path(), &format!("printf '%s' '{output}'\nexit 0"));
            let error = require_active_session(&binary, "teleport.example.com")
                .await
                .expect_err("the session must be treated as expired");
            assert_eq!(error.message, SESSION_EXPIRED_MESSAGE);
        }

        let unreadable = write_script(
            directory.path(),
            "printf 'credentials have expired\\n' >&2\nexit 1",
        );
        let error = require_active_session(&unreadable, "teleport.example.com")
            .await
            .expect_err("a failed status check is not an active session");
        assert_eq!(error.message, SESSION_EXPIRED_MESSAGE);

        let active = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let binary = write_script(directory.path(), &format!("printf '%s' '{active}'\nexit 0"));
        require_active_session(&binary, "teleport.example.com")
            .await
            .expect("a future valid_until is active");
    }

    #[tokio::test]
    async fn active_session_checks_reject_another_cluster() {
        let directory = TempDir::new().expect("temp dir");
        let other = status_json("other.example.com", "alice", "2999-01-01T00:00:00Z");
        let binary = write_script(directory.path(), &format!("printf '%s' '{other}'\nexit 0"));

        let error = require_active_session(&binary, "teleport.example.com")
            .await
            .expect_err("another cluster's session must not authorize this route");

        assert_eq!(error.message, SESSION_EXPIRED_MESSAGE);
    }

    #[tokio::test]
    async fn active_session_checks_treat_a_spawn_failure_as_expired() {
        let directory = TempDir::new().expect("temp dir");
        let missing = directory.path().join("missing-tsh");

        let error = require_active_session(&missing, "teleport.example.com")
            .await
            .expect_err("a tsh that cannot start cannot prove a live session");

        assert_eq!(error.message, SESSION_EXPIRED_MESSAGE);
    }

    #[tokio::test]
    async fn status_timeout_maps_to_an_expired_session() {
        let directory = TempDir::new().expect("temp dir");
        // The script answers with a live session if the sleep finishes, so an
        // ignored timeout would turn this test into a successful status check.
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let body = format!(
            "if [ \"$1\" = \"status\" ]; then\n  sleep 1 >/dev/null 2>&1\n  printf '%s' '{json}'\n  exit 0\nfi\nexit 1"
        );
        let binary = write_script(directory.path(), &body);
        let started = std::time::Instant::now();

        let error = require_active_session_with_timeout(
            &binary,
            "teleport.example.com",
            Duration::from_millis(100),
        )
        .await
        .expect_err("a hanging tsh status cannot prove a live session");

        assert_eq!(error.message, SESSION_EXPIRED_MESSAGE);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the timeout branch took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn status_parser_requires_the_whole_active_shape() {
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let active = parse_status(json.as_str()).expect("valid status");
        assert_eq!(active.username, "alice");

        assert!(parse_status(r#"{"active":null}"#).is_none());
        assert!(parse_status(r#"{"active":{"username":"alice"}}"#).is_none());
        assert!(parse_status(r#"{"active":{"cluster":"c","username":"u","roles":[],"logins":[],"valid_until":"not a date"}}"#).is_none());
        assert!(parse_status("[").is_none());
    }

    #[test]
    fn expired_sessions_are_reported() {
        let json = status_json("teleport.example.com", "alice", "2000-01-01T00:00:00Z");
        let active = parse_status(json.as_str()).expect("valid status");
        assert!(active.expired);
    }

    #[test]
    fn profile_urls_become_host_port_proxies() {
        assert_eq!(
            proxy_from_profile_url("https://teleport.dwarapala.id:443").as_deref(),
            Some("teleport.dwarapala.id:443")
        );
        assert_eq!(
            proxy_from_profile_url("https://teleport.example.com").as_deref(),
            Some("teleport.example.com:443")
        );
        assert_eq!(
            proxy_from_profile_url("https://teleport.example.com:3080/web").as_deref(),
            Some("teleport.example.com:3080")
        );
        assert_eq!(
            proxy_from_profile_url("https://[::1]:3080/web").as_deref(),
            Some("[::1]:3080")
        );
        assert_eq!(
            proxy_from_profile_url("https://[::1]").as_deref(),
            Some("[::1]:443")
        );
        assert!(proxy_from_profile_url("http://x:1").is_none());
        assert!(proxy_from_profile_url("").is_none());
        assert!(proxy_from_profile_url("https://bad host:443").is_none());
    }

    #[test]
    fn status_parser_reports_the_proxy_when_profile_url_is_present() {
        let json = r#"{"active":{"cluster":"teleport.example.com","username":"alice","roles":[],"logins":[],"valid_until":"2999-01-01T00:00:00Z","profile_url":"https://teleport.example.com:443"},"profiles":[]}"#;
        let active = parse_status(json).expect("valid status");
        assert_eq!(active.proxy.as_deref(), Some("teleport.example.com:443"));

        let without = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let active = parse_status(&without).expect("valid status");
        assert!(active.proxy.is_none());
    }

    #[test]
    fn node_parser_keeps_only_usable_nodes() {
        let json = r#"[{"kind":"node","metadata":{"name":"node-a"},"spec":{"hostname":"automation","addr":"10.1.1.66:3022"},"sub_kind":"agent"},{"kind":"node","metadata":{"name":"node-b"},"spec":{"hostname":"legacy","addr":"10.0.0.9:2222"},"sub_kind":"openssh"},{"kind":"node","metadata":{"name":"node-c"},"spec":{"hostname":"empty-addr","addr":""},"sub_kind":"agent"},{"kind":"app","metadata":{"name":"app-a"},"spec":{"hostname":"ignored","addr":"10.1.1.67:3022"},"sub_kind":"app"},{"kind":"node","metadata":{"name":"node-d"},"spec":{"hostname":"","addr":"10.0.0.10:3022"},"sub_kind":"agent"}]"#;
        let nodes = parse_nodes(json).expect("valid node list");
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].id, "node-a");
        assert_eq!(nodes[0].hostname, "automation");
        assert_eq!(nodes[0].addr, "10.1.1.66:3022");
        assert_eq!(nodes[0].sub_kind, "agent");
        assert_eq!(nodes[1].sub_kind, "openssh");
        assert_eq!(nodes[2].addr, "");
        assert!(parse_nodes("{not json").is_none());
    }

    #[tokio::test]
    async fn node_list_reads_nodes_and_maps_failures_to_an_expired_session() {
        let directory = TempDir::new().expect("temp dir");
        let fixture = r#"[{"kind":"node","metadata":{"name":"node-a"},"spec":{"hostname":"automation","addr":"10.1.1.66:3022"},"sub_kind":"agent"}]"#;
        let body = format!(
            "if [ \"$1\" = \"ls\" ]; then\n  printf '%s' '{fixture}'\n  exit 0\nfi\nexit 1"
        );
        let binary = write_script(directory.path(), &body);
        let nodes = node_list(&binary).await.expect("node list");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].hostname, "automation");

        let failing = write_script(directory.path(), "exit 1");
        let error = node_list(&failing).await.expect_err("failed tsh");
        assert_eq!(error.message, SESSION_EXPIRED_MESSAGE);

        let malformed = write_script(
            directory.path(),
            "if [ \"$1\" = \"ls\" ]; then\n  printf '%s' '{not json'\n  exit 0\nfi\nexit 1",
        );
        let error = node_list(&malformed).await.expect_err("malformed output");
        assert_eq!(error.message, "Could not read the Teleport server list.");
    }

    #[tokio::test]
    async fn lock_cancellation_runs_tsh_logout() {
        let directory = TempDir::new().expect("temp dir");
        let calls = directory.path().join("calls");
        let body = format!(
            "echo \"$1\" >> {}\nif [ \"$1\" = \"logout\" ]; then\n  exit 0\nfi\nexit 1",
            shell_quote(&calls)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let drain = CancellationToken::new();
        service.watch_lock(drain.clone(), binary);

        drain.cancel();

        for _ in 0..3000 {
            if fs::read_to_string(&calls)
                .map(|contents| contents.contains("logout"))
                .unwrap_or(false)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("tsh logout did not run after the lock cancellation");
    }

    #[tokio::test]
    async fn unlock_arms_the_lock_watcher_without_a_session_command() {
        let directory = TempDir::new().expect("temp dir");
        let calls = directory.path().join("calls");
        let body = format!(
            "echo \"$1\" >> {}\nif [ \"$1\" = \"logout\" ]; then\n  exit 0\nfi\nexit 1",
            shell_quote(&calls)
        );
        let binary = write_script(directory.path(), &body);
        let vault_dir = TempDir::new().expect("vault dir");
        let manager = crate::vault_service::VaultManager::new(vault_dir.path().to_path_buf())
            .expect("vault manager");
        let phrase = || Zeroizing::new("forest river orange telescope".into());
        manager
            .initialize(phrase(), &MemoryStore::new())
            .expect("initialize vault");
        {
            let services = manager.services().expect("services");
            let mut db = services.lock_db_pub().expect("db");
            db.set_setting("teleport.enabled", &serde_json::json!(true), 1)
                .expect("enable teleport");
            db.set_setting(
                "teleport.binaryPath",
                &serde_json::json!(binary.display().to_string()),
                1,
            )
            .expect("save tsh path");
        }
        let service = TeleportSessionService::default();
        let teleport = TeleportService::new(directory.path().to_path_buf());
        {
            let service = service.clone();
            let teleport = teleport.clone();
            manager
                .watch_unlock(Arc::new(move |services| service.arm(&services, &teleport)))
                .expect("watch unlock");
        }

        manager
            .clone()
            .lock(true)
            .await
            .expect("lock before unlock");
        manager.unlock(phrase()).expect("unlock");
        assert!(
            !calls.exists(),
            "the unlock must not run tsh before the vault locks again"
        );

        manager.clone().lock(true).await.expect("lock");

        for _ in 0..3000 {
            if fs::read_to_string(&calls)
                .map(|contents| contents.contains("logout"))
                .unwrap_or(false)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("tsh logout did not run when an idle vault locked");
    }

    #[tokio::test]
    async fn a_later_prepare_refreshes_the_binary_used_at_lock() {
        let first_dir = TempDir::new().expect("first dir");
        let second_dir = TempDir::new().expect("second dir");
        let first_calls = first_dir.path().join("calls");
        let second_calls = second_dir.path().join("calls");
        let first = write_script(
            first_dir.path(),
            &format!(
                "echo \"$1\" >> {}\nif [ \"$1\" = \"logout\" ]; then\n  exit 0\nfi\nexit 1",
                shell_quote(&first_calls)
            ),
        );
        let second = write_script(
            second_dir.path(),
            &format!(
                "echo \"$1\" >> {}\nif [ \"$1\" = \"logout\" ]; then\n  exit 0\nfi\nexit 1",
                shell_quote(&second_calls)
            ),
        );
        let services = Services::in_memory(Arc::new(MemoryStore::new())).expect("services");
        let data = TempDir::new().expect("data dir");
        let teleport = TeleportService::new(data.path().to_path_buf());
        let now = crate::service::now_ms();
        {
            let mut db = services.lock_db_pub().expect("db");
            db.set_setting("teleport.enabled", &serde_json::json!(true), now)
                .expect("enable teleport");
            db.set_setting(
                "teleport.binaryPath",
                &serde_json::json!(first.display().to_string()),
                now,
            )
            .expect("save first path");
        }
        let service = TeleportSessionService::default();
        service
            .prepare(&services, &teleport)
            .expect("first prepare");
        {
            let mut db = services.lock_db_pub().expect("db");
            db.set_setting(
                "teleport.binaryPath",
                &serde_json::json!(second.display().to_string()),
                now,
            )
            .expect("save second path");
        }
        service
            .prepare(&services, &teleport)
            .expect("second prepare");

        services.agent.drain.cancel();

        for _ in 0..3000 {
            if fs::read_to_string(&second_calls)
                .map(|contents| contents.contains("logout"))
                .unwrap_or(false)
            {
                assert!(
                    !fs::read_to_string(&first_calls)
                        .map(|contents| contents.contains("logout"))
                        .unwrap_or(false),
                    "the first binary must not run the lock logout"
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("tsh logout did not use the binary from the later prepare");
    }

    #[tokio::test]
    async fn a_second_unlock_and_lock_still_runs_tsh_logout() {
        let directory = TempDir::new().expect("temp dir");
        let calls = directory.path().join("calls");
        let body = format!(
            "echo \"$1\" >> {}\nif [ \"$1\" = \"logout\" ]; then\n  exit 0\nfi\nexit 1",
            shell_quote(&calls)
        );
        let binary = write_script(directory.path(), &body);
        let vault_dir = TempDir::new().expect("vault dir");
        let manager = crate::vault_service::VaultManager::new(vault_dir.path().to_path_buf())
            .expect("vault manager");
        let phrase = || Zeroizing::new("forest river orange telescope".into());
        manager
            .initialize(phrase(), &MemoryStore::new())
            .expect("initialize vault");
        {
            let services = manager.services().expect("services");
            let mut db = services.lock_db_pub().expect("db");
            db.set_setting("teleport.enabled", &serde_json::json!(true), 1)
                .expect("enable teleport");
            db.set_setting(
                "teleport.binaryPath",
                &serde_json::json!(binary.display().to_string()),
                1,
            )
            .expect("save tsh path");
        }
        let service = TeleportSessionService::default();
        let teleport = TeleportService::new(directory.path().to_path_buf());
        {
            let service = service.clone();
            let teleport = teleport.clone();
            manager
                .watch_unlock(Arc::new(move |services| service.arm(&services, &teleport)))
                .expect("watch unlock");
        }

        manager
            .clone()
            .lock(true)
            .await
            .expect("lock before the first unlock");
        for _ in 0..2 {
            manager.clone().unlock(phrase()).expect("unlock");
            manager.clone().lock(true).await.expect("lock");
        }

        for _ in 0..3000 {
            let logouts = fs::read_to_string(&calls)
                .map(|contents| contents.lines().filter(|line| *line == "logout").count())
                .unwrap_or(0);
            if logouts >= 2 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the second lock did not run tsh logout");
    }

    #[tokio::test]
    async fn disabled_toggle_makes_no_process_call() {
        let directory = TempDir::new().expect("temp dir");
        let calls = directory.path().join("calls");
        let body = format!("echo \"$1\" >> {}\nexit 0", shell_quote(&calls));
        let binary = write_script(directory.path(), &body);
        let services = Services::in_memory(Arc::new(MemoryStore::new())).expect("services");
        let teleport = TeleportService::new(directory.path().to_path_buf());
        {
            let mut db = services.lock_db_pub().expect("db");
            db.set_setting(
                "teleport.binaryPath",
                &serde_json::json!(binary.display().to_string()),
                crate::service::now_ms(),
            )
            .expect("save path");
        }

        let service = TeleportSessionService::default();
        let error = service
            .prepare(&services, &teleport)
            .expect_err("toggle is off");

        assert!(error.message.contains("Enable SSH via Teleport"));
        assert!(!calls.exists());
    }

    #[test]
    fn disabled_toggle_returns_no_details() {
        let directory = TempDir::new().expect("temp dir");
        let services = Services::in_memory(Arc::new(MemoryStore::new())).expect("services");
        let teleport = TeleportService::new(directory.path().to_path_buf());
        let session = TeleportSessionService::default();
        session.append_details("backend details only");

        let error = session_details(&services, &teleport, &session)
            .expect_err("the details command must refuse a disabled toggle");

        assert!(error.message.contains("Enable SSH via Teleport"));
        assert!(
            session.redacted_details().is_some(),
            "the raw details exist only on the backend"
        );
    }

    #[test]
    fn rejects_unsafe_login_values() {
        for proxy in [
            "",
            "https://teleport.example.com",
            "-proxy",
            "proxy;evil",
            "proxy name",
        ] {
            assert!(
                LoginParams::parse(TeleportLoginInput {
                    proxy: proxy.into(),
                    user: "alice".into(),
                    auth_connector: None,
                })
                .is_err(),
                "proxy {proxy:?}"
            );
        }
        for user in ["", "-alice", "alice;rm", "alice name"] {
            assert!(
                LoginParams::parse(TeleportLoginInput {
                    proxy: "teleport.example.com".into(),
                    user: user.into(),
                    auth_connector: None,
                })
                .is_err(),
                "user {user:?}"
            );
        }
        assert!(LoginParams::parse(TeleportLoginInput {
            proxy: "proxy.example.com".into(),
            user: "alice".into(),
            auth_connector: Some("github;evil".into()),
        })
        .is_err());
    }

    #[test]
    fn answers_reject_newlines_and_null_bytes() {
        let service = TeleportSessionService::default();
        for answer in ["bad\nanswer", "bad\ranswer", "bad\0answer"] {
            assert!(service
                .answer("missing", Zeroizing::new(answer.into()))
                .is_err());
        }
    }

    #[test]
    fn parses_rfc3339_offsets_and_fractions() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_ms("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00.5Z"), Some(500));
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00.123456Z"), Some(123));
        assert!(parse_rfc3339_ms("1970-01-01").is_none());
        assert!(parse_rfc3339_ms("1970-01-01T00:00:00").is_none());
        assert!(parse_rfc3339_ms("nope").is_none());
    }

    #[test]
    fn prefers_the_sso_launch_url() {
        let text = "Proxy https://proxy.example.com:3080 is up.\nOpen https://proxy.example.com:3080/web/launch/abc\n";
        assert_eq!(
            extract_terminated_url(text).as_deref(),
            Some("https://proxy.example.com:3080/web/launch/abc")
        );
        assert!(
            extract_terminated_url("Open https://proxy.example.com:3080/web/launch/abc").is_none()
        );
        assert!(extract_terminated_url("http://proxy.example.com/web/launch/abc ").is_none());
    }

    #[test]
    fn classifies_password_otp_and_mfa_prompts() {
        assert_eq!(
            take_prompt("Enter password for Teleport user alice:"),
            Some("password")
        );
        assert_eq!(
            take_prompt("Enter your OTP token or press Enter for WebAuthn:"),
            Some("otp")
        );
        assert_eq!(take_prompt("Touch your security key:"), Some("mfa"));
        assert!(take_prompt("Visit https://example.com:").is_none());
        assert!(take_prompt("all done").is_none());
        assert_eq!(prompt_text("password"), "Enter your Teleport password.");
        assert_eq!(prompt_text("otp"), "Enter your Teleport one-time code.");
        assert_eq!(prompt_text("mfa"), "Confirm with your security key.");
    }

    #[test]
    fn classifies_a_complete_prompt_line_before_dropping_it() {
        let mut pending = String::new();
        let found = feed_pending(&mut pending, "Enter password for Teleport user alice:\n");
        assert_eq!(found, Some("password"));
        assert!(pending.is_empty());

        let mut split = String::new();
        assert!(feed_pending(&mut split, "Enter pass").is_none());
        assert_eq!(feed_pending(&mut split, "word:\n"), Some("password"));
        assert!(split.is_empty());
    }

    #[tokio::test]
    async fn logout_during_login_does_not_restore_an_active_session() {
        let directory = TempDir::new().expect("temp dir");
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let body = format!(
            "if [ \"$1\" = \"login\" ]; then\n  printf 'Enter password: '\n  exec sleep 30\nfi\nif [ \"$1\" = \"logout\" ]; then\n  exit 0\nfi\n{}",
            status_branch(&json)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let prepared = Prepared {
            binary: binary.clone(),
            drain: CancellationToken::new(),
        };
        let runner = {
            let service = service.clone();
            tokio::spawn(async move { service.login(&prepared, params()).await })
        };
        for _ in 0..3000 {
            if service.snapshot().prompt.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let logged_out = service.logout(&binary).await;
        assert_eq!(logged_out.state, "idle");
        assert!(logged_out.active.is_none());
        let finished = runner.await.expect("login task");
        assert!(finished.prompt.is_none());
        assert!(finished.active.is_none());
        assert_eq!(service.snapshot().state, "idle");
    }

    #[tokio::test]
    async fn a_status_poll_during_logout_does_not_restore_the_session() {
        let directory = TempDir::new().expect("temp dir");
        let marker = directory.path().join("logout-started");
        let json = status_json("teleport.example.com", "alice", "2999-01-01T00:00:00Z");
        let body = format!(
            "if [ \"$1\" = \"status\" ]; then\n  sleep 0.8\n  printf '%s' '{json}'\n  exit 0\nfi\nif [ \"$1\" = \"logout\" ]; then\n  : > {}\n  sleep 0.5\n  exit 0\nfi\nexit 1",
            shell_quote(&marker)
        );
        let binary = write_script(directory.path(), &body);
        let service = TeleportSessionService::default();
        let active = parse_status(&json).expect("active session");
        let generation = service.generation();
        service.apply_status_if(generation, Some(active));
        assert_eq!(service.snapshot().state, "active");

        let logout = {
            let service = service.clone();
            let binary = binary.clone();
            tokio::spawn(async move { service.logout(&binary).await })
        };
        for _ in 0..3000 {
            if marker.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let started = std::time::Instant::now();
        let polled = service.status(&binary).await;
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "the status poll must be skipped while logout is busy"
        );
        assert!(
            polled.active.is_some(),
            "the poll sees the pre-logout state"
        );
        let logged_out = logout.await.expect("logout task");
        assert_eq!(logged_out.state, "idle");
        assert!(logged_out.active.is_none());
        let final_state = service.snapshot();
        assert_eq!(final_state.state, "idle");
        assert!(final_state.active.is_none());
    }

    #[tokio::test]
    async fn login_cancellation_kills_the_child_prompt() {
        let directory = TempDir::new().expect("temp dir");
        let binary = write_script(
            directory.path(),
            "if [ \"$1\" = \"login\" ]; then\n  printf 'Enter password: '\n  exec sleep 30\nfi\nexit 1",
        );
        let service = TeleportSessionService::default();
        let drain = CancellationToken::new();
        let prepared = Prepared {
            binary,
            drain: drain.clone(),
        };
        let runner = {
            let service = service.clone();
            tokio::spawn(async move { service.login(&prepared, params()).await })
        };
        for _ in 0..3000 {
            if service.snapshot().prompt.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drain.cancel();
        let view = runner.await.expect("login task");
        assert!(view.prompt.is_none());
        assert_eq!(view.state, "idle");
    }
}
