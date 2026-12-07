//! Teleport routing through the application services, without root.
//!
//! A loopback russh server plays the Teleport node. A fake `tsh` answers
//! `status` and bridges `proxy ssh` to that server. A test-only `ssh` wrapper
//! acknowledges the helper readiness listener that the production Selai
//! executable normally serves, then runs the system OpenSSH client unchanged.
//! The host name ends in `.invalid`, so a direct connection cannot succeed.
//! No live Teleport cluster, sshd, sudo, download, or production access is
//! involved.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::{
    collections::HashMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use russh::{server, Channel, ChannelId};
use selai_agent::COMMAND_TOOL;
use selai_desktop_lib::{
    agent_service::TaskEventView,
    dto::{CommandError, HostInput, TrustMode},
    network_service::{ForwardProfile, TeleportProfileInput},
};
use selai_domain::ErrorCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;
use common::{is_terminal, model, provider_input, sink, terminal_state, until, Turn};

const CLUSTER: &str = "cluster.invalid";
const PROXY: &str = "proxy.invalid:443";
const HOSTNAME: &str = "node.cluster.invalid";
const USER: &str = "alice";
const STATUS_JSON: &str = r#"{"active":{"cluster":"cluster.invalid","username":"alice","roles":["access"],"logins":["alice"],"valid_until":"2999-01-01T00:00:00Z"}}"#;
const LIMIT: Duration = Duration::from_secs(30);
const MISSING_TSH_ERROR: &str = "Install the tsh client before connecting to this host.";

fn assert_missing_tsh(error: CommandError) {
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert_eq!(error.message, MISSING_TSH_ERROR);
}

/// Restores `PATH` when the test ends, including on a panic.
struct EmptyPath {
    old: Option<std::ffi::OsString>,
    _dir: tempfile::TempDir,
}

impl EmptyPath {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("empty PATH directory");
        let old = std::env::var_os("PATH");
        std::env::set_var("PATH", dir.path());
        Self { old, _dir: dir }
    }
}

impl Drop for EmptyPath {
    fn drop(&mut self) {
        match &self.old {
            Some(value) => std::env::set_var("PATH", value),
            None => std::env::remove_var("PATH"),
        }
    }
}

/// True when this machine has the system OpenSSH client the app asks for.
fn system_ssh_available() -> bool {
    Path::new("/usr/bin/ssh").is_file()
}

// ---- process-global fixture -------------------------------------------------
//
// `TELEPORT_HOME` and `SELAI_SSH_EXECUTABLE` are process-global. They are set
// once for the whole test binary, and the route tests hold one mutex so a
// fixture never mutates shared state while another test runs.

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static GLOBAL: OnceLock<GlobalFixture> = OnceLock::new();

struct GlobalFixture {
    /// Kept for the life of the test process: `TELEPORT_HOME` and the wrapper
    /// live here. Statics are not dropped, so the directory is not removed
    /// while another test still needs it.
    _home: tempfile::TempDir,
}

const SSH_WRAPPER: &str = r#"#!/bin/bash
# Test-only SSH client. The production helper executable acknowledges the
# readiness listener; an integration test binary is the libtest harness, so
# acknowledge here and then run the real client with every argument unchanged.
if [ -n "${SELAI_SSH_READY_ADDR:-}" ] && [ -n "${SELAI_SSH_READY_TOKEN:-}" ]; then
  addr="$SELAI_SSH_READY_ADDR"
  exec 9<>"/dev/tcp/${addr%:*}/${addr##*:}" || exit 1
  printf '%s' "$SELAI_SSH_READY_TOKEN" >&9
  dd bs=1 count=1 of=/dev/null <&9 2>/dev/null || exit 1
  exec 9<&-
fi
exec /usr/bin/ssh "$@"
"#;

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().await
}

fn global_fixture() -> &'static GlobalFixture {
    GLOBAL.get_or_init(|| {
        let home = tempfile::tempdir().expect("teleport home");
        std::fs::write(
            home.path().join("known_hosts"),
            "@cert-authority *.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        )
        .expect("known_hosts");
        let wrapper = home.path().join("ssh");
        std::fs::write(&wrapper, SSH_WRAPPER).expect("ssh wrapper");
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700))
            .expect("chmod ssh wrapper");
        std::env::set_var("TELEPORT_HOME", home.path());
        std::env::set_var("SELAI_SSH_EXECUTABLE", &wrapper);
        GlobalFixture { _home: home }
    })
}

fn write_executable(path: &Path, body: &str) {
    use std::io::Write;
    let directory = path.parent().expect("executable directory");
    std::fs::create_dir_all(directory).expect("create directory");
    let mut staged = tempfile::NamedTempFile::new_in(directory).expect("stage executable");
    staged.write_all(body.as_bytes()).expect("write executable");
    staged.flush().expect("flush executable");
    let staged = staged.into_temp_path();
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))
        .expect("chmod executable");
    staged.persist(path).expect("install executable");
}

/// Stages the managed `tsh` at `<data dir>/teleport/tsh`, the path the app
/// discovers. Every invocation is logged; `proxy ssh` bridges stdio to the
/// loopback node.
fn stage_tsh(data_dir: &Path, port: u16, status_fails: bool) -> (PathBuf, PathBuf) {
    let calls = data_dir.join("tsh-calls");
    let invocations = data_dir.join("tsh-invocations");
    let argv = data_dir.join("tsh-argv");
    let status = if status_fails {
        "printf 'credentials have expired\\n' >&2\n  exit 1".to_owned()
    } else {
        format!("printf '%s' '{STATUS_JSON}'\n  exit 0")
    };
    write_executable(
        &data_dir.join("teleport").join("tsh"),
        &format!(
            "#!/bin/bash\nprintf '%s\\n' \"$1\" >> '{}'\nprintf '%s\\n' \"$*\" >> '{}'\nprintf '%s\\n' \"$@\" >> '{}'\nif [ \"$1\" = \"status\" ]; then\n  {status}\nfi\nexec 3<>/dev/tcp/127.0.0.1/{port}\ncat <&3 &\ncat >&3\nwait\n",
            calls.display(),
            invocations.display(),
            argv.display(),
        ),
    );
    (calls, invocations)
}

// ---- loopback node ----------------------------------------------------------

struct NodeHandler {
    channels: HashMap<ChannelId, Channel<server::Msg>>,
    public_key: russh::keys::PublicKey,
    auth_attempts: Arc<AtomicUsize>,
    commands: Arc<Mutex<Vec<String>>>,
}

impl server::Handler for NodeHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        self.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == USER && key.public_key == &self.public_key {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"teleport-shell\n".as_slice())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.commands
            .lock()
            .expect("commands lock")
            .push(String::from_utf8_lossy(data).into_owned());
        session.channel_success(channel)?;
        session.data(channel, b"teleport-exec\n".as_slice())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            return Ok(());
        }
        session.channel_success(channel)?;
        let channel = self.channels.remove(&channel).expect("sftp channel");
        tokio::spawn(async move {
            russh_sftp::server::run(channel.into_stream(), Sftp { listed: false }).await;
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        assert_eq!((host, port), ("echo.test", 1234));
        reply.accept().await;
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(channel.into_stream());
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
        Ok(())
    }
}

struct Sftp {
    listed: bool,
}

impl russh_sftp::server::Handler for Sftp {
    type Error = russh_sftp::protocol::StatusCode;

    fn unimplemented(&self) -> Self::Error {
        russh_sftp::protocol::StatusCode::OpUnsupported
    }

    async fn realpath(
        &mut self,
        id: u32,
        _path: String,
    ) -> Result<russh_sftp::protocol::Name, Self::Error> {
        Ok(russh_sftp::protocol::Name {
            id,
            files: vec![russh_sftp::protocol::File::dummy("/home/fixture")],
        })
    }

    async fn stat(
        &mut self,
        id: u32,
        _path: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        let mut attrs = russh_sftp::protocol::FileAttributes::default();
        attrs.set_dir(true);
        attrs.size = Some(4096);
        Ok(russh_sftp::protocol::Attrs { id, attrs })
    }

    async fn opendir(
        &mut self,
        id: u32,
        _path: String,
    ) -> Result<russh_sftp::protocol::Handle, Self::Error> {
        Ok(russh_sftp::protocol::Handle {
            id,
            handle: "fixture-dir".into(),
        })
    }

    async fn readdir(
        &mut self,
        id: u32,
        _handle: String,
    ) -> Result<russh_sftp::protocol::Name, Self::Error> {
        if self.listed {
            return Err(russh_sftp::protocol::StatusCode::Eof);
        }
        self.listed = true;
        let mut attrs = russh_sftp::protocol::FileAttributes::default();
        attrs.set_regular(true);
        attrs.size = Some(12);
        Ok(russh_sftp::protocol::Name {
            id,
            files: vec![russh_sftp::protocol::File::new("fixture.txt", attrs)],
        })
    }

    async fn close(
        &mut self,
        id: u32,
        _handle: String,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        Ok(russh_sftp::protocol::Status {
            id,
            status_code: russh_sftp::protocol::StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en-US".into(),
        })
    }
}

struct Node {
    port: u16,
    auth_attempts: Arc<AtomicUsize>,
    commands: Arc<Mutex<Vec<String>>>,
    stop: tokio_util::sync::CancellationToken,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn start_node() -> Node {
    use russh::keys::ssh_key::private::Ed25519Keypair;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind node");
    let port = listener.local_addr().expect("node address").port();
    let host_key = russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[91; 32]));
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::ZERO,
        ..Default::default()
    });
    let auth_attempts = Arc::new(AtomicUsize::new(0));
    let commands = Arc::new(Mutex::new(Vec::new()));
    let identity_public = identity_key().public_key().clone();
    let stop = tokio_util::sync::CancellationToken::new();
    let stopping = stop.clone();
    let attempts = Arc::clone(&auth_attempts);
    let recorded = Arc::clone(&commands);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stopping.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((socket, _)) = accepted else {
                break;
            };
            let config = Arc::clone(&config);
            let attempts = Arc::clone(&attempts);
            let commands = Arc::clone(&recorded);
            let stopping = stopping.clone();
            let public_key = identity_public.clone();
            tokio::spawn(async move {
                let handler = NodeHandler {
                    channels: HashMap::new(),
                    public_key,
                    auth_attempts: attempts,
                    commands,
                };
                if let Ok(session) = server::run_stream(config, socket, handler).await {
                    tokio::select! {
                        _ = stopping.cancelled() => {}
                        _ = session => {}
                    }
                }
            });
        }
    });
    Node {
        port,
        auth_attempts,
        commands,
        stop,
    }
}

fn identity_key() -> russh::keys::PrivateKey {
    use russh::keys::ssh_key::private::Ed25519Keypair;
    russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[93; 32]))
}

// ---- fixture ----------------------------------------------------------------

struct Fixture {
    harness: common::Harness,
    host: String,
    calls: PathBuf,
    invocations: PathBuf,
    auth_attempts: Arc<AtomicUsize>,
    commands: Arc<Mutex<Vec<String>>>,
    _node: Node,
}

fn host_input(identity: &Path) -> HostInput {
    HostInput {
        id: None,
        expected_updated_at_ms: None,
        label: "Teleport node".into(),
        group_id: None,
        proxy_id: None,
        teleport_assignment: None,
        hostname: HOSTNAME.into(),
        port: 22,
        username: USER.into(),
        // Native authentication is required for a Teleport route. The identity
        // file exists with mode 0600 so a direct fallback could authenticate if
        // the host name were reachable; `.invalid` never resolves.
        auth_method: "auto".into(),
        private_key_path: Some(identity.display().to_string()),
        connect_timeout_seconds: 10,
        keep_alive_seconds: 30,
        terminal_type: "xterm-256color".into(),
        notes: None,
        password: None,
        key_passphrase: None,
    }
}

impl Fixture {
    async fn new(enabled: bool, status_fails: bool) -> Self {
        global_fixture();
        let harness = common::harness_after(|db| {
            db.set_setting("teleport.enabled", &serde_json::json!(enabled), 1)
                .expect("write teleport.enabled");
        });
        let node = start_node().await;
        let identity = harness.dir.path().join("identity");
        std::fs::write(
            &identity,
            identity_key()
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .expect("identity text")
                .as_bytes(),
        )
        .expect("identity");
        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600))
            .expect("chmod identity");
        let (calls, invocations) = stage_tsh(harness.dir.path(), node.port, status_fails);
        let view = harness
            .services
            .host_save(host_input(&identity))
            .expect("save host");
        let profile = harness
            .services
            .teleport_profile_save(TeleportProfileInput {
                id: None,
                proxy: PROXY.into(),
                cluster: CLUSTER.into(),
                user: USER.into(),
            })
            .expect("save teleport profile");
        harness
            .services
            .teleport_profile_assign(&view.id, Some(&profile.id))
            .expect("assign teleport route");
        if enabled && !status_fails {
            let probe = harness
                .services
                .host_probe(&view.id)
                .await
                .expect("probe through the Teleport route");
            harness
                .services
                .host_trust(
                    &view.id,
                    &probe.observed.fingerprint_sha256,
                    TrustMode::First,
                )
                .expect("trust the node key");
        }
        // Setup itself calls `tsh status` and `proxy ssh`. Clear the log so a
        // test only asserts on the operation it drives.
        let _ = std::fs::remove_file(&calls);
        let _ = std::fs::remove_file(&invocations);
        Self {
            harness,
            host: view.id,
            calls,
            invocations,
            auth_attempts: Arc::clone(&node.auth_attempts),
            commands: Arc::clone(&node.commands),
            _node: node,
        }
    }

    /// A Teleport-assigned host with no staged `tsh` and no probe or trust.
    /// Route resolution must stop before any server authentication attempt.
    async fn without_tsh() -> Self {
        global_fixture();
        let harness = common::harness_after(|db| {
            db.set_setting("teleport.enabled", &serde_json::json!(true), 1)
                .expect("write teleport.enabled");
        });
        let node = start_node().await;
        let identity = harness.dir.path().join("identity");
        std::fs::write(
            &identity,
            identity_key()
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .expect("identity text")
                .as_bytes(),
        )
        .expect("identity");
        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600))
            .expect("chmod identity");
        let view = harness
            .services
            .host_save(host_input(&identity))
            .expect("save host");
        let profile = harness
            .services
            .teleport_profile_save(TeleportProfileInput {
                id: None,
                proxy: PROXY.into(),
                cluster: CLUSTER.into(),
                user: USER.into(),
            })
            .expect("save teleport profile");
        harness
            .services
            .teleport_profile_assign(&view.id, Some(&profile.id))
            .expect("assign teleport route");
        let calls = harness.dir.path().join("tsh-calls");
        let invocations = harness.dir.path().join("tsh-invocations");
        Self {
            harness,
            host: view.id,
            calls,
            invocations,
            auth_attempts: Arc::clone(&node.auth_attempts),
            commands: Arc::clone(&node.commands),
            _node: node,
        }
    }

    fn proxy_invocations(&self) -> Vec<String> {
        std::fs::read_to_string(&self.invocations)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with("proxy "))
            .map(str::to_owned)
            .collect()
    }

    fn status_calls(&self) -> Vec<String> {
        std::fs::read_to_string(&self.calls)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn assert_route_used(&self) {
        let calls = self.proxy_invocations();
        assert!(!calls.is_empty(), "the fake tsh never ran proxy ssh");
        for call in &calls {
            assert_eq!(
                call.as_str(),
                format!("proxy ssh --cluster={CLUSTER} --proxy={PROXY} {USER}@{HOSTNAME}:22"),
                "an unexpected Teleport route ran"
            );
        }
    }
}

// ---- tests ------------------------------------------------------------------

#[tokio::test]
async fn terminal_uses_the_assigned_route() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(true, false).await;

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let sink = Arc::new(move |event| {
        let _ = tx.send(event);
    });
    let session = fixture
        .harness
        .services
        .terminal_connect(&fixture.host, 80, 24, sink)
        .await
        .expect("terminal through the Teleport route");

    let mut output = Vec::new();
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let event = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("terminal event")
            .expect("terminal channel");
        match event {
            selai_desktop_lib::dto::TerminalEvent::Data { data } => {
                output.extend(B64.decode(data).expect("base64 output"));
            }
            selai_desktop_lib::dto::TerminalEvent::Closed { .. } => break,
            _ => {}
        }
    }
    assert!(
        String::from_utf8_lossy(&output).contains("teleport-shell"),
        "the shell did not run through the route: {output:?}"
    );
    fixture.assert_route_used();
    let _ = fixture.harness.services.terminal_disconnect(&session).await;
}

#[tokio::test]
async fn sftp_uses_the_assigned_route() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(true, false).await;

    let sftp = fixture
        .harness
        .services
        .sftp_connect(&fixture.host)
        .await
        .expect("sftp through the Teleport route");
    assert_eq!(sftp.home, "/home/fixture");
    fixture.assert_route_used();
    fixture
        .harness
        .services
        .sftp_disconnect(&sftp.id)
        .await
        .expect("disconnect sftp");
}

#[tokio::test]
async fn forwarding_uses_the_assigned_route() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(true, false).await;

    let profile = fixture
        .harness
        .services
        .forward_save(ForwardProfile {
            id: String::new(),
            name: "Teleport echo".into(),
            host_id: fixture.host.clone(),
            mode: "local".into(),
            bind_address: "127.0.0.1".into(),
            bind_port: 0,
            target_host: "echo.test".into(),
            target_port: 1234,
        })
        .expect("save forward profile");
    let started = fixture
        .harness
        .services
        .forward_start(&profile.profile.id, Arc::new(|_| {}))
        .await
        .expect("start forward");

    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", started.actual_port))
        .await
        .expect("connect to the local forward");
    socket.write_all(b"teleport-forward").await.expect("write");
    let mut reply = [0u8; 16];
    tokio::time::timeout(LIMIT, socket.read_exact(&mut reply))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(&reply, b"teleport-forward");
    fixture.assert_route_used();
    fixture
        .harness
        .services
        .forward_stop(&profile.profile.id)
        .expect("stop forward");
}

#[tokio::test]
async fn ai_execution_waits_for_approval_and_is_recorded() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(true, false).await;
    let mock = model(vec![
        Turn::Tool(
            COMMAND_TOOL,
            serde_json::json!({"command": "echo teleport-ai"}),
        ),
        Turn::Text("Ran it."),
    ])
    .await;
    let provider = fixture
        .harness
        .services
        .provider_save(provider_input(&format!("{}/v1", mock.uri())))
        .expect("save provider");
    assert!(
        fixture
            .harness
            .services
            .provider_test(&provider.id, "tool_calling")
            .await
            .expect("tool calling test")
            .verified
    );

    let (on_event, mut rx) = sink();
    fixture
        .harness
        .services
        .agent_start(&fixture.host, &provider.id, "echo a marker", &[], on_event)
        .await
        .expect("start task");
    let waiting = until(&mut rx, |event: &TaskEventView| {
        matches!(event, TaskEventView::ApprovalRequired { .. })
    })
    .await;
    let approval = match waiting.last() {
        Some(TaskEventView::ApprovalRequired {
            approval_id,
            command,
            ..
        }) => {
            assert_eq!(
                command, "echo teleport-ai",
                "the card shows the exact command"
            );
            approval_id.clone()
        }
        other => panic!("expected an approval, got {other:?}"),
    };
    assert!(
        fixture.commands.lock().expect("commands").is_empty(),
        "nothing may run before approval"
    );

    fixture
        .harness
        .services
        .approval_decide(&approval, true, None)
        .expect("approve");
    let seen = until(&mut rx, is_terminal).await;
    assert_eq!(terminal_state(&seen), "completed");
    assert_eq!(
        fixture.commands.lock().expect("commands").as_slice(),
        ["echo teleport-ai"]
    );

    let history = fixture
        .harness
        .services
        .history_list(&fixture.host, None)
        .expect("history");
    assert_eq!(history.items.len(), 1);
    assert_eq!(history.items[0].command_redacted, "echo teleport-ai");
    assert_eq!(history.items[0].state, "completed");
    assert!(fixture.harness.services.audit_verify().expect("audit").ok);
    fixture.assert_route_used();
}

#[tokio::test]
async fn a_denied_ai_command_never_executes() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(true, false).await;
    let mock = model(vec![
        Turn::Tool(COMMAND_TOOL, serde_json::json!({"command": "echo denied"})),
        Turn::Text("Understood."),
    ])
    .await;
    let provider = fixture
        .harness
        .services
        .provider_save(provider_input(&format!("{}/v1", mock.uri())))
        .expect("save provider");
    assert!(
        fixture
            .harness
            .services
            .provider_test(&provider.id, "tool_calling")
            .await
            .expect("tool calling test")
            .verified
    );

    let (on_event, mut rx) = sink();
    fixture
        .harness
        .services
        .agent_start(&fixture.host, &provider.id, "echo a marker", &[], on_event)
        .await
        .expect("start task");
    let waiting = until(&mut rx, |event: &TaskEventView| {
        matches!(event, TaskEventView::ApprovalRequired { .. })
    })
    .await;
    let approval = match waiting.last() {
        Some(TaskEventView::ApprovalRequired { approval_id, .. }) => approval_id.clone(),
        other => panic!("expected an approval, got {other:?}"),
    };
    fixture
        .harness
        .services
        .approval_decide(&approval, false, None)
        .expect("deny");
    let seen = until(&mut rx, is_terminal).await;
    assert_eq!(terminal_state(&seen), "completed");
    assert!(
        fixture.commands.lock().expect("commands").is_empty(),
        "a denied command must not reach the server"
    );
    let history = fixture
        .harness
        .services
        .history_list(&fixture.host, None)
        .expect("history");
    assert_eq!(history.items[0].state, "denied");
    assert!(fixture.harness.services.audit_verify().expect("audit").ok);
}

#[tokio::test]
async fn an_expired_session_blocks_the_route_without_a_direct_fallback() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(true, true).await;

    let error = fixture
        .harness
        .services
        .terminal_connect(&fixture.host, 80, 24, Arc::new(|_| {}))
        .await
        .expect_err("an expired session must stop the connection");
    assert!(
        error.message.contains("Teleport session expired"),
        "unexpected error: {}",
        error.message
    );
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert!(fixture.proxy_invocations().is_empty());
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.status_calls(), vec!["status".to_owned()]);
}

#[tokio::test]
async fn a_disabled_toggle_blocks_the_route_without_a_direct_fallback() {
    assert!(
        system_ssh_available(),
        "the system OpenSSH client at /usr/bin/ssh is required for this fixture"
    );
    let _serial = serial().await;
    let fixture = Fixture::new(false, false).await;

    let error = fixture
        .harness
        .services
        .terminal_connect(&fixture.host, 80, 24, Arc::new(|_| {}))
        .await
        .expect_err("a disabled toggle must stop the connection");
    assert!(
        error
            .message
            .contains("Enable SSH via Teleport before connecting"),
        "unexpected error: {}",
        error.message
    );
    assert!(fixture.proxy_invocations().is_empty());
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
    assert!(fixture.status_calls().is_empty());
}

#[tokio::test]
async fn a_missing_tsh_blocks_the_terminal_before_server_authentication() {
    let _serial = serial().await;
    let fixture = Fixture::without_tsh().await;
    let _path = EmptyPath::new();

    let error = fixture
        .harness
        .services
        .terminal_connect(&fixture.host, 80, 24, Arc::new(|_| {}))
        .await
        .expect_err("a missing tsh must stop the terminal");
    assert_missing_tsh(error);
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_missing_tsh_blocks_sftp_before_server_authentication() {
    let _serial = serial().await;
    let fixture = Fixture::without_tsh().await;
    let _path = EmptyPath::new();

    let error = fixture
        .harness
        .services
        .sftp_connect(&fixture.host)
        .await
        .err()
        .expect("a missing tsh must stop SFTP");
    assert_missing_tsh(error);
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_missing_tsh_blocks_forwarding_before_server_authentication() {
    let _serial = serial().await;
    let fixture = Fixture::without_tsh().await;
    let _path = EmptyPath::new();
    let profile = fixture
        .harness
        .services
        .forward_save(ForwardProfile {
            id: String::new(),
            name: "Missing tsh echo".into(),
            host_id: fixture.host.clone(),
            mode: "local".into(),
            bind_address: "127.0.0.1".into(),
            bind_port: 0,
            target_host: "echo.test".into(),
            target_port: 1234,
        })
        .expect("save forward profile");

    let error = fixture
        .harness
        .services
        .forward_start(&profile.profile.id, Arc::new(|_| {}))
        .await
        .err()
        .expect("a missing tsh must stop forwarding");
    assert_missing_tsh(error);
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_missing_tsh_blocks_the_host_probe_before_server_authentication() {
    let _serial = serial().await;
    let fixture = Fixture::without_tsh().await;
    let _path = EmptyPath::new();

    let error = fixture
        .harness
        .services
        .host_probe(&fixture.host)
        .await
        .expect_err("a missing tsh must stop the host probe");
    assert_missing_tsh(error);
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_missing_tsh_blocks_agent_start_before_server_authentication() {
    let _serial = serial().await;
    let fixture = Fixture::without_tsh().await;
    let _path = EmptyPath::new();
    let mock = model(vec![Turn::Tool(
        COMMAND_TOOL,
        serde_json::json!({"command": "echo blocked"}),
    )])
    .await;
    let provider = fixture
        .harness
        .services
        .provider_save(provider_input(&format!("{}/v1", mock.uri())))
        .expect("save provider");
    assert!(
        fixture
            .harness
            .services
            .provider_test(&provider.id, "tool_calling")
            .await
            .expect("tool calling test")
            .verified
    );

    let (on_event, _rx) = sink();
    let error = fixture
        .harness
        .services
        .agent_start_with_model(
            &fixture.host,
            &provider.id,
            None,
            "echo a marker",
            &[],
            on_event,
        )
        .await
        .expect_err("a missing tsh must stop agent start");
    assert_missing_tsh(error);
    assert_eq!(fixture.auth_attempts.load(Ordering::SeqCst), 0);
}
