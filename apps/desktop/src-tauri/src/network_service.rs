//! Saved proxy/tunnel profiles and the lifetime of network operations.
use crate::{
    dto::{CommandError, HostView},
    service::{now_ms, ssh_error, Services},
};
use selai_domain::{ErrorCode, HostId, Hostname};
use selai_secrets::{SecretKey, SecretValue};
use selai_ssh::{
    ConnectOptions, Endpoint, ForwardCounters, ForwardSpec, Forwarder, ProxyKind, ProxyOptions,
    Session, TeleportRoute,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

pub(crate) fn invalid(message: impl Into<String>) -> CommandError {
    CommandError::new(ErrorCode::InvalidInput, message)
}
pub(crate) fn failed(error: impl std::fmt::Display) -> CommandError {
    CommandError::new(ErrorCode::StorageIo, error.to_string())
}
pub(crate) fn state_lock<T>(lock: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, CommandError> {
    lock.lock()
        .map_err(|_| CommandError::new(ErrorCode::Internal, "Network state is unavailable."))
}
fn parse_id(id: &str) -> Result<HostId, CommandError> {
    id.parse().map_err(|_| invalid("Invalid profile ID."))
}
fn name(value: &str) -> Result<String, CommandError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(invalid("Name must be 1 to 128 characters."));
    }
    Ok(value.into())
}
fn hostname(value: &str) -> Result<String, CommandError> {
    Hostname::parse(value)
        .map(|h| h.as_str().into())
        .map_err(|_| invalid("Enter a valid hostname or IP address."))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyView {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub password_configured: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyInput {
    pub id: Option<String>,
    pub name: String,
    pub kind: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
}
/// Non-secret Teleport profile metadata. The `tsh` session itself lives in
/// `~/.tsh`; Selai stores only where the route points.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TeleportProfileView {
    pub id: String,
    pub proxy: String,
    pub cluster: String,
    pub user: String,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeleportProfileInput {
    pub id: Option<String>,
    pub proxy: String,
    pub cluster: String,
    pub user: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardProfile {
    pub id: String,
    pub name: String,
    pub host_id: String,
    pub mode: String,
    pub bind_address: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardView {
    pub profile: ForwardProfile,
    pub status: String,
    pub actual_port: u16,
    pub connections: u64,
    pub sent: u64,
    pub received: u64,
    pub connection_errors: u64,
    pub error: Option<String>,
}
pub type ForwardSink = Arc<dyn Fn(ForwardView) + Send + Sync>;
pub(crate) struct ForwardLive {
    pub stop: CancellationToken,
    pub view: Arc<Mutex<ForwardView>>,
    event: Arc<Mutex<ForwardSink>>,
}
impl ForwardLive {
    fn active(&self) -> bool {
        self.view
            .lock()
            .map(|v| ["connecting", "running"].contains(&v.status.as_str()))
            .unwrap_or(true)
    }
}
pub(crate) struct NetworkRegistry {
    pub sftp: Mutex<HashMap<String, Arc<crate::sftp_service::SftpConnection>>>,
    pub transfers: Mutex<HashMap<String, Arc<crate::sftp_service::TransferJob>>>,
    pub tunnels: Mutex<HashMap<String, ForwardLive>>,
    pub transfer_slots: tokio::sync::Semaphore,
}
impl Default for NetworkRegistry {
    fn default() -> Self {
        Self {
            sftp: Mutex::new(HashMap::new()),
            transfers: Mutex::new(HashMap::new()),
            tunnels: Mutex::new(HashMap::new()),
            transfer_slots: tokio::sync::Semaphore::new(2),
        }
    }
}
impl NetworkRegistry {
    pub(crate) fn stop_all(&self) {
        if let Ok(tunnels) = self.tunnels.lock() {
            for tunnel in tunnels.values() {
                tunnel.stop.cancel();
            }
        }
        if let Ok(transfers) = self.transfers.lock() {
            for transfer in transfers.values() {
                transfer.stop.cancel();
            }
        }
        if let Ok(sessions) = self.sftp.lock() {
            for session in sessions.values() {
                session.stop.cancel();
            }
        }
    }
}

impl Services {
    pub fn proxy_list(&self) -> Result<Vec<ProxyView>, CommandError> {
        self.lock_db_pub()?
            .network_profiles("proxy")
            .map_err(failed)?
            .iter()
            .map(|j| serde_json::from_str(j).map_err(failed))
            .collect()
    }
    pub fn proxy_save(&self, input: ProxyInput) -> Result<ProxyView, CommandError> {
        if !["http", "socks5"].contains(&input.kind.as_str()) || input.port == 0 {
            return Err(invalid(
                "Choose HTTP CONNECT or SOCKS5 and a port from 1 to 65535.",
            ));
        }
        let id = input
            .id
            .as_deref()
            .map(parse_id)
            .transpose()?
            .unwrap_or_else(HostId::new);
        let key = SecretKey::proxy_password(id);
        let username = input.username.filter(|s| !s.is_empty());
        if username
            .as_ref()
            .is_some_and(|s| s.len() > 255 || s.contains(':') || s.chars().any(char::is_control))
        {
            return Err(invalid(
                "Proxy username must be at most 255 bytes, without colon or control characters.",
            ));
        }
        let mut view = ProxyView {
            id: id.to_string(),
            name: name(&input.name)?,
            kind: input.kind,
            hostname: hostname(&input.hostname)?,
            port: input.port,
            username,
            password_configured: false,
        };
        let password = zeroize::Zeroizing::new(input.password.unwrap_or_default());
        if password.len() > 255 {
            return Err(invalid("Proxy password must be at most 255 bytes."));
        }
        if input.clear_password || view.username.is_none() {
            self.secrets.delete(&key).map_err(failed)?;
        } else if !password.is_empty() {
            self.secrets
                .put(&key, &SecretValue::new(password.as_bytes().to_vec()))
                .map_err(failed)?;
        }
        view.password_configured = self.secrets.get(&key).map_err(failed)?.is_some();
        self.lock_db_pub()?
            .save_network_profile(
                &view.id,
                "proxy",
                &serde_json::to_string(&view).map_err(failed)?,
                now_ms(),
            )
            .map_err(failed)?;
        Ok(view)
    }
    pub fn proxy_delete(&self, id: &str) -> Result<(), CommandError> {
        let key = SecretKey::proxy_password(parse_id(id)?);
        let db = self.lock_db_pub()?;
        if db.proxy_usage_count(id).map_err(failed)? > 0 {
            return Err(invalid("This proxy is assigned to SSH profiles. Disable it in those profiles before deleting it."));
        }
        db.delete_network_profile(id, "proxy").map_err(failed)?;
        drop(db);
        self.secrets.delete(&key).map_err(failed)
    }
    pub fn teleport_profile_list(&self) -> Result<Vec<TeleportProfileView>, CommandError> {
        self.lock_db_pub()?
            .teleport_profiles()
            .map_err(failed)?
            .iter()
            .map(|json| serde_json::from_str(json).map_err(failed))
            .collect()
    }
    pub fn teleport_profile_save(
        &self,
        input: TeleportProfileInput,
    ) -> Result<TeleportProfileView, CommandError> {
        // Validate every value that later becomes an argument or a
        // ProxyCommand token before it reaches storage.
        let proxy =
            TeleportRoute::validate_proxy(&input.proxy).map_err(|e| invalid(e.to_string()))?;
        let cluster =
            TeleportRoute::validate_cluster(&input.cluster).map_err(|e| invalid(e.to_string()))?;
        let user = TeleportRoute::validate_user(&input.user).map_err(|error| {
            invalid(
                error
                    .to_string()
                    .replace("SSH username", "Teleport account"),
            )
        })?;
        let id = input
            .id
            .as_deref()
            .map(parse_id)
            .transpose()?
            .unwrap_or_else(HostId::new);
        if let Some(kind) = self
            .lock_db_pub()?
            .network_profile_kind(&id.to_string())
            .map_err(failed)?
        {
            if kind != "teleport" {
                return Err(invalid(
                    "This ID belongs to another network profile. Save a new Teleport profile instead.",
                ));
            }
        }
        let view = TeleportProfileView {
            id: id.to_string(),
            proxy,
            cluster,
            user,
        };
        self.lock_db_pub()?
            .save_teleport_profile(
                &view.id,
                &serde_json::to_string(&view).map_err(failed)?,
                now_ms(),
            )
            .map_err(failed)?;
        Ok(view)
    }
    pub fn teleport_profile_delete(&self, id: &str) -> Result<(), CommandError> {
        parse_id(id)?;
        let db = self.lock_db_pub()?;
        if db.proxy_usage_count(id).map_err(failed)? > 0 {
            return Err(invalid(
                "This Teleport profile is assigned to a host. Remove the assignment before deleting it.",
            ));
        }
        db.delete_teleport_profile(id).map_err(failed)
    }
    /// Assigns or clears the host's single network profile row. A Teleport
    /// profile is not an HTTP proxy, and an HTTP proxy is not a Teleport route,
    /// so a host with the other kind must be cleared first.
    pub fn teleport_profile_assign(
        &self,
        host_id: &str,
        profile_id: Option<&str>,
    ) -> Result<HostView, CommandError> {
        let id = parse_id(host_id)?;
        let (host, _) = self.active_host_and_pins(id)?;
        if host.is_local {
            return Err(invalid("Choose an SSH server."));
        }
        let current = self.assigned_profile_kind(host_id)?;
        match profile_id {
            Some(profile_id) => {
                let profile_id = parse_id(profile_id)?.to_string();
                self.lock_db_pub()?
                    .teleport_profile(&profile_id)
                    .map_err(failed)?
                    .ok_or_else(|| {
                        CommandError::new(ErrorCode::NotFound, "Teleport profile not found.")
                    })?;
                if current.as_deref() == Some("proxy") {
                    return Err(invalid(
                        "This host already uses an HTTP or SOCKS proxy. Remove that assignment before assigning a Teleport profile.",
                    ));
                }
                self.lock_db_pub()?
                    .set_host_proxy(host_id, Some(&profile_id))
                    .map_err(failed)?;
            }
            None => {
                if current.as_deref() == Some("teleport") {
                    self.lock_db_pub()?
                        .set_host_proxy(host_id, None)
                        .map_err(failed)?;
                }
            }
        }
        self.host_get(host_id)
    }
    /// The kind of the network profile assigned to a host, or `None` when the
    /// host has no live assignment.
    pub(crate) fn assigned_profile_kind(
        &self,
        host_id: &str,
    ) -> Result<Option<String>, CommandError> {
        let db = self.lock_db_pub()?;
        let Some(profile_id) = db.host_proxy(host_id).map_err(failed)? else {
            return Ok(None);
        };
        db.network_profile_kind(&profile_id).map_err(failed)
    }
    pub(crate) fn proxy_for_host(&self, id: HostId) -> Result<Option<ProxyOptions>, CommandError> {
        let db = self.lock_db_pub()?;
        let Some(proxy_id) = db.host_proxy(&id.to_string()).map_err(failed)? else {
            return Ok(None);
        };
        // A Teleport row shares the assignment table but is not an HTTP proxy.
        // It must not change proxy behaviour for the host.
        if db
            .network_profile_kind(&proxy_id)
            .map_err(failed)?
            .as_deref()
            == Some("teleport")
        {
            return Ok(None);
        }
        let json = db
            .network_profile(&proxy_id, "proxy")
            .map_err(failed)?
            .ok_or_else(|| invalid("The assigned proxy no longer exists."))?;
        drop(db);
        let p: ProxyView = serde_json::from_str(&json).map_err(failed)?;
        let password = self
            .secrets
            .get(&SecretKey::proxy_password(parse_id(&p.id)?))
            .map_err(failed)?;
        Ok(Some(ProxyOptions {
            endpoint: Endpoint::new(p.hostname, p.port),
            kind: if p.kind == "http" {
                ProxyKind::Http
            } else {
                ProxyKind::Socks5
            },
            username: p.username,
            password,
        }))
    }
    /// Builds the validated route for a host that has an assigned
    /// `kind='teleport'` profile. The tsh binary uses the same discovery order
    /// as the session module: custom path, managed copy, then PATH.
    pub(crate) async fn teleport_route_for_host(
        &self,
        host_id: &str,
    ) -> Result<Option<TeleportRoute>, CommandError> {
        let profile = {
            let db = self.lock_db_pub()?;
            let Some(profile_id) = db.host_proxy(host_id).map_err(failed)? else {
                return Ok(None);
            };
            let Some(json) = db.teleport_profile(&profile_id).map_err(failed)? else {
                return Ok(None);
            };
            serde_json::from_str::<TeleportProfileView>(&json).map_err(failed)?
        };
        let data_dir = self.teleport_dir.as_deref().ok_or_else(|| {
            invalid("The Teleport data folder is unavailable. Reopen Selai and try again.")
        })?;
        let tsh = match crate::teleport::resolve_tsh_for(self, data_dir)? {
            crate::teleport::TshResolution::Found(binary) => binary,
            crate::teleport::TshResolution::Disabled => {
                return Err(invalid(
                    "Enable SSH via Teleport before connecting to this host.",
                ))
            }
            crate::teleport::TshResolution::Missing => {
                return Err(invalid(
                    "Install the tsh client before connecting to this host.",
                ))
            }
        };
        let known_hosts = crate::teleport::known_hosts_path()?;
        let route = TeleportRoute::new(tsh.clone(), &profile.proxy, &profile.cluster, known_hosts)
            .map_err(|e| invalid(e.to_string()))?;
        // Stale tsh credentials must stop the route before `proxy ssh` starts.
        crate::teleport_session::require_active_session(&tsh, &profile.cluster).await?;
        Ok(Some(route))
    }
    pub(crate) async fn network_connect(
        &self,
        host_id: &str,
    ) -> Result<Arc<Session>, CommandError> {
        let id = parse_id(host_id)?;
        let (host, pins) = self.active_host_and_pins(id)?;
        if host.is_local {
            return Err(invalid("Choose an SSH server."));
        }
        let proxy = self.proxy_for_host(id)?;
        let auth = self.load_auth(id, &host)?;
        let teleport = tokio::select! {
            biased;
            _ = self.agent.drain.cancelled() => return Err(invalid("The vault is locking.")),
            route = self.teleport_route_for_host(host_id) => route?,
        };
        let options = ConnectOptions {
            endpoint: Endpoint::new(host.hostname, host.port),
            username: host.username.clone(),
            auth,
            pinned: pins,
            connect_timeout: Duration::from_secs(host.connect_timeout_seconds.into()),
            keepalive: Some(Duration::from_secs(30)),
            teleport,
        };
        let session = tokio::select! {biased;_=self.agent.drain.cancelled()=>return Err(invalid("The vault is locking.")),result=selai_ssh::connect_via(options,proxy)=>result};
        match session {
            Ok(session) => Ok(Arc::new(session)),
            Err(e) => {
                self.remember_observed_key(id, &e);
                Err(ssh_error(&e))
            }
        }
    }
    pub fn forward_watch(&self, sink: ForwardSink) -> Result<Vec<ForwardView>, CommandError> {
        {
            let live = state_lock(&self.network.tunnels)?;
            for runtime in live.values() {
                *state_lock(&runtime.event)? = sink.clone();
            }
        }
        self.forward_list()
    }
    pub fn forward_list(&self) -> Result<Vec<ForwardView>, CommandError> {
        let profiles: Vec<ForwardProfile> = self
            .lock_db_pub()?
            .network_profiles("forward")
            .map_err(failed)?
            .iter()
            .map(|j| serde_json::from_str(j).map_err(failed))
            .collect::<Result<_, _>>()?;
        let live = state_lock(&self.network.tunnels)?;
        profiles
            .into_iter()
            .map(|profile| {
                if let Some(runtime) = live.get(&profile.id) {
                    Ok(state_lock(&runtime.view)?.clone())
                } else {
                    Ok(stopped(profile))
                }
            })
            .collect()
    }
    pub fn forward_save(&self, mut profile: ForwardProfile) -> Result<ForwardView, CommandError> {
        if profile.id.is_empty() {
            profile.id = HostId::new().to_string();
        }
        parse_id(&profile.id)?;
        if let Some(live) = state_lock(&self.network.tunnels)?.get(&profile.id) {
            if live.active() {
                return Err(invalid("Stop the tunnel before editing it."));
            }
        }
        profile.name = name(&profile.name)?;
        let host = parse_id(&profile.host_id)?;
        let (h, _) = self.active_host_and_pins(host)?;
        if h.is_local {
            return Err(invalid("Choose an SSH server."));
        }
        if !["local", "remote", "dynamic"].contains(&profile.mode.as_str()) {
            return Err(invalid("Choose a forwarding mode."));
        }
        profile.bind_address = hostname(&profile.bind_address)?;
        if profile.mode != "dynamic" {
            profile.target_host = hostname(&profile.target_host)?;
            if profile.target_port == 0 {
                return Err(invalid("Destination port must be 1 to 65535."));
            }
        }
        self.lock_db_pub()?
            .save_network_profile(
                &profile.id,
                "forward",
                &serde_json::to_string(&profile).map_err(failed)?,
                now_ms(),
            )
            .map_err(failed)?;
        state_lock(&self.network.tunnels)?.remove(&profile.id);
        Ok(stopped(profile))
    }
    pub fn forward_delete(&self, id: &str) -> Result<(), CommandError> {
        parse_id(id)?;
        if state_lock(&self.network.tunnels)?
            .get(id)
            .is_some_and(ForwardLive::active)
        {
            return Err(invalid("Stop the tunnel before deleting it."));
        }
        state_lock(&self.network.tunnels)?.remove(id);
        self.lock_db_pub()?
            .delete_network_profile(id, "forward")
            .map_err(failed)
    }
    pub fn forward_stop(&self, id: &str) -> Result<(), CommandError> {
        parse_id(id)?;
        if let Some(live) = state_lock(&self.network.tunnels)?.get(id) {
            live.stop.cancel();
        }
        Ok(())
    }
    pub async fn forward_start(
        &self,
        id: &str,
        on_event: Arc<dyn Fn(ForwardView) + Send + Sync>,
    ) -> Result<ForwardView, CommandError> {
        let json = self
            .lock_db_pub()?
            .network_profile(id, "forward")
            .map_err(failed)?
            .ok_or_else(|| invalid("Tunnel profile not found."))?;
        let profile: ForwardProfile = serde_json::from_str(&json).map_err(failed)?;
        let event = Arc::new(Mutex::new(on_event));
        let relay = event.clone();
        let on_event: ForwardSink = Arc::new(move |view| {
            if let Ok(sink) = relay.lock() {
                sink(view);
            }
        });
        // Keep the established listener and SSH tunnel alive through a vault
        // lock. The shared registry stops it when the application exits.
        let stop = CancellationToken::new();
        let view = Arc::new(Mutex::new(stopped(profile.clone())));
        {
            let mut registry = state_lock(&self.network.tunnels)?;
            if registry.get(id).is_some_and(ForwardLive::active) {
                return Err(invalid("This tunnel is already starting or running."));
            }
            if registry.values().filter(|l| l.active()).count() >= 16 {
                return Err(invalid("Up to 16 tunnels can run at once."));
            }
            state_lock(&view)?.status = "connecting".into();
            registry.insert(
                id.into(),
                ForwardLive {
                    stop: stop.clone(),
                    view: view.clone(),
                    event,
                },
            );
        }
        on_event(state_lock(&view)?.clone());
        let result = tokio::select! {biased;_=stop.cancelled()=>Err(invalid("Tunnel start cancelled.")),result=async {let session=self.network_connect(&profile.host_id).await?;let spec=ForwardSpec{mode:profile.mode.clone(),bind:profile.bind_address.clone(),port:profile.bind_port,target:profile.target_host.clone(),target_port:profile.target_port};tokio::time::timeout(Duration::from_secs(20),Forwarder::start(session,spec)).await.map_err(|_|invalid("Tunnel setup timed out."))?.map_err(|e|ssh_error(&e))}=>result};
        let worker = match result {
            Ok(worker) => worker,
            Err(e) => {
                stop.cancel();
                let mut v = state_lock(&view)?;
                v.status = "failed".into();
                v.error = Some(e.message.clone());
                on_event(v.clone());
                return Err(e);
            }
        };
        {
            let mut v = state_lock(&view)?;
            v.actual_port = worker.port();
            v.status = "running".into();
            on_event(v.clone());
        }
        let initial = state_lock(&view)?.clone();
        tokio::spawn(async move {
            let counters = Arc::new(ForwardCounters::default());
            let task = worker.run(stop.clone(), counters.clone());
            tokio::pin!(task);
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            let end = loop {
                tokio::select! {result=&mut task=>break result,_=interval.tick()=>{if let Ok(mut v)=view.lock(){let current=(counters.connections.load(Ordering::Relaxed),counters.sent.load(Ordering::Relaxed),counters.received.load(Ordering::Relaxed),counters.errors.load(Ordering::Relaxed));if current!=(v.connections,v.sent,v.received,v.connection_errors){(v.connections,v.sent,v.received,v.connection_errors)=current;on_event(v.clone());}}}}
            };
            stop.cancel();
            if let Ok(mut v) = view.lock() {
                v.connections = 0;
                v.sent = counters.sent.load(Ordering::Relaxed);
                v.received = counters.received.load(Ordering::Relaxed);
                v.connection_errors = counters.errors.load(Ordering::Relaxed);
                v.status = if end.is_ok() { "stopped" } else { "failed" }.into();
                v.error = end.err().map(|e| e.to_string());
                on_event(v.clone());
            }
        });
        Ok(initial)
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) async fn close_network(&self) {
        self.network.stop_all();
        if let Ok(tunnels) = self.network.tunnels.lock() {
            for t in tunnels.values() {
                t.stop.cancel();
            }
        }
        if let Ok(transfers) = self.network.transfers.lock() {
            for t in transfers.values() {
                t.stop.cancel();
            }
        }
        let sessions: Vec<_> = self
            .network
            .sftp
            .lock()
            .map(|mut m| m.drain().map(|(_, s)| s).collect())
            .unwrap_or_default();
        for session in sessions {
            session.stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), session.session.close()).await;
        }
    }
    pub(crate) fn network_active_count(&self) -> usize {
        let tunnels = self
            .network
            .tunnels
            .lock()
            .map(|m| {
                m.values()
                    .filter(|t| {
                        t.view
                            .lock()
                            .map(|v| ["connecting", "running"].contains(&v.status.as_str()))
                            .unwrap_or(true)
                    })
                    .count()
            })
            .unwrap_or(1);
        let transfers = self
            .network
            .transfers
            .lock()
            .map(|m| {
                m.values()
                    .filter(|t| {
                        t.view
                            .lock()
                            .map(|v| {
                                ["queued", "scanning", "transferring"].contains(&v.status.as_str())
                            })
                            .unwrap_or(true)
                    })
                    .count()
            })
            .unwrap_or(1);
        tunnels + transfers
    }
}
fn stopped(profile: ForwardProfile) -> ForwardView {
    ForwardView {
        actual_port: profile.bind_port,
        profile,
        status: "stopped".into(),
        connections: 0,
        sent: 0,
        received: 0,
        connection_errors: 0,
        error: None,
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::{io::AsyncReadExt, net::TcpStream};
    #[tokio::test]
    async fn vault_drain_closes_listeners_sftp_and_queued_transfers() {
        let server = selai_testkit::Sshd::start();
        let services = Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).unwrap();
        let input=serde_json::from_value(serde_json::json!({"label":"Network lock fixture","hostname":"127.0.0.1","port":server.port,"username":selai_testkit::USER,"authMethod":"password","password":selai_testkit::material().password,"connectTimeoutSeconds":10,"keepAliveSeconds":30,"terminalType":"xterm-256color"})).unwrap();
        let host = services.host_save(input).unwrap();
        let probe = services.host_probe(&host.id).await.unwrap();
        services
            .host_trust(
                &host.id,
                &probe.observed.fingerprint_sha256,
                crate::dto::TrustMode::First,
            )
            .unwrap();
        let sftp = services.sftp_connect(&host.id).await.unwrap();
        let saved = services
            .forward_save(ForwardProfile {
                id: String::new(),
                name: "Lock test".into(),
                host_id: host.id,
                mode: "dynamic".into(),
                bind_address: "127.0.0.1".into(),
                bind_port: 0,
                target_host: String::new(),
                target_port: 0,
            })
            .unwrap();
        let started = services
            .forward_start(&saved.profile.id, Arc::new(|_| {}))
            .await
            .unwrap();
        let mut socket = TcpStream::connect(("127.0.0.1", started.actual_port))
            .await
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("pending.bin");
        std::fs::write(&source, b"pending").unwrap();
        let job = services
            .transfer_start(
                crate::sftp_service::TransferInput {
                    connection_id: sftp.id,
                    direction: "upload".into(),
                    sources: vec![source.display().to_string()],
                    destination: sftp.home,
                    overwrite: false,
                },
                Arc::new(|_| {}),
            )
            .unwrap();
        assert!(services.network_active_count() > 0);
        services.agent.drain.cancel();
        services.close_network().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while services.network_active_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(services.sftp_list().unwrap().is_empty());
        assert_eq!(services.forward_list().unwrap()[0].status, "stopped");
        assert_eq!(
            services
                .transfer_list()
                .unwrap()
                .into_iter()
                .find(|v| v.id == job.id)
                .unwrap()
                .status,
            "cancelled"
        );
        assert!(TcpStream::connect(("127.0.0.1", started.actual_port))
            .await
            .is_err());
        let mut byte = [0];
        let result = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte))
            .await
            .unwrap();
        assert!(result.is_err() || result.unwrap() == 0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod teleport_profile_tests {
    use super::*;
    use crate::dto::{HostInput, TeleportAssignmentInput};
    use base64::Engine as _;
    use selai_secrets::SshSecretKind;

    fn services() -> Services {
        Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services")
    }

    fn stored_assignment(services: &Services, host_id: &str) -> Option<String> {
        services
            .lock_db_pub()
            .expect("db")
            .host_proxy(host_id)
            .expect("assignment")
    }

    #[cfg(unix)]
    fn write_executable(path: &std::path::Path, body: &str) {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let directory = path.parent().expect("executable directory");
        let mut staged = tempfile::NamedTempFile::new_in(directory).expect("create fake tsh");
        staged.write_all(body.as_bytes()).expect("write fake tsh");
        staged.flush().expect("flush fake tsh");
        // Close the file, set the mode, then rename into place so a spawn can
        // never see a half-written or non-executable script.
        let staged = staged.into_temp_path();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))
            .expect("chmod fake tsh");
        staged.persist(path).expect("install fake tsh");
    }

    fn host_input() -> HostInput {
        HostInput {
            id: None,
            expected_updated_at_ms: None,
            label: "Teleport host".into(),
            group_id: None,
            proxy_id: None,
            teleport_assignment: None,
            hostname: "node.cluster.example.com".into(),
            port: 22,
            username: "alice".into(),
            // Teleport routes require system OpenSSH authentication.
            auth_method: "auto".into(),
            private_key_path: None,
            connect_timeout_seconds: 10,
            keep_alive_seconds: 30,
            terminal_type: "xterm-256color".into(),
            notes: None,
            password: None,
            key_passphrase: None,
        }
    }

    fn valid_profile() -> TeleportProfileInput {
        TeleportProfileInput {
            id: None,
            proxy: "proxy.example.com:443".into(),
            cluster: "cluster.example.com".into(),
            user: "alice".into(),
        }
    }

    fn password_host_input() -> HostInput {
        HostInput {
            auth_method: "password".into(),
            password: Some("host-secret".into()),
            ..host_input()
        }
    }

    fn saved_proxy(services: &Services) -> ProxyView {
        services
            .proxy_save(ProxyInput {
                id: None,
                name: "Local gateway".into(),
                kind: "http".into(),
                hostname: "127.0.0.1".into(),
                port: 8080,
                username: None,
                password: None,
                clear_password: false,
            })
            .expect("proxy")
    }

    fn save_profile(services: &Services) -> TeleportProfileView {
        services
            .teleport_profile_save(valid_profile())
            .expect("teleport profile")
    }

    fn stored_secret(services: &Services, host_id: &str, kind: SshSecretKind) -> Option<Vec<u8>> {
        let id = host_id.parse::<HostId>().expect("host id");
        services
            .secrets
            .get(&SecretKey::ssh(id, kind))
            .expect("read secret")
            .map(|value| value.expose_for_transport().to_vec())
    }

    #[test]
    fn invalid_values_are_rejected_before_storage() {
        let services =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        let invalid = [
            TeleportProfileInput {
                proxy: "proxy.example.com".into(),
                ..valid_profile()
            },
            TeleportProfileInput {
                proxy: "proxy.example.com:443; id".into(),
                ..valid_profile()
            },
            TeleportProfileInput {
                cluster: "cluster example".into(),
                ..valid_profile()
            },
            TeleportProfileInput {
                cluster: "cluster;id".into(),
                ..valid_profile()
            },
            TeleportProfileInput {
                user: "alice\nroot".into(),
                ..valid_profile()
            },
            TeleportProfileInput {
                user: "-oProxyCommand=id".into(),
                ..valid_profile()
            },
        ];
        for input in invalid {
            assert!(
                services.teleport_profile_save(input).is_err(),
                "an invalid Teleport profile reached storage"
            );
        }
        assert!(services.teleport_profile_list().expect("list").is_empty());
    }

    #[test]
    fn profiles_round_trip_and_assigned_rows_cannot_be_deleted() {
        let services =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        let first = services
            .teleport_profile_save(valid_profile())
            .expect("first");
        let second = services
            .teleport_profile_save(TeleportProfileInput {
                proxy: "proxy2.example.com:443".into(),
                cluster: "cluster2.example.com".into(),
                user: "bob".into(),
                ..valid_profile()
            })
            .expect("second");
        let listed = services.teleport_profile_list().expect("list");
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&first) && listed.contains(&second));

        let host = services.host_save(host_input()).expect("host");
        services
            .teleport_profile_assign(&host.id, Some(&first.id))
            .expect("assign");
        assert!(services.teleport_profile_delete(&first.id).is_err());
        services
            .teleport_profile_assign(&host.id, None)
            .expect("clear");
        services.teleport_profile_delete(&first.id).expect("delete");
        assert_eq!(
            services.teleport_profile_list().expect("list"),
            vec![second]
        );
    }

    #[test]
    fn a_teleport_row_is_not_an_http_proxy() {
        let services =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        let host = services.host_save(host_input()).expect("host");
        let profile = services
            .teleport_profile_save(valid_profile())
            .expect("profile");
        let assigned = services
            .teleport_profile_assign(&host.id, Some(&profile.id))
            .expect("assign");
        assert_eq!(assigned.proxy_id, None);
        assert_eq!(services.host_get(&host.id).expect("get").proxy_id, None);
        let id = host.id.parse::<HostId>().expect("host id");
        assert!(services.proxy_for_host(id).expect("proxy lookup").is_none());

        // Editing the host without a proxy keeps the Teleport assignment.
        let mut edit = host_input();
        edit.id = Some(host.id.clone());
        services.host_save(edit).expect("edit host");
        assert_eq!(
            services
                .lock_db_pub()
                .expect("db")
                .host_proxy(&host.id)
                .expect("assignment"),
            Some(profile.id.clone())
        );

        // Choosing an HTTP proxy for the same host is a clear conflict.
        let proxy = services
            .proxy_save(ProxyInput {
                id: None,
                name: "Local gateway".into(),
                kind: "http".into(),
                hostname: "127.0.0.1".into(),
                port: 8080,
                username: None,
                password: None,
                clear_password: false,
            })
            .expect("proxy");
        let mut edit = host_input();
        edit.id = Some(host.id.clone());
        edit.proxy_id = Some(proxy.id.clone());
        let error = services.host_save(edit).expect_err("conflict");
        assert!(error.message.contains("Teleport profile"));

        // The Teleport row is still there after the refused edit.
        assert_eq!(
            services
                .lock_db_pub()
                .expect("db")
                .host_proxy(&host.id)
                .expect("assignment"),
            Some(profile.id.clone())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_active_teleport_session_probes_through_the_route_after_a_status_check() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let host_key = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[81; 32]),
        );
        let expected = host_key
            .public_key()
            .to_openssh()
            .expect("public key")
            .split_whitespace()
            .nth(1)
            .expect("base64")
            .to_owned();
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        let stop = CancellationToken::new();
        let stopping = stop.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stopping.cancelled() => break,
                    accepted = listener.accept() => accepted,
                };
                let Ok((socket, _)) = accepted else {
                    break;
                };
                let config = config.clone();
                tokio::spawn(async move {
                    struct Handler;
                    impl russh::server::Handler for Handler {
                        type Error = russh::Error;
                    }
                    let _ = russh::server::run_stream(config, socket, Handler).await;
                });
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let argv = dir.path().join("argv");
        let calls = dir.path().join("calls");
        let managed = dir.path().join("teleport");
        std::fs::create_dir_all(&managed).expect("teleport dir");
        let tsh = managed.join("tsh");
        let status = r#"{"active":{"cluster":"cluster.example.com","username":"alice","roles":["access"],"logins":["alice"],"valid_until":"2999-01-01T00:00:00Z"}}"#;
        write_executable(
            &tsh,
            &format!(
                "#!/bin/bash\nprintf '%s\\n' \"$1\" >> '{}'\nif [ \"$1\" = \"status\" ]; then\n  printf '%s' '{status}'\n  exit 0\nfi\nprintf '%s\\n' \"$@\" > '{}'\nexec 3<>/dev/tcp/127.0.0.1/{port}\ncat <&3 &\ncat >&3\nwait\n",
                calls.display(),
                argv.display()
            ),
        );
        std::fs::write(
            dir.path().join("known_hosts"),
            "@cert-authority *.cluster.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        )
        .expect("known_hosts");

        let mut services =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        services
            .lock_db_pub()
            .expect("db")
            .set_setting("teleport.enabled", &serde_json::json!(true), now_ms())
            .expect("enable Teleport");
        services.teleport_dir = Some(dir.path().to_path_buf());

        let host = services.host_save(host_input()).expect("host");
        let profile = services
            .teleport_profile_save(valid_profile())
            .expect("profile");
        services
            .teleport_profile_assign(&host.id, Some(&profile.id))
            .expect("assign");

        std::env::set_var("TELEPORT_HOME", dir.path());
        let probe = services.host_probe(&host.id).await;
        std::env::remove_var("TELEPORT_HOME");
        let probe = probe.expect("probe through the assigned Teleport route");

        let recorded = std::fs::read_to_string(&calls).expect("tsh ran before the probe result");
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            vec!["status", "proxy"],
            "the live session must be checked before proxy ssh"
        );
        let recorded =
            std::fs::read_to_string(&argv).expect("fake tsh ran before the probe result");
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            vec![
                "proxy",
                "ssh",
                "--cluster=cluster.example.com",
                "--proxy=proxy.example.com:443",
                "alice@node.cluster.example.com:22",
            ]
        );
        assert_eq!(probe.observed.public_key_base64, expected);
        stop.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_expired_teleport_session_blocks_the_probe_before_proxy_ssh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let calls = dir.path().join("calls");
        let argv = dir.path().join("argv");
        let managed = dir.path().join("teleport");
        std::fs::create_dir_all(&managed).expect("teleport dir");
        let tsh = managed.join("tsh");
        write_executable(
            &tsh,
            &format!(
                "#!/bin/bash\nprintf '%s\\n' \"$1\" >> '{}'\nif [ \"$1\" = \"status\" ]; then\n  printf 'credentials have expired\\n' >&2\n  exit 1\nfi\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                calls.display(),
                argv.display()
            ),
        );
        std::fs::write(
            dir.path().join("known_hosts"),
            "@cert-authority *.cluster.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        )
        .expect("known_hosts");

        let mut services =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        services
            .lock_db_pub()
            .expect("db")
            .set_setting("teleport.enabled", &serde_json::json!(true), now_ms())
            .expect("enable Teleport");
        services.teleport_dir = Some(dir.path().to_path_buf());

        let host = services.host_save(host_input()).expect("host");
        let profile = services
            .teleport_profile_save(valid_profile())
            .expect("profile");
        services
            .teleport_profile_assign(&host.id, Some(&profile.id))
            .expect("assign");

        let error = services
            .host_probe(&host.id)
            .await
            .expect_err("an expired session blocks the probe");

        assert_eq!(
            error.message,
            crate::teleport_session::SESSION_EXPIRED_MESSAGE
        );
        let recorded = std::fs::read_to_string(&calls).expect("status ran");
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            vec!["status"],
            "proxy ssh must not start without a live session"
        );
        assert!(
            !argv.exists(),
            "proxy ssh must not run after an expired status"
        );
    }

    #[test]
    fn an_http_proxy_assignment_blocks_a_teleport_assignment() {
        let services =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        let proxy = services
            .proxy_save(ProxyInput {
                id: None,
                name: "Local gateway".into(),
                kind: "socks5".into(),
                hostname: "127.0.0.1".into(),
                port: 1080,
                username: None,
                password: None,
                clear_password: false,
            })
            .expect("proxy");
        let mut input = host_input();
        input.proxy_id = Some(proxy.id.clone());
        let host = services.host_save(input).expect("host");
        let profile = services
            .teleport_profile_save(valid_profile())
            .expect("profile");
        let error = services
            .teleport_profile_assign(&host.id, Some(&profile.id))
            .expect_err("conflict");
        assert!(error.message.contains("HTTP or SOCKS proxy"));
        assert_eq!(
            services.host_get(&host.id).expect("get").proxy_id,
            Some(proxy.id)
        );
    }

    #[test]
    fn explicit_route_intents_switch_and_clear_the_assignment() {
        let services = services();
        let host = services.host_save(host_input()).expect("host");
        let profile = save_profile(&services);
        let proxy = saved_proxy(&services);

        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("direct to Teleport");
        assert_eq!(
            routed.teleport_profile_id.as_deref(),
            Some(profile.id.as_str())
        );
        assert_eq!(routed.proxy_id, None);
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // Omitting the intent keeps the route while unrelated fields change.
        let edited = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                notes: Some("metadata only".into()),
                ..host_input()
            })
            .expect("metadata edit");
        assert_eq!(
            edited.teleport_profile_id.as_deref(),
            Some(profile.id.as_str())
        );
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // An explicit null clears the route, even without a proxy.
        let cleared = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(edited.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..host_input()
            })
            .expect("Teleport to direct");
        assert_eq!(cleared.teleport_profile_id, None);
        assert_eq!(cleared.proxy_id, None);
        assert_eq!(stored_assignment(&services, &host.id), None);

        // Direct to proxy still follows proxy_id.
        let proxy_host = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(cleared.updated_at_ms),
                proxy_id: Some(proxy.id.clone()),
                ..host_input()
            })
            .expect("direct to proxy");
        assert_eq!(proxy_host.proxy_id.as_deref(), Some(proxy.id.as_str()));
        assert_eq!(proxy_host.teleport_profile_id, None);

        // Proxy to Teleport sends a clear intent for the route row.
        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(proxy_host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("proxy to Teleport");
        assert_eq!(
            routed.teleport_profile_id.as_deref(),
            Some(profile.id.as_str())
        );
        assert_eq!(routed.proxy_id, None);

        // Teleport to direct in one request.
        let direct = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..host_input()
            })
            .expect("Teleport to direct again");
        assert_eq!(direct.teleport_profile_id, None);
        assert_eq!(direct.proxy_id, None);
        assert_eq!(stored_assignment(&services, &host.id), None);
    }

    #[test]
    fn failed_saves_leave_the_assignment_unchanged() {
        let services = services();
        let host = services.host_save(host_input()).expect("host");
        let profile = save_profile(&services);
        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("assigned");

        // A stale version is refused before the route row is touched.
        services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(0),
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..host_input()
            })
            .expect_err("stale version");
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // A missing profile is refused.
        services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(HostId::new().to_string()),
                }),
                ..host_input()
            })
            .expect_err("missing profile");
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // A username Teleport cannot route is refused.
        let error = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                username: "alice/bob".into(),
                ..host_input()
            })
            .expect_err("invalid Teleport username");
        assert!(error.message.contains("SSH username"), "{}", error.message);
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // Invalid host input never reaches the route row.
        services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                label: "   ".into(),
                ..host_input()
            })
            .expect_err("invalid label");
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // A proxy and Teleport profile in the same request is a conflict.
        let proxy = saved_proxy(&services);
        let error = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                proxy_id: Some(proxy.id.clone()),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect_err("conflicting routes");
        assert!(error.message.contains("not both"), "{}", error.message);
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );

        // An assignment that names a non-Teleport profile is refused.
        let error = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(proxy.id),
                }),
                ..host_input()
            })
            .expect_err("wrong profile kind");
        assert!(
            error.message.contains("another network profile"),
            "{}",
            error.message
        );
        assert_eq!(
            stored_assignment(&services, &host.id),
            Some(profile.id.clone())
        );
    }

    #[test]
    fn the_profile_error_names_the_teleport_account() {
        let services = services();
        let error = services
            .teleport_profile_save(TeleportProfileInput {
                user: "bad user".into(),
                ..valid_profile()
            })
            .expect_err("invalid account");
        assert!(
            error.message.contains("Teleport account"),
            "{}",
            error.message
        );
        assert!(!error.message.contains("SSH username"), "{}", error.message);
    }

    #[test]
    fn native_auth_rules_keep_legacy_routes_and_reject_unsafe_changes() {
        let services = services();
        let profile = save_profile(&services);

        // A legacy host with password authentication can keep the assignment
        // for metadata-only edits.
        let legacy = services
            .host_save(password_host_input())
            .expect("legacy host");
        services
            .teleport_profile_assign(&legacy.id, Some(&profile.id))
            .expect("legacy assignment");
        let edited = services
            .host_save(HostInput {
                id: Some(legacy.id.clone()),
                expected_updated_at_ms: Some(legacy.updated_at_ms),
                notes: Some("notes only".into()),
                ..password_host_input()
            })
            .expect("notes-only edit keeps the legacy route");
        assert_eq!(
            edited.teleport_profile_id.as_deref(),
            Some(profile.id.as_str())
        );
        assert_eq!(
            services
                .host_reveal_password(&legacy.id)
                .expect("password kept")
                .as_deref(),
            Some("host-secret")
        );

        // Changing the route to direct is always allowed, even off native auth.
        let cleared = services
            .host_save(HostInput {
                id: Some(legacy.id.clone()),
                expected_updated_at_ms: Some(edited.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..password_host_input()
            })
            .expect("legacy clear");
        assert_eq!(cleared.teleport_profile_id, None);

        // An auth change away from native is refused while Teleport remains.
        let native = services
            .host_save(HostInput {
                label: "Native host".into(),
                ..host_input()
            })
            .expect("native host");
        let routed = services
            .host_save(HostInput {
                id: Some(native.id.clone()),
                expected_updated_at_ms: Some(native.updated_at_ms),
                label: "Native host".into(),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("assigned");
        let error = services
            .host_save(HostInput {
                id: Some(native.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                label: "Native host".into(),
                auth_method: "password".into(),
                password: Some("new-secret".into()),
                ..host_input()
            })
            .expect_err("non-native auth with Teleport");
        assert!(
            error.message.contains("system OpenSSH authentication"),
            "{}",
            error.message
        );
        assert_eq!(
            stored_assignment(&services, &native.id),
            Some(profile.id.clone())
        );

        // Selecting Teleport for a password host needs native auth first.
        let second =
            Services::in_memory(Arc::new(selai_secrets::MemoryStore::new())).expect("services");
        let profile_for_second = save_profile(&second);
        let error = second
            .host_save(HostInput {
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile_for_second.id.clone()),
                }),
                ..password_host_input()
            })
            .expect_err("Teleport needs native auth");
        assert!(
            error.message.contains("system OpenSSH authentication"),
            "{}",
            error.message
        );
        assert!(second
            .host_list(None, true, None)
            .expect("list")
            .items
            .is_empty());

        // `teleport_profile_assign(host, None)` clears without an auth check.
        services
            .teleport_profile_assign(&legacy.id, Some(&profile.id))
            .expect("assign legacy again");
        services
            .teleport_profile_assign(&legacy.id, None)
            .expect("clear legacy without native auth");
        assert_eq!(
            services
                .host_get(&legacy.id)
                .expect("get")
                .teleport_profile_id,
            None
        );
    }

    #[test]
    fn a_teleport_route_keeps_the_password_and_switching_back_restores_the_flag() {
        let services = services();
        let profile = save_profile(&services);

        let host = services
            .host_save(password_host_input())
            .expect("password host");
        assert!(host.credential_configured);
        assert!(host.password_configured);
        assert_eq!(
            services.host_reveal_password(&host.id).expect("reveal"),
            Some("host-secret".into())
        );

        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("password host through Teleport");
        assert!(routed.password_configured);
        let error = services
            .host_reveal_password(&host.id)
            .expect_err("automatic authentication does not reveal a password");
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(
            stored_secret(&services, &host.id, SshSecretKind::Password).as_deref(),
            Some(b"host-secret".as_slice()),
            "the Teleport route must keep the stored password"
        );

        let restored = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                password: None,
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..password_host_input()
            })
            .expect("switch back to password");
        assert!(restored.credential_configured);
        assert!(restored.password_configured);
        assert_eq!(restored.teleport_profile_id, None);
        assert_eq!(
            services
                .host_reveal_password(&host.id)
                .expect("reveal after switch"),
            Some("host-secret".into())
        );
    }

    #[test]
    fn clearing_a_teleport_route_without_an_auth_change_keeps_the_password() {
        let services = services();
        let profile = save_profile(&services);
        let host = services
            .host_save(password_host_input())
            .expect("password host");
        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("password host through Teleport");

        services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..host_input()
            })
            .expect("clear the route without an auth change");

        assert_eq!(
            stored_secret(&services, &host.id, SshSecretKind::Password).as_deref(),
            Some(b"host-secret".as_slice()),
            "a route clear without an auth change must not delete the password"
        );
    }

    #[test]
    fn clearing_a_teleport_route_without_an_auth_change_keeps_the_key_passphrase() {
        let services = services();
        let profile = save_profile(&services);
        let host = services
            .host_save(HostInput {
                auth_method: "private_key".into(),
                private_key_path: Some("/tmp/selai-test-private-key".into()),
                key_passphrase: Some("passphrase-secret".into()),
                ..host_input()
            })
            .expect("private key host");
        assert!(host.credential_configured);
        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("private key host through Teleport");

        services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(routed.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput { profile_id: None }),
                ..host_input()
            })
            .expect("clear the route without an auth change");

        assert_eq!(
            stored_secret(&services, &host.id, SshSecretKind::KeyPassphrase).as_deref(),
            Some(b"passphrase-secret".as_slice()),
            "a route clear without an auth change must not delete the passphrase"
        );
    }

    #[test]
    fn a_vault_key_flag_does_not_fake_a_stored_password() {
        let mut services = services();
        services.vault_managed = true;
        let key_text = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[97; 32]),
        )
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("key text");
        let key = services
            .ssh_key_import(
                "Vault key".into(),
                base64::engine::general_purpose::STANDARD.encode(key_text.as_bytes()),
                None,
            )
            .expect("import key");
        let host = services
            .host_save(HostInput {
                label: "Vault key host".into(),
                auth_method: "private_key".into(),
                private_key_path: Some(format!("vault://key:{}", key.id)),
                ..host_input()
            })
            .expect("key host");
        assert!(host.credential_configured);

        let switched = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                auth_method: "password".into(),
                private_key_path: None,
                ..host_input()
            })
            .expect("switch to password");
        assert!(!switched.credential_configured);
        assert!(!switched.password_configured);
        assert_eq!(
            services.host_reveal_password(&host.id).expect("reveal"),
            None,
            "a vault-key flag must not stand in for a stored password"
        );
    }

    #[test]
    fn malformed_route_intents_are_rejected() {
        let missing = serde_json::from_value::<HostInput>(serde_json::json!({
            "label": "Web",
            "hostname": "example.test",
            "port": 22,
            "username": "alice",
            "authMethod": "auto",
            "connectTimeoutSeconds": 15,
            "keepAliveSeconds": 30,
            "terminalType": "xterm-256color",
            "teleportAssignment": {}
        }));
        assert!(
            missing.is_err(),
            "an empty assignment object is not a clear"
        );

        let clear = serde_json::from_value::<HostInput>(serde_json::json!({
            "label": "Web",
            "hostname": "example.test",
            "port": 22,
            "username": "alice",
            "authMethod": "auto",
            "connectTimeoutSeconds": 15,
            "keepAliveSeconds": 30,
            "terminalType": "xterm-256color",
            "teleportAssignment": { "profileId": null }
        }))
        .expect("explicit clear");
        assert_eq!(clear.teleport_assignment.expect("intent").profile_id, None);

        let untouched = serde_json::from_value::<HostInput>(serde_json::json!({
            "label": "Web",
            "hostname": "example.test",
            "port": 22,
            "username": "alice",
            "authMethod": "auto",
            "connectTimeoutSeconds": 15,
            "keepAliveSeconds": 30,
            "terminalType": "xterm-256color"
        }))
        .expect("omitted intent");
        assert!(untouched.teleport_assignment.is_none());
    }

    #[test]
    fn host_metadata_exposes_only_the_teleport_assignment() {
        let services = services();
        let host = services.host_save(host_input()).expect("host");
        let profile = save_profile(&services);
        let routed = services
            .host_save(HostInput {
                id: Some(host.id.clone()),
                expected_updated_at_ms: Some(host.updated_at_ms),
                teleport_assignment: Some(TeleportAssignmentInput {
                    profile_id: Some(profile.id.clone()),
                }),
                ..host_input()
            })
            .expect("assigned");
        assert_eq!(routed.proxy_id, None);
        assert_eq!(
            routed.teleport_profile_id.as_deref(),
            Some(profile.id.as_str())
        );
        let listed = services.host_list(None, false, None).expect("list");
        let view = listed
            .items
            .iter()
            .find(|view| view.id == host.id)
            .expect("listed host");
        assert_eq!(view.proxy_id, None);
        assert_eq!(
            view.teleport_profile_id.as_deref(),
            Some(profile.id.as_str())
        );
    }

    #[test]
    fn host_list_reports_password_configured_for_saved_passwords_only() {
        let app = services();
        let saved = app.host_save(password_host_input()).expect("password host");
        let key_only = app
            .host_save(HostInput {
                label: "Key host".into(),
                auth_method: "private_key".into(),
                private_key_path: Some("/tmp/selai-test-private-key".into()),
                ..host_input()
            })
            .expect("key-only host");

        let listed = app.host_list(None, false, None).expect("list");
        let password_view = listed
            .items
            .iter()
            .find(|view| view.id == saved.id)
            .expect("password host listed");
        assert!(
            password_view.password_configured,
            "a saved password must be reported by host_list"
        );
        let key_view = listed
            .items
            .iter()
            .find(|view| view.id == key_only.id)
            .expect("key-only host listed");
        assert!(
            !key_view.password_configured,
            "a key-only host has no password to report"
        );
    }

    #[test]
    fn a_locked_store_still_lists_hosts_but_refuses_reveal() {
        let store = Arc::new(selai_secrets::MemoryStore::new());
        let services = Services::in_memory(store.clone()).expect("services");
        let host = services
            .host_save(password_host_input())
            .expect("password host");

        store.fail_all_with(selai_secrets::SecretError::Locked);

        let got = services
            .host_get(&host.id)
            .expect("host metadata while the store is locked");
        assert!(!got.password_configured);

        let listed = services
            .host_list(None, false, None)
            .expect("list while the store is locked");
        let view = listed
            .items
            .iter()
            .find(|view| view.id == host.id)
            .expect("host still listed while the store is locked");
        assert!(!view.password_configured);

        let error = services
            .host_reveal_password(&host.id)
            .expect_err("reveal must surface the locked store");
        assert_eq!(error.code, ErrorCode::SecretStoreLocked);
    }
}
