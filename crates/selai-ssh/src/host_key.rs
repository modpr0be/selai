//! Host-key observation and pin checking.

use std::sync::{Arc, Mutex};

use russh::client::{self, Handler};
use russh::keys::{Certificate, HashAlg, PublicKeyOrCertificate};
use tokio::io::AsyncReadExt;

use crate::{session::Endpoint, SshError};

/// A key or host certificate as the server presented it. Only public material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedHostKey {
    pub algorithm: String,
    pub public_key_base64: String,
    pub fingerprint_sha256: String,
}

/// A key or host certificate we trust for a host. Built from the local pin store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHostKey {
    pub algorithm: String,
    pub public_key_base64: String,
    pub fingerprint_sha256: String,
}

impl PinnedHostKey {
    /// Parses one `known_hosts`-style public key line: `algorithm base64 [comment]`.
    pub fn from_openssh_line(line: &str) -> Result<Self, SshError> {
        let line = line.trim();
        if is_certificate_line(line) {
            let certificate = Certificate::from_openssh(line)
                .map_err(|e| SshError::Protocol(format!("invalid host certificate: {e}")))?;
            let (algorithm, public_key_base64, fingerprint_sha256) =
                certificate_identity(&certificate)?;
            return Ok(Self {
                algorithm,
                public_key_base64,
                fingerprint_sha256,
            });
        }
        let key = russh::keys::PublicKey::from_openssh(line)
            .map_err(|e| SshError::Protocol(format!("invalid public key: {e}")))?;
        Ok(Self {
            algorithm: key.algorithm().as_str().to_owned(),
            public_key_base64: base64_of(&key)?,
            fingerprint_sha256: key.fingerprint(HashAlg::Sha256).to_string(),
        })
    }
}

impl ObservedHostKey {
    fn from_public_key(key: &russh::keys::PublicKey) -> Result<Self, SshError> {
        Ok(Self {
            algorithm: key.algorithm().as_str().to_owned(),
            public_key_base64: base64_of(key)?,
            fingerprint_sha256: key.fingerprint(HashAlg::Sha256).to_string(),
        })
    }

    fn from_certificate(certificate: &Certificate) -> Result<Self, SshError> {
        let (algorithm, public_key_base64, fingerprint_sha256) = certificate_identity(certificate)?;
        Ok(Self {
            algorithm,
            public_key_base64,
            fingerprint_sha256,
        })
    }
}

fn is_certificate_line(line: &str) -> bool {
    line.split_whitespace()
        .next()
        .is_some_and(|algorithm| algorithm.ends_with("-cert-v01@openssh.com"))
}

/// The exact identity of a host certificate: its OpenSSH certificate algorithm,
/// the certificate blob the node presented, and the SHA-256 fingerprint of that
/// blob. The fingerprint matches what `ssh-keygen -lf` prints for a certificate.
fn certificate_identity(certificate: &Certificate) -> Result<(String, String, String), SshError> {
    use base64::Engine as _;
    let blob = certificate
        .to_bytes()
        .map_err(|e| SshError::Protocol(format!("cannot encode host certificate: {e}")))?;
    let public_key_base64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    let digest = openssl::sha::sha256(&blob);
    let fingerprint_sha256 = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    );
    Ok((
        certificate.algorithm().to_certificate_type(),
        public_key_base64,
        fingerprint_sha256,
    ))
}

fn base64_of(key: &russh::keys::PublicKey) -> Result<String, SshError> {
    // OpenSSH text form is "<algorithm> <base64> [comment]". Taking field 2 is
    // exact because algorithm names and base64 contain no spaces.
    let line = key
        .to_openssh()
        .map_err(|e| SshError::Protocol(format!("cannot encode public key: {e}")))?;
    line.split_whitespace()
        .nth(1)
        .map(str::to_owned)
        .ok_or_else(|| SshError::Protocol("malformed public key encoding".to_owned()))
}

/// What the handshake saw and decided. Shared between the handler and the caller
/// because russh reports a rejected key only as a generic error.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub observed: Option<ObservedHostKey>,
    pub verdict: Verdict,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    #[default]
    Undecided,
    Trusted,
    Unknown,
    Changed {
        pinned_fingerprint: String,
    },
    Certificate,
}

/// Verifies the server key during key exchange. Accepts only an exact match of
/// a pinned key; every other case is rejected.
#[derive(Clone)]
pub(crate) struct PinVerifier {
    pins: Vec<PinnedHostKey>,
    outcome: Arc<Mutex<Outcome>>,
    /// Host certificates are pinned only on a Teleport route, which Tom
    /// approved. Other transports keep rejecting them before authentication.
    accept_certificates: bool,
    pub(crate) remote: RemoteRoute,
}

pub(crate) type RemoteRoute =
    Arc<Mutex<Option<(u32, tokio::sync::mpsc::Sender<russh::Channel<client::Msg>>)>>>;

impl PinVerifier {
    pub(crate) fn new(pins: Vec<PinnedHostKey>) -> (Self, Arc<Mutex<Outcome>>) {
        Self::with_certificates(pins, false)
    }

    pub(crate) fn accepting_certificates(pins: Vec<PinnedHostKey>) -> (Self, Arc<Mutex<Outcome>>) {
        Self::with_certificates(pins, true)
    }

    fn with_certificates(
        pins: Vec<PinnedHostKey>,
        accept_certificates: bool,
    ) -> (Self, Arc<Mutex<Outcome>>) {
        let outcome = Arc::new(Mutex::new(Outcome::default()));
        (
            Self {
                pins,
                outcome: Arc::clone(&outcome),
                accept_certificates,
                remote: Arc::new(Mutex::new(None)),
            },
            outcome,
        )
    }

    fn decide(&self, observed: &ObservedHostKey) -> Verdict {
        if let Some(pin) = self.pins.iter().find(|p| p.algorithm == observed.algorithm) {
            return if pin.public_key_base64 == observed.public_key_base64 {
                Verdict::Trusted
            } else {
                Verdict::Changed {
                    pinned_fingerprint: pin.fingerprint_sha256.clone(),
                }
            };
        }
        // The host has pins, but none for the algorithm now offered: treat as a
        // change, not as first contact.
        match self.pins.first() {
            Some(other) => Verdict::Changed {
                pinned_fingerprint: other.fingerprint_sha256.clone(),
            },
            None => Verdict::Unknown,
        }
    }
}

impl Handler for PinVerifier {
    type Error = SshError;

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _address: &str,
        port: u32,
        _origin: &str,
        _origin_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let sender = self.remote.lock().ok().and_then(|route| {
            route
                .as_ref()
                .filter(|(p, _)| *p == 0 || *p == port)
                .map(|(_, sender)| sender.clone())
        });
        if let Some(sender) = sender {
            if sender.try_send(channel).is_ok() {
                reply.accept().await;
            }
        }
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let (verdict, observed) = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                let observed = ObservedHostKey::from_public_key(key)?;
                (self.decide(&observed), Some(observed))
            }
            PublicKeyOrCertificate::Certificate(certificate) if self.accept_certificates => {
                let observed = ObservedHostKey::from_certificate(certificate)?;
                (self.decide(&observed), Some(observed))
            }
            PublicKeyOrCertificate::Certificate(_) => (Verdict::Certificate, None),
        };
        let trusted = verdict == Verdict::Trusted;
        if let Ok(mut out) = self.outcome.lock() {
            out.observed = observed;
            out.verdict = verdict;
        }
        Ok(trusted)
    }
}

/// Connects far enough to read the server's host key, then disconnects.
///
/// No authentication method is ever invoked. This is how the first-trust prompt
/// obtains the fingerprint to show.
pub async fn probe_host_key(
    endpoint: &Endpoint,
    timeout: std::time::Duration,
) -> Result<ObservedHostKey, SshError> {
    probe_host_key_via(endpoint, timeout, None).await
}

pub async fn probe_host_key_via(
    endpoint: &Endpoint,
    timeout: std::time::Duration,
    proxy: Option<crate::ProxyOptions>,
) -> Result<ObservedHostKey, SshError> {
    probe_host_key_via_ref(endpoint, timeout, proxy.as_ref()).await
}

/// Reaps the Teleport child even when the probe future is cancelled. The
/// normal path calls `finish`; the drop path only kills and leaves a small
/// waiter behind so no zombie survives.
struct ReapChild(Option<tokio::process::Child>);

impl ReapChild {
    async fn finish(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

impl Drop for ReapChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
            }
        }
    }
}

/// Reads the host key or host certificate through a Teleport route. The route
/// first confirms that `tsh` knows the host; its certificate-authority line is
/// never a pin. The observed identity is returned so the caller can pin it
/// after the user approves.
pub async fn probe_host_key_teleport(
    endpoint: &Endpoint,
    username: &str,
    timeout: std::time::Duration,
    route: &crate::TeleportRoute,
) -> Result<ObservedHostKey, SshError> {
    route.confirm_known_host(&endpoint.host)?;
    let (verifier, outcome) = PinVerifier::accepting_certificates(Vec::new());
    let mut config = client::Config::default();
    // A Teleport node proves its identity with a host certificate. Advertise the
    // certificate variant of every key algorithm the probe already accepts so
    // the node presents the exact certificate that Selai pins.
    config.preferred.host_key_certificates = config.preferred.key.clone();
    let config = Arc::new(config);
    let mut spawned = route.spawn(username, &endpoint.host, endpoint.port).await?;
    let stdin = spawned
        .stdin
        .take()
        .ok_or_else(|| SshError::Protocol("The Teleport proxy has no input stream.".into()))?;
    let stdout = spawned
        .stdout
        .take()
        .ok_or_else(|| SshError::Protocol("The Teleport proxy has no output stream.".into()))?;
    if let Some(mut stderr) = spawned.stderr.take() {
        // Status text is deliberately drained and never logged.
        tokio::spawn(async move {
            let mut buffer = [0; 4096];
            while matches!(stderr.read(&mut buffer).await, Ok(n) if n > 0) {}
        });
    }
    let child = ReapChild(Some(spawned));
    let stream = crate::teleport::TeleportStream::new(stdin, stdout);
    let handshake =
        tokio::time::timeout(timeout, client::connect_stream(config, stream, verifier)).await;
    // Reap on completion or timeout; dropping the guard covers cancellation.
    child.finish().await;

    let guard = outcome
        .lock()
        .map_err(|_| SshError::Protocol("probe state poisoned".to_owned()))?;
    match handshake {
        Err(_) => Err(SshError::ConnectTimeout),
        Ok(Ok(_handle)) => Err(SshError::Protocol(
            "server accepted without a host key check".to_owned(),
        )),
        Ok(Err(err)) => match guard.observed.clone() {
            Some(observed) => Ok(observed),
            None => Err(map_connect_error(err)),
        },
    }
}

pub(crate) async fn probe_host_key_via_ref(
    endpoint: &Endpoint,
    timeout: std::time::Duration,
    proxy: Option<&crate::ProxyOptions>,
) -> Result<ObservedHostKey, SshError> {
    let (verifier, outcome) = PinVerifier::new(Vec::new());
    let config = Arc::new(client::Config::default());
    let attempt = async {
        let stream = crate::proxy::transport(endpoint, proxy).await?;
        client::connect_stream(config, stream, verifier).await
    };
    let result = tokio::time::timeout(timeout, attempt).await;

    let guard = outcome
        .lock()
        .map_err(|_| SshError::Protocol("probe state poisoned".to_owned()))?;
    match result {
        Err(_) => Err(SshError::ConnectTimeout),
        Ok(Ok(_handle)) => Err(SshError::Protocol(
            "server accepted without a host key check".to_owned(),
        )),
        Ok(Err(err)) => match guard.observed.clone() {
            Some(observed) => Ok(observed),
            None => Err(map_connect_error(err)),
        },
    }
}

pub(crate) fn map_connect_error(err: SshError) -> SshError {
    match err {
        SshError::ConnectFailed(ref msg) if msg.contains("lookup") => SshError::Dns,
        other => other,
    }
}
