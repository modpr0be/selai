//! A validated Teleport route and its `tsh proxy ssh` transport.
//!
//! The route never goes through a shell. Every value that becomes an argument
//! or an OpenSSH `ProxyCommand` token is checked here first. The cluster's
//! `known_hosts` file confirms that the host is known and supplies the
//! certificate authority for one isolated connection; it is never used as a
//! Selai pin.

use std::{
    net::Ipv6Addr,
    path::{Component, Path, PathBuf},
    pin::Pin,
    process::Stdio,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    process::{Child, ChildStdin, ChildStdout, Command},
};

use crate::SshError;

/// `tsh` status text must never reach OpenSSH's stderr: `native.rs` copies that
/// text into the interaction lease and the command error, which becomes IPC.
/// Only the proxy helper's stderr is redirected; stdout stays the SSH transport.
pub(crate) const PROXY_STDERR_NULL: &str = if cfg!(windows) {
    "2>NUL"
} else {
    "2>/dev/null"
};

/// A script that was just replaced can stay open for writing in another
/// process for a moment; the kernel refuses to execute it with `ETXTBSY`.
/// Retry a bounded number of times before reporting the spawn failure.
const SPAWN_MAX_ATTEMPTS: usize = 3;
const SPAWN_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Everything needed to run one Teleport SSH route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeleportRoute {
    tsh: PathBuf,
    proxy: String,
    cluster: String,
    known_hosts: PathBuf,
}

impl TeleportRoute {
    /// Builds a route from already validated values. The binary and known_hosts
    /// paths must be absolute and must not contain traversal segments.
    pub fn new(
        tsh: impl Into<PathBuf>,
        proxy: &str,
        cluster: &str,
        known_hosts: impl Into<PathBuf>,
    ) -> Result<Self, SshError> {
        Ok(Self {
            tsh: validate_binary(&tsh.into())?,
            proxy: Self::validate_proxy(proxy)?,
            cluster: Self::validate_cluster(cluster)?,
            known_hosts: validate_known_hosts(&known_hosts.into())?,
        })
    }

    pub fn proxy(&self) -> &str {
        &self.proxy
    }

    pub fn cluster(&self) -> &str {
        &self.cluster
    }

    pub fn known_hosts(&self) -> &Path {
        &self.known_hosts
    }

    /// Validates a proxy address in `host:port` or `[ipv6]:port` form.
    pub fn validate_proxy(raw: &str) -> Result<String, SshError> {
        let value = raw.trim();
        if value.is_empty() || value.len() > 255 {
            return Err(invalid(
                "The Teleport proxy address is missing or too long. Use host:port.",
            ));
        }
        // IPv6 literals are written as `[addr]:port`, so the outer brackets are
        // allowed only when the value starts with `[`. The parser below still
        // validates the address and port; any other bracket stays rejected.
        let bracketed = value.starts_with('[');
        if value.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || c == '\''
                || c == '"'
                || (shell_meta(c) && !(bracketed && matches!(c, '[' | ']')))
        }) {
            return Err(invalid(
                "The Teleport proxy address contains a character that is not allowed.",
            ));
        }
        let port = if let Some(rest) = value.strip_prefix('[') {
            let Some((host, tail)) = rest.split_once(']') else {
                return Err(invalid(
                    "The Teleport proxy IPv6 address is missing its closing bracket.",
                ));
            };
            let Some(port) = tail.strip_prefix(':') else {
                return Err(invalid(
                    "The Teleport proxy address must include a port after the IPv6 address.",
                ));
            };
            if host.parse::<Ipv6Addr>().is_err() {
                return Err(invalid("The Teleport proxy IPv6 address is not valid."));
            }
            port
        } else {
            let Some((host, port)) = value.rsplit_once(':') else {
                return Err(invalid(
                    "The Teleport proxy address must be host:port, for example proxy.example.com:443.",
                ));
            };
            if host.contains(':') {
                return Err(invalid(
                    "Put an IPv6 proxy address in brackets, for example [::1]:443.",
                ));
            }
            validate_host(host, "proxy host")?;
            port
        };
        validate_port_text(port, "Teleport proxy port")?;
        Ok(value.to_owned())
    }

    /// Validates a Teleport cluster name.
    pub fn validate_cluster(raw: &str) -> Result<String, SshError> {
        let value = raw.trim();
        if value.is_empty() || value.len() > 255 {
            return Err(invalid("The Teleport cluster name is missing or too long."));
        }
        if value.starts_with('-')
            || value.ends_with('-')
            || value.starts_with('.')
            || value.ends_with('.')
            || value.contains("..")
        {
            return Err(invalid(
                "The Teleport cluster name has an invalid dot or dash placement.",
            ));
        }
        if !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(invalid(
                "The Teleport cluster name contains a character that is not allowed.",
            ));
        }
        for label in value.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(invalid(
                    "Each part of the Teleport cluster name must be 1 to 63 characters.",
                ));
            }
        }
        Ok(value.to_owned())
    }

    /// Validates the SSH username that OpenSSH substitutes for `%r`.
    pub fn validate_user(raw: &str) -> Result<String, SshError> {
        let value = raw.trim();
        if value.is_empty() || value.chars().count() > 128 {
            return Err(invalid(
                "The SSH username is missing or too long for a Teleport route.",
            ));
        }
        if value.starts_with('-') {
            return Err(invalid("The SSH username must not start with a dash."));
        }
        if !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
        {
            return Err(invalid(
                "The SSH username contains a character that is not allowed in a Teleport route.",
            ));
        }
        Ok(value.to_owned())
    }

    /// Builds the OpenSSH `ProxyCommand` value. OpenSSH substitutes the same
    /// username, host and port that were validated here.
    pub fn proxy_command(
        &self,
        username: &str,
        hostname: &str,
        port: u16,
    ) -> Result<String, SshError> {
        Self::validate_user(username)?;
        validate_host(hostname, "SSH host name")?;
        validate_port(port)?;
        let binary = quote_binary(&self.tsh)?;
        // The proxy token can contain IPv6 brackets, which zsh treats as a
        // glob. Quote it exactly like the binary path so the shell keeps it
        // literal.
        let proxy = quote_token(&self.proxy);
        Ok(format!(
            "{binary} proxy ssh --cluster={} --proxy={proxy} %r@%h:%p {PROXY_STDERR_NULL}",
            self.cluster
        ))
    }

    /// Starts `tsh proxy ssh` with the validated destination. The child uses
    /// stdio as the SSH transport and is killed when dropped.
    pub(crate) async fn spawn(
        &self,
        username: &str,
        hostname: &str,
        port: u16,
    ) -> Result<Child, SshError> {
        let username = Self::validate_user(username)?;
        validate_host(hostname, "SSH host name")?;
        validate_port(port)?;
        let mut command = Command::new(&self.tsh);
        command
            .arg("proxy")
            .arg("ssh")
            .arg(format!("--cluster={}", self.cluster))
            .arg(format!("--proxy={}", self.proxy))
            .arg(format!("{username}@{hostname}:{port}"))
            .env("TELEPORT_PROXY_LOG_OUTPUT", "none")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut attempt = 1;
        loop {
            match command.spawn() {
                Ok(child) => return Ok(child),
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && attempt < SPAWN_MAX_ATTEMPTS =>
                {
                    attempt += 1;
                    tokio::time::sleep(SPAWN_RETRY_DELAY).await;
                }
                Err(_) => {
                    return Err(invalid(
                        "The tsh binary could not start. Check the Teleport binary path in Settings.",
                    ));
                }
            }
        }
    }

    /// Confirms that `tsh` lists this host in its known_hosts file. The file's
    /// key material is deliberately ignored; Selai pins the key it observes.
    pub(crate) fn confirm_known_host(&self, hostname: &str) -> Result<(), SshError> {
        validate_host(hostname, "SSH host name")?;
        let contents = std::fs::read_to_string(&self.known_hosts).map_err(|_| {
            invalid(
                "The Teleport known_hosts file is missing. Sign in to Teleport again before connecting.",
            )
        })?;
        if contents
            .lines()
            .any(|line| known_host_line_matches(line, hostname))
        {
            return Ok(());
        }
        Err(invalid(&format!(
            "The Teleport cluster does not list this host in known_hosts. Check the host name or sign in again. Teleport hosts are named <server>.{}.",
            self.cluster
        )))
    }

    /// Finds the certificate authority in the `tsh` known_hosts file that
    /// signed the exact host certificate Selai observed. OpenSSH verifies host
    /// certificates only through `@cert-authority`; this key is written to the
    /// isolated known_hosts file of one connection and is never a Selai pin.
    pub(crate) fn certificate_authority(
        &self,
        hostname: &str,
        observed: &crate::ObservedHostKey,
    ) -> Result<CertificateAuthority, SshError> {
        validate_host(hostname, "SSH host name")?;
        let certificate = russh::keys::Certificate::from_openssh(&format!(
            "{} {}",
            observed.algorithm, observed.public_key_base64
        ))
        .map_err(|_| invalid("The Teleport host certificate could not be read."))?;
        certificate
            .verify_signature()
            .map_err(|_| invalid("The Teleport host certificate signature is not valid."))?;
        let contents = std::fs::read_to_string(&self.known_hosts).map_err(|_| {
            invalid(
                "The Teleport known_hosts file is missing; sign in to the Teleport cluster again.",
            )
        })?;
        for line in contents.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("@cert-authority") else {
                continue;
            };
            if !known_host_line_matches(line, hostname) {
                continue;
            }
            let mut fields = rest.split_whitespace();
            let _patterns = fields.next();
            let (Some(algorithm), Some(public_key_base64)) = (fields.next(), fields.next()) else {
                continue;
            };
            let key = match russh::keys::PublicKey::from_openssh(&format!(
                "{algorithm} {public_key_base64}"
            )) {
                Ok(key) => key,
                Err(_) => continue,
            };
            if key.key_data() != certificate.signature_key() {
                continue;
            }
            return Ok(CertificateAuthority {
                algorithm: key.algorithm().as_str().to_owned(),
                public_key_base64: public_key_base64.to_owned(),
            });
        }
        Err(invalid(
            "Sign in to the Teleport cluster again so its known_hosts file includes a certificate authority for this host.",
        ))
    }
}

/// An OpenSSH `@cert-authority` key that signed one Teleport host certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertificateAuthority {
    pub algorithm: String,
    pub public_key_base64: String,
}

/// The SSH transport backed by the child's stdin and stdout.
pub(crate) struct TeleportStream {
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl TeleportStream {
    pub(crate) fn new(stdin: ChildStdin, stdout: ChildStdout) -> Self {
        Self { stdin, stdout }
    }
}

impl AsyncRead for TeleportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for TeleportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

fn invalid(message: &str) -> SshError {
    SshError::Protocol(message.to_owned())
}

fn validate_port(port: u16) -> Result<(), SshError> {
    if port == 0 {
        return Err(invalid("The SSH port must be 1 to 65535."));
    }
    Ok(())
}

fn validate_port_text(raw: &str, field: &str) -> Result<u16, SshError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| invalid("The Teleport proxy port must be 1 to 65535."))?;
    if port == 0 {
        return Err(invalid("The Teleport proxy port must be 1 to 65535."));
    }
    let _ = field;
    Ok(port)
}

fn validate_host(raw: &str, field: &str) -> Result<(), SshError> {
    let value = raw.trim();
    if value.is_empty() || value.len() > 255 {
        return Err(invalid(&format!(
            "The Teleport {field} is missing or too long."
        )));
    }
    if value.contains(':') {
        return Err(invalid(&format!(
            "The Teleport {field} must be a host name, not an IPv6 literal."
        )));
    }
    if value.starts_with('-')
        || value.ends_with('-')
        || value.starts_with('.')
        || value.ends_with('.')
        || value.contains("..")
    {
        return Err(invalid(&format!(
            "The Teleport {field} has an invalid dot or dash placement."
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(invalid(&format!(
            "The Teleport {field} contains a character that is not allowed."
        )));
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid(&format!(
                "Each part of the Teleport {field} must be 1 to 63 characters."
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid(&format!(
                "The Teleport {field} must not start or end a part with a dash."
            )));
        }
    }
    Ok(())
}

fn validate_binary(path: &Path) -> Result<PathBuf, SshError> {
    let text = path.to_string_lossy();
    if text.is_empty() || !path.is_absolute() {
        return Err(invalid(
            "The Teleport binary path must be absolute. Set the tsh path in Settings.",
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid(
            "The Teleport binary path must not contain '.' or '..' segments.",
        ));
    }
    if text.chars().any(char::is_control) {
        return Err(invalid(
            "The Teleport binary path contains a control character.",
        ));
    }
    if text.chars().any(|c| c == '\'' || c == '"' || shell_meta(c)) {
        return Err(invalid(
            "The Teleport binary path contains a character that is not allowed.",
        ));
    }
    Ok(path.to_path_buf())
}

fn validate_known_hosts(path: &Path) -> Result<PathBuf, SshError> {
    let text = path.to_string_lossy();
    if text.is_empty() || !path.is_absolute() {
        return Err(invalid(
            "The Teleport known_hosts path must be absolute. Sign in to Teleport again.",
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid(
            "The Teleport known_hosts path must not contain '.' or '..' segments.",
        ));
    }
    if text.chars().any(char::is_control) {
        return Err(invalid(
            "The Teleport known_hosts path contains a control character.",
        ));
    }
    Ok(path.to_path_buf())
}

fn quote_binary(path: &Path) -> Result<String, SshError> {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    if text.contains('"') {
        return Err(invalid(
            "The Teleport binary path contains a quote that is not allowed.",
        ));
    }
    Ok(quote_token(&text))
}

/// Quotes one token for the shell OpenSSH uses to run the ProxyCommand.
/// Validation already rejects quotes and shell metacharacters; this keeps
/// allowed characters such as IPv6 brackets literal.
fn quote_token(text: &str) -> String {
    #[cfg(unix)]
    {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
    #[cfg(windows)]
    {
        format!("\"{text}\"")
    }
}

fn shell_meta(c: char) -> bool {
    if cfg!(windows) && matches!(c, '\\' | '^' | '%') {
        return false;
    }
    matches!(
        c,
        '$' | '`'
            | ';'
            | '&'
            | '|'
            | '<'
            | '>'
            | '('
            | ')'
            | '{'
            | '}'
            | '['
            | ']'
            | '*'
            | '?'
            | '!'
            | '#'
            | '~'
            | '\\'
            | '%'
    )
}

fn known_host_line_matches(line: &str, hostname: &str) -> bool {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    let rest = if let Some(rest) = line.strip_prefix("@cert-authority") {
        rest
    } else if line.starts_with('@') {
        // Revoked keys and unknown directives are not membership evidence.
        return false;
    } else {
        line
    };
    let mut fields = rest.split_whitespace();
    let Some(patterns) = fields.next() else {
        return false;
    };
    let Some(key_type) = fields.next() else {
        return false;
    };
    let Some(key) = fields.next() else {
        return false;
    };
    if key_type.is_empty() || key.is_empty() {
        return false;
    }
    host_pattern_matches(patterns, hostname)
}

fn host_pattern_matches(patterns: &str, hostname: &str) -> bool {
    let mut matched = false;
    for raw in patterns.split(',') {
        if let Some(negated) = raw.strip_prefix('!') {
            if glob_matches(negated, hostname) {
                return false;
            }
        } else if glob_matches(raw, hostname) {
            matched = true;
        }
    }
    matched
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    fn go(pattern: &[u8], value: &[u8]) -> bool {
        match pattern.first() {
            None => value.is_empty(),
            Some(b'*') => {
                go(&pattern[1..], value) || (!value.is_empty() && go(pattern, &value[1..]))
            }
            Some(b'?') => !value.is_empty() && go(&pattern[1..], &value[1..]),
            Some(expected) => {
                value
                    .first()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
                    && go(&pattern[1..], &value[1..])
            }
        }
    }
    go(pattern.as_bytes(), value.as_bytes())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::{
        probe_host_key_teleport, Auth, ConnectOptions, Endpoint, NativeAuth, PinnedHostKey,
    };
    fn route(tsh: &Path, known_hosts: &Path) -> TeleportRoute {
        TeleportRoute::new(
            tsh,
            "proxy.example.com:443",
            "cluster.example.com",
            known_hosts,
        )
        .expect("route")
    }

    fn write_executable(path: &Path, body: &str) {
        use std::io::Write;
        let directory = path.parent().expect("executable directory");
        let mut staged = tempfile::NamedTempFile::new_in(directory).expect("create executable");
        staged.write_all(body.as_bytes()).expect("write executable");
        staged.flush().expect("flush executable");
        // Close the file, set the mode, then rename into place so a spawn can
        // never see a half-written or non-executable script.
        let staged = staged.into_temp_path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
        }
        staged.persist(path).expect("install executable");
    }

    fn write_script(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("tsh");
        write_executable(&path, body);
        path
    }

    fn known_hosts(dir: &Path) -> PathBuf {
        let path = dir.join("known_hosts");
        std::fs::write(
            &path,
            "@cert-authority *.cluster.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        )
        .expect("known_hosts");
        path
    }

    fn ca_public_key(ca_seed: u8) -> russh::keys::PublicKey {
        let ca = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[ca_seed; 32]),
        );
        ca.public_key().clone()
    }

    fn known_hosts_with_ca(dir: &Path, ca_seed: u8) -> PathBuf {
        let path = dir.join("known_hosts");
        let key = ca_public_key(ca_seed).to_openssh().expect("ca public key");
        std::fs::write(
            &path,
            format!("@cert-authority *.cluster.example.com {key}\n"),
        )
        .expect("known_hosts");
        path
    }

    fn known_hosts_without_ca(dir: &Path) -> PathBuf {
        let path = dir.join("known_hosts");
        let key = ca_public_key(70).to_openssh().expect("host key");
        std::fs::write(&path, format!("node.cluster.example.com {key}\n")).expect("known_hosts");
        path
    }

    #[cfg(unix)]
    fn asking_helper(dir: &Path) -> PathBuf {
        let path = dir.join("askpass");
        write_executable(&path, "#!/bin/sh\necho secret\n");
        path
    }

    #[test]
    fn proxy_command_contains_only_validated_tokens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let route = route(
            &write_script(dir.path(), "#!/bin/sh\nexit 1\n"),
            &known_hosts(dir.path()),
        );
        let command = route
            .proxy_command("alice", "node.cluster.example.com", 22)
            .expect("command");
        assert_eq!(
            command,
            format!(
                "{} proxy ssh --cluster=cluster.example.com --proxy={} %r@%h:%p {PROXY_STDERR_NULL}",
                quote_token(&dir.path().join("tsh").display().to_string()),
                quote_token("proxy.example.com:443")
            )
        );
    }

    #[test]
    fn proxy_command_quotes_a_bracketed_ipv6_proxy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = write_script(dir.path(), "#!/bin/sh\nexit 1\n");
        let route = TeleportRoute::new(
            &script,
            "[::1]:443",
            "cluster.example.com",
            known_hosts(dir.path()),
        )
        .expect("route");
        let command = route
            .proxy_command("alice", "node.cluster.example.com", 22)
            .expect("command");
        assert!(
            command.contains(&format!("--proxy={}", quote_token("[::1]:443"))),
            "bracketed proxy is not quoted: {command}"
        );
        #[cfg(unix)]
        assert!(
            command.contains("--proxy='[::1]:443'"),
            "bracketed proxy is not single-quoted: {command}"
        );
        #[cfg(windows)]
        assert!(
            command.contains("--proxy=\"[::1]:443\""),
            "bracketed proxy is not double-quoted: {command}"
        );
    }

    #[test]
    fn bracketed_ipv6_proxy_is_allowed_but_stray_brackets_are_not() {
        assert_eq!(
            TeleportRoute::validate_proxy("[::1]:443").expect("bracketed IPv6 proxy"),
            "[::1]:443"
        );
        for rejected in [
            "proxy[::1]:443",
            "[::1]:443]",
            "[::1]:44[3",
            "[::1]443",
            "[not-ipv6]:443",
        ] {
            assert!(
                TeleportRoute::validate_proxy(rejected).is_err(),
                "accepted proxy {rejected:?}"
            );
        }
    }

    #[test]
    fn proxy_command_rejects_injection_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let route = route(
            &write_script(dir.path(), "#!/bin/sh\nexit 1\n"),
            &known_hosts(dir.path()),
        );
        for (user, host, port) in [
            ("alice;id", "node.cluster.example.com", 22),
            ("alice", "node;id", 22),
            ("alice", "node cluster.example.com", 22),
            ("alice", "node.cluster.example.com", 0),
            ("-oProxyCommand=id", "node.cluster.example.com", 22),
            ("alice%h", "node.cluster.example.com", 22),
        ] {
            assert!(
                route.proxy_command(user, host, port).is_err(),
                "accepted injection case {user:?} {host:?} {port}"
            );
        }
    }

    #[test]
    fn route_rejects_bad_proxy_cluster_and_binary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let known = known_hosts(dir.path());
        for proxy in [
            "proxy.example.com",
            "proxy.example.com:0",
            "proxy.example.com:99999",
            "proxy;id:443",
            "proxy example.com:443",
        ] {
            assert!(
                TeleportRoute::new("/bin/tsh", proxy, "cluster.example.com", &known).is_err(),
                "accepted proxy {proxy:?}"
            );
        }
        for cluster in ["", "-cluster", "cluster example", "cluster;id"] {
            assert!(
                TeleportRoute::new("/bin/tsh", "proxy.example.com:443", cluster, &known).is_err(),
                "accepted cluster {cluster:?}"
            );
        }
        for binary in ["tsh", "../tsh", "/tmp/../tsh", "/tmp/tsh;id"] {
            assert!(
                TeleportRoute::new(
                    binary,
                    "proxy.example.com:443",
                    "cluster.example.com",
                    &known
                )
                .is_err(),
                "accepted binary {binary:?}"
            );
        }
    }

    #[test]
    fn known_hosts_membership_is_checked_without_using_its_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let route = route(
            &write_script(dir.path(), "#!/bin/sh\nexit 1\n"),
            &known_hosts(dir.path()),
        );
        route
            .confirm_known_host("node.cluster.example.com")
            .expect("member host");
        let error = route
            .confirm_known_host("node.other.example.com")
            .expect_err("unknown host");
        assert!(error
            .to_string()
            .contains("Teleport hosts are named <server>.cluster.example.com."));
        let missing = TeleportRoute::new(
            "/bin/tsh",
            "proxy.example.com:443",
            "cluster.example.com",
            dir.path().join("missing"),
        )
        .expect("route");
        assert!(missing
            .confirm_known_host("node.cluster.example.com")
            .is_err());
    }

    struct TestServer {
        port: u16,
        public: PinnedHostKey,
        _stop: tokio_util::sync::CancellationToken,
    }

    fn host_certificate(host: &russh::keys::PrivateKey, ca_seed: u8) -> russh::keys::Certificate {
        use russh::keys::ssh_key::{
            certificate::{Builder, CertType},
            private::Ed25519Keypair,
        };
        let ca = russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[ca_seed; 32]));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let mut builder = Builder::new(
            vec![ca_seed.saturating_add(1); 16],
            host.public_key().key_data().clone(),
            now.saturating_sub(60),
            now.saturating_add(3600),
        )
        .expect("certificate builder");
        builder
            .cert_type(CertType::Host)
            .expect("certificate type")
            .valid_principal("node.cluster.example.com")
            .expect("certificate principal");
        builder.sign(&ca).expect("certificate signature")
    }

    async fn test_server() -> TestServer {
        start_server(None).await
    }

    async fn test_server_with_certificate(host_seed: u8, ca_seed: u8) -> TestServer {
        start_server(Some((host_seed, ca_seed))).await
    }

    async fn start_server(certificate: Option<(u8, u8)>) -> TestServer {
        use russh::keys::ssh_key::private::Ed25519Keypair;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let host_seed = certificate.map_or(61, |(host_seed, _)| host_seed);
        let key = russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[host_seed; 32]));
        let certificates = certificate
            .map(|(_, ca_seed)| vec![host_certificate(&key, ca_seed)])
            .unwrap_or_default();
        let public = match certificates.first() {
            Some(certificate) => PinnedHostKey::from_openssh_line(
                &certificate.to_openssh().expect("certificate text"),
            )
            .expect("certificate pin"),
            None => PinnedHostKey::from_openssh_line(
                &key.public_key().to_openssh().expect("public key"),
            )
            .expect("pin"),
        };
        let config = std::sync::Arc::new(russh::server::Config {
            keys: vec![key],
            certificates,
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        let stop = tokio_util::sync::CancellationToken::new();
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
                let stopping = stopping.clone();
                tokio::spawn(async move {
                    struct Handler;
                    impl russh::server::Handler for Handler {
                        type Error = russh::Error;

                        async fn auth_keyboard_interactive<'a>(
                            &'a mut self,
                            _user: &str,
                            _submethods: &str,
                            _response: Option<russh::server::Response<'a>>,
                        ) -> Result<russh::server::Auth, Self::Error> {
                            Ok(russh::server::Auth::Accept)
                        }
                    }
                    if let Ok(session) = russh::server::run_stream(config, socket, Handler).await {
                        tokio::select! {
                            _ = stopping.cancelled() => {}
                            _ = session => {}
                        }
                    }
                });
            }
        });
        TestServer {
            port,
            public,
            _stop: stop,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_retries_when_the_script_is_open_for_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = write_script(dir.path(), "#!/bin/sh\nexit 0\n");
        let route = route(&script, &known_hosts(dir.path()));
        // A writable handle makes the kernel reject exec with ETXTBSY. Poll the
        // future once so the first spawn attempt runs while the handle is open.
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .expect("hold the script open for writing");
        let spawning = route.spawn("alice", "node.cluster.example.com", 22);
        tokio::pin!(spawning);
        let first = tokio::time::timeout(Duration::ZERO, &mut spawning).await;
        assert!(
            first.is_err(),
            "the first spawn attempt must fail while the script is open for writing"
        );
        // Closing the handle lets the retry execute the script.
        drop(held);
        let mut child = spawning.await.expect("spawn retries after the close");
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("the child exits")
            .expect("the child status");
        assert!(status.success(), "the child failed: {status}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_fails_without_the_retry_delay_for_a_missing_tsh() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing-tsh");
        let route = route(&missing, &known_hosts(dir.path()));
        // The retry delay is 50 ms, so a 40 ms bound fails the mutated code
        // that retries a `NotFound` spawn while staying generous for process
        // creation on a loaded builder.
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_millis(40),
            route.spawn("alice", "node.cluster.example.com", 22),
        )
        .await
        .expect("a missing tsh must fail without the 50 ms retry delay");
        let error = match outcome {
            Ok(_) => panic!("a missing tsh must not spawn"),
            Err(error) => error,
        };
        assert!(
            matches!(error, SshError::Protocol(ref message) if message.contains("could not start")),
            "unexpected error: {error}"
        );
        assert!(
            started.elapsed() < SPAWN_RETRY_DELAY,
            "spawn waited {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_runs_through_the_fake_tsh_before_the_first_connection() {
        let server = test_server().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let argv = dir.path().join("argv");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nprintf '%s\\n' \"$@\" > '{}'\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                argv.display(),
                server.port
            ),
        );
        let route = route(&script, &known_hosts(dir.path()));
        let observed = probe_host_key_teleport(
            &Endpoint::new("node.cluster.example.com", 22),
            "alice",
            Duration::from_secs(10),
            &route,
        )
        .await
        .expect("probe through route");
        assert_eq!(observed.public_key_base64, server.public.public_key_base64);
        let recorded = std::fs::read_to_string(&argv).expect("argv");
        let args: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            args,
            vec![
                "proxy",
                "ssh",
                "--cluster=cluster.example.com",
                "--proxy=proxy.example.com:443",
                "alice@node.cluster.example.com:22",
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_records_the_exact_host_certificate() {
        let server = test_server_with_certificate(63, 64).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                server.port
            ),
        );
        let route = route(&script, &known_hosts(dir.path()));
        let observed = probe_host_key_teleport(
            &Endpoint::new("node.cluster.example.com", 22),
            "alice",
            Duration::from_secs(10),
            &route,
        )
        .await
        .expect("probe through route");
        assert!(
            observed.algorithm.ends_with("-cert-v01@openssh.com"),
            "expected a host certificate, got {}",
            observed.algorithm
        );
        assert_eq!(observed.algorithm, server.public.algorithm);
        assert_eq!(observed.public_key_base64, server.public.public_key_base64);
        assert_eq!(
            observed.fingerprint_sha256,
            server.public.fingerprint_sha256
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_different_host_certificate_is_rejected_before_authentication() {
        let server = test_server_with_certificate(63, 64).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let calls = dir.path().join("calls");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nprintf 'call\\n' >> '{}'\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                calls.display(),
                server.port
            ),
        );
        let route = route(&script, &known_hosts(dir.path()));
        let other_host = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[65; 32]),
        );
        let other_certificate = host_certificate(&other_host, 64);
        let wrong = PinnedHostKey::from_openssh_line(
            &other_certificate.to_openssh().expect("certificate text"),
        )
        .expect("certificate pin");
        assert_eq!(wrong.algorithm, server.public.algorithm);
        assert_ne!(wrong.public_key_base64, server.public.public_key_base64);
        let options = ConnectOptions {
            endpoint: Endpoint::new("node.cluster.example.com", 22),
            username: "alice".into(),
            auth: Auth::Native(NativeAuth {
                method: "auto".into(),
                identity: None,
                helper: dir.path().join("askpass"),
                environment: Vec::new(),
                lease: std::sync::Arc::new(()),
                cancel: tokio_util::sync::CancellationToken::new(),
            }),
            pinned: vec![wrong],
            connect_timeout: Duration::from_secs(10),
            keepalive: None,
            teleport: Some(route),
        };
        let error = match crate::native::NativeSession::connect(&options, None).await {
            Ok(_) => panic!("wrong certificate must fail"),
            Err(error) => error,
        };
        match error {
            SshError::HostKeyChanged { observed, .. } => {
                assert_eq!(observed.algorithm, server.public.algorithm);
                assert_eq!(observed.public_key_base64, server.public.public_key_base64);
            }
            other => panic!("expected HostKeyChanged, got {other:?}"),
        }
        // The probe ran once. A wrong certificate never reaches OpenSSH, so
        // ssh never spawns a second tsh through ProxyCommand.
        assert_eq!(
            std::fs::read_to_string(&calls)
                .expect("calls")
                .lines()
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_openssh_accepts_a_teleport_host_certificate_through_its_ca() {
        let server = test_server_with_certificate(66, 67).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                server.port
            ),
        );
        let route = route(&script, &known_hosts_with_ca(dir.path(), 67));
        let options = ConnectOptions {
            endpoint: Endpoint::new("node.cluster.example.com", 22),
            username: "alice".into(),
            auth: Auth::Native(NativeAuth {
                method: "keyboard_interactive".into(),
                identity: None,
                helper: asking_helper(dir.path()),
                environment: Vec::new(),
                lease: std::sync::Arc::new(()),
                cancel: tokio_util::sync::CancellationToken::new(),
            }),
            pinned: vec![server.public.clone()],
            connect_timeout: Duration::from_secs(10),
            keepalive: None,
            teleport: Some(route),
        };
        // The probe compares the exact certificate; OpenSSH then verifies the
        // same node through the CA line written into the isolated pin file.
        let session = crate::native::NativeSession::connect(&options, None)
            .await
            .expect("host certificate through its Teleport CA");
        session.stop.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_missing_certificate_authority_line_asks_the_user_to_sign_in_again() {
        let server = test_server_with_certificate(68, 69).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let calls = dir.path().join("calls");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nprintf 'call\\n' >> '{}'\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                calls.display(),
                server.port
            ),
        );
        let route = route(&script, &known_hosts_without_ca(dir.path()));
        let options = ConnectOptions {
            endpoint: Endpoint::new("node.cluster.example.com", 22),
            username: "alice".into(),
            auth: Auth::Native(NativeAuth {
                method: "keyboard_interactive".into(),
                identity: None,
                helper: asking_helper(dir.path()),
                environment: Vec::new(),
                lease: std::sync::Arc::new(()),
                cancel: tokio_util::sync::CancellationToken::new(),
            }),
            pinned: vec![server.public.clone()],
            connect_timeout: Duration::from_secs(10),
            keepalive: None,
            teleport: Some(route),
        };
        let error = match crate::native::NativeSession::connect(&options, None).await {
            Ok(_) => panic!("a certificate pin without a CA line must fail"),
            Err(error) => error,
        };
        let text = error.to_string();
        assert!(
            text.contains("Sign in to the Teleport cluster again"),
            "expected a sign-in error, got {text}"
        );
        // The probe ran once. Without a CA line OpenSSH never starts.
        assert_eq!(
            std::fs::read_to_string(&calls)
                .expect("calls")
                .lines()
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_certificate_authority_that_did_not_sign_the_certificate_asks_the_user_to_sign_in_again(
    ) {
        let server = test_server_with_certificate(71, 72).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let calls = dir.path().join("calls");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nprintf 'call\\n' >> '{}'\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                calls.display(),
                server.port
            ),
        );
        // The file has a CA line for this host, but its key did not sign the
        // certificate the node presented. Removing the key comparison would
        // write this wrong CA and start OpenSSH.
        let route = route(&script, &known_hosts_with_ca(dir.path(), 73));
        let options = ConnectOptions {
            endpoint: Endpoint::new("node.cluster.example.com", 22),
            username: "alice".into(),
            auth: Auth::Native(NativeAuth {
                method: "keyboard_interactive".into(),
                identity: None,
                helper: asking_helper(dir.path()),
                environment: Vec::new(),
                lease: std::sync::Arc::new(()),
                cancel: tokio_util::sync::CancellationToken::new(),
            }),
            pinned: vec![server.public.clone()],
            connect_timeout: Duration::from_secs(10),
            keepalive: None,
            teleport: Some(route),
        };
        let error = match crate::native::NativeSession::connect(&options, None).await {
            Ok(_) => panic!("a certificate pin with a different CA key must fail"),
            Err(error) => error,
        };
        let text = error.to_string();
        assert!(
            text.contains("Sign in to the Teleport cluster again"),
            "expected a sign-in error, got {text}"
        );
        // Only the probe ran. OpenSSH never starts with a non-matching CA.
        assert_eq!(
            std::fs::read_to_string(&calls)
                .expect("calls")
                .lines()
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_wrong_pin_is_rejected_before_authentication() {
        let server = test_server().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let calls = dir.path().join("calls");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\nprintf 'call\\n' >> '{}'\nexec 3<>/dev/tcp/127.0.0.1/{}\ncat <&3 &\ncat >&3\nwait\n",
                calls.display(),
                server.port
            ),
        );
        let route = route(&script, &known_hosts(dir.path()));
        let other = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[62; 32]),
        );
        let wrong =
            PinnedHostKey::from_openssh_line(&other.public_key().to_openssh().expect("public key"))
                .expect("pin");
        let options = ConnectOptions {
            endpoint: Endpoint::new("node.cluster.example.com", 22),
            username: "alice".into(),
            auth: Auth::Native(NativeAuth {
                method: "auto".into(),
                identity: None,
                helper: dir.path().join("askpass"),
                environment: Vec::new(),
                lease: std::sync::Arc::new(()),
                cancel: tokio_util::sync::CancellationToken::new(),
            }),
            pinned: vec![wrong],
            connect_timeout: Duration::from_secs(10),
            keepalive: None,
            teleport: Some(route),
        };
        let error = match crate::native::NativeSession::connect(&options, None).await {
            Ok(_) => panic!("wrong pin must fail"),
            Err(error) => error,
        };
        match error {
            SshError::HostKeyChanged { observed, .. } => {
                assert_eq!(observed.public_key_base64, server.public.public_key_base64);
            }
            other => panic!("expected HostKeyChanged, got {other:?}"),
        }
        // The probe ran once. Authentication never started, so ssh never
        // spawned a second tsh through ProxyCommand.
        assert_eq!(
            std::fs::read_to_string(&calls)
                .expect("calls")
                .lines()
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_hung_tsh_is_killed_at_the_probe_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let script = write_script(
            dir.path(),
            &format!(
                "#!/bin/bash\necho $$ > '{}'\nsleep 300\n",
                pid_file.display()
            ),
        );
        let route = route(&script, &known_hosts(dir.path()));
        let error = probe_host_key_teleport(
            &Endpoint::new("node.cluster.example.com", 22),
            "alice",
            Duration::from_millis(300),
            &route,
        )
        .await
        .expect_err("timeout");
        assert!(matches!(error, SshError::ConnectTimeout));
        let pid = std::fs::read_to_string(&pid_file)
            .expect("pid")
            .trim()
            .to_owned();
        for _ in 0..40 {
            if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("fake tsh {pid} is still running");
    }
}
