//! Teleport `tsh` binary management: discovery, verified install, and update
//! checks. Login, sessions, routes, and host-key pinning are separate modules.
//!
//! A download only starts after the user enables Teleport and asks to install.
//! Every archive needs a matching SHA256 and remains in a private temporary
//! directory until the final binary is ready to replace the previous one.

use std::{
    ffi::OsStr,
    fs,
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use reqwest::Client;
use selai_domain::ErrorCode;
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{Manager, State};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

use crate::{dto::CommandError, service::Services, AppState};

/// Official release feed. Tests replace it with a wiremock URL.
const TELEPORT_RELEASES_API: &str = "https://api.github.com/repos/gravitational/teleport/releases";
/// Official binary CDN root. Tests replace it with a wiremock URL.
const TELEPORT_CDN_BASE: &str = "https://cdn.teleport.dev";
const ENABLED_KEY: &str = "teleport.enabled";
const UPDATE_MODE_KEY: &str = "teleport.updateMode";
const CUSTOM_PATH_KEY: &str = "teleport.binaryPath";
const MAX_RELEASES_BYTES: usize = 2 * 1024 * 1024;
const RELEASES_PER_PAGE: usize = 100;
/// A page of prereleases must not hide the latest stable release.
const MAX_RELEASE_PAGES: usize = 5;
const MAX_CHECKSUM_BYTES: usize = 8 * 1024;
const MAX_ARCHIVE_BYTES: usize = 300 * 1024 * 1024;
const MAX_DETAILS_CHARS: usize = 8 * 1024;
const MIN_RELEASE_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const BACKGROUND_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// A broken or hung `tsh` must never keep a vault lock waiting.
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const VERSION_PROBE_POLL: Duration = Duration::from_millis(25);
/// `ETXTBSY` can outlive the stage-and-rename of a freshly installed `tsh`, so
/// each spawn gets three attempts 50 ms apart. Every other spawn error is
/// returned at once.
const SPAWN_ATTEMPTS: u32 = 3;
const SPAWN_RETRY_DELAY: Duration = Duration::from_millis(50);

// ---- views and settings -----------------------------------------------------

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeleportStatus {
    enabled: bool,
    update_mode: &'static str,
    custom_path: Option<String>,
    managed_path: String,
    platform: String,
    supported: bool,
    support_message: Option<String>,
    binary: Option<TeleportBinaryView>,
    recommended_version: Option<String>,
    latest_published_at: Option<String>,
    update_available: bool,
    auto_update_ready: bool,
    last_check_at_ms: Option<i64>,
    last_error: Option<String>,
    last_details: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TeleportBinaryView {
    path: String,
    source: &'static str,
    version: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TeleportSettingsInput {
    enabled: Option<bool>,
    update_mode: Option<String>,
    custom_path: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateMode {
    Auto,
    Manual,
}

impl UpdateMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TeleportSettings {
    enabled: bool,
    update_mode: UpdateMode,
    custom_path: Option<String>,
}

// ---- platform ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Platform {
    os: &'static str,
    arch: &'static str,
}

impl Platform {
    fn is_windows(self) -> bool {
        self.os == "windows"
    }

    fn label(self) -> String {
        format!("{}/{}", self.os, self.arch)
    }
}

#[derive(Clone, Debug)]
enum PlatformSupport {
    Supported(Platform),
    Unsupported { label: String, message: String },
}

fn detect_platform(os: &str, arch: &str) -> PlatformSupport {
    let os_token = match os {
        "linux" => "linux",
        "macos" => "darwin",
        "windows" => "windows",
        _ => return PlatformSupport::Unsupported {
            label: format!("{os}/{arch}"),
            message:
                "This computer's operating system is not supported by the official Teleport client; install tsh manually and set its path."
                    .into(),
        },
    };
    let arch_token =
        match arch {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => return PlatformSupport::Unsupported {
                label: format!("{os}/{arch}"),
                message:
                    "This computer's architecture is not supported by the official Teleport client; install tsh manually and set its path."
                        .into(),
            },
        };
    if os_token == "windows" && arch_token == "arm64" {
        return PlatformSupport::Unsupported {
            label: format!("{os_token}/{arch_token}"),
            message: "Teleport does not publish a Windows ARM64 client; install tsh manually and set its path.".into(),
        };
    }
    PlatformSupport::Supported(Platform {
        os: os_token,
        arch: arch_token,
    })
}

fn archive_name(version: &Version, platform: Platform) -> String {
    if platform.is_windows() {
        format!("teleport-v{version}-windows-amd64-bin.zip")
    } else {
        format!(
            "teleport-v{version}-{}-{}-bin.tar.gz",
            platform.os, platform.arch
        )
    }
}

fn expected_member(version: &Version, platform: Platform) -> String {
    if platform.is_windows() {
        format!("teleport-v{version}-windows-amd64-bin/tsh.exe")
    } else {
        "teleport/tsh".into()
    }
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "tsh.exe"
    } else {
        "tsh"
    }
}

fn previous_binary_name() -> &'static str {
    if cfg!(windows) {
        "tsh.exe.previous"
    } else {
        "tsh.previous"
    }
}

fn version_request(name: &str) -> Command {
    let mut command = Command::new(name);
    command.arg("version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
}

fn parse_tsh_version(output: &str) -> Option<Version> {
    output.split_whitespace().find_map(|token| {
        let token = token
            .trim_start_matches('v')
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '+');
        Version::parse(token).ok()
    })
}

/// Runs one `tsh` spawn, retrying only while the kernel reports the binary is
/// still open for writing. Attempts are bounded so a real `ETXTBSY` becomes an
/// error instead of a hang.
fn spawn_with_busy_retry(command: &mut Command) -> std::io::Result<Child> {
    spawn_with_retry(|| command.spawn())
}

/// The retry loop behind `spawn_with_busy_retry`. The spawn call is a parameter
/// so a test can count attempts and return its own error without a real `tsh`.
fn spawn_with_retry(mut spawn: impl FnMut() -> std::io::Result<Child>) -> std::io::Result<Child> {
    let mut attempt = 1;
    loop {
        match spawn() {
            Ok(child) => return Ok(child),
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && attempt < SPAWN_ATTEMPTS =>
            {
                attempt += 1;
                std::thread::sleep(SPAWN_RETRY_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}

fn probe_version(path: &Path) -> Option<String> {
    let mut command = version_request(&path.display().to_string());
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = spawn_with_busy_retry(&mut command).ok()?;
    let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let output = child.wait_with_output().ok()?;
                return parse_tsh_version(&String::from_utf8_lossy(&output.stdout))
                    .map(|version| version.to_string());
            }
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(VERSION_PROBE_POLL),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

// ---- discovery --------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct FoundBinary {
    pub(crate) path: PathBuf,
    pub(crate) source: &'static str,
}

/// The session module needs the same discovery order but does not need the
/// internal settings type.
pub(crate) enum TshResolution {
    Disabled,
    Missing,
    Found(PathBuf),
}

fn parse_version_token(raw: &str) -> Option<Version> {
    Version::parse(raw.trim().trim_start_matches('v')).ok()
}

fn validate_custom_path(raw: &str) -> Result<PathBuf, CommandError> {
    if raw.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return Err(invalid(
            "The custom tsh path contains an invalid character; remove the line break and save the path again.",
        ));
    }
    let path = Path::new(raw.trim());
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(invalid(
            "The custom tsh path must be absolute; enter a full path such as /usr/local/bin/tsh.",
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(invalid(
            "The custom tsh path must not contain parent directory segments; enter a path without '..'.",
        ));
    }
    Ok(path.to_path_buf())
}

fn find_on_path(path_env: Option<&OsStr>) -> Option<PathBuf> {
    let path_env = path_env?;
    std::env::split_paths(path_env)
        .map(|directory| directory.join(binary_name()))
        .find(|candidate| candidate.is_file())
}

pub(crate) fn discover_binary(
    settings: &TeleportSettings,
    data_dir: &Path,
    path_env: Option<&OsStr>,
) -> Option<FoundBinary> {
    if let Some(raw) = settings.custom_path.as_deref() {
        if let Ok(path) = validate_custom_path(raw) {
            if path.is_file() {
                return Some(FoundBinary {
                    path,
                    source: "custom",
                });
            }
        }
    }
    let managed = data_dir.join("teleport").join(binary_name());
    if managed.is_file() {
        return Some(FoundBinary {
            path: managed,
            source: "managed",
        });
    }
    find_on_path(path_env).map(|path| FoundBinary {
        path,
        source: "path",
    })
}

// ---- release metadata -------------------------------------------------------

#[derive(Clone, Debug)]
struct LatestRelease {
    version: Version,
    published_at: Option<String>,
    published_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    published_at: Option<String>,
}

fn release_info(release: &GithubRelease) -> Option<LatestRelease> {
    if release.draft || release.prerelease {
        return None;
    }
    let version = Version::parse(release.tag_name.trim_start_matches('v')).ok()?;
    if !version.pre.is_empty() {
        return None;
    }
    let published_ms = release.published_at.as_deref().and_then(parse_github_time);
    Some(LatestRelease {
        version,
        published_at: release.published_at.clone(),
        published_ms,
    })
}

fn select_latest(releases: &[GithubRelease]) -> Option<LatestRelease> {
    releases
        .iter()
        .filter_map(release_info)
        .max_by(|a, b| a.version.cmp_precedence(&b.version))
}

fn select_auto_eligible(releases: &[GithubRelease], now_ms: i64) -> Option<LatestRelease> {
    releases
        .iter()
        .filter_map(release_info)
        .filter(|release| auto_eligible(release, now_ms))
        .max_by(|a, b| a.version.cmp_precedence(&b.version))
}

fn auto_eligible(release: &LatestRelease, now_ms: i64) -> bool {
    release
        .published_ms
        .is_some_and(|published| now_ms.saturating_sub(published) >= MIN_RELEASE_AGE_MS)
}

/// GitHub returns `2006-01-02T15:04:05Z`. Parse only that exact UTC form.
fn parse_github_time(value: &str) -> Option<i64> {
    let value = value.strip_suffix('Z')?;
    let (date, time) = value.split_once('T')?;
    let mut date = date.split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: u32 = date.next()?.parse().ok()?;
    let day: u32 = date.next()?.parse().ok()?;
    let mut time = time.split(':');
    let hour: i64 = time.next()?.parse().ok()?;
    let minute: i64 = time.next()?.parse().ok()?;
    let second: i64 = time.next()?.split('.').next()?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second.min(59)) * 1_000)
}

pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = i64::from((month + 9) % 12);
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_checksum(text: &str) -> Option<String> {
    let first = text.lines().next()?.split_whitespace().next()?;
    if first.len() == 64 && first.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(first.to_ascii_lowercase())
    } else {
        None
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ---- archive safety ---------------------------------------------------------

fn validate_archive_members(entries: &[String]) -> Result<(), CommandError> {
    for entry in entries {
        let name = entry.trim_end_matches('/').replace('\\', "/");
        if name.is_empty() {
            continue;
        }
        let absolute = name.starts_with('/')
            || name
                .as_bytes()
                .get(1)
                .is_some_and(|colon| *colon == b':' && name.as_bytes()[0].is_ascii_alphabetic());
        if absolute || name.split('/').any(|part| part == "..") {
            return Err(error(
                "The Teleport archive contains an unsafe path; download it again from the official Teleport release page.",
            ));
        }
    }
    Ok(())
}

fn validate_archive_types(listing: &str) -> Result<(), CommandError> {
    for line in listing.lines() {
        match line.chars().next() {
            Some('-' | 'd') | None => {}
            Some(_) => {
                return Err(error(
                    "The Teleport archive contains an unsafe entry type; download it again from the official Teleport release page.",
                ))
            }
        }
    }
    Ok(())
}

/// Windows PowerShell prints one line per ZIP entry as `<kind>\t<name>`.
/// `F` and `D` are a regular file and a directory; every other kind (link,
/// device, and so on) is rejected before `Expand-Archive` runs.
#[cfg(any(windows, test))]
fn validate_zip_listing(listing: &str) -> Result<Vec<String>, CommandError> {
    let mut entries = Vec::new();
    for line in listing.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((kind, name)) = line.split_once('\t') else {
            return Err(error(
                "The Teleport archive could not be inspected; download it again from the official Teleport release page.",
            ));
        };
        match kind {
            "F" | "D" => entries.push(name.to_owned()),
            _ => {
                return Err(error(
                    "The Teleport archive contains an unsafe entry type; download it again from the official Teleport release page.",
                ))
            }
        }
    }
    Ok(entries)
}

#[cfg(unix)]
fn validate_archive(archive: &Path) -> Result<Vec<String>, CommandError> {
    let entries = archive_members(archive)?;
    validate_archive_members(&entries)?;
    let listing = Command::new("tar")
        .arg("-tvzf")
        .arg(archive)
        .output()
        .map_err(|_| {
            error(
                "Could not run the system tar to inspect the Teleport archive; install tsh manually and set its path.",
            )
        })?;
    if !listing.status.success() {
        return Err(error(
            "The Teleport archive could not be inspected; download it again from the official Teleport release page.",
        ));
    }
    validate_archive_types(&String::from_utf8_lossy(&listing.stdout))?;
    Ok(entries)
}

#[cfg(windows)]
fn validate_archive(archive: &Path) -> Result<Vec<String>, CommandError> {
    // archive_members rejects anything that is not a regular file or a
    // directory before PowerShell expands the ZIP.
    let entries = archive_members(archive)?;
    validate_archive_members(&entries)?;
    Ok(entries)
}

#[cfg(unix)]
fn archive_members(archive: &Path) -> Result<Vec<String>, CommandError> {
    let output = Command::new("tar")
        .arg("-tzf")
        .arg(archive)
        .output()
        .map_err(|_| {
            error(
                "Could not run the system tar to read the Teleport archive; install tsh manually and set its path.",
            )
        })?;
    if !output.status.success() {
        return Err(error(
            "The Teleport archive could not be read; download it again from the official Teleport release page.",
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect())
}

#[cfg(unix)]
fn extract_archive(archive: &Path, destination: &Path) -> Result<(), CommandError> {
    let status = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(destination)
        .status()
        .map_err(|_| {
            error(
                "Could not run the system tar to extract the Teleport archive; install tsh manually and set its path.",
            )
        })?;
    if !status.success() {
        return Err(error(
            "The Teleport archive could not be extracted; download it again from the official Teleport release page.",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn powershell_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(windows)]
fn run_powershell(script: &str) -> Result<String, CommandError> {
    use std::os::windows::process::CommandExt;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x08000000)
        .output()
        .map_err(|_| {
            error(
                "Could not run PowerShell to read the Teleport archive; install tsh manually and set its path.",
            )
        })?;
    if !output.status.success() {
        return Err(error(
            "The Teleport archive could not be read; download it again from the official Teleport release page.",
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(windows)]
fn archive_members(archive: &Path) -> Result<Vec<String>, CommandError> {
    let script = format!(
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
         $zip=[System.IO.Compression.ZipFile]::OpenRead({}); \
         $zip.Entries | ForEach-Object {{ \
           $type='F'; \
           if ($_.FullName.EndsWith('/') -or (($_.ExternalAttributes -band 0x10) -ne 0)) {{ $type='D' }} \
           else {{ \
             $mode=($_.ExternalAttributes -shr 16) -band 0xF000; \
             if (($mode -ne 0) -and ($mode -ne 0x8000)) {{ $type='X' }} \
           }}; \
           Write-Output ($type + [char]9 + $_.FullName) }}; $zip.Dispose()",
        powershell_literal(&archive.display().to_string())
    );
    validate_zip_listing(&run_powershell(&script)?)
}

#[cfg(windows)]
fn extract_archive(archive: &Path, destination: &Path) -> Result<(), CommandError> {
    let script = format!(
        "Expand-Archive -LiteralPath {} -DestinationPath {} -Force",
        powershell_literal(&archive.display().to_string()),
        powershell_literal(&destination.display().to_string())
    );
    run_powershell(&script).map(|_| ())
}

// ---- install ----------------------------------------------------------------

/// A validated custom path that exists is the binary Selai runs, even when a
/// managed copy is also present. A managed install would not replace it.
fn active_custom_binary(settings: &TeleportSettings) -> Option<PathBuf> {
    settings
        .custom_path
        .as_deref()
        .and_then(|raw| validate_custom_path(raw).ok())
        .filter(|path| path.is_file())
}

fn private_dir(path: &Path) -> Result<(), CommandError> {
    fs::create_dir_all(path).map_err(|_| {
        error("Could not create the Teleport data folder; check that the disk is writable and try again.")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| {
            error("Could not protect the Teleport data folder; check the folder permissions and try again.")
        })?;
    }
    Ok(())
}

fn replace_with_rollback(final_path: &Path, staged: &Path, backup: &Path) -> std::io::Result<()> {
    let had_previous = final_path.exists();
    if had_previous {
        if backup.exists() {
            fs::remove_file(backup)?;
        }
        fs::rename(final_path, backup)?;
    }
    match fs::rename(staged, final_path) {
        Ok(()) => Ok(()),
        Err(install_error) => {
            if had_previous {
                let _ = fs::rename(backup, final_path);
            }
            Err(install_error)
        }
    }
}

fn recover_previous(directory: &Path) {
    let final_path = directory.join(binary_name());
    let backup = directory.join(previous_binary_name());
    if !final_path.exists() && backup.is_file() {
        let _ = fs::rename(backup, final_path);
    }
}

fn stage_binary(
    data_dir: &Path,
    platform: Platform,
    version: &Version,
    archive_file_name: &str,
    archive: &[u8],
    expected_sha256: &str,
) -> Result<(PathBuf, String), Box<(CommandError, String)>> {
    let mut details = String::new();
    let result = install_archive(
        data_dir,
        platform,
        version,
        archive_file_name,
        archive,
        expected_sha256,
        &mut details,
    );
    match result {
        Ok(path) => Ok((path, details)),
        Err(err) => Err(Box::new((err, details))),
    }
}

fn install_archive(
    data_dir: &Path,
    platform: Platform,
    version: &Version,
    archive_file_name: &str,
    archive: &[u8],
    expected_sha256: &str,
    details: &mut String,
) -> Result<PathBuf, CommandError> {
    let directory = data_dir.join("teleport");
    private_dir(&directory)?;
    let temporary = tempfile::Builder::new()
        .prefix(".teleport-install-")
        .tempdir_in(&directory)
        .map_err(|_| {
            error(
                "Could not create a private Teleport install folder; check that the disk is writable and try again.",
            )
        })?;
    let archive_path = temporary.path().join(archive_file_name);
    fs::write(&archive_path, archive).map_err(|_| {
        error("Could not write the Teleport archive to disk; check that the disk is writable and try again.")
    })?;

    let actual = sha256_hex(archive);
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(error(
            "The Teleport checksum did not match and the installed binary was not changed; try the install again.",
        ));
    }
    details.push_str("SHA256 verified.\n");

    let entries = validate_archive(&archive_path)?;
    details.push_str(&format!("Archive contains {} entries.\n", entries.len()));
    let member = expected_member(version, platform);
    if !entries.iter().any(|entry| {
        entry.trim_end_matches('/').trim_start_matches("./") == member.trim_start_matches("./")
    }) {
        return Err(error(
            "The Teleport archive does not contain tsh; use the official Teleport archive for your platform.",
        ));
    }

    extract_archive(&archive_path, temporary.path())?;
    details.push_str(&format!("Extracted {member}.\n"));
    let source = temporary.path().join(&member);
    let root = temporary.path().canonicalize().map_err(|_| {
        error("Could not inspect the Teleport install folder; try the install again.")
    })?;
    let source = source.canonicalize().map_err(|_| {
        error(
            "The Teleport archive did not produce tsh; download it again from the official Teleport release page.",
        )
    })?;
    if !source.starts_with(&root) {
        return Err(error(
            "The Teleport archive contains an unsafe path; download it again from the official Teleport release page.",
        ));
    }
    let metadata = fs::metadata(&source)
        .map_err(|_| error("Could not inspect the extracted tsh file; try the install again."))?;
    if !metadata.is_file() {
        return Err(error(
            "The Teleport archive did not produce a regular tsh file; download it again from the official Teleport release page.",
        ));
    }

    let staged = directory.join(format!(
        ".tsh-stage-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    let write_result = (|| -> Result<(), CommandError> {
        let mut source_file = fs::File::open(&source)
            .map_err(|_| error("Could not read the extracted tsh file; try the install again."))?;
        let mut staged_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(|_| error("Could not create the staged tsh file; try the install again."))?;
        std::io::copy(&mut source_file, &mut staged_file).map_err(|_| {
            error("Could not copy tsh into the Teleport data folder; check free disk space and try the install again.")
        })?;
        staged_file
            .sync_all()
            .map_err(|_| error("Could not flush the staged tsh file; try the install again."))?;
        drop(staged_file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).map_err(|_| {
                error("Could not make the staged tsh file executable; try the install again.")
            })?;
        }
        replace_with_rollback(
            &directory.join(binary_name()),
            &staged,
            &directory.join(previous_binary_name()),
        )
        .map_err(|_| error("Could not replace the installed tsh binary; try the install again."))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    write_result?;
    details.push_str(&format!(
        "Installed tsh {version} at {}.\n",
        directory.join(binary_name()).display()
    ));
    Ok(directory.join(binary_name()))
}

// ---- service ----------------------------------------------------------------

#[derive(Clone)]
struct Endpoints {
    releases_api: String,
    cdn_base: String,
}

impl Endpoints {
    fn production() -> Self {
        Self {
            releases_api: TELEPORT_RELEASES_API.to_owned(),
            cdn_base: TELEPORT_CDN_BASE.to_owned(),
        }
    }
}

#[derive(Debug, Default)]
struct RuntimeState {
    latest: Option<LatestRelease>,
    last_check_at_ms: Option<i64>,
    last_error: Option<String>,
    last_details: Option<String>,
}

#[derive(Clone)]
pub struct TeleportService {
    data_dir: PathBuf,
    endpoints: Endpoints,
    http: Client,
    platform: PlatformSupport,
    runtime: Arc<StdMutex<RuntimeState>>,
    operation: Arc<AsyncMutex<()>>,
}

impl TeleportService {
    pub fn new(data_dir: PathBuf) -> Self {
        let http = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("Selai/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self::build(
            data_dir,
            Endpoints::production(),
            http,
            detect_platform(std::env::consts::OS, std::env::consts::ARCH),
        )
    }

    fn build(
        data_dir: PathBuf,
        endpoints: Endpoints,
        http: Client,
        platform: PlatformSupport,
    ) -> Self {
        Self {
            data_dir,
            endpoints,
            http,
            platform,
            runtime: Arc::new(StdMutex::new(RuntimeState::default())),
            operation: Arc::new(AsyncMutex::new(())),
        }
    }

    #[cfg(test)]
    fn for_test(data_dir: PathBuf, endpoints: Endpoints, platform: Platform) -> Self {
        Self::build(
            data_dir,
            endpoints,
            Client::new(),
            PlatformSupport::Supported(platform),
        )
    }

    fn teleport_dir(&self) -> PathBuf {
        self.data_dir.join("teleport")
    }

    /// Login, status, and logout resolve tsh exactly like the install card:
    /// custom path, managed copy, then PATH. A disabled toggle never starts a
    /// process.
    pub(crate) fn resolve_tsh(&self, services: &Services) -> Result<TshResolution, CommandError> {
        resolve_tsh_for(services, &self.data_dir)
    }

    fn require_platform(&self) -> Result<Platform, CommandError> {
        match self.platform {
            PlatformSupport::Supported(platform) => Ok(platform),
            PlatformSupport::Unsupported { ref message, .. } => Err(invalid(message.clone())),
        }
    }

    fn snapshot(&self) -> RuntimeState {
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        RuntimeState {
            latest: runtime.latest.clone(),
            last_check_at_ms: runtime.last_check_at_ms,
            last_error: runtime.last_error.clone(),
            last_details: runtime.last_details.clone(),
        }
    }

    fn clear_last_error(&self) {
        let mut runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        runtime.last_error = None;
        runtime.last_details = None;
    }

    fn store_latest(&self, latest: LatestRelease) {
        let mut runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        runtime.latest = Some(latest);
        runtime.last_check_at_ms = Some(now_ms());
    }

    fn store_details(&self, details: String) {
        let mut runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        runtime.last_error = None;
        runtime.last_details = truncated_details(details);
    }

    fn store_error(&self, err: &CommandError, details: String) {
        let mut runtime = self
            .runtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        runtime.last_error = Some(err.message.clone());
        runtime.last_details = truncated_details(details);
    }

    fn status(&self, settings: &TeleportSettings) -> TeleportStatus {
        let runtime = self.snapshot();
        let supported = matches!(self.platform, PlatformSupport::Supported(_));
        let (label, support_message) = match &self.platform {
            PlatformSupport::Supported(platform) => (platform.label(), None),
            PlatformSupport::Unsupported { label, message } => {
                (label.clone(), Some(message.clone()))
            }
        };
        let mut binary = None;
        if settings.enabled && supported {
            let directory = self.teleport_dir();
            recover_previous(&directory);
            let path_env = std::env::var_os("PATH");
            if let Some(found) = discover_binary(settings, &self.data_dir, path_env.as_deref()) {
                let version = probe_version(&found.path);
                binary = Some(TeleportBinaryView {
                    path: found.path.display().to_string(),
                    source: found.source,
                    version,
                });
            }
        }
        let installed = binary
            .as_ref()
            .and_then(|binary| binary.version.as_deref())
            .and_then(parse_version_token);
        let latest = runtime.latest.as_ref();
        let update_available = binary.is_some()
            && latest.is_some_and(|latest| match &installed {
                Some(installed) => latest.version.cmp_precedence(installed).is_gt(),
                None => true,
            });
        let auto_update_ready = latest.is_some_and(|latest| auto_eligible(latest, now_ms()));
        TeleportStatus {
            enabled: settings.enabled,
            update_mode: settings.update_mode.as_str(),
            custom_path: settings.custom_path.clone(),
            managed_path: self
                .teleport_dir()
                .join(binary_name())
                .display()
                .to_string(),
            platform: label,
            supported,
            support_message,
            binary,
            recommended_version: latest.map(|latest| latest.version.to_string()),
            latest_published_at: latest.and_then(|latest| latest.published_at.clone()),
            update_available,
            auto_update_ready,
            last_check_at_ms: runtime.last_check_at_ms,
            last_error: runtime.last_error,
            last_details: runtime.last_details,
        }
    }

    async fn check(
        &self,
        settings: &TeleportSettings,
        drain: &CancellationToken,
    ) -> Result<TeleportStatus, CommandError> {
        let _operation = self.operation.lock().await;
        if !settings.enabled {
            return Ok(self.status(settings));
        }
        self.clear_last_error();
        let mut details = String::new();
        match self.check_inner(settings, drain, &mut details).await {
            Ok(()) => {
                self.store_details(details);
                Ok(self.status(settings))
            }
            Err(err) => {
                self.store_error(&err, details);
                Err(err)
            }
        }
    }

    async fn check_inner(
        &self,
        settings: &TeleportSettings,
        drain: &CancellationToken,
        details: &mut String,
    ) -> Result<(), CommandError> {
        let platform = self.require_platform()?;
        let releases = self.fetch_releases(drain, details).await?;
        let latest = select_latest(&releases).ok_or_else(|| {
            error("Teleport has no published release right now; try again later.")
        })?;
        details.push_str(&format!(
            "Latest stable Teleport release is {} published {}.\n",
            latest.version,
            latest.published_at.as_deref().unwrap_or("unknown")
        ));
        self.store_latest(latest);
        if settings.update_mode == UpdateMode::Auto {
            let Some(candidate) = select_auto_eligible(&releases, now_ms()) else {
                details.push_str("No automatic update is older than seven days.\n");
                return Ok(());
            };
            let directory = self.teleport_dir();
            recover_previous(&directory);
            let path_env = std::env::var_os("PATH");
            let Some(found) = discover_binary(settings, &self.data_dir, path_env.as_deref()) else {
                return Ok(());
            };
            let installed = probe_version(&found.path);
            let should_update = installed
                .as_deref()
                .and_then(parse_version_token)
                .is_some_and(|installed| candidate.version.cmp_precedence(&installed).is_gt());
            if should_update {
                details.push_str(&format!(
                    "Installing Teleport {} automatically.\n",
                    candidate.version
                ));
                self.install_inner(
                    settings,
                    Some(&candidate.version.to_string()),
                    platform,
                    drain,
                    details,
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn install(
        &self,
        settings: &TeleportSettings,
        version: Option<&str>,
        drain: &CancellationToken,
    ) -> Result<TeleportStatus, CommandError> {
        let _operation = self.operation.lock().await;
        if !settings.enabled {
            return Err(invalid("Enable SSH via Teleport before installing tsh."));
        }
        self.clear_last_error();
        let mut details = String::new();
        let result = async {
            let platform = self.require_platform()?;
            self.install_inner(settings, version, platform, drain, &mut details)
                .await
        }
        .await;
        match result {
            Ok(_) => {
                self.store_details(details);
                Ok(self.status(settings))
            }
            Err(err) => {
                self.store_error(&err, details);
                Err(err)
            }
        }
    }

    async fn install_inner(
        &self,
        settings: &TeleportSettings,
        version: Option<&str>,
        platform: Platform,
        drain: &CancellationToken,
        details: &mut String,
    ) -> Result<PathBuf, CommandError> {
        if let Some(custom) = active_custom_binary(settings) {
            return Err(error(format!(
                "The custom tsh at {} is still in use, so the managed copy was not installed; update it yourself or remove the custom path.",
                custom.display()
            )));
        }
        let version = match version {
            Some(raw) => parse_requested_version(raw)?,
            None => {
                let releases = self.fetch_releases(drain, details).await?;
                let latest = select_latest(&releases).ok_or_else(|| {
                    error("Teleport has no published release right now; try again later.")
                })?;
                self.store_latest(latest.clone());
                latest.version
            }
        };
        let archive_file_name = archive_name(&version, platform);
        let url = format!(
            "{}/{}",
            self.endpoints.cdn_base.trim_end_matches('/'),
            archive_file_name
        );
        details.push_str(&format!("Downloading {url}.\n"));
        let checksum_url = format!("{url}.sha256");
        let checksum = self
            .fetch_bytes(&checksum_url, MAX_CHECKSUM_BYTES, drain, details)
            .await?;
        let expected = parse_checksum(&String::from_utf8_lossy(&checksum))
            .ok_or_else(|| error("The Teleport checksum is invalid; try the install again."))?;
        let archive = self
            .fetch_bytes(&url, MAX_ARCHIVE_BYTES, drain, details)
            .await?;
        if drain.is_cancelled() {
            return Err(download_cancelled());
        }
        let data_dir = self.data_dir.clone();
        let file_name = archive_file_name.clone();
        let staged_version = version.clone();
        let expected_for_stage = expected.clone();
        let staged = tokio::task::spawn_blocking(move || {
            stage_binary(
                &data_dir,
                platform,
                &staged_version,
                &file_name,
                &archive,
                &expected_for_stage,
            )
        })
        .await
        .map_err(|_| error("The Teleport install worker stopped; try the install again."))?;
        match staged {
            Ok((path, staged_details)) => {
                details.push_str(&staged_details);
                Ok(path)
            }
            Err(boxed) => {
                let (err, staged_details) = *boxed;
                details.push_str(&staged_details);
                Err(err)
            }
        }
    }

    async fn fetch_releases(
        &self,
        drain: &CancellationToken,
        details: &mut String,
    ) -> Result<Vec<GithubRelease>, CommandError> {
        let mut releases = Vec::new();
        for page in 1..=MAX_RELEASE_PAGES {
            let url = format!(
                "{}?per_page={RELEASES_PER_PAGE}&page={page}",
                self.endpoints.releases_api
            );
            let bytes = self
                .fetch_bytes(&url, MAX_RELEASES_BYTES, drain, details)
                .await?;
            let page_releases: Vec<GithubRelease> =
                serde_json::from_slice(&bytes).map_err(|_| {
                    error("Teleport returned an invalid release list; try again later.")
                })?;
            let has_stable = page_releases
                .iter()
                .any(|release| release_info(release).is_some());
            let full_page = page_releases.len() >= RELEASES_PER_PAGE;
            releases.extend(page_releases);
            if has_stable || !full_page {
                break;
            }
        }
        Ok(releases)
    }

    async fn fetch_bytes(
        &self,
        url: &str,
        limit: usize,
        drain: &CancellationToken,
        details: &mut String,
    ) -> Result<Vec<u8>, CommandError> {
        let request = self.http.get(url).send();
        let mut response = tokio::select! {
            biased;
            _ = drain.cancelled() => return Err(download_cancelled()),
            response = request => response.map_err(|_| {
                error("Could not reach the Teleport download server; check your network and try again.")
            })?,
        };
        if !response.status().is_success() {
            details.push_str(&format!("GET {url} returned HTTP {}.\n", response.status()));
            return Err(error(format!(
                "The Teleport download failed with HTTP {}; try again later.",
                response.status()
            )));
        }
        let mut body = Vec::new();
        loop {
            let chunk = tokio::select! {
                biased;
                _ = drain.cancelled() => return Err(download_cancelled()),
                chunk = response.chunk() => chunk.map_err(|_| {
                    error("The Teleport download was interrupted; check your network and try again.")
                })?,
            };
            let Some(chunk) = chunk else {
                break;
            };
            if body.len() + chunk.len() > limit {
                return Err(error(
                    "The Teleport download is larger than expected; install tsh manually and set its path.",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        details.push_str(&format!("Downloaded {} bytes from {url}.\n", body.len()));
        Ok(body)
    }
}

fn download_cancelled() -> CommandError {
    error(
        "The vault locked and the Teleport download was cancelled; unlock the vault and try again.",
    )
}

/// Resolves tsh for a caller that only has the vault's data folder. The
/// discovery order stays identical to the install card: custom path, managed
/// copy, then PATH. A disabled toggle never starts a process.
pub(crate) fn resolve_tsh_for(
    services: &Services,
    data_dir: &Path,
) -> Result<TshResolution, CommandError> {
    let settings = load_settings(services)?;
    if !settings.enabled {
        return Ok(TshResolution::Disabled);
    }
    let path_env = std::env::var_os("PATH");
    Ok(discover_binary(&settings, data_dir, path_env.as_deref())
        .map(|found| TshResolution::Found(found.path))
        .unwrap_or(TshResolution::Missing))
}

/// The known_hosts file of the active `tsh` session. `TELEPORT_HOME` changes
/// the tsh state folder; without it the client uses `~/.tsh`.
pub(crate) fn known_hosts_path() -> Result<PathBuf, CommandError> {
    let root = match std::env::var_os("TELEPORT_HOME").filter(|value| !value.is_empty()) {
        Some(value) => PathBuf::from(value),
        None => home_dir()
            .ok_or_else(|| invalid("The home folder is not set; sign in to Teleport again."))?
            .join(".tsh"),
    };
    Ok(root.join("known_hosts"))
}

#[cfg(windows)]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut home = PathBuf::from(drive);
            home.push(path);
            Some(home)
        })
}

#[cfg(not(windows))]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn parse_requested_version(raw: &str) -> Result<Version, CommandError> {
    Version::parse(raw.trim().trim_start_matches('v'))
        .map_err(|_| invalid("Enter the Teleport version in a form like 17.1.0."))
}

fn truncated_details(mut details: String) -> Option<String> {
    if details.trim().is_empty() {
        return None;
    }
    if details.chars().count() > MAX_DETAILS_CHARS {
        details = details.chars().take(MAX_DETAILS_CHARS).collect();
        details.push_str("\n[truncated]\n");
    }
    Some(details)
}

fn now_ms() -> i64 {
    crate::service::now_ms()
}

fn error(message: impl Into<String>) -> CommandError {
    CommandError::new(ErrorCode::Internal, message)
}

fn invalid(message: impl Into<String>) -> CommandError {
    CommandError::new(ErrorCode::InvalidInput, message)
}

// ---- settings ---------------------------------------------------------------

fn load_settings(services: &Services) -> Result<TeleportSettings, CommandError> {
    let db = services.lock_db_pub()?;
    let enabled = matches!(
        db.get_setting(ENABLED_KEY).map_err(|_| storage("read"))?,
        Some(Value::Bool(true))
    );
    let update_mode = match db
        .get_setting(UPDATE_MODE_KEY)
        .map_err(|_| storage("read"))?
    {
        Some(Value::String(mode)) => UpdateMode::parse(&mode).unwrap_or(UpdateMode::Manual),
        _ => UpdateMode::Manual,
    };
    let custom_path = db
        .get_setting(CUSTOM_PATH_KEY)
        .map_err(|_| storage("read"))?
        .and_then(|value| value.as_str().map(str::to_owned))
        .filter(|path| !path.trim().is_empty());
    Ok(TeleportSettings {
        enabled,
        update_mode,
        custom_path,
    })
}

fn save_settings(
    services: &Services,
    input: TeleportSettingsInput,
) -> Result<TeleportSettings, CommandError> {
    let mut db = services.lock_db_pub()?;
    let now = now_ms();
    if let Some(enabled) = input.enabled {
        db.set_setting(ENABLED_KEY, &json!(enabled), now)
            .map_err(|_| storage("write"))?;
    }
    if let Some(mode) = input.update_mode {
        let mode = UpdateMode::parse(&mode)
            .ok_or_else(|| invalid("Choose the Teleport update mode as auto or manual."))?;
        db.set_setting(UPDATE_MODE_KEY, &json!(mode.as_str()), now)
            .map_err(|_| storage("write"))?;
    }
    if let Some(raw) = input.custom_path {
        let value = if raw.trim().is_empty() {
            String::new()
        } else {
            validate_custom_path(&raw)?.display().to_string()
        };
        db.set_setting(CUSTOM_PATH_KEY, &json!(value), now)
            .map_err(|_| storage("write"))?;
    }
    drop(db);
    load_settings(services)
}

fn storage(action: &str) -> CommandError {
    CommandError::new(
        ErrorCode::StorageIo,
        format!("Could not {action} the Teleport settings; reopen Selai and try again."),
    )
}

// ---- commands ---------------------------------------------------------------

#[tauri::command]
pub async fn teleport_status(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
) -> Result<TeleportStatus, CommandError> {
    let settings = {
        let services = state.services()?;
        load_settings(&services)?
    };
    Ok(teleport.status(&settings))
}

#[tauri::command]
pub async fn teleport_settings_set(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    input: TeleportSettingsInput,
) -> Result<TeleportStatus, CommandError> {
    let settings = {
        let services = state.services()?;
        save_settings(&services, input)?
    };
    Ok(teleport.status(&settings))
}

#[tauri::command]
pub async fn teleport_check_update(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
) -> Result<TeleportStatus, CommandError> {
    let (settings, drain) = {
        let services = state.services()?;
        (load_settings(&services)?, services.agent.drain.clone())
    };
    teleport.check(&settings, &drain).await
}

#[tauri::command]
pub async fn teleport_install(
    state: State<'_, AppState>,
    teleport: State<'_, TeleportService>,
    version: Option<String>,
) -> Result<TeleportStatus, CommandError> {
    let (settings, drain) = {
        let services = state.services()?;
        (load_settings(&services)?, services.agent.drain.clone())
    };
    teleport
        .install(&settings, version.as_deref(), &drain)
        .await
}

/// Runs after startup and then every six hours. A locked vault or a disabled
/// toggle causes no request.
pub async fn background_loop(app: tauri::AppHandle) {
    tokio::time::sleep(Duration::from_secs(20)).await;
    loop {
        let (vault_locked, settings, drain) = {
            let state = app.state::<AppState>();
            match state.services() {
                Ok(services) => (
                    false,
                    load_settings(&services).ok(),
                    Some(services.agent.drain.clone()),
                ),
                Err(_) => (true, None, None),
            }
        };
        let delay = if let Some(settings) = settings.filter(|settings| settings.enabled) {
            let teleport = app.state::<TeleportService>().inner().clone();
            if let Some(drain) = drain {
                let _ = teleport.check(&settings, &drain).await;
            }
            BACKGROUND_INTERVAL
        } else if vault_locked {
            // A locked vault is the normal state at startup. Retry soon instead
            // of waiting six hours for the next background window.
            Duration::from_secs(60)
        } else {
            BACKGROUND_INTERVAL
        };
        tokio::time::sleep(delay).await;
    }
}

// ---- tests ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use selai_secrets::MemoryStore;
    use std::sync::Arc;
    use tempfile::TempDir;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    const LINUX: Platform = Platform {
        os: "linux",
        arch: "amd64",
    };

    fn endpoints(server: &MockServer) -> Endpoints {
        Endpoints {
            releases_api: format!("{}/releases", server.uri()),
            cdn_base: server.uri(),
        }
    }

    fn settings(enabled: bool, update_mode: UpdateMode) -> TeleportSettings {
        TeleportSettings {
            enabled,
            update_mode,
            custom_path: None,
        }
    }

    fn releases(published_at: &str, version: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!([{
            "tag_name": format!("v{version}"),
            "draft": false,
            "prerelease": false,
            "published_at": published_at,
        }]))
    }

    fn write_executable(path: &Path, contents: &str) {
        use std::io::Write;
        let directory = path.parent().expect("executable directory");
        let mut staged = tempfile::NamedTempFile::new_in(directory).expect("create binary");
        staged.write_all(contents.as_bytes()).expect("write binary");
        staged.flush().expect("flush binary");
        // Close the file, set the mode, then rename into place so a spawn can
        // never see a half-written or non-executable binary.
        let staged = staged.into_temp_path();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        staged.persist(path).expect("install binary");
    }

    fn write_binary(directory: &Path, contents: &str) -> PathBuf {
        fs::create_dir_all(directory).expect("create directory");
        let path = directory.join(binary_name());
        write_executable(&path, contents);
        path
    }

    #[cfg(unix)]
    fn tarball(version: &str) -> Vec<u8> {
        let staging = TempDir::new().expect("staging");
        let teleport = staging.path().join("teleport");
        fs::create_dir(&teleport).expect("teleport folder");
        write_executable(
            &teleport.join("tsh"),
            &format!("#!/bin/sh\necho 'Teleport v{version} git:v{version}'\n"),
        );
        let archive = staging.path().join("teleport.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .args(["-C"])
            .arg(staging.path())
            .arg("teleport")
            .status()
            .expect("tar");
        assert!(status.success());
        fs::read(archive).expect("archive")
    }

    #[test]
    fn maps_platforms_to_teleport_archives_and_rejects_windows_arm() {
        let linux = match detect_platform("linux", "x86_64") {
            PlatformSupport::Supported(platform) => platform,
            other => panic!("{other:?}"),
        };
        assert_eq!(linux.label(), "linux/amd64");
        let version = Version::parse("17.1.0").expect("version");
        assert_eq!(
            archive_name(&version, linux),
            "teleport-v17.1.0-linux-amd64-bin.tar.gz"
        );
        let mac = match detect_platform("macos", "aarch64") {
            PlatformSupport::Supported(platform) => platform,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            archive_name(&version, mac),
            "teleport-v17.1.0-darwin-arm64-bin.tar.gz"
        );
        let windows = match detect_platform("windows", "x86_64") {
            PlatformSupport::Supported(platform) => platform,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            archive_name(&version, windows),
            "teleport-v17.1.0-windows-amd64-bin.zip"
        );
        match detect_platform("windows", "aarch64") {
            PlatformSupport::Unsupported { message, .. } => {
                assert!(message.contains("Windows ARM64"));
                assert!(message.contains("set its path"));
            }
            other => panic!("{other:?}"),
        }
        match detect_platform("plan9", "x86_64") {
            PlatformSupport::Unsupported { message, .. } => {
                assert!(message.contains("install tsh manually and set its path"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_checksums_and_tsh_version_output() {
        let hash = "a".repeat(64);
        assert_eq!(
            parse_checksum(&format!(
                "{hash}  teleport-v17.1.0-linux-amd64-bin.tar.gz\n"
            )),
            Some(hash.clone())
        );
        assert!(parse_checksum("abc  file").is_none());
        assert_eq!(
            parse_tsh_version("Teleport v17.1.0 git:v17.1.0-0-gabcdef go:go1.24"),
            Version::parse("17.1.0").ok()
        );
        assert!(parse_tsh_version("no version here").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn probe_version_gives_up_on_a_hung_tsh() {
        let dir = TempDir::new().expect("dir");
        let path = write_binary(dir.path(), "#!/bin/sh\nexec sleep 30\n");
        let started = Instant::now();
        assert!(probe_version(&path).is_none());
        assert!(
            started.elapsed() < VERSION_PROBE_TIMEOUT + Duration::from_secs(1),
            "probe returned after {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn spawn_retry_calls_spawn_three_times_while_the_binary_is_busy() {
        let calls = std::cell::Cell::new(0);
        let error = spawn_with_retry(|| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::new(
                std::io::ErrorKind::ExecutableFileBusy,
                "binary is busy",
            ))
        })
        .expect_err("every attempt stays busy");
        assert_eq!(calls.get(), SPAWN_ATTEMPTS);
        assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
    }

    #[test]
    fn spawn_retry_returns_the_busy_error_from_the_third_call() {
        let calls = std::cell::Cell::new(0);
        let error = spawn_with_retry(|| {
            let attempt = calls.get() + 1;
            calls.set(attempt);
            Err(std::io::Error::new(
                std::io::ErrorKind::ExecutableFileBusy,
                format!("busy attempt {attempt}"),
            ))
        })
        .expect_err("every attempt stays busy");
        assert_eq!(calls.get(), SPAWN_ATTEMPTS);
        assert_eq!(error.to_string(), "busy attempt 3");
    }

    #[test]
    fn spawn_retry_calls_spawn_once_for_a_non_busy_error() {
        let calls = std::cell::Cell::new(0);
        let error = spawn_with_retry(|| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "binary is missing",
            ))
        })
        .expect_err("a non-busy error is not retried");
        assert_eq!(calls.get(), 1);
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn spawn_retry_fails_a_missing_binary_without_the_retry_delay() {
        let dir = TempDir::new().expect("dir");
        let missing = dir.path().join("missing-tsh");
        let mut command = Command::new(missing);
        let started = Instant::now();

        let error =
            spawn_with_busy_retry(&mut command).expect_err("a missing binary must fail at once");

        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(
            started.elapsed() < SPAWN_RETRY_DELAY,
            "a missing binary waited for the busy retry: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn rejects_unsafe_archive_members_and_custom_paths() {
        assert!(validate_archive_members(&["teleport/".into(), "teleport/tsh".into()]).is_ok());
        for member in ["../evil", "/etc/passwd", "teleport/../../evil", r"..\evil"] {
            assert!(
                validate_archive_members(&[member.into()]).is_err(),
                "{member}"
            );
        }
        assert!(validate_archive_types(
            "-rw-r--r-- 0/0 1 2026-01-01 00:00 teleport/tsh\ndrwxr-xr-x 0/0 0 2026-01-01 00:00 teleport/\n"
        )
        .is_ok());
        assert!(
            validate_archive_types("lrwxrwxrwx 0/0 4 2026-01-01 00:00 teleport/tsh\n").is_err()
        );
        assert!(
            validate_archive_types("hrw-r--r-- 0/0 1 2026-01-01 00:00 teleport/tsh\n").is_err()
        );
        assert!(validate_custom_path("/usr/local/bin/tsh").is_ok());
        assert!(validate_custom_path("bin/tsh").is_err());
        assert!(validate_custom_path("/tmp/../etc/passwd").is_err());
        assert!(validate_custom_path("/tmp/tsh\n").is_err());
        assert!(validate_custom_path("").is_err());
    }

    #[test]
    fn rejects_non_regular_zip_entries_before_expanding_them() {
        assert!(validate_zip_listing(
            "F\tteleport-v17.1.0-windows-amd64-bin/tsh.exe\nD\tteleport-v17.1.0-windows-amd64-bin/\n"
        )
        .is_ok());
        for kind in ["L", "X", "dev"] {
            let error = validate_zip_listing(&format!(
                "{kind}\tteleport-v17.1.0-windows-amd64-bin/tsh.exe\n"
            ))
            .expect_err("non-regular entry");
            assert!(error.message.contains("unsafe entry type"));
        }
    }

    #[test]
    fn discovers_custom_managed_and_path_binaries_in_order() {
        let data = TempDir::new().expect("data");
        let custom = TempDir::new().expect("custom");
        let path_dir = TempDir::new().expect("path");
        let custom_path = write_binary(custom.path(), "#!/bin/sh\n");
        let managed_path = write_binary(&data.path().join("teleport"), "#!/bin/sh\n");
        let path_binary = write_binary(path_dir.path(), "#!/bin/sh\n");
        let path_env = std::env::join_paths([path_dir.path()]).expect("join paths");

        let mut config = settings(true, UpdateMode::Manual);
        config.custom_path = Some(custom_path.display().to_string());
        let found = discover_binary(&config, data.path(), Some(&path_env)).expect("custom");
        assert_eq!(found.path, custom_path);
        assert_eq!(found.source, "custom");

        config.custom_path = None;
        let found = discover_binary(&config, data.path(), Some(&path_env)).expect("managed");
        assert_eq!(found.path, managed_path);
        assert_eq!(found.source, "managed");

        fs::remove_file(&managed_path).expect("remove managed");
        let found = discover_binary(&config, data.path(), Some(&path_env)).expect("path");
        assert_eq!(found.path, path_binary);
        assert_eq!(found.source, "path");
    }

    #[test]
    fn stores_and_loads_settings_in_app_settings() {
        let services = Services::in_memory(Arc::new(MemoryStore::new())).expect("services");
        let defaults = load_settings(&services).expect("defaults");
        assert!(!defaults.enabled);
        assert_eq!(defaults.update_mode, UpdateMode::Manual);
        assert!(defaults.custom_path.is_none());

        let path = std::env::temp_dir().join(binary_name());
        let saved = save_settings(
            &services,
            TeleportSettingsInput {
                enabled: Some(true),
                update_mode: Some("auto".into()),
                custom_path: Some(path.display().to_string()),
            },
        )
        .expect("save");
        assert!(saved.enabled);
        assert_eq!(saved.update_mode, UpdateMode::Auto);
        assert_eq!(saved.custom_path, Some(path.display().to_string()));

        let db = services.lock_db_pub().expect("db");
        assert_eq!(
            db.get_setting(ENABLED_KEY).expect("enabled"),
            Some(json!(true))
        );
        assert_eq!(
            db.get_setting(UPDATE_MODE_KEY).expect("mode"),
            Some(json!("auto"))
        );
        drop(db);

        assert!(save_settings(
            &services,
            TeleportSettingsInput {
                update_mode: Some("sometimes".into()),
                ..TeleportSettingsInput::default()
            }
        )
        .is_err());
        assert!(save_settings(
            &services,
            TeleportSettingsInput {
                custom_path: Some("relative/tsh".into()),
                ..TeleportSettingsInput::default()
            }
        )
        .is_err());
    }

    #[test]
    fn rollback_restores_the_previous_binary_when_replacement_fails() {
        let dir = TempDir::new().expect("dir");
        let target = dir.path().join(binary_name());
        let backup = dir.path().join(previous_binary_name());
        fs::write(&target, "old").expect("old");
        assert!(replace_with_rollback(&target, &dir.path().join("missing"), &backup).is_err());
        assert_eq!(fs::read_to_string(&target).expect("target"), "old");

        let staged = dir.path().join("staged");
        fs::write(&staged, "new").expect("staged");
        replace_with_rollback(&target, &staged, &backup).expect("replace");
        assert_eq!(fs::read_to_string(&target).expect("target"), "new");
        assert_eq!(fs::read_to_string(&backup).expect("backup"), "old");
    }

    #[test]
    fn parses_release_dates_and_enforces_seven_days() {
        let now = parse_github_time("2026-12-05T00:00:00Z").expect("now");
        let week_ago = parse_github_time("2026-11-28T00:00:00Z").expect("week");
        assert_eq!(now - week_ago, MIN_RELEASE_AGE_MS);
        let release = |published_at: &str| LatestRelease {
            version: Version::parse("17.1.0").expect("version"),
            published_at: Some(published_at.into()),
            published_ms: parse_github_time(published_at),
        };
        assert!(auto_eligible(&release("2026-11-28T00:00:00Z"), now));
        assert!(!auto_eligible(&release("2026-11-29T00:00:00Z"), now));
        assert!(!auto_eligible(&release("2999-01-01T00:00:00Z"), now));
        assert!(parse_github_time("not a date").is_none());
    }

    #[test]
    fn selects_the_highest_stable_release() {
        let releases = vec![
            GithubRelease {
                tag_name: "v17.0.0".into(),
                draft: false,
                prerelease: false,
                published_at: Some("2026-01-01T00:00:00Z".into()),
            },
            GithubRelease {
                tag_name: "v17.1.0".into(),
                draft: false,
                prerelease: false,
                published_at: Some("2026-02-01T00:00:00Z".into()),
            },
            GithubRelease {
                tag_name: "v18.0.0".into(),
                draft: false,
                prerelease: true,
                published_at: Some("2026-03-01T00:00:00Z".into()),
            },
            GithubRelease {
                tag_name: "v19.0.0".into(),
                draft: true,
                prerelease: false,
                published_at: Some("2026-04-01T00:00:00Z".into()),
            },
        ];
        assert_eq!(
            select_latest(&releases).expect("latest").version,
            Version::parse("17.1.0").expect("version")
        );
    }

    #[tokio::test]
    async fn disabled_toggle_makes_no_request() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let status = service
            .check(
                &settings(false, UpdateMode::Auto),
                &CancellationToken::new(),
            )
            .await
            .expect("check");
        assert!(!status.enabled);
        assert!(server
            .received_requests()
            .await
            .expect("requests")
            .is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn checksum_failure_keeps_the_previous_binary() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let existing = write_binary(&dir.path().join("teleport"), "old-binary");
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz.sha256"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("{}  archive\n", "0".repeat(64))),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"not an archive".to_vec()))
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let error = service
            .install(
                &settings(true, UpdateMode::Manual),
                Some("17.1.0"),
                &CancellationToken::new(),
            )
            .await
            .expect_err("checksum mismatch");
        assert!(error.message.contains("checksum"));
        assert!(error.message.contains("try the install again"));
        assert!(!error.message.contains('\n'));
        assert_eq!(
            fs::read_to_string(&existing).expect("existing"),
            "old-binary"
        );
        assert!(!dir.path().join("teleport/tsh.previous").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn install_keeps_the_active_custom_binary_and_skips_the_managed_copy() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let custom = TempDir::new().expect("custom");
        let custom_path = write_binary(custom.path(), "#!/bin/sh\necho 'Teleport v17.0.0'\n");
        let mut config = settings(true, UpdateMode::Manual);
        config.custom_path = Some(custom_path.display().to_string());
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);

        let error = service
            .install(&config, Some("17.1.0"), &CancellationToken::new())
            .await
            .expect_err("custom path stays active");
        assert!(error.message.contains(&custom_path.display().to_string()));
        assert!(error.message.contains("still in use"));
        assert!(error.message.contains("remove the custom path"));
        assert!(server
            .received_requests()
            .await
            .expect("requests")
            .is_empty());
        assert!(!dir.path().join("teleport/tsh").exists());
        assert!(custom_path.is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_page_of_prereleases_does_not_hide_a_later_stable_release() {
        use wiremock::matchers::query_param;

        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let prereleases = (0..RELEASES_PER_PAGE)
            .map(|index| {
                json!({
                    "tag_name": format!("v18.0.0-rc.{index}"),
                    "draft": false,
                    "prerelease": true,
                    "published_at": "2026-11-01T00:00:00Z",
                })
            })
            .collect::<Vec<_>>();
        Mock::given(method("GET"))
            .and(path("/releases"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!(prereleases)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/releases"))
            .and(query_param("page", "2"))
            .respond_with(releases("2020-01-01T00:00:00Z", "17.1.0"))
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);

        let status = service
            .check(
                &settings(true, UpdateMode::Manual),
                &CancellationToken::new(),
            )
            .await
            .expect("check");
        assert_eq!(status.recommended_version.as_deref(), Some("17.1.0"));
        let requests = server.received_requests().await.expect("requests");
        assert!(requests.iter().any(|request| request
            .url
            .query()
            .unwrap_or_default()
            .contains("page=2")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vault_drain_aborts_a_stalled_download() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let archive = tarball("17.1.0");
        let checksum = sha256_hex(&archive);
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz.sha256"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "{checksum}  teleport-v17.1.0-linux-amd64-bin.tar.gz\n"
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(30))
                    .set_body_bytes(archive),
            )
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let drain = CancellationToken::new();
        let config = settings(true, UpdateMode::Manual);
        let download = {
            let service = service.clone();
            let drain = drain.clone();
            tokio::spawn(async move { service.install(&config, Some("17.1.0"), &drain).await })
        };
        for _ in 0..200 {
            let requests = server.received_requests().await.expect("requests");
            if requests
                .iter()
                .any(|request| request.url.path().ends_with("bin.tar.gz"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        drain.cancel();
        let result = tokio::time::timeout(Duration::from_secs(2), download)
            .await
            .expect("install returned after the drain")
            .expect("join");
        let error = result.expect_err("download was cancelled");
        assert!(error.message.contains("cancelled"));
        assert!(!dir.path().join("teleport/tsh").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn install_verifies_checksum_and_keeps_a_rollback_copy() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let existing = write_binary(&dir.path().join("teleport"), "old-binary");
        let archive = tarball("17.1.0");
        let checksum = sha256_hex(&archive);
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz.sha256"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "{checksum}  teleport-v17.1.0-linux-amd64-bin.tar.gz\n"
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let status = service
            .install(
                &settings(true, UpdateMode::Manual),
                Some("17.1.0"),
                &CancellationToken::new(),
            )
            .await
            .expect("install");
        assert_eq!(
            status.binary.expect("binary").version.as_deref(),
            Some("17.1.0")
        );
        assert!(fs::read_to_string(&existing)
            .expect("installed")
            .contains("Teleport v17.1.0"));
        assert_eq!(
            fs::read_to_string(dir.path().join("teleport/tsh.previous")).expect("backup"),
            "old-binary"
        );
        let details = status.last_details.expect("details");
        assert!(details.contains("SHA256 verified"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn manual_background_check_reports_without_downloading() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        write_binary(
            &dir.path().join("teleport"),
            "#!/bin/sh\necho 'Teleport v16.0.0'\n",
        );
        Mock::given(method("GET"))
            .and(path("/releases"))
            .respond_with(releases("2020-01-01T00:00:00Z", "17.1.0"))
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let status = service
            .check(
                &settings(true, UpdateMode::Manual),
                &CancellationToken::new(),
            )
            .await
            .expect("check");
        assert_eq!(status.recommended_version.as_deref(), Some("17.1.0"));
        assert!(status.update_available);
        assert!(status.auto_update_ready);
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/releases");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn automatic_check_refuses_a_release_younger_than_seven_days() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        let existing = write_binary(
            &dir.path().join("teleport"),
            "#!/bin/sh\necho 'Teleport v16.0.0'\n",
        );
        Mock::given(method("GET"))
            .and(path("/releases"))
            .respond_with(releases("2999-01-01T00:00:00Z", "17.1.0"))
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let status = service
            .check(&settings(true, UpdateMode::Auto), &CancellationToken::new())
            .await
            .expect("check");
        assert!(status.update_available);
        assert!(!status.auto_update_ready);
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/releases");
        assert!(fs::read_to_string(existing)
            .expect("binary")
            .contains("Teleport v16.0.0"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn automatic_background_check_installs_an_eligible_release() {
        let server = MockServer::start().await;
        let dir = TempDir::new().expect("dir");
        write_binary(
            &dir.path().join("teleport"),
            "#!/bin/sh\necho 'Teleport v16.0.0'\n",
        );
        let archive = tarball("17.1.0");
        let checksum = sha256_hex(&archive);
        Mock::given(method("GET"))
            .and(path("/releases"))
            .respond_with(releases("2020-01-01T00:00:00Z", "17.1.0"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz.sha256"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                "{checksum}  teleport-v17.1.0-linux-amd64-bin.tar.gz\n"
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/teleport-v17.1.0-linux-amd64-bin.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
            .mount(&server)
            .await;
        let service = TeleportService::for_test(dir.path().into(), endpoints(&server), LINUX);
        let status = service
            .check(&settings(true, UpdateMode::Auto), &CancellationToken::new())
            .await
            .expect("check");
        assert_eq!(
            status.binary.expect("binary").version.as_deref(),
            Some("17.1.0")
        );
        assert!(fs::read_to_string(dir.path().join("teleport/tsh"))
            .expect("installed")
            .contains("Teleport v17.1.0"));
        assert_eq!(
            fs::read_to_string(dir.path().join("teleport/tsh.previous")).expect("backup"),
            "#!/bin/sh\necho 'Teleport v16.0.0'\n"
        );
    }
}
