//! Runtime status for `qiankui status`: a bounded event log and an atomically
//! written TOML snapshot.
//!
//! This module only depends on `std`, `serde`, and `toml`, so it behaves the same in
//! router builds. Events must never contain bearer tokens or destination hostnames.

use std::{
    collections::VecDeque,
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{health::HealthPhase, selector::RelayGroup};

/// Environment variable that names the status file when `--status-file` is absent.
pub const STATUS_FILE_ENV: &str = "QIANKUI_STATUS_FILE";
/// How often a running client rewrites its status file.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(5);
/// Events kept by [`RingLog::default`].
pub const RING_LOG_CAPACITY: usize = 128;
/// Longest event message kept, in bytes; longer messages are truncated.
pub const MAX_EVENT_BYTES: usize = 256;

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LogEntry {
    pub at_unix: u64,
    pub level: LogLevel,
    pub message: String,
}

/// A fixed-capacity in-memory event log; the oldest entries are dropped first.
#[derive(Debug)]
pub struct RingLog {
    capacity: usize,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl Default for RingLog {
    fn default() -> Self {
        Self::new(RING_LOG_CAPACITY)
    }
}

impl RingLog {
    /// Creates a log that keeps at most `capacity` entries (at least one).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Records an event. Control characters become spaces and the message is cut to
    /// [`MAX_EVENT_BYTES`] on a character boundary.
    pub fn push(&self, level: LogLevel, message: &str) {
        self.push_at(unix_now(), level, message);
    }

    pub fn info(&self, message: &str) {
        self.push(LogLevel::Info, message);
    }

    pub fn warn(&self, message: &str) {
        self.push(LogLevel::Warn, message);
    }

    pub fn error(&self, message: &str) {
        self.push(LogLevel::Error, message);
    }

    fn push_at(&self, at_unix: u64, level: LogLevel, message: &str) {
        let entry = LogEntry {
            at_unix,
            level,
            message: sanitize(message),
        };
        let mut entries = self.lock();
        if entries.len() == self.capacity {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    /// The retained entries, oldest first.
    pub fn entries(&self) -> Vec<LogEntry> {
        self.lock().iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<LogEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn sanitize(message: &str) -> String {
    let mut sanitized = String::with_capacity(message.len().min(MAX_EVENT_BYTES));
    for character in message.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if sanitized.len() + character.len_utf8() > MAX_EVENT_BYTES {
            break;
        }
        sanitized.push(character);
    }
    sanitized
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MemberStatus {
    pub name: String,
    pub health_state: String,
    pub openings: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupStatus {
    pub name: String,
    pub on_failure: String,
    pub members: Vec<MemberStatus>,
}

impl GroupStatus {
    pub fn from_group<C>(group: &RelayGroup<C>) -> Self {
        Self {
            name: group.name().to_owned(),
            on_failure: group.on_failure().as_str().to_owned(),
            members: group
                .member_health()
                .into_iter()
                .map(|member| MemberStatus {
                    name: member.name,
                    health_state: member.state.as_str().to_owned(),
                    openings: member.openings,
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InboundStatus {
    pub name: String,
    pub kind: String,
    pub listen: String,
    pub group: String,
}

/// Everything `qiankui status` shows. Scalars come first so the TOML stays valid.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StatusSnapshot {
    pub pid: u32,
    pub version: String,
    /// `false` in the final snapshot written on a clean shutdown.
    pub running: bool,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
    pub uptime_secs: u64,
    pub active_connections: u64,
    /// Zero means an older client did not report a generation.
    #[serde(default)]
    pub rules_generation: u64,
    /// Counts completed reload attempts, including consecutive failures.
    #[serde(default)]
    pub rules_reload_attempts: u64,
    #[serde(default = "default_rules_reload_ok")]
    pub rules_reload_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_reload_error: Option<String>,
    /// SHA-256 hex digest of the loaded rule files, or absent when no rule files are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_digest: Option<String>,
    /// `None` when health monitoring is not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_phase: Option<HealthPhase>,
    pub groups: Vec<GroupStatus>,
    pub inbounds: Vec<InboundStatus>,
    pub recent_events: Vec<LogEntry>,
}

fn default_rules_reload_ok() -> bool {
    true
}

impl StatusSnapshot {
    /// A human-readable summary, judged against the wall-clock time `now_unix`.
    pub fn render(&self, now_unix: u64) -> String {
        let mut out = String::new();
        let age = now_unix.saturating_sub(self.updated_at_unix);
        let state = if !self.running {
            "stopped".to_owned()
        } else if age > 3 * STATUS_INTERVAL.as_secs() {
            format!(
                "unknown (no update for {}; the process may have exited)",
                duration(age)
            )
        } else {
            "running".to_owned()
        };
        let _ = writeln!(out, "Qiankui {} (pid {}): {state}", self.version, self.pid);
        let _ = writeln!(
            out,
            "Uptime: {}; last update {} ago",
            duration(self.uptime_secs),
            duration(age)
        );
        let _ = writeln!(out, "Active connections: {}", self.active_connections);
        if self.rules_generation > 0 {
            let _ = writeln!(out, "Rules generation: {}", self.rules_generation);
        }
        if let Some(error) = &self.rules_reload_error {
            let _ = writeln!(out, "Rules reload failed: {error}");
        }
        if let Some(phase) = self.health_phase {
            let _ = writeln!(out, "Health: {phase}");
        }
        if !self.inbounds.is_empty() {
            let _ = writeln!(out, "Inbounds:");
            for inbound in &self.inbounds {
                let _ = writeln!(
                    out,
                    "  {} {} on {} -> group {}",
                    inbound.name, inbound.kind, inbound.listen, inbound.group
                );
            }
        }
        for group in &self.groups {
            let _ = writeln!(
                out,
                "Group {} (on_failure = {}):",
                group.name, group.on_failure
            );
            for member in &group.members {
                let _ = writeln!(
                    out,
                    "  {:<20} {:<10} openings {}",
                    member.name, member.health_state, member.openings
                );
            }
        }
        if !self.recent_events.is_empty() {
            let _ = writeln!(out, "Recent events (oldest first):");
            for event in &self.recent_events {
                let _ = writeln!(
                    out,
                    "  [{} ago] {:<5} {}",
                    duration(now_unix.saturating_sub(event.at_unix)),
                    event.level.as_str(),
                    event.message
                );
            }
        }
        out
    }
}

fn duration(seconds: u64) -> String {
    let (days, hours, minutes, seconds) = (
        seconds / 86_400,
        seconds / 3_600 % 24,
        seconds / 60 % 60,
        seconds % 60,
    );
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

/// Describes members whose health changed between two snapshots of the same groups.
pub fn health_changes(previous: &[GroupStatus], current: &[GroupStatus]) -> Vec<String> {
    let mut changes = Vec::new();
    for group in current {
        let Some(before) = previous
            .iter()
            .find(|candidate| candidate.name == group.name)
        else {
            continue;
        };
        for member in &group.members {
            if let Some(old) = before
                .members
                .iter()
                .find(|candidate| candidate.name == member.name)
                && old.health_state != member.health_state
            {
                changes.push(format!(
                    "group {} member {}: {} -> {}",
                    group.name, member.name, old.health_state, member.health_state
                ));
            }
        }
    }
    changes
}

/// Writes `snapshot` to `path` atomically: a temporary file in the same directory is
/// written and then renamed over `path`, so readers never see a partial file.
///
/// The temporary file has a unique name and is created exclusively (never through an
/// existing file or symlink), readable only by the owner on Unix.
///
/// No `fsync` is issued; the file is ephemeral and is best kept on a RAM-backed
/// filesystem such as `/tmp` on routers to avoid flash wear.
pub fn write_snapshot(path: &Path, snapshot: &StatusSnapshot) -> io::Result<()> {
    let content = toml::to_string(snapshot).map_err(io::Error::other)?;
    let temporary = temporary_path(path)?;
    let mut file = create_exclusive(&temporary)?;
    let result = (|| {
        file.write_all(content.as_bytes())?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Creates `path`, failing if anything (including a dangling symlink) is already there.
fn create_exclusive(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Reads a snapshot written by [`write_snapshot`].
pub fn read_snapshot(path: &Path) -> io::Result<StatusSnapshot> {
    let content = fs::read_to_string(path)?;
    toml::from_str(&content).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("status file {} has no file name", path.display()),
        )
    })?;
    let mut temporary = std::ffi::OsString::from(".");
    temporary.push(name);
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    temporary.push(format!(".{}.{sequence}.tmp", std::process::id()));
    Ok(path.with_file_name(temporary))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(events: Vec<LogEntry>) -> StatusSnapshot {
        StatusSnapshot {
            pid: 4242,
            version: "0.1.0".to_owned(),
            running: true,
            started_at_unix: 1_000,
            updated_at_unix: 1_100,
            uptime_secs: 100,
            active_connections: 3,
            rules_generation: 1,
            rules_reload_attempts: 0,
            rules_reload_ok: true,
            rules_reload_error: None,
            rules_digest: None,
            health_phase: Some(HealthPhase::Healthy),
            groups: vec![GroupStatus {
                name: "default".to_owned(),
                on_failure: "reject".to_owned(),
                members: vec![
                    MemberStatus {
                        name: "tokyo".to_owned(),
                        health_state: "healthy".to_owned(),
                        openings: 0,
                    },
                    MemberStatus {
                        name: "singapore".to_owned(),
                        health_state: "open".to_owned(),
                        openings: 2,
                    },
                ],
            }],
            inbounds: vec![InboundStatus {
                name: "default".to_owned(),
                kind: "socks5".to_owned(),
                listen: "127.0.0.1:1080".to_owned(),
                group: "default".to_owned(),
            }],
            recent_events: events,
        }
    }

    #[test]
    fn ring_log_wraps_around_and_keeps_the_newest_entries() {
        let log = RingLog::new(3);
        assert!(log.is_empty());
        for index in 0..5 {
            log.push_at(index, LogLevel::Info, &format!("event {index}"));
        }
        let entries = log.entries();
        assert_eq!(log.len(), 3);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            ["event 2", "event 3", "event 4"]
        );
        assert_eq!(entries[0].at_unix, 2);
        assert_eq!(RingLog::default().capacity(), RING_LOG_CAPACITY);
        assert_eq!(RingLog::new(0).capacity(), 1);
    }

    #[test]
    fn ring_log_truncates_on_character_boundaries_and_strips_controls() {
        let log = RingLog::default();
        log.warn(&"x".repeat(MAX_EVENT_BYTES + 10));
        log.error(&format!("{}乾", "y".repeat(MAX_EVENT_BYTES - 2)));
        log.info("line one\nline two\t!");
        let entries = log.entries();
        assert_eq!(entries[0].message.len(), MAX_EVENT_BYTES);
        assert_eq!(entries[0].level, LogLevel::Warn);
        // The three-byte character does not fit, so it is dropped whole.
        assert_eq!(entries[1].message, "y".repeat(MAX_EVENT_BYTES - 2));
        assert_eq!(entries[2].message, "line one line two !");
    }

    #[test]
    fn snapshot_round_trips_through_an_atomic_write() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.toml");
        let log = RingLog::default();
        log.info("qiankui started");
        let first = snapshot(log.entries());
        write_snapshot(&path, &first).unwrap();
        assert_eq!(read_snapshot(&path).unwrap(), first);

        let mut second = snapshot(Vec::new());
        second.running = false;
        second.groups.clear();
        write_snapshot(&path, &second).unwrap();
        assert_eq!(read_snapshot(&path).unwrap(), second);

        let leftovers: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, [std::ffi::OsString::from("status.toml")]);
        assert!(write_snapshot(&directory.path().join("missing/status.toml"), &second).is_err());
        assert!(read_snapshot(&directory.path().join("absent.toml")).is_err());
    }

    #[test]
    fn snapshot_temporaries_are_private_unique_and_cleaned_up() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.toml");
        let first = temporary_path(&path).unwrap();
        assert_ne!(first, temporary_path(&path).unwrap());

        // An existing file at the temporary name is never written through.
        fs::write(&first, b"keep").unwrap();
        assert_eq!(
            create_exclusive(&first).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&first).unwrap(), b"keep");
        fs::remove_file(&first).unwrap();

        write_snapshot(&path, &snapshot(Vec::new())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A failed rename (the target is a non-empty directory) leaves nothing behind.
        let blocked = directory.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("inside"), b"x").unwrap();
        assert!(write_snapshot(&blocked, &snapshot(Vec::new())).is_err());
        let mut names: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["blocked", "status.toml"]);
    }

    #[test]
    fn renders_a_readable_summary() {
        let rendered = snapshot(vec![LogEntry {
            at_unix: 1_090,
            level: LogLevel::Warn,
            message: "group default member singapore: healthy -> open".to_owned(),
        }])
        .render(1_102);
        assert!(rendered.contains("(pid 4242): running"), "{rendered}");
        assert!(rendered.contains("Uptime: 1m 40s"), "{rendered}");
        assert!(rendered.contains("Active connections: 3"), "{rendered}");
        assert!(rendered.contains("Rules generation: 1"), "{rendered}");
        assert!(!rendered.contains("Rules reload failed:"));
        assert!(rendered.contains("Health: healthy"), "{rendered}");
        assert!(rendered.contains("singapore"), "{rendered}");
        assert!(rendered.contains("[12s ago] warn"), "{rendered}");

        let stale = snapshot(Vec::new()).render(1_100 + 60);
        assert!(stale.contains("may have exited"), "{stale}");
        let mut stopped = snapshot(Vec::new());
        stopped.running = false;
        assert!(stopped.render(9_999).contains("): stopped"));

        let mut unmonitored = snapshot(Vec::new());
        unmonitored.health_phase = None;
        assert!(!unmonitored.render(1_100).contains("Health:"));
        let text = toml::to_string(&unmonitored).unwrap();
        assert!(!text.contains("health_phase"), "{text}");
        assert_eq!(
            toml::from_str::<StatusSnapshot>(&text).unwrap(),
            unmonitored
        );
    }

    #[test]
    fn reports_rules_reload_outcome() {
        let mut status = snapshot(Vec::new());
        status.rules_generation = 2;
        status.rules_reload_attempts = 3;
        status.rules_reload_ok = false;
        status.rules_reload_error = Some("Rule files failed validation".to_owned());
        status.rules_digest = Some("a".repeat(64));
        let text = toml::to_string(&status).unwrap();
        assert!(text.contains("rules_generation = 2"));
        assert!(text.contains("rules_reload_attempts = 3"));
        assert!(text.contains("rules_reload_ok = false"));
        assert!(text.contains("rules_reload_error = \"Rule files failed validation\""));
        assert!(text.contains(&format!("rules_digest = \"{}\"", "a".repeat(64))));
        assert_eq!(toml::from_str::<StatusSnapshot>(&text).unwrap(), status);

        let rendered = status.render(1_100);
        assert!(rendered.contains("Rules generation: 2"), "{rendered}");
        assert!(
            rendered.contains("Rules reload failed: Rule files failed validation"),
            "{rendered}"
        );
    }

    #[test]
    fn reads_legacy_status_without_rules_reload_fields() {
        let text = toml::to_string(&snapshot(Vec::new())).unwrap();
        assert!(text.contains("rules_reload_ok = true"));
        assert!(!text.contains("rules_reload_error"));
        let legacy = text
            .lines()
            .filter(|line| !line.starts_with("rules_"))
            .collect::<Vec<_>>()
            .join("\n");
        let status: StatusSnapshot = toml::from_str(&legacy).unwrap();
        assert_eq!(status.rules_generation, 0);
        assert_eq!(status.rules_reload_attempts, 0);
        assert!(status.rules_reload_ok);
        assert_eq!(status.rules_reload_error, None);
        assert_eq!(status.rules_digest, None);
        assert!(!status.render(1_100).contains("Rules generation:"));
    }

    #[test]
    fn reports_health_transitions() {
        let before = snapshot(Vec::new()).groups;
        let mut after = before.clone();
        after[0].members[0].health_state = "suspect".to_owned();
        assert_eq!(
            health_changes(&before, &after),
            ["group default member tokyo: healthy -> suspect"]
        );
        assert!(health_changes(&before, &before).is_empty());
    }
}
