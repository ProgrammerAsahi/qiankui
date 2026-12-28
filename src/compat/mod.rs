//! Compatibility with third-party proxy clients: VLESS v0 carried over an RFC 6455
//! WebSocket, plus the `vless://` share URI those clients import.
//!
//! This module holds only the protocol pieces. It is used by `qiankui-relay`; the router
//! client never references it, so the linker leaves it out of that binary.

pub mod share;
pub mod vless;
pub mod ws;

use std::{collections::HashSet, fmt, path::Path};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use thiserror::Error;

use crate::{
    auth::{DEFAULT_CREDENTIAL_ID, MAX_CREDENTIAL_ID_BYTES, toml_error_location},
    transport::{MAX_PATH_BYTES, validate_path},
};

pub use share::{Fingerprint, ShareParams, share_uri};
pub use vless::{VlessCommand, VlessError, read_auth, read_command};
pub use ws::{UpgradeAccept, WsStream, parse_upgrade};

/// Length of a UUID in its canonical hyphenated form.
const UUID_TEXT_BYTES: usize = 36;

/// Errors from compatibility configuration.
///
/// No variant carries a UUID or a request path. Entries are identified by their position,
/// because a mistyped file can easily have a UUID where an id belongs.
#[derive(Debug, Error)]
pub enum CompatError {
    #[error(
        "client entry {0}: id must be 1 to {MAX_CREDENTIAL_ID_BYTES} bytes of letters, digits, '.', '_' or '-'"
    )]
    InvalidId(usize),
    #[error("client entry {0}: uuid must be a 36-character hyphenated UUID")]
    InvalidUuid(usize),
    #[error("client entry {0} reuses the id of an earlier entry")]
    DuplicateId(usize),
    #[error("client entry {0} reuses the uuid of an earlier entry")]
    DuplicateUuid(usize),
    #[error("at least one client is required")]
    Empty,
    #[error("could not read clients file {path}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("could not parse clients file {path}: {location}")]
    Parse { path: String, location: String },
    #[error(
        "compatibility path must start with '/', use only letters, digits, '/', '_', '.', '~' or '-', and be at most {MAX_PATH_BYTES} bytes"
    )]
    InvalidPath,
    #[error("share host must be a domain name, not an IP address")]
    InvalidHost,
    #[error("share port must not be zero")]
    InvalidPort,
}

/// Validates the WebSocket request path and returns it.
///
/// Stricter than [`validate_path`]: only characters that mean the same thing to every
/// client, proxy and server are allowed, so no percent-encoding is ever involved.
pub fn validate_compat_path(path: &str) -> Result<String, CompatError> {
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'.' | b'~' | b'-');
    if validate_path(path).is_err() || !path.bytes().all(allowed) {
        return Err(CompatError::InvalidPath);
    }
    Ok(path.to_owned())
}

/// Prints a warning when a file holding compatibility secrets is open to other users.
#[cfg(unix)]
pub fn warn_if_readable_by_others(path: &Path) {
    if is_accessible_by_others(path) {
        eprintln!(
            "Warning: compatibility secrets file {} is accessible by other users; restrict it to mode 0600.",
            path.display()
        );
    }
}

/// Prints a warning when a file holding compatibility secrets is open to other users.
#[cfg(not(unix))]
pub fn warn_if_readable_by_others(_path: &Path) {}

#[cfg(unix)]
fn is_accessible_by_others(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o077 != 0)
}

fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    if text.len() != UUID_TEXT_BYTES {
        return None;
    }
    let mut uuid = [0_u8; 16];
    let mut nibbles = 0;
    for (index, byte) in text.bytes().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
            continue;
        }
        let value = char::from(byte).to_digit(16)? as u8;
        uuid[nibbles / 2] = (uuid[nibbles / 2] << 4) | value;
        nibbles += 1;
    }
    Some(uuid)
}

fn format_uuid(uuid: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(UUID_TEXT_BYTES);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientsFile {
    #[serde(default)]
    clients: Vec<ClientEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientEntry {
    id: String,
    uuid: String,
}

/// A client with its plaintext UUID, for offline export of share URIs.
///
/// A running relay must use [`CompatCredentials`] instead, which keeps digests only.
#[derive(Clone)]
pub struct CompatClientRecord {
    id: String,
    uuid: [u8; 16],
}

impl CompatClientRecord {
    /// Loads and validates every client from a TOML document:
    ///
    /// ```toml
    /// [[clients]]
    /// id = "phone"
    /// uuid = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    /// ```
    pub fn load(path: &Path) -> Result<Vec<Self>, CompatError> {
        let display = path.display().to_string();
        let contents = std::fs::read_to_string(path).map_err(|source| CompatError::Read {
            path: display.clone(),
            source,
        })?;
        Self::parse_document(&contents, &display)
    }

    /// Parses the same document as [`Self::load`]. Errors never echo its contents.
    pub fn from_toml_str(contents: &str) -> Result<Vec<Self>, CompatError> {
        Self::parse_document(contents, "<inline>")
    }

    /// Wraps a single UUID as the `"default"` client.
    pub fn single(uuid: &str) -> Result<Self, CompatError> {
        Ok(Self {
            id: DEFAULT_CREDENTIAL_ID.to_owned(),
            uuid: parse_uuid(uuid).ok_or(CompatError::InvalidUuid(1))?,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The UUID in canonical lowercase form. This is the client's secret.
    pub fn uuid(&self) -> String {
        format_uuid(&self.uuid)
    }

    fn parse_document(contents: &str, path: &str) -> Result<Vec<Self>, CompatError> {
        let file: ClientsFile = toml::from_str(contents).map_err(|error| CompatError::Parse {
            path: path.to_owned(),
            location: toml_error_location(contents, &error),
        })?;
        if file.clients.is_empty() {
            return Err(CompatError::Empty);
        }
        let mut ids = HashSet::new();
        let mut uuids = HashSet::new();
        let mut records = Vec::with_capacity(file.clients.len());
        for (index, entry) in file.clients.into_iter().enumerate() {
            let position = index + 1;
            let id = entry.id;
            let id_is_valid = !id.is_empty()
                && id.len() <= MAX_CREDENTIAL_ID_BYTES
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
            if !id_is_valid {
                return Err(CompatError::InvalidId(position));
            }
            let uuid = parse_uuid(&entry.uuid).ok_or(CompatError::InvalidUuid(position))?;
            if !ids.insert(id.clone()) {
                return Err(CompatError::DuplicateId(position));
            }
            if !uuids.insert(uuid) {
                return Err(CompatError::DuplicateUuid(position));
            }
            records.push(Self { id, uuid });
        }
        Ok(records)
    }
}

impl fmt::Debug for CompatClientRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompatClientRecord([REDACTED])")
    }
}

#[derive(Clone)]
struct DigestEntry {
    id: String,
    digest: [u8; 32],
}

/// The clients a running relay accepts. Only ids and SHA-256 digests of the UUIDs are
/// retained.
#[derive(Clone)]
pub struct CompatCredentials {
    clients: Vec<DigestEntry>,
}

impl CompatCredentials {
    /// Loads the document described at [`CompatClientRecord::load`].
    pub fn load(path: &Path) -> Result<Self, CompatError> {
        CompatClientRecord::load(path).map(Self::from_records)
    }

    /// Parses the document described at [`CompatClientRecord::load`].
    pub fn from_toml_str(contents: &str) -> Result<Self, CompatError> {
        CompatClientRecord::from_toml_str(contents).map(Self::from_records)
    }

    /// Accepts a single UUID as the `"default"` client.
    pub fn single(uuid: &str) -> Result<Self, CompatError> {
        CompatClientRecord::single(uuid).map(|record| Self::from_records(vec![record]))
    }

    fn from_records(records: Vec<CompatClientRecord>) -> Self {
        Self {
            clients: records
                .into_iter()
                .map(|record| DigestEntry {
                    id: record.id,
                    digest: Sha256::digest(record.uuid).into(),
                })
                .collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.clients.len()
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.clients.iter().map(|client| client.id.as_str())
    }

    /// Returns the id of the client that owns `raw_uuid`.
    ///
    /// The candidate is hashed once and compared against every entry with constant-time
    /// equality and branch-free selection, so timing does not reveal which entry matched.
    pub fn verify(&self, raw_uuid: &[u8; 16]) -> Option<&str> {
        let candidate: [u8; 32] = Sha256::digest(raw_uuid).into();
        let mut found = subtle::Choice::from(0);
        let mut matched = 0_u64;
        for (index, client) in self.clients.iter().enumerate() {
            let equal = candidate.ct_eq(&client.digest);
            matched = u64::conditional_select(&matched, &(index as u64), equal);
            found |= equal;
        }
        bool::from(found).then(|| self.clients[matched as usize].id.as_str())
    }
}

impl fmt::Debug for CompatCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "CompatCredentials({} client(s), [REDACTED])",
            self.clients.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "11111111-2222-3333-4444-555555555555";
    const MIDDLE: &str = "a0b1c2d3-e4f5-0617-2839-4a5b6c7d8e9f";
    const LAST: &str = "FFFFFFFF-EEEE-DDDD-CCCC-BBBBBBBBBBBB";
    const MIDDLE_BYTES: [u8; 16] = [
        0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5, 0x06, 0x17, 0x28, 0x39, 0x4a, 0x5b, 0x6c, 0x7d, 0x8e,
        0x9f,
    ];

    fn document(entries: &[(&str, &str)]) -> String {
        entries
            .iter()
            .map(|(id, uuid)| format!("[[clients]]\nid = \"{id}\"\nuuid = \"{uuid}\"\n"))
            .collect()
    }

    fn three() -> String {
        document(&[("first", FIRST), ("middle", MIDDLE), ("last", LAST)])
    }

    #[test]
    fn verifies_every_position_and_rejects_near_misses() {
        let credentials = CompatCredentials::from_toml_str(&three()).unwrap();
        assert_eq!(credentials.len(), 3);
        assert_eq!(
            credentials.ids().collect::<Vec<_>>(),
            ["first", "middle", "last"]
        );
        for (uuid, id) in [(FIRST, "first"), (MIDDLE, "middle"), (LAST, "last")] {
            assert_eq!(credentials.verify(&parse_uuid(uuid).unwrap()), Some(id));
        }
        assert_eq!(credentials.verify(&MIDDLE_BYTES), Some("middle"));
        for index in 0..16 {
            let mut wrong = MIDDLE_BYTES;
            wrong[index] ^= 1;
            assert_eq!(credentials.verify(&wrong), None);
        }
        assert_eq!(credentials.verify(&[0; 16]), None);
    }

    #[test]
    fn single_uuid_is_the_default_client() {
        let credentials = CompatCredentials::single(MIDDLE).unwrap();
        assert_eq!(credentials.verify(&MIDDLE_BYTES), Some("default"));
        let record = CompatClientRecord::single(LAST).unwrap();
        assert_eq!(record.id(), "default");
        assert_eq!(record.uuid(), LAST.to_ascii_lowercase());
    }

    #[test]
    fn rejects_noncanonical_uuids() {
        for bad in [
            "",
            "11111111222233334444555555555555",
            "11111111-2222-3333-4444-55555555555",
            "11111111-2222-3333-4444-5555555555555",
            "11111111-2222-3333-44445-55555555555",
            "g1111111-2222-3333-4444-555555555555",
            "+1111111-2222-3333-4444-555555555555",
            "{11111111-2222-3333-4444-5555555555}",
            "11111111-2222-3333-4444-555555555555\n",
            "11111111-2222-3333-4444-5555555555é",
        ] {
            assert!(
                matches!(
                    CompatCredentials::single(bad),
                    Err(CompatError::InvalidUuid(1))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicates_bad_ids_and_empty_documents() {
        let load = |entries: &[(&str, &str)]| {
            CompatCredentials::from_toml_str(&document(entries)).unwrap_err()
        };
        assert!(matches!(
            load(&[("a", FIRST), ("a", MIDDLE)]),
            CompatError::DuplicateId(2)
        ));
        // The same UUID in another letter case is still the same UUID.
        assert!(matches!(
            load(&[("a", LAST), ("b", &LAST.to_ascii_lowercase())]),
            CompatError::DuplicateUuid(2)
        ));
        assert!(matches!(
            load(&[("bad id", FIRST)]),
            CompatError::InvalidId(1)
        ));
        assert!(matches!(load(&[("", FIRST)]), CompatError::InvalidId(1)));
        assert!(matches!(
            load(&[(&"a".repeat(MAX_CREDENTIAL_ID_BYTES + 1), FIRST)]),
            CompatError::InvalidId(1)
        ));
        assert!(matches!(
            CompatCredentials::from_toml_str(""),
            Err(CompatError::Empty)
        ));
    }

    #[test]
    fn loads_a_clients_file() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("compat.toml");
        std::fs::write(&path, three()).unwrap();
        let credentials = CompatCredentials::load(&path).unwrap();
        assert_eq!(credentials.verify(&MIDDLE_BYTES), Some("middle"));
        let records = CompatClientRecord::load(&path).unwrap();
        assert_eq!(records[1].id(), "middle");
        assert_eq!(records[1].uuid(), MIDDLE);
        assert!(matches!(
            CompatCredentials::load(&temporary.path().join("missing")),
            Err(CompatError::Read { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn detects_files_open_to_other_users() {
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("compat.toml");
        std::fs::write(&path, "").unwrap();
        for (mode, open) in [(0o600, false), (0o400, false), (0o640, true), (0o604, true)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(is_accessible_by_others(&path), open, "{mode:o}");
        }
    }

    #[test]
    fn secrets_never_appear_in_debug_or_errors() {
        let credentials = CompatCredentials::from_toml_str(&three()).unwrap();
        let records = CompatClientRecord::from_toml_str(&three()).unwrap();
        let rendered = format!("{credentials:?} {credentials:#?} {records:?} {records:#?}");
        assert!(rendered.contains("[REDACTED]"));
        let digest: [u8; 32] = Sha256::digest(MIDDLE_BYTES).into();
        for secret in [
            FIRST,
            MIDDLE,
            LAST,
            "11111111",
            "a0b1c2d3",
            &format!("{MIDDLE_BYTES:?}"),
            &format!("{digest:?}"),
        ] {
            assert!(!rendered.contains(secret), "{rendered}");
        }

        for bad in [
            format!("[[clients]]\nid = \"a\"\nuuid = \"{MIDDLE}\nx = 1"),
            format!("[[clients]]\nid = \"a\"\nuuid = \"{MIDDLE}\"\nextra = \"{FIRST}\""),
            // Swapped fields.
            document(&[(MIDDLE, "phone")]),
            document(&[("a", MIDDLE), ("a", FIRST)]),
            document(&[("a", MIDDLE), ("b", MIDDLE)]),
        ] {
            let error = CompatCredentials::from_toml_str(&bad).unwrap_err();
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("a0b1c2d3"), "{rendered}");
            assert!(!rendered.contains("11111111"), "{rendered}");
        }
    }

    #[test]
    fn compat_paths_are_restricted() {
        for good in ["/", "/a", "/Ab-9_.~/x", "/a/b/"] {
            assert_eq!(validate_compat_path(good).unwrap(), good);
        }
        let longest = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
        assert!(validate_compat_path(&longest).is_ok());
        for bad in [
            "",
            "a",
            "/a?b",
            "/a#b",
            "/a%2F",
            "/a b",
            "/a\n",
            "/a\t",
            "/é",
            "/a:b",
            "/a=b",
            "/{x}",
            "/a*",
            &format!("{longest}a"),
        ] {
            let error = validate_compat_path(bad).unwrap_err();
            assert!(matches!(error, CompatError::InvalidPath), "{bad:?}");
        }
    }
}
