use std::{collections::HashSet, fmt, path::Path};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use thiserror::Error;

pub const MIN_TOKEN_BYTES: usize = 16;
pub const MAX_TOKEN_BYTES: usize = 256;
pub const MAX_CREDENTIAL_ID_BYTES: usize = 64;
/// Identifier used when a single token is supplied with `--token` or `QIANKUI_TOKEN`.
pub const DEFAULT_CREDENTIAL_ID: &str = "default";

/// A client-side bearer token. The plaintext is kept so it can be sent to the relay.
#[derive(Clone)]
pub struct Token {
    value: String,
    digest: [u8; 32],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum TokenError {
    #[error("token must contain at least {MIN_TOKEN_BYTES} bytes")]
    TooShort,
    #[error("token must contain at most {MAX_TOKEN_BYTES} bytes")]
    TooLong,
    #[error("token must use visible ASCII characters without spaces")]
    InvalidCharacters,
    #[error("token is required; pass --token or set QIANKUI_TOKEN")]
    Missing,
}

fn validate_token(value: &str) -> Result<(), TokenError> {
    if value.len() < MIN_TOKEN_BYTES {
        return Err(TokenError::TooShort);
    }
    if value.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::TooLong);
    }
    if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(TokenError::InvalidCharacters);
    }
    Ok(())
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

impl Token {
    pub fn parse(value: impl Into<String>) -> Result<Self, TokenError> {
        let value = value.into();
        validate_token(&value)?;
        let digest = digest(&value);
        Ok(Self { value, digest })
    }

    pub fn from_arg_or_env(value: Option<String>) -> Result<Self, TokenError> {
        value
            .or_else(|| {
                std::env::var("QIANKUI_TOKEN")
                    .ok()
                    .map(normalize_environment_token)
            })
            .ok_or(TokenError::Missing)
            .and_then(Self::parse)
    }

    pub fn expose(&self) -> &str {
        &self.value
    }

    pub fn verify_bearer(&self, header: Option<&str>) -> bool {
        let Some(value) = header.and_then(parse_bearer) else {
            return false;
        };
        bool::from(digest(value).ct_eq(&self.digest))
    }
}

fn normalize_environment_token(value: String) -> String {
    value.trim_end_matches(['\r', '\n']).to_owned()
}

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token([REDACTED])")
    }
}

fn parse_bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
        return None;
    }
    let token = token.trim_start_matches(char::is_whitespace);
    (!token.is_empty()).then_some(token)
}

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error(
        "credential id must be 1 to {MAX_CREDENTIAL_ID_BYTES} bytes of letters, digits, '.', '_' or '-'"
    )]
    InvalidId,
    #[error("credential {id:?} has an invalid token: {source}")]
    InvalidToken {
        id: String,
        #[source]
        source: TokenError,
    },
    #[error("credential id {0:?} is defined more than once")]
    DuplicateId(String),
    #[error("credential {0:?} reuses a token that belongs to another credential")]
    DuplicateToken(String),
    #[error("at least one credential is required")]
    Empty,
    #[error("could not read credentials file {path}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("could not parse credentials file {path}: {location}")]
    Parse { path: String, location: String },
}

/// A relay-side credential. Only the identifier and the SHA-256 digest of the token are
/// retained; the plaintext token is never stored.
#[derive(Clone)]
pub struct NamedCredential {
    id: String,
    digest: [u8; 32],
}

impl NamedCredential {
    pub fn new(id: impl Into<String>, token: &str) -> Result<Self, CredentialError> {
        let id = id.into();
        validate_id(&id)?;
        validate_token(token).map_err(|source| CredentialError::InvalidToken {
            id: id.clone(),
            source,
        })?;
        Ok(Self {
            id,
            digest: digest(token),
        })
    }

    pub fn from_token(id: impl Into<String>, token: &Token) -> Result<Self, CredentialError> {
        let id = id.into();
        validate_id(&id)?;
        Ok(Self {
            id,
            digest: token.digest,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

impl fmt::Debug for NamedCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NamedCredential")
            .field("id", &self.id)
            .field("digest", &"[REDACTED]")
            .finish()
    }
}

fn validate_id(id: &str) -> Result<(), CredentialError> {
    if id.is_empty()
        || id.len() > MAX_CREDENTIAL_ID_BYTES
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(CredentialError::InvalidId);
    }
    Ok(())
}

/// The set of credentials a relay accepts.
///
/// Several named credentials can be active at once, which allows overlapping key
/// rotation (add the new token, migrate clients, remove the old one) and revoking a
/// single client without affecting others.
#[derive(Clone, Debug)]
pub struct CredentialStore {
    credentials: Vec<NamedCredential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsFile {
    #[serde(default)]
    credentials: Vec<CredentialEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialEntry {
    id: String,
    token: String,
}

impl CredentialStore {
    pub fn new(credentials: Vec<NamedCredential>) -> Result<Self, CredentialError> {
        if credentials.is_empty() {
            return Err(CredentialError::Empty);
        }
        let mut ids = HashSet::new();
        let mut digests = HashSet::new();
        for credential in &credentials {
            if !ids.insert(credential.id.as_str()) {
                return Err(CredentialError::DuplicateId(credential.id.clone()));
            }
            if !digests.insert(credential.digest) {
                return Err(CredentialError::DuplicateToken(credential.id.clone()));
            }
        }
        Ok(Self { credentials })
    }

    /// Wraps a single token as the `"default"` credential.
    pub fn single(token: &Token) -> Self {
        Self {
            credentials: vec![NamedCredential {
                id: DEFAULT_CREDENTIAL_ID.to_owned(),
                digest: token.digest,
            }],
        }
    }

    /// Parses a TOML credentials document:
    ///
    /// ```toml
    /// [[credentials]]
    /// id = "laptop"
    /// token = "..."
    /// ```
    ///
    /// Parse errors report only a location, never the document contents.
    pub fn from_toml_str(contents: &str) -> Result<Self, CredentialError> {
        Self::parse_document(contents, "<inline>")
    }

    pub fn load(path: &Path) -> Result<Self, CredentialError> {
        let display = path.display().to_string();
        let contents = std::fs::read_to_string(path).map_err(|source| CredentialError::Read {
            path: display.clone(),
            source,
        })?;
        Self::parse_document(&contents, &display)
    }

    fn parse_document(contents: &str, path: &str) -> Result<Self, CredentialError> {
        let file: CredentialsFile =
            toml::from_str(contents).map_err(|error| CredentialError::Parse {
                path: path.to_owned(),
                location: toml_error_location(contents, &error),
            })?;
        let credentials = file
            .credentials
            .into_iter()
            .map(|entry| NamedCredential::new(entry.id, &entry.token))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(credentials)
    }

    pub fn len(&self) -> usize {
        self.credentials.len()
    }

    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty()
    }

    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.credentials.iter().map(NamedCredential::id)
    }

    /// Removes a credential by id. Returns whether it was present.
    pub fn revoke(&mut self, id: &str) -> bool {
        let before = self.credentials.len();
        self.credentials.retain(|credential| credential.id != id);
        self.credentials.len() != before
    }

    /// Verifies an `Authorization: Bearer <token>` header value and returns the id of the
    /// matching credential.
    ///
    /// The candidate is hashed once and compared against every credential with constant-time
    /// equality and branch-free selection, so timing does not reveal which entry matched.
    pub fn verify_bearer(&self, header: Option<&str>) -> Option<&str> {
        let token = header.and_then(parse_bearer)?;
        if token.len() > MAX_TOKEN_BYTES {
            return None;
        }
        let candidate = digest(token);

        let mut found = subtle::Choice::from(0);
        let mut matched = 0_u64;
        for (index, credential) in self.credentials.iter().enumerate() {
            let equal = candidate.ct_eq(&credential.digest);
            matched = u64::conditional_select(&matched, &(index as u64), equal);
            found |= equal;
        }
        bool::from(found).then(|| self.credentials[matched as usize].id.as_str())
    }
}

impl From<Token> for CredentialStore {
    fn from(token: Token) -> Self {
        Self::single(&token)
    }
}

impl From<&Token> for CredentialStore {
    fn from(token: &Token) -> Self {
        Self::single(token)
    }
}

/// Describes where a TOML error occurred without echoing any of the source text.
pub(crate) fn toml_error_location(contents: &str, error: &toml::de::Error) -> String {
    match error.span() {
        Some(span) => {
            let offset = span.start.min(contents.len());
            let prefix = &contents.as_bytes()[..offset];
            let line = prefix.iter().filter(|byte| **byte == b'\n').count() + 1;
            let column = offset
                - prefix
                    .iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(0, |position| position + 1)
                + 1;
            format!("invalid TOML or schema at line {line}, column {column}")
        }
        None => "invalid TOML or schema".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAPTOP: &str = "laptop-token-0123456789";
    const PHONE: &str = "phone-token-0123456789";
    const ROTATED: &str = "laptop-token-rotated-0123456789";

    fn store(entries: &[(&str, &str)]) -> CredentialStore {
        CredentialStore::new(
            entries
                .iter()
                .map(|(id, token)| NamedCredential::new(*id, token).unwrap())
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn verifies_bearer_tokens() {
        let token = Token::parse("a-long-development-token").unwrap();
        assert!(token.verify_bearer(Some("Bearer a-long-development-token")));
        assert!(token.verify_bearer(Some("bearer   a-long-development-token")));
        assert!(!token.verify_bearer(Some("Bearer another-long-token")));
        assert!(!token.verify_bearer(Some("Basic a-long-development-token")));
        assert!(!token.verify_bearer(None));
    }

    #[test]
    fn rejects_unsafe_tokens() {
        assert_eq!(Token::parse("too-short").unwrap_err(), TokenError::TooShort);
        assert_eq!(
            Token::parse("x".repeat(MAX_TOKEN_BYTES + 1)).unwrap_err(),
            TokenError::TooLong
        );
        assert!(Token::parse("x".repeat(MAX_TOKEN_BYTES)).is_ok());
        assert!(Token::parse("x".repeat(MIN_TOKEN_BYTES)).is_ok());
        assert_eq!(
            Token::parse("token with spaces is rejected").unwrap_err(),
            TokenError::InvalidCharacters
        );
        assert_eq!(
            Token::parse("non-ascii-token-värde-123").unwrap_err(),
            TokenError::InvalidCharacters
        );
    }

    #[test]
    fn trims_only_line_endings_from_environment_values() {
        assert_eq!(
            normalize_environment_token("a-token-with-enough-bytes\r\n".to_owned()),
            "a-token-with-enough-bytes"
        );
        assert_eq!(
            normalize_environment_token("a token with spaces  \n".to_owned()),
            "a token with spaces  "
        );
    }

    #[test]
    fn multi_credential_lookup_returns_matching_id() {
        let store = store(&[("laptop", LAPTOP), ("phone", PHONE)]);
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {LAPTOP}"))),
            Some("laptop")
        );
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {PHONE}"))),
            Some("phone")
        );
        assert_eq!(
            store.verify_bearer(Some("Bearer unknown-token-0123456789")),
            None
        );
        assert_eq!(store.verify_bearer(Some(LAPTOP)), None);
        assert_eq!(store.verify_bearer(None), None);
        let oversized = format!("Bearer {}", "x".repeat(MAX_TOKEN_BYTES + 1));
        assert_eq!(store.verify_bearer(Some(&oversized)), None);
    }

    #[test]
    fn rotation_overlap_and_revocation() {
        let mut store = store(&[
            ("laptop", LAPTOP),
            ("laptop-next", ROTATED),
            ("phone", PHONE),
        ]);
        // During rotation both the old and the new token are accepted.
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {LAPTOP}"))),
            Some("laptop")
        );
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {ROTATED}"))),
            Some("laptop-next")
        );

        // Retiring the old token does not affect the others.
        assert!(store.revoke("laptop"));
        assert!(!store.revoke("laptop"));
        assert_eq!(store.verify_bearer(Some(&format!("Bearer {LAPTOP}"))), None);
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {ROTATED}"))),
            Some("laptop-next")
        );
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {PHONE}"))),
            Some("phone")
        );
        assert_eq!(store.ids().collect::<Vec<_>>(), ["laptop-next", "phone"]);
    }

    #[test]
    fn store_rejects_duplicates_and_bad_entries() {
        assert!(matches!(
            CredentialStore::new(Vec::new()),
            Err(CredentialError::Empty)
        ));
        assert!(matches!(
            CredentialStore::new(vec![
                NamedCredential::new("a", LAPTOP).unwrap(),
                NamedCredential::new("a", PHONE).unwrap(),
            ]),
            Err(CredentialError::DuplicateId(id)) if id == "a"
        ));
        assert!(matches!(
            CredentialStore::new(vec![
                NamedCredential::new("a", LAPTOP).unwrap(),
                NamedCredential::new("b", LAPTOP).unwrap(),
            ]),
            Err(CredentialError::DuplicateToken(id)) if id == "b"
        ));
        assert!(matches!(
            NamedCredential::new("bad id", LAPTOP),
            Err(CredentialError::InvalidId)
        ));
        assert!(matches!(
            NamedCredential::new("", LAPTOP),
            Err(CredentialError::InvalidId)
        ));
        assert!(matches!(
            NamedCredential::new("short", "short"),
            Err(CredentialError::InvalidToken {
                source: TokenError::TooShort,
                ..
            })
        ));
    }

    #[test]
    fn single_token_becomes_default_credential() {
        let token = Token::parse(LAPTOP).unwrap();
        let store = CredentialStore::from(&token);
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {LAPTOP}"))),
            Some(DEFAULT_CREDENTIAL_ID)
        );
    }

    #[test]
    fn loads_toml_credentials_file() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("credentials.toml");
        std::fs::write(
            &path,
            format!(
                "[[credentials]]\nid = \"laptop\"\ntoken = \"{LAPTOP}\"\n\n\
                 [[credentials]]\nid = \"phone\"\ntoken = \"{PHONE}\"\n"
            ),
        )
        .unwrap();
        let store = CredentialStore::load(&path).unwrap();
        assert_eq!(store.ids().collect::<Vec<_>>(), ["laptop", "phone"]);
        assert_eq!(
            store.verify_bearer(Some(&format!("Bearer {PHONE}"))),
            Some("phone")
        );
        assert!(matches!(
            CredentialStore::from_toml_str(""),
            Err(CredentialError::Empty)
        ));
    }

    #[test]
    fn secrets_never_appear_in_debug_or_errors() {
        let credential = NamedCredential::new("laptop", LAPTOP).unwrap();
        let store = CredentialStore::new(vec![credential.clone()]).unwrap();
        assert!(!format!("{credential:?}").contains(LAPTOP));
        assert!(!format!("{store:?}").contains(LAPTOP));
        assert!(!format!("{:?}", Token::parse(LAPTOP).unwrap()).contains(LAPTOP));

        for document in [
            format!("[[credentials]]\nid = \"laptop\"\ntoken = \"{LAPTOP}\nid = 3"),
            format!("[[credentials]]\nid = \"laptop\"\ntoken = \"{LAPTOP}\"\nextra = \"{PHONE}\""),
            format!("[[credentials]]\nid = \"{LAPTOP} \"\ntoken = \"{PHONE}\""),
            "[[credentials]]\nid = \"a\"\ntoken = 12345678901234567890\n".to_owned(),
        ] {
            let error = CredentialStore::from_toml_str(&document).unwrap_err();
            let rendered = format!("{error} {error:?}");
            for secret in [LAPTOP, PHONE, "12345678901234567890"] {
                assert!(!rendered.contains(secret), "{rendered}");
            }
        }
    }

    // U4
    #[test]
    fn every_position_resolves_to_its_own_id_within_the_length_limit() {
        let longest = "z".repeat(MAX_TOKEN_BYTES);
        let store = store(&[
            ("first", "token-number-one-0123"),
            ("second", "token-number-two-0123"),
            ("middle", "token-number-mid-0123"),
            ("longest", &longest),
            ("last", "token-number-end-0123"),
        ]);
        let verify = |token: &str| store.verify_bearer(Some(&format!("Bearer {token}")));
        assert_eq!(verify("token-number-one-0123"), Some("first"));
        assert_eq!(verify("token-number-mid-0123"), Some("middle"));
        assert_eq!(verify("token-number-end-0123"), Some("last"));

        assert_eq!(longest.len(), 256);
        assert_eq!(verify(&longest), Some("longest"));
        assert_eq!(verify(&"z".repeat(MAX_TOKEN_BYTES + 1)), None);
        assert_eq!(verify("token-number-one-0123 "), None);
        assert_eq!(verify(&format!("{longest} ")), None);
    }
}
