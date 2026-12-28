//! Per-session constant-time bearer nonce for local relay endpoints (`CS-54`).
//!
//! Secret bytes are generated from the OS CSPRNG, zeroized on [`Drop`], redacted in [`Debug`],
//! and verified in constant time over fixed-length SHA-256 digests so neither token prefix nor
//! token length leaks through timing side channels.

use std::fmt;

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::RelayError;

/// Number of raw OS CSPRNG bytes used to mint a session bearer nonce (256 bits).
pub const SESSION_NONCE_BYTES: usize = 32;

/// Minimum length in bytes accepted for a caller-supplied bearer nonce (128 bits hex = 32 chars).
pub const MIN_BEARER_TOKEN_LEN: usize = 32;

/// Constant-time, zeroizing per-session bearer nonce protecting loopback and local IPC relay
/// endpoints (`CS-54`).
#[derive(Clone)]
pub struct SessionBearerToken {
    token_hex: Zeroizing<String>,
    digest: [u8; 32],
}

impl fmt::Debug for SessionBearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionBearerToken([REDACTED])")
    }
}

impl SessionBearerToken {
    /// Generate a fresh 256-bit cryptographically random session bearer nonce.
    pub fn generate() -> Result<Self, RelayError> {
        let mut raw = Zeroizing::new([0_u8; SESSION_NONCE_BYTES]);
        getrandom::fill(&mut *raw).map_err(|error| {
            RelayError::Transport(format!("OS CSPRNG failed generating relay nonce: {error}"))
        })?;
        let token_hex = Zeroizing::new(hex::encode(*raw));
        let digest = sha256_bytes(token_hex.as_bytes());
        Ok(Self { token_hex, digest })
    }

    /// Construct a bearer token from an explicitly supplied secret (used by tests and callers
    /// injecting an already-minted session nonce). Rejects short or control-character tokens.
    pub fn from_secret(secret: impl Into<String>) -> Result<Self, RelayError> {
        let raw = Zeroizing::new(secret.into());
        if raw.len() < MIN_BEARER_TOKEN_LEN {
            return Err(RelayError::InvalidArgument(format!(
                "session bearer token must be at least {MIN_BEARER_TOKEN_LEN} bytes"
            )));
        }
        if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
            return Err(RelayError::InvalidArgument(
                "session bearer token must not contain whitespace or control characters".to_owned(),
            ));
        }
        let digest = sha256_bytes(raw.as_bytes());
        Ok(Self {
            token_hex: raw,
            digest,
        })
    }

    /// Expose the raw bearer nonce exclusively to attach it to an authenticated client request.
    pub fn expose_secret(&self) -> &str {
        self.token_hex.as_str()
    }

    /// Verify `candidate` in constant time without leaking length or matching prefix bytes.
    pub fn verify(&self, candidate: &str) -> bool {
        let candidate_digest = sha256_bytes(candidate.as_bytes());
        bool::from(self.digest.ct_eq(&candidate_digest))
    }

    /// Parse and verify an HTTP `Authorization: Bearer <token>` header value in constant time.
    pub fn verify_authorization_header(&self, header_value: &str) -> bool {
        let trimmed = header_value.trim();
        let Some((scheme, rest)) = trimmed.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return false;
        }
        self.verify(rest.trim())
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}
