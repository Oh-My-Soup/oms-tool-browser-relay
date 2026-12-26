//! Typed error definitions for `oms-tool-browser-relay` (`CS-32`).

use oms_sdk::SdkError;
use thiserror::Error;

/// Unified actionable error type for browser relay server, bridge, native host,
/// installer, and tool operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RelayError {
    /// Caller supplied malformed or invalid arguments.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Required capability grant was missing or empty (fail closed, `CS-34`).
    #[error("capability denied: {0}")]
    CapabilityDenied(String),

    /// Target URL used a forbidden scheme (`chrome://`, `file://`, `devtools://`, `javascript:`, etc.).
    #[error("denied URL scheme `{scheme}` for `{url}`")]
    SchemeDenied { scheme: String, url: String },

    /// Target URL resolved to a blocked SSRF, cloud-metadata, link-local, or private origin (`B5`).
    #[error("SSRF/metadata origin blocked for `{url}`: {reason}")]
    SsrfBlocked { url: String, reason: String },

    /// Target origin was not authorized by any granted `NetworkConnect` capability (`B5`).
    #[error("origin `{origin}` is not granted for `{url}`")]
    OriginNotGranted { origin: String, url: String },

    /// Tab is not enrolled in the user-owned `oms` tab group or lost ownership (`R13`).
    #[error("tab ownership denied for tab {tab_id}: {reason}")]
    TabOwnershipDenied { tab_id: u64, reason: String },

    /// Side-panel UI attempted to approve host tool grants or bypass `TrustedApprovalChannel` (`R16`).
    #[error("side-panel approval authority violation: {0}")]
    ApprovalAuthorityViolation(String),

    /// Missing or invalid per-session bearer nonce or forbidden origin on local relay endpoint (`CS-54`).
    #[error("unauthorized relay session: {0}")]
    UnauthorizedSession(String),

    /// Native messaging or IPC frame exceeded the hard pre-allocation byte limit (`CS-37`).
    #[error("frame length {actual} bytes exceeds hard cap of {max} bytes")]
    FrameTooLarge { actual: usize, max: usize },

    /// Bounded collection, recording, capture, or payload limit was exceeded (`CS-37`).
    #[error("resource limit exceeded for `{resource}` (max {limit})")]
    LimitExceeded {
        resource: &'static str,
        limit: usize,
    },

    /// Requested tab, recording, or resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Conflicting state transition (e.g. recording already active).
    #[error("state conflict: {0}")]
    Conflict(String),

    /// Malformed wire protocol message or framing violation.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Local IPC or loopback transport failure.
    #[error("transport error: {0}")]
    Transport(String),

    /// Confined filesystem or profile inspection I/O failure.
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<RelayError> for SdkError {
    fn from(error: RelayError) -> Self {
        match error {
            RelayError::CapabilityDenied(msg) => Self::CapabilityDenied(msg),
            RelayError::SchemeDenied { .. }
            | RelayError::SsrfBlocked { .. }
            | RelayError::OriginNotGranted { .. }
            | RelayError::TabOwnershipDenied { .. }
            | RelayError::ApprovalAuthorityViolation(_)
            | RelayError::UnauthorizedSession(_) => Self::CapabilityDenied(error.to_string()),
            RelayError::InvalidArgument(msg) => Self::InvalidArgument(msg),
            RelayError::FrameTooLarge { .. }
            | RelayError::LimitExceeded { .. }
            | RelayError::Conflict(_) => Self::InvalidArgument(error.to_string()),
            RelayError::NotFound(msg) => Self::NotFound(msg),
            RelayError::Protocol(msg) | RelayError::Transport(msg) | RelayError::Io(msg) => {
                Self::Internal(msg)
            }
        }
    }
}
