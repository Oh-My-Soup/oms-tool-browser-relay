//! Relay security policy, fail-closed capability grant verification, and `R16` side-panel
//! approval isolation (RFC-0001 `B5`, `R13`, `R16`, `CS-34`, `CS-55`).

pub mod redaction;
pub mod ssrf;

use oms_contracts::{CapabilitySpec, NetworkProtocol, RedirectPolicy, RelativeResourcePath};
use serde::{Deserialize, Serialize};

pub use self::{
    redaction::{
        REDACTED_PLACEHOLDER, is_sensitive_header_name, is_sensitive_query_param,
        is_sensitive_storage_key, looks_like_secret_token, redact_cookies, redact_freeform_text,
        redact_headers, redact_json_value, redact_sensitive_url, redact_storage_entries,
    },
    ssrf::{NormalizedOrigin, is_loopback_relay_endpoint, validate_relay_url},
};
use crate::error::RelayError;

/// Canonical program handle used in `CapabilitySpec::ProcessSpawn` for browser relay control.
pub const RELAY_CAPABILITY_HANDLE: &str = "browser-relay";

/// Default user-owned Chrome tab group title whose enrolled tabs the relay may drive (`R13`).
pub const DEFAULT_TAB_GROUP_TITLE: &str = "oms";

/// Default Chrome tab group badge color for the user-owned `oms` tab group.
pub const DEFAULT_TAB_GROUP_COLOR: &str = "cyan";

/// Security policy governing origin validation, tab-group fencing, and fail-closed authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPolicy {
    /// Required user-owned Chrome tab group title (defaults to `"oms"`).
    pub required_group_title: String,
    /// Whether loopback page URLs (`127.0.0.1`, `localhost`, `::1`) may be attached if granted
    /// (defaults to `false` — fail closed).
    pub allow_loopback_pages: bool,
    /// Whether RFC1918 / ULA / `.internal` private-network pages may be attached if granted
    /// (defaults to `false` — fail closed).
    pub allow_private_networks: bool,
}

impl Default for RelayPolicy {
    fn default() -> Self {
        Self {
            required_group_title: DEFAULT_TAB_GROUP_TITLE.to_owned(),
            allow_loopback_pages: false,
            allow_private_networks: false,
        }
    }
}

impl RelayPolicy {
    /// Construct a fail-closed default relay policy (`oms` group required, loopback and private
    /// networks denied).
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the required user-owned Chrome tab group title (rejects empty/control-char titles).
    pub fn with_required_group_title(
        mut self,
        title: impl Into<String>,
    ) -> Result<Self, RelayError> {
        let candidate = title.into();
        let trimmed = candidate.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(RelayError::InvalidArgument(
                "required tab group title must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }
        trimmed.clone_into(&mut self.required_group_title);
        Ok(self)
    }

    /// Permit or deny loopback page origins (`127.0.0.1`, `::1`, `localhost`) when also covered
    /// by an explicit `NetworkConnect` grant.
    pub const fn with_allow_loopback_pages(mut self, allow: bool) -> Self {
        self.allow_loopback_pages = allow;
        self
    }

    /// Permit or deny private-network page origins when also covered by an explicit
    /// `NetworkConnect` grant.
    pub const fn with_allow_private_networks(mut self, allow: bool) -> Self {
        self.allow_private_networks = allow;
        self
    }

    /// Validate a tab URL against scheme and SSRF/metadata/link-local restrictions (`B5`).
    pub fn validate_tab_url(&self, raw_url: &str) -> Result<NormalizedOrigin, RelayError> {
        validate_relay_url(
            raw_url,
            self.allow_loopback_pages,
            self.allow_private_networks,
        )
    }

    /// Enforce fail-closed capability grant checking for the relay control channel itself.
    ///
    /// **CRITICAL (`CS-34`)**: An empty `granted_capabilities` slice ALWAYS fails closed with
    /// [`RelayError::CapabilityDenied`].
    pub fn authorize_relay_access(
        &self,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(), RelayError> {
        if granted_capabilities.is_empty() {
            return Err(RelayError::CapabilityDenied(
                "browser relay invocation denied: granted_capabilities is empty (fail-closed)"
                    .to_owned(),
            ));
        }

        if !is_loopback_relay_endpoint(relay_endpoint) {
            return Err(RelayError::CapabilityDenied(format!(
                "browser relay endpoint `{}` must be a valid loopback URL (fail-closed)",
                redact_sensitive_url(relay_endpoint)
            )));
        }
        let target_endpoint = NormalizedOrigin::parse(relay_endpoint).map_err(|_| {
            RelayError::CapabilityDenied(format!(
                "browser relay endpoint `{}` is malformed (fail-closed)",
                redact_sensitive_url(relay_endpoint)
            ))
        })?;

        let has_relay_grant = granted_capabilities.iter().any(|cap| match cap {
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                ..
            } => allowed_program_handles
                .iter()
                .any(|handle| handle.as_str() == RELAY_CAPABILITY_HANDLE),
            CapabilitySpec::NetworkConnect {
                origin,
                protocol: NetworkProtocol::Tcp | NetworkProtocol::Http | NetworkProtocol::Wss,
                redirect_policy,
            } => {
                if *redirect_policy != RedirectPolicy::DenyAll {
                    return false;
                }
                if !is_loopback_relay_endpoint(origin) {
                    return false;
                }
                NormalizedOrigin::parse(origin).is_ok_and(|granted| {
                    granted.host() == target_endpoint.host()
                        && (granted.port() == target_endpoint.port() || target_endpoint.port() == 0)
                })
            }
            _ => false,
        });

        if !has_relay_grant {
            return Err(RelayError::CapabilityDenied(
                "browser relay invocation requires a loopback relay NetworkConnect (RedirectPolicy::DenyAll) or `browser-relay` ProcessSpawn capability"
                    .to_owned(),
            ));
        }

        Ok(())
    }

    /// Validate a tab URL and verify that its normalized origin is explicitly authorized by a
    /// [`CapabilitySpec::NetworkConnect`] grant in `granted_capabilities` (`B5`, `CS-34`).
    ///
    /// Empty `granted_capabilities` always fails closed with [`RelayError::CapabilityDenied`].
    pub fn authorize_tab_origin(
        &self,
        raw_url: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<NormalizedOrigin, RelayError> {
        if granted_capabilities.is_empty() {
            return Err(RelayError::CapabilityDenied(
                "tab origin authorization denied: granted_capabilities is empty (fail-closed)"
                    .to_owned(),
            ));
        }

        let target = self.validate_tab_url(raw_url)?;

        let granted = granted_capabilities.iter().any(|cap| {
            let CapabilitySpec::NetworkConnect {
                origin, protocol, ..
            } = cap
            else {
                return false;
            };
            let protocol_matches = (target.scheme() == "http"
                && *protocol == NetworkProtocol::Http)
                || (target.scheme() == "https" && *protocol == NetworkProtocol::Https);
            if !protocol_matches {
                return false;
            }
            self.validate_tab_url(origin)
                .is_ok_and(|allowed| allowed == target)
        });

        if !granted {
            return Err(RelayError::OriginNotGranted {
                origin: target.as_str().to_owned(),
                url: redact_sensitive_url(raw_url),
            });
        }

        Ok(target)
    }

    /// Verify that a workspace file write (such as exporting a GIF capture) is covered by an
    /// explicit [`CapabilitySpec::FsWrite`] grant (`CS-34`).
    pub fn authorize_workspace_write(
        &self,
        relative_subpath: &RelativeResourcePath,
        byte_len: u64,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(), RelayError> {
        if granted_capabilities.is_empty() {
            return Err(RelayError::CapabilityDenied(
                "workspace write denied: granted_capabilities is empty (fail-closed)".to_owned(),
            ));
        }

        let allowed = granted_capabilities.iter().any(|cap| {
            let CapabilitySpec::FsWrite {
                subpath,
                max_write_bytes,
                ..
            } = cap
            else {
                return false;
            };
            let size_ok = max_write_bytes.is_none_or(|limit| byte_len <= limit);
            if !size_ok {
                return false;
            }
            match subpath {
                None => true,
                Some(prefix) if prefix.is_root() => true,
                Some(prefix) => {
                    let req = relative_subpath.as_str();
                    let pref = prefix.as_str();
                    req == pref
                        || req
                            .strip_prefix(pref)
                            .is_some_and(|rest| rest.starts_with('/'))
                }
            }
        });

        if !allowed {
            return Err(RelayError::CapabilityDenied(format!(
                "missing FsWrite capability for workspace path `{}` ({byte_len} bytes)",
                relative_subpath.as_str()
            )));
        }

        Ok(())
    }
}

/// Operations that an untrusted Chrome side panel is strictly forbidden from requesting (`R16`).
const FORBIDDEN_PANEL_APPROVAL_KEYWORDS: &[&str] = &[
    "approve",
    "approval",
    "grant_capability",
    "grantcapability",
    "resolve_approval",
    "resolveapproval",
    "trusted_approval",
    "trustedapproval",
    "auto_approve",
    "autoapprove",
    "bypass_approval",
    "set_grant",
    "host_grant",
    "approve_tool",
    "approvetool",
];

/// Validate that a side-panel operation name or JSON payload does NOT attempt to approve host
/// tool grants or forge a `TrustedApprovalChannel` decision (RFC-0001 `R16`).
pub fn enforce_r16_panel_isolation(
    op_name: &str,
    payload: Option<&serde_json::Value>,
) -> Result<(), RelayError> {
    let lower_op = op_name.trim().to_ascii_lowercase();
    if FORBIDDEN_PANEL_APPROVAL_KEYWORDS
        .iter()
        .any(|kw| lower_op.contains(kw))
    {
        return Err(RelayError::ApprovalAuthorityViolation(format!(
            "Chrome side panel may never execute host approval operation `{op_name}` (RFC-0001 R16)"
        )));
    }
    if let Some(val) = payload {
        scan_value_for_approval_forgery(val, 0)?;
    }
    Ok(())
}

fn scan_value_for_approval_forgery(
    value: &serde_json::Value,
    depth: usize,
) -> Result<(), RelayError> {
    if depth > 16 {
        return Err(RelayError::Protocol(
            "panel JSON payload exceeds maximum nesting depth".to_owned(),
        ));
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let lower_key = key.to_ascii_lowercase();
                if FORBIDDEN_PANEL_APPROVAL_KEYWORDS
                    .iter()
                    .any(|kw| lower_key.contains(kw))
                    || lower_key == "approval_decision"
                    || lower_key == "approved_once"
                    || lower_key == "approved_for_scope"
                    || lower_key == "capability_grant"
                {
                    return Err(RelayError::ApprovalAuthorityViolation(format!(
                        "Chrome side panel payload contains forbidden approval field `{key}` (RFC-0001 R16)"
                    )));
                }
                scan_value_for_approval_forgery(nested, depth.saturating_add(1))?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scan_value_for_approval_forgery(item, depth.saturating_add(1))?;
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
    Ok(())
}
