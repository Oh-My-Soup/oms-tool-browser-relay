//! `oms-tool-browser-relay` — Pure-Rust Chrome Browser Relay server, bridge, native messaging
//! host, MV3 extension installer, and OMS Slot 3 tool (`RFC-0001` §4.2–§4.4, `R13`, `R16`, `B5`).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` across library and binaries (`trust_class = "confined_native"`).
//! - **User-Owned `oms` Tab Group & Origin Fencing (`R13`, `B5`)**: only unpinned tabs explicitly
//!   enrolled in the user-owned `oms` Chrome tab group and matching an explicitly granted
//!   `http://` or `https://` origin may be attached or inspected. `chrome://`, `file://`,
//!   `devtools://`, `javascript:`, `data:`, and cloud-metadata / link-local origins fail closed.
//! - **Fail-Closed Capability Grants (`CS-34`)**: empty `granted_capabilities` immediately returns
//!   `SdkError::CapabilityDenied` on every [`BrowserRelayTool`] invocation.
//! - **Side-Panel Approval Isolation (`R16`)**: Chrome side-panel UI messages can never approve
//!   host tool grants or bypass `TrustedApprovalChannel`.
//! - **Hardened Local Transport (`CS-54`)**: binds exclusively to per-user `0o600` local IPC
//!   (`oms-platform-ipc`) or `127.0.0.1` protected by a constant-time per-session bearer nonce.
//! - **Bounded Pre-Allocation Framing & Redaction (`CS-37`, `CS-55`)**: Chrome native messaging
//!   enforces a hard 1 MiB length check prior to allocation, and cookies, `Authorization` headers,
//!   storage tokens, and secret URL parameters are redacted across snapshots and diagnostics.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod downloads;
pub mod error;
pub mod gif;
pub mod installer;
pub mod native_host;
pub mod ownership;
pub mod policy;
pub mod protocol;
pub mod server;
pub mod tool;

use std::sync::Arc;

pub use bridge::{ConnectedBrowserInfo, GifCaptureSummary, RelayBridge, TeachRecordingSummary};
pub use downloads::{
    DOWNLOAD_ARM_GRACE_MS, DownloadAttributor, DownloadOwner, MAX_DOWNLOAD_FILENAME_LEN,
    resolve_confined_download_path, sanitize_download_filename, write_confined_workspace_artifact,
};
pub use error::RelayError;
pub use gif::{ValidatedGifFrame, encode_gif89a, validate_and_quantize_frame};
pub use installer::{
    ChromiumBrowserKind, ChromiumPlatform, ChromiumProfileInfo, EMBEDDED_BACKGROUND_JS,
    EMBEDDED_MANIFEST_JSON, ExtensionInstallStatus, ExtensionInstaller, ExtensionStamp,
    ExtensionSyncReport, InstallerConfig, MANAGED_EXTENSION_FILES, NativeHostInstallReport,
    ProfileDiscoveryLocations, UninstallReport, embedded_extension_assets,
    embedded_extension_build_digest, extension_id_for_path, read_extension_stamp,
    stamp_background_script, stamp_extension_manifest,
};
pub use native_host::{
    NativeHostConfig, NativeMessagingHost, encode_native_frame, read_native_frame,
    split_outbound_line, write_native_frame,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use ownership::{
    AttachedTabState, TabGroupOwnership, TabIneligibilityReason, TabOwnershipSummary,
};
pub use policy::{
    DEFAULT_TAB_GROUP_COLOR, DEFAULT_TAB_GROUP_TITLE, NormalizedOrigin, REDACTED_PLACEHOLDER,
    RELAY_CAPABILITY_HANDLE, RelayPolicy, enforce_r16_panel_isolation, is_loopback_relay_endpoint,
    is_sensitive_header_name, is_sensitive_query_param, is_sensitive_storage_key,
    looks_like_secret_token, redact_cookies, redact_freeform_text, redact_headers,
    redact_json_value, redact_sensitive_url, redact_storage_entries, validate_relay_url,
};
pub use protocol::{
    GifFrameInput, HiddenFrame, MAX_GIF_BYTES, MAX_GIF_DIMENSION, MAX_GIF_FRAMES,
    MAX_NATIVE_MESSAGE_BYTES, MAX_SNAPSHOT_KEY_BYTES, MAX_SNAPSHOT_MAP_ENTRIES,
    MAX_SNAPSHOT_TEXT_BYTES, MAX_SNAPSHOT_VALUE_BYTES, MAX_TEACH_STEPS, MAX_TRACKED_DOWNLOADS,
    MAX_TRACKED_TABS, NATIVE_HOST_NAME, NATIVE_OUTBOUND_CHUNK_LIMIT, NativeHostInbound,
    NativeHostOutbound, OverlayAction, PanelCallOp, RelayDownloadItem, RelayDownloadState,
    RelayProtocolMessage, RelayRpcOp, TabContentSnapshot, TabNavigationAction, TabSnapshot,
    TeachStep, TeachStepKind, is_valid_extension_id,
};
pub use server::{
    LocalIpcAuthFrame, LocalIpcAuthReply, MAX_CONCURRENT_CONNECTIONS, MAX_HTTP_HEADER_BYTES,
    MAX_WS_PAYLOAD_BYTES, MIN_BEARER_TOKEN_LEN, RelayBoundEndpoint, RelayServer,
    RelayTransportConfig, SESSION_NONCE_BYTES, SessionBearerToken,
};
pub use tool::{
    BROWSER_RELAY_TOOL_ID, BrowserRelayAction, BrowserRelayConfig, BrowserRelayTool,
    DEFAULT_RELAY_ENDPOINT, DownloadsOp, GifCaptureOp, TeachRecordOp,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-browser-relay";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-browser-relay`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-browser-relay`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`BrowserRelayTool`] configured from `config`.
pub fn build_rpc_server(config: BrowserRelayConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    let tool = BrowserRelayTool::new(config);
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(tool))
}

/// Serve the confined Protobuf stdio RPC loop for `oms-tool-browser-relay`.
pub async fn serve_tool_stdio(
    config: BrowserRelayConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
