//! `BrowserRelayTool` (`oms_sdk::Tool`) implementation exposing `tabs`, `attach_tab`,
//! `detach_tab`, `snapshot`, `teach_record`, `gif_capture`, and `downloads` with fail-closed
//! empty-grant enforcement, user-owned `oms` tab-group fencing, and credential redaction
//! (`R13`, `B5`, `CS-34`, `CS-55`).

mod input;

use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, NetworkProtocol,
    RedirectPolicy, RelativeResourcePath, ResourceHandleId, SchedulingClass, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde_json::{Value, json};
use tokio::sync::Mutex;

pub use self::input::{BrowserRelayAction, DownloadsOp, GifCaptureOp, TeachRecordOp};
use self::input::{
    BrowserRelayToolInput, browser_relay_input_schema, parse_downloads_op, parse_gif_op,
    parse_teach_op, parse_tool_input,
};
use crate::{
    bridge::RelayBridge,
    ownership::now_unix_ms,
    policy::{RELAY_CAPABILITY_HANDLE, RelayPolicy},
    protocol::{MAX_GIF_BYTES, MAX_GIF_FRAMES, MAX_TEACH_STEPS, TeachStep, TeachStepKind},
};

/// Canonical tool identifier advertised by [`BrowserRelayTool`].
pub const BROWSER_RELAY_TOOL_ID: &str = "browser_relay";

/// Published root handle name used in workspace write capabilities.
const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Default loopback endpoint identifier when no explicit port is assigned yet.
pub const DEFAULT_RELAY_ENDPOINT: &str = "http://127.0.0.1:0";

/// Configuration for [`BrowserRelayTool`] and [`crate::build_rpc_server`].
#[derive(Debug, Clone)]
pub struct BrowserRelayConfig {
    /// Tab-group ownership and origin/SSRF security policy.
    pub policy: RelayPolicy,
    /// Loopback relay endpoint URL (must remain loopback `127.0.0.1` / `localhost` / `::1`).
    pub relay_endpoint: String,
    /// Optional per-user local IPC socket / named pipe path.
    pub ipc_socket_path: Option<PathBuf>,
    /// Confined workspace root directory for GIF exports and workspace download attribution.
    pub workspace_root: Option<PathBuf>,
    /// Confined download directory (defaults to `workspace_root` when unset).
    pub download_dir: Option<PathBuf>,
    /// Maximum steps retained during a `teach_record` session.
    pub max_teach_steps: usize,
    /// Maximum frames retained during a `gif_capture` session.
    pub max_gif_frames: usize,
    /// Maximum encoded GIF byte size during `gif_capture`.
    pub max_gif_bytes: usize,
}

impl Default for BrowserRelayConfig {
    fn default() -> Self {
        Self {
            policy: RelayPolicy::default(),
            relay_endpoint: DEFAULT_RELAY_ENDPOINT.to_owned(),
            ipc_socket_path: None,
            workspace_root: None,
            download_dir: None,
            max_teach_steps: MAX_TEACH_STEPS,
            max_gif_frames: MAX_GIF_FRAMES,
            max_gif_bytes: MAX_GIF_BYTES,
        }
    }
}

impl BrowserRelayConfig {
    /// Create a fail-closed default [`BrowserRelayConfig`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the [`RelayPolicy`].
    pub fn with_policy(mut self, policy: RelayPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Set the loopback relay endpoint URL.
    pub fn with_relay_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.relay_endpoint = endpoint.into();
        self
    }

    /// Set the per-user local IPC socket path.
    pub fn with_ipc_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ipc_socket_path = Some(path.into());
        self
    }

    /// Set the confined workspace root directory.
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Set the confined download directory.
    pub fn with_download_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.download_dir = Some(dir.into());
        self
    }

    /// Build a configured [`RelayBridge`] matching this configuration.
    pub fn build_bridge(&self) -> RelayBridge {
        let mut bridge = RelayBridge::new(self.policy.clone()).with_capture_limits(
            self.max_teach_steps,
            self.max_gif_frames,
            self.max_gif_bytes,
        );
        if let Some(root) = &self.workspace_root {
            bridge = bridge.with_workspace_root(root.clone());
        }
        if let Some(dir) = &self.download_dir {
            bridge = bridge.with_download_dir(dir.clone());
        }
        bridge
    }
}

/// Slot 3 OMS Chrome Browser Relay tool (`oms_sdk::Tool`).
#[derive(Debug, Clone)]
pub struct BrowserRelayTool {
    config: BrowserRelayConfig,
    bridge: Arc<Mutex<RelayBridge>>,
}

impl BrowserRelayTool {
    /// Construct a [`BrowserRelayTool`] owning a fresh instance-scoped [`RelayBridge`].
    pub fn new(config: BrowserRelayConfig) -> Self {
        let bridge = Arc::new(Mutex::new(config.build_bridge()));
        Self { config, bridge }
    }

    /// Construct a [`BrowserRelayTool`] sharing an existing [`RelayBridge`] (for example alongside
    /// a running [`crate::RelayServer`] or [`crate::NativeMessagingHost`]).
    pub fn from_bridge(config: BrowserRelayConfig, bridge: Arc<Mutex<RelayBridge>>) -> Self {
        Self { config, bridge }
    }

    /// Borrow the active [`BrowserRelayConfig`].
    pub const fn config(&self) -> &BrowserRelayConfig {
        &self.config
    }

    /// Borrow the shared instance-scoped [`RelayBridge`].
    pub const fn bridge(&self) -> &Arc<Mutex<RelayBridge>> {
        &self.bridge
    }

    fn base_relay_capabilities(&self) -> Vec<CapabilitySpec> {
        let mut caps = vec![CapabilitySpec::NetworkConnect {
            origin: self.config.relay_endpoint.clone(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        }];
        if let Ok(handle) = ResourceHandleId::new(RELAY_CAPABILITY_HANDLE) {
            caps.push(CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![handle],
                allow_network: false,
            });
        }
        caps
    }

    fn tab_origin_capability(&self, tab_id: u64) -> Result<Option<CapabilitySpec>, SdkError> {
        let Ok(bridge) = self.bridge.try_lock() else {
            return Ok(None);
        };
        let Some(url) = bridge.tab_url(tab_id) else {
            return Ok(None);
        };
        let origin = bridge.policy().validate_tab_url(url)?;
        let protocol = if origin.scheme() == "https" {
            NetworkProtocol::Https
        } else {
            NetworkProtocol::Http
        };
        Ok(Some(CapabilitySpec::NetworkConnect {
            origin: origin.as_str().to_owned(),
            protocol,
            redirect_policy: RedirectPolicy::SameOriginOnly,
        }))
    }

    async fn dispatch(
        &self,
        input: &BrowserRelayToolInput,
        granted: &[CapabilitySpec],
    ) -> Result<ToolOutput, SdkError> {
        let mut bridge = self.bridge.lock().await;
        let endpoint = &self.config.relay_endpoint;

        match input.action {
            BrowserRelayAction::Tabs => {
                let summaries = bridge.list_tabs(endpoint, granted)?;
                let eligible_count = summaries.iter().filter(|item| item.eligible).count();
                let attached_count = summaries.iter().filter(|item| item.attached).count();
                let text = format!(
                    "Visible relay tabs: {} total, {} eligible in `oms` group, {} attached",
                    summaries.len(),
                    eligible_count,
                    attached_count
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "ready": bridge.is_ready(),
                        "group_title": bridge.ownership().group_title(),
                        "tabs": summaries,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserRelayAction::AttachTab => {
                let tab_id = require_tab_id(input, "attach_tab")?;
                let attached = bridge.attach_tab(tab_id, endpoint, granted)?;
                let text = format!(
                    "Attached Chrome tab {} (group_id={}, origin={})",
                    attached.tab_id,
                    attached.group_id,
                    attached.authorized_origin.as_str()
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&attached).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserRelayAction::DetachTab => {
                let tab_id = require_tab_id(input, "detach_tab")?;
                let was_attached = bridge.detach_tab(tab_id, endpoint, granted)?;
                let text = if was_attached {
                    format!("Detached Chrome tab {tab_id}")
                } else {
                    format!("Chrome tab {tab_id} was not attached")
                };
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "tab_id": tab_id,
                        "detached": was_attached,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserRelayAction::Snapshot => {
                let tab_id = require_tab_id(input, "snapshot")?;
                let snap = bridge.snapshot_tab(tab_id, endpoint, granted)?;
                let text = format!(
                    "Snapshot of tab {} ({}):\n{}",
                    snap.tab.tab_id, snap.authorized_origin, snap.aria_tree
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&snap).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserRelayAction::TeachRecord => {
                let op = parse_teach_op(input.op.as_deref())?;
                let summary = match op {
                    TeachRecordOp::Start => {
                        let tab_id = require_tab_id(input, "teach_record(start)")?;
                        bridge.start_teach_recording(tab_id, endpoint, granted)?
                    }
                    TeachRecordOp::RecordStep => {
                        let tab_id = require_tab_id(input, "teach_record(record_step)")?;
                        let step = TeachStep {
                            seq: 0,
                            kind: input.step_kind.unwrap_or(TeachStepKind::Click),
                            tab_id,
                            url: input.url.clone(),
                            selector: input.selector.clone(),
                            label: input.label.clone(),
                            value: input.value.clone(),
                            timestamp_unix_ms: now_unix_ms(),
                        };
                        bridge.record_teach_step(step, endpoint, granted)?
                    }
                    TeachRecordOp::Status => bridge.teach_status(endpoint, granted)?,
                    TeachRecordOp::Stop => bridge.stop_teach_recording(endpoint, granted)?,
                };
                let text = format!(
                    "Teach recording (active={}, tab={:?}, steps={})",
                    summary.active, summary.tab_id, summary.step_count
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserRelayAction::GifCapture => {
                let op = parse_gif_op(input.op.as_deref())?;
                let summary = match op {
                    GifCaptureOp::Start => {
                        let tab_id = require_tab_id(input, "gif_capture(start)")?;
                        bridge.start_gif_capture(tab_id, endpoint, granted)?
                    }
                    GifCaptureOp::AddFrame => {
                        let tab_id = require_tab_id(input, "gif_capture(add_frame)")?;
                        let frame = input.frame.as_ref().ok_or_else(|| {
                            SdkError::InvalidArgument(
                                "`gif_capture` op=`add_frame` requires a `frame` object".to_owned(),
                            )
                        })?;
                        bridge.add_gif_frame(tab_id, frame, endpoint, granted)?
                    }
                    GifCaptureOp::Export => {
                        let (summary, _gif_bytes) = bridge.export_gif_capture(
                            input.save_path.as_deref(),
                            endpoint,
                            granted,
                        )?;
                        summary
                    }
                    GifCaptureOp::Stop => bridge.stop_gif_capture(endpoint, granted)?,
                };
                let text = format!(
                    "GIF capture (active={}, tab={:?}, frames={}, bytes={:?})",
                    summary.active, summary.tab_id, summary.frame_count, summary.byte_size
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserRelayAction::Downloads => {
                let op = parse_downloads_op(input.op.as_deref())?;
                match op {
                    DownloadsOp::List => {
                        let items = bridge.list_downloads(input.tab_id, endpoint, granted)?;
                        let text = format!("Tracked relay downloads: {}", items.len());
                        Ok(ToolOutput {
                            content_blocks: vec![ContentBlock::Text { text }],
                            details_json: json!({
                                "count": items.len(),
                                "downloads": items,
                            }),
                            is_error: false,
                            artifacts: Vec::new(),
                        })
                    }
                    DownloadsOp::Attribute => {
                        let item = input.download.as_ref().ok_or_else(|| {
                            SdkError::InvalidArgument(
                                "`downloads` op=`attribute` requires a `download` object"
                                    .to_owned(),
                            )
                        })?;
                        let (sanitized, owner) =
                            bridge.attribute_download(item, input.tab_id, endpoint, granted)?;
                        let text = format!(
                            "Attributed download {} -> {:?}",
                            sanitized.id, sanitized.attributed_tab_id
                        );
                        Ok(ToolOutput {
                            content_blocks: vec![ContentBlock::Text { text }],
                            details_json: json!({
                                "download": sanitized,
                                "owner": owner,
                            }),
                            is_error: false,
                            artifacts: Vec::new(),
                        })
                    }
                    DownloadsOp::Clear => {
                        bridge.clear_downloads(endpoint, granted)?;
                        Ok(ToolOutput {
                            content_blocks: vec![ContentBlock::Text {
                                text: "Cleared tracked relay downloads".to_owned(),
                            }],
                            details_json: json!({ "cleared": true }),
                            is_error: false,
                            artifacts: Vec::new(),
                        })
                    }
                }
            }
        }
    }
}

#[async_trait]
impl Tool for BrowserRelayTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: BROWSER_RELAY_TOOL_ID.to_owned(),
            description: "Attach to user-enrolled `oms` Chrome tabs via the local MV3 browser relay with strict tab-group ownership, granted-origin SSRF fencing, credential redaction, Teach recording, bounded GIF capture, and confined download attribution."
                .to_owned(),
            input_schema_json: browser_relay_input_schema(),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: self.base_relay_capabilities(),
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = parse_tool_input(arguments)?;
        let mut caps = self.base_relay_capabilities();

        match input.action {
            BrowserRelayAction::AttachTab
            | BrowserRelayAction::Snapshot
            | BrowserRelayAction::TeachRecord
            | BrowserRelayAction::GifCapture => {
                if let Some(tab_id) = input.tab_id {
                    if let Some(origin_cap) = self.tab_origin_capability(tab_id)? {
                        caps.push(origin_cap);
                    }
                }
                if input.action == BrowserRelayAction::GifCapture {
                    if let Some(save_path) = input.save_path.as_deref() {
                        let normalized = if cfg!(windows) {
                            save_path.replace('\\', "/")
                        } else {
                            save_path.to_owned()
                        };
                        let subpath =
                            RelativeResourcePath::parse(&normalized).map_err(|error| {
                                SdkError::InvalidArgument(format!(
                                    "invalid save_path `{save_path}`: {error}"
                                ))
                            })?;
                        let root_handle = ResourceHandleId::new(WORKSPACE_ROOT_HANDLE)?;
                        caps.push(CapabilitySpec::FsWrite {
                            root_handle,
                            subpath: Some(subpath),
                            max_write_bytes: u64::try_from(self.config.max_gif_bytes).ok(),
                        });
                    }
                }
            }
            BrowserRelayAction::Tabs
            | BrowserRelayAction::DetachTab
            | BrowserRelayAction::Downloads => {}
        }

        Ok(caps)
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let input = parse_tool_input(arguments).ok()?;
        let tabs_res = ResourceHandleId::new("browser-relay-tabs").ok()?;
        let exclusive_lock_keys = input
            .tab_id
            .map_or_default(|id| vec![format!("browser-relay-tab:{id}")]);
        Some(match input.action {
            BrowserRelayAction::Tabs => ConflictFootprint {
                read_resources: vec![tabs_res],
                ..ConflictFootprint::default()
            },
            _ => ConflictFootprint {
                write_resources: vec![tabs_res],
                exclusive_lock_keys,
                ..ConflictFootprint::default()
            },
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "browser_relay invocation cancelled before execution".to_owned(),
            ));
        }

        // Strict fail-closed empty-grant enforcement (CS-34): NEVER allow empty grants!
        if invocation.granted_capabilities.is_empty() {
            return Err(SdkError::CapabilityDenied(
                "browser_relay invocation denied: granted_capabilities is empty (fail-closed)"
                    .to_owned(),
            ));
        }

        let input = parse_tool_input(&invocation.arguments_json)?;
        ctx.progress
            .emit(format!("browser_relay.{:?}", input.action), None, None)
            .await?;

        self.dispatch(&input, &invocation.granted_capabilities)
            .await
    }
}

fn require_tab_id(input: &BrowserRelayToolInput, label: &str) -> Result<u64, SdkError> {
    input
        .tab_id
        .ok_or_else(|| SdkError::InvalidArgument(format!("`{label}` requires a numeric `tab_id`")))
}
