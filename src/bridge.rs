//! Instance-scoped browser relay bridge coordinating tab state, user-owned `oms` tab-group
//! fencing, origin authorization, Teach recording, GIF capture, download attribution, and
//! `R16` side-panel isolation (`R13`, `R16`, `B5`, `CS-37`, `CS-55`).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
};

use oms_contracts::{CapabilitySpec, RelativeResourcePath};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{
    downloads::{DownloadAttributor, DownloadOwner, write_confined_workspace_artifact},
    error::RelayError,
    gif::{ValidatedGifFrame, encode_gif89a, validate_and_quantize_frame},
    ownership::{AttachedTabState, TabGroupOwnership, TabOwnershipSummary, now_unix_ms},
    policy::{DEFAULT_TAB_GROUP_COLOR, RelayPolicy, redact_freeform_text, redact_sensitive_url},
    protocol::{
        GifFrameInput, MAX_GIF_BYTES, MAX_GIF_FRAMES, MAX_SNAPSHOT_MAP_ENTRIES, MAX_TEACH_STEPS,
        MAX_TRACKED_TABS, PanelCallOp, RelayDownloadItem, RelayProtocolMessage, RelayRpcOp,
        TabContentSnapshot, TabSnapshot, TeachStep,
    },
};

/// Maximum queued outbound RPC requests retained when no live transport drains them (`CS-37`).
const MAX_OUTBOUND_QUEUE: usize = 256;

/// Summary of a completed or active Teach recording session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeachRecordingSummary {
    pub active: bool,
    pub tab_id: Option<u64>,
    pub step_count: usize,
    pub steps: Vec<TeachStep>,
}

/// Summary of an active or exported GIF capture session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GifCaptureSummary {
    pub active: bool,
    pub tab_id: Option<u64>,
    pub frame_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
}

/// Browser metadata advertised by the connected MV3 extension handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedBrowserInfo {
    pub user_agent: String,
    pub browser_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omp_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oms_build: Option<String>,
}

#[derive(Debug, Clone)]
struct ActiveTeachSession {
    tab_id: u64,
    next_seq: u64,
    steps: Vec<TeachStep>,
}

#[derive(Debug, Clone)]
struct ActiveGifSession {
    tab_id: u64,
    frames: Vec<ValidatedGifFrame>,
}

/// Instance-scoped state machine bridging the MV3 Chrome extension and OMS tool / server callers.
#[derive(Debug)]
pub struct RelayBridge {
    policy: RelayPolicy,
    ownership: TabGroupOwnership,
    browser_info: Option<ConnectedBrowserInfo>,
    extension_busy: bool,
    tabs: BTreeMap<u64, TabSnapshot>,
    snapshots: BTreeMap<u64, TabContentSnapshot>,
    downloads: DownloadAttributor,
    workspace_root: Option<PathBuf>,
    download_dir: Option<PathBuf>,
    teach: Option<ActiveTeachSession>,
    gif: Option<ActiveGifSession>,
    max_teach_steps: usize,
    max_gif_frames: usize,
    max_gif_bytes: usize,
    next_rpc_id: u64,
    outbound_messages: VecDeque<RelayProtocolMessage>,
}

impl Default for RelayBridge {
    fn default() -> Self {
        Self::new(RelayPolicy::default())
    }
}

impl RelayBridge {
    /// Construct a fresh instance-scoped [`RelayBridge`] enforcing `policy`.
    pub fn new(policy: RelayPolicy) -> Self {
        let ownership = TabGroupOwnership::new(policy.required_group_title.clone());
        Self {
            policy,
            ownership,
            browser_info: None,
            extension_busy: false,
            tabs: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            downloads: DownloadAttributor::default(),
            workspace_root: None,
            download_dir: None,
            teach: None,
            gif: None,
            max_teach_steps: MAX_TEACH_STEPS,
            max_gif_frames: MAX_GIF_FRAMES,
            max_gif_bytes: MAX_GIF_BYTES,
            next_rpc_id: 1,
            outbound_messages: VecDeque::new(),
        }
    }

    /// Configure the confined workspace root used for GIF exports and confined downloads.
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Configure the confined download directory used for download attribution.
    pub fn with_download_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.download_dir = Some(dir.into());
        self
    }

    /// Configure bounded Teach recording and GIF capture limits (clamped to hard upper caps).
    pub fn with_capture_limits(
        mut self,
        max_teach_steps: usize,
        max_gif_frames: usize,
        max_gif_bytes: usize,
    ) -> Self {
        self.max_teach_steps = max_teach_steps.clamp(1, MAX_TEACH_STEPS);
        self.max_gif_frames = max_gif_frames.clamp(1, MAX_GIF_FRAMES);
        self.max_gif_bytes = max_gif_bytes.clamp(1024, MAX_GIF_BYTES);
        self
    }

    /// Borrow the active [`RelayPolicy`].
    pub const fn policy(&self) -> &RelayPolicy {
        &self.policy
    }

    /// Borrow the [`TabGroupOwnership`] tracker.
    pub const fn ownership(&self) -> &TabGroupOwnership {
        &self.ownership
    }

    /// Mutably borrow the [`TabGroupOwnership`] tracker (e.g. to register known `oms` group ids).
    pub fn ownership_mut(&mut self) -> &mut TabGroupOwnership {
        &mut self.ownership
    }

    /// Whether a Chrome extension has completed `hello`.
    pub const fn is_ready(&self) -> bool {
        self.browser_info.is_some()
    }

    /// Connected extension browser metadata, if ready.
    pub const fn browser_info(&self) -> Option<&ConnectedBrowserInfo> {
        self.browser_info.as_ref()
    }

    /// Whether the connected extension reported active non-interruptible work.
    pub const fn extension_busy(&self) -> bool {
        self.extension_busy
    }

    /// Drain queued outbound [`RelayProtocolMessage`]s destined for the Chrome extension.
    pub fn drain_outbound(&mut self) -> Vec<RelayProtocolMessage> {
        self.outbound_messages.drain(..).collect()
    }

    /// Build discovery metadata for the relay server's `/json/version` endpoint.
    ///
    /// Intentionally omits `webSocketDebuggerUrl` because the relay server does not expose a raw
    /// CDP `WebSocket` route; browser actions flow through the capability-fenced [`RelayBridge`]
    /// and the authenticated `/ext` extension channel.
    pub fn version_info(&self) -> Value {
        match &self.browser_info {
            Some(info) => json!({
                "Browser": info.browser_version,
                "Protocol-Version": "1.3",
                "User-Agent": info.user_agent,
                "omsRelayReady": true,
            }),
            None => json!({
                "omsRelayReady": false,
                "error": "relay extension is not connected",
            }),
        }
    }

    /// Process one inbound [`RelayProtocolMessage`] from the Chrome extension.
    ///
    /// Enforces `R16` approval isolation, syncs tab-group ownership, auto-detaches tabs that
    /// leave the `oms` group or navigate to disallowed origins, attributes downloads, and
    /// ingests bounded redacted Teach steps / GIF frames / tab snapshots.
    pub fn handle_extension_message(
        &mut self,
        message: RelayProtocolMessage,
    ) -> Result<Option<RelayProtocolMessage>, RelayError> {
        message.validate_r16_boundary()?;
        match message {
            RelayProtocolMessage::Hello {
                user_agent,
                browser_version,
                tabs,
                instance_id,
                browser_session,
                omp_version,
                oms_build,
                ..
            } => {
                if tabs.len() > MAX_TRACKED_TABS {
                    return Err(RelayError::LimitExceeded {
                        resource: "tabs",
                        limit: MAX_TRACKED_TABS,
                    });
                }
                self.browser_info = Some(ConnectedBrowserInfo {
                    user_agent,
                    browser_version,
                    instance_id,
                    browser_session,
                    omp_version,
                    oms_build,
                });
                self.extension_busy = false;
                let stale_tabs: Vec<u64> = self
                    .tabs
                    .keys()
                    .copied()
                    .chain(self.ownership.attached_tab_ids())
                    .collect();
                for tab_id in stale_tabs {
                    let _was_attached = self.ownership.remove_tab(tab_id);
                    self.clear_detached_tab_state(tab_id);
                }
                self.tabs.clear();
                self.snapshots.clear();
                self.teach = None;
                self.gif = None;
                for tab in tabs {
                    self.ingest_tab_snapshot(tab)?;
                }
                Ok(None)
            }
            RelayProtocolMessage::TabCreated { tab } | RelayProtocolMessage::TabUpdated { tab } => {
                self.ingest_tab_snapshot(tab)?;
                Ok(None)
            }
            RelayProtocolMessage::TabRemoved { tab_id } => {
                self.tabs.remove(&tab_id);
                let _was_attached = self.ownership.remove_tab(tab_id);
                self.clear_detached_tab_state(tab_id);
                Ok(None)
            }
            RelayProtocolMessage::Detached { tab_id, .. } => {
                self.ownership.detach_tab(tab_id);
                self.clear_detached_tab_state(tab_id);
                Ok(None)
            }
            RelayProtocolMessage::Download { download, tab_id } => {
                let attached: BTreeSet<u64> =
                    self.ownership.attached_tab_ids().into_iter().collect();
                let root = self.effective_download_root();
                let _recorded = self.downloads.record_download(
                    &download,
                    tab_id,
                    &attached,
                    root.as_deref(),
                    now_unix_ms(),
                );
                Ok(None)
            }
            RelayProtocolMessage::TabSnapshotData {
                tab_id,
                aria_tree,
                headers,
                storage,
                cookies,
            } => {
                if headers.len() > MAX_SNAPSHOT_MAP_ENTRIES {
                    return Err(RelayError::LimitExceeded {
                        resource: "snapshot_headers",
                        limit: MAX_SNAPSHOT_MAP_ENTRIES,
                    });
                }
                if storage.len() > MAX_SNAPSHOT_MAP_ENTRIES {
                    return Err(RelayError::LimitExceeded {
                        resource: "snapshot_storage",
                        limit: MAX_SNAPSHOT_MAP_ENTRIES,
                    });
                }
                if cookies.len() > MAX_SNAPSHOT_MAP_ENTRIES {
                    return Err(RelayError::LimitExceeded {
                        resource: "snapshot_cookies",
                        limit: MAX_SNAPSHOT_MAP_ENTRIES,
                    });
                }
                let Some(tab) = self.tabs.get(&tab_id).cloned() else {
                    return Err(RelayError::NotFound(format!("tab {tab_id} not found")));
                };
                let Some(attached) = self.ownership.attached_state(tab_id).cloned() else {
                    return Err(RelayError::TabOwnershipDenied {
                        tab_id,
                        reason: "snapshot rejected for unattached tab".to_owned(),
                    });
                };
                let current_origin = self.policy.validate_tab_url(&tab.url)?;
                if current_origin != attached.authorized_origin {
                    self.ownership.detach_tab(tab_id);
                    self.clear_detached_tab_state(tab_id);
                    return Err(RelayError::OriginNotGranted {
                        origin: current_origin.as_str().to_owned(),
                        url: redact_sensitive_url(&tab.url),
                    });
                }
                let snap = TabContentSnapshot {
                    tab,
                    authorized_origin: attached.authorized_origin.as_str().to_owned(),
                    aria_tree,
                    headers,
                    storage,
                    cookies,
                    captured_at_unix_ms: now_unix_ms(),
                }
                .redacted();
                self.snapshots.insert(tab_id, snap);
                Ok(None)
            }
            RelayProtocolMessage::TeachStepEvent { step } => {
                self.ingest_teach_step(&step)?;
                Ok(None)
            }
            RelayProtocolMessage::GifFrameEvent { tab_id, frame } => {
                self.ingest_gif_frame(tab_id, &frame)?;
                Ok(None)
            }
            RelayProtocolMessage::Busy { busy } => {
                self.extension_busy = busy;
                Ok(None)
            }
            RelayProtocolMessage::PanelCall { id, call } => {
                // `validate_r16_boundary()` already rejected any forbidden approval op.
                let reply = Self::handle_untrusted_panel_call(id, call);
                Ok(Some(reply))
            }
            RelayProtocolMessage::FramesHidden { .. }
            | RelayProtocolMessage::CdpEvent { .. }
            | RelayProtocolMessage::RpcResult { .. }
            | RelayProtocolMessage::RpcRequest { .. }
            | RelayProtocolMessage::CallResult { .. }
            | RelayProtocolMessage::Reload => Ok(None),
        }
    }

    /// List visible non-internal Chrome tabs annotated with `oms` group ownership and eligibility.
    ///
    /// Fails closed when `granted_capabilities` is empty (`CS-34`).
    pub fn list_tabs(
        &self,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<Vec<TabOwnershipSummary>, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let all_tabs: Vec<TabSnapshot> = self.tabs.values().cloned().collect();
        Ok(self
            .ownership
            .summarize_visible_tabs(&all_tabs, &self.policy, granted_capabilities))
    }

    /// Attach to `tab_id` after enforcing relay capability, user-owned `oms` tab-group
    /// membership, SSRF/scheme validation, and granted-origin authorization (`R13`, `B5`).
    pub fn attach_tab(
        &mut self,
        tab_id: u64,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<AttachedTabState, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let tab = self.require_tab(tab_id)?;
        let attached = self
            .ownership
            .attach_tab(&tab, &self.policy, granted_capabilities)?;
        if self
            .snapshots
            .get(&tab_id)
            .is_some_and(|cached| cached.authorized_origin != attached.authorized_origin.as_str())
        {
            self.snapshots.remove(&tab_id);
        }
        self.downloads.arm_tab(tab_id, now_unix_ms());
        self.enqueue_rpc(RelayRpcOp::Attach {
            tab_id,
            clear_foreign_frames: true,
        });
        Ok(attached)
    }

    /// Detach from `tab_id` and queue a `detach` RPC for the Chrome extension.
    pub fn detach_tab(
        &mut self,
        tab_id: u64,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<bool, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let was_attached = self.ownership.detach_tab(tab_id).is_some();
        self.clear_detached_tab_state(tab_id);
        if was_attached {
            self.enqueue_rpc(RelayRpcOp::Detach { tab_id });
        }
        Ok(was_attached)
    }

    /// Capture or return the latest redacted [`TabContentSnapshot`] for an attached `oms` tab,
    /// re-verifying group ownership and granted origin before returning any page content (`B5`).
    pub fn snapshot_tab(
        &mut self,
        tab_id: u64,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<TabContentSnapshot, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let tab = self.require_tab(tab_id)?;
        let attached = self.revalidate_attached_or_clear(&tab, granted_capabilities)?;
        self.downloads.arm_tab(tab_id, now_unix_ms());
        self.enqueue_rpc(RelayRpcOp::Snapshot { tab_id });

        let cached = match self.snapshots.get(&tab_id) {
            Some(existing) if existing.authorized_origin == attached.authorized_origin.as_str() => {
                Some(existing.clone())
            }
            Some(_) => {
                self.snapshots.remove(&tab_id);
                None
            }
            None => None,
        };
        let snapshot = if let Some(mut refreshed) = cached {
            refreshed.tab = tab;
            refreshed.redacted()
        } else {
            TabContentSnapshot {
                tab: tab.redacted(),
                authorized_origin: attached.authorized_origin.as_str().to_owned(),
                aria_tree: format!(
                    "document \"{}\" [url={}]",
                    redact_freeform_text(&tab.title),
                    redact_sensitive_url(&tab.url)
                ),
                headers: BTreeMap::new(),
                storage: BTreeMap::new(),
                cookies: BTreeMap::new(),
                captured_at_unix_ms: now_unix_ms(),
            }
        };
        Ok(snapshot)
    }

    /// Start a Teach demonstration recording on an attached, `oms`-grouped, origin-granted tab.
    pub fn start_teach_recording(
        &mut self,
        tab_id: u64,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<TeachRecordingSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        if self.teach.is_some() {
            return Err(RelayError::Conflict(
                "a Teach recording is already active; stop it before starting another".to_owned(),
            ));
        }
        let tab = self.require_tab(tab_id)?;
        let _attached = self.revalidate_attached_or_clear(&tab, granted_capabilities)?;

        self.teach = Some(ActiveTeachSession {
            tab_id,
            next_seq: 1,
            steps: Vec::new(),
        });
        self.enqueue_rpc(RelayRpcOp::TeachStart { tab_id });
        Ok(TeachRecordingSummary {
            active: true,
            tab_id: Some(tab_id),
            step_count: 0,
            steps: Vec::new(),
        })
    }

    /// Append a redacted Teach step to the active recording after re-verifying tab authorization.
    pub fn record_teach_step(
        &mut self,
        mut step: TeachStep,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<TeachRecordingSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let tab = self.require_tab(step.tab_id)?;
        let _attached = self.revalidate_attached_or_clear(&tab, granted_capabilities)?;
        if let Some(ref url) = step.url {
            let _origin = self
                .policy
                .authorize_tab_origin(url, granted_capabilities)?;
        }
        step.timestamp_unix_ms = if step.timestamp_unix_ms == 0 {
            now_unix_ms()
        } else {
            step.timestamp_unix_ms
        };
        self.ingest_teach_step(&step)?;
        self.teach_status(relay_endpoint, granted_capabilities)
    }

    /// Inspect current Teach recording state.
    pub fn teach_status(
        &self,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<TeachRecordingSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        Ok(match &self.teach {
            Some(session) => TeachRecordingSummary {
                active: true,
                tab_id: Some(session.tab_id),
                step_count: session.steps.len(),
                steps: session.steps.clone(),
            },
            None => TeachRecordingSummary {
                active: false,
                tab_id: None,
                step_count: 0,
                steps: Vec::new(),
            },
        })
    }

    /// Stop the active Teach recording and return all captured redacted steps.
    pub fn stop_teach_recording(
        &mut self,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<TeachRecordingSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let Some(session) = self.teach.take() else {
            return Ok(TeachRecordingSummary {
                active: false,
                tab_id: None,
                step_count: 0,
                steps: Vec::new(),
            });
        };
        self.enqueue_rpc(RelayRpcOp::TeachStop {
            tab_id: session.tab_id,
        });
        Ok(TeachRecordingSummary {
            active: false,
            tab_id: Some(session.tab_id),
            step_count: session.steps.len(),
            steps: session.steps,
        })
    }

    /// Start a bounded GIF capture session on an attached, `oms`-grouped, origin-granted tab.
    pub fn start_gif_capture(
        &mut self,
        tab_id: u64,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<GifCaptureSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        if self.gif.is_some() {
            return Err(RelayError::Conflict(
                "a GIF capture session is already active; export or stop it first".to_owned(),
            ));
        }
        let tab = self.require_tab(tab_id)?;
        let _attached = self.revalidate_attached_or_clear(&tab, granted_capabilities)?;
        self.gif = Some(ActiveGifSession {
            tab_id,
            frames: Vec::new(),
        });
        self.enqueue_rpc(RelayRpcOp::GifCaptureFrame { tab_id });
        Ok(GifCaptureSummary {
            active: true,
            tab_id: Some(tab_id),
            frame_count: 0,
            byte_size: None,
            sha256_hex: None,
            saved_path: None,
        })
    }

    /// Add one RGB frame to the active GIF capture session (bounded by `max_gif_frames`).
    pub fn add_gif_frame(
        &mut self,
        tab_id: u64,
        frame: &GifFrameInput,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<GifCaptureSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let tab = self.require_tab(tab_id)?;
        let _attached = self.revalidate_attached_or_clear(&tab, granted_capabilities)?;
        self.ingest_gif_frame(tab_id, frame)?;
        let count = self.gif.as_ref().map_or(0, |session| session.frames.len());
        Ok(GifCaptureSummary {
            active: true,
            tab_id: Some(tab_id),
            frame_count: count,
            byte_size: None,
            sha256_hex: None,
            saved_path: None,
        })
    }

    /// Encode the captured frames as a bounded `GIF89a` binary and optionally save it atomically
    /// inside the confined workspace root (requiring explicit `FsWrite` capability).
    pub fn export_gif_capture(
        &mut self,
        save_path: Option<&str>,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(GifCaptureSummary, Vec<u8>), RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let tab_id = self
            .gif
            .as_ref()
            .ok_or_else(|| {
                RelayError::Conflict(
                    "no active GIF capture session; call `gif_capture` with op=`start` first"
                        .to_owned(),
                )
            })?
            .tab_id;
        let tab = self.require_tab(tab_id)?;
        let _attached = self.revalidate_attached_or_clear(&tab, granted_capabilities)?;

        let Some(session) = self.gif.as_ref() else {
            return Err(RelayError::Conflict(
                "no active GIF capture session; call `gif_capture` with op=`start` first"
                    .to_owned(),
            ));
        };
        let gif_bytes = encode_gif89a(&session.frames, self.max_gif_bytes)?;
        let sha256_hex = hex::encode(Sha256::digest(&gif_bytes));
        let frame_count = session.frames.len();

        let saved_path = if let Some(rel_path) = save_path {
            let root = self.workspace_root.as_deref().ok_or_else(|| {
                RelayError::InvalidArgument(
                    "cannot save GIF capture without a configured confined workspace_root"
                        .to_owned(),
                )
            })?;
            let normalized = if cfg!(windows) {
                rel_path.replace('\\', "/")
            } else {
                rel_path.to_owned()
            };
            let parsed_rel = RelativeResourcePath::parse(&normalized).map_err(|error| {
                RelayError::InvalidArgument(format!("invalid save_path `{rel_path}`: {error}"))
            })?;
            let byte_len = u64::try_from(gif_bytes.len()).unwrap_or(u64::MAX);
            self.policy
                .authorize_workspace_write(&parsed_rel, byte_len, granted_capabilities)?;
            let (_, written) = write_confined_workspace_artifact(root, rel_path, &gif_bytes)?;
            Some(written.display().to_string())
        } else {
            None
        };

        self.gif = None;
        let summary = GifCaptureSummary {
            active: false,
            tab_id: Some(tab_id),
            frame_count,
            byte_size: Some(gif_bytes.len()),
            sha256_hex: Some(sha256_hex),
            saved_path,
        };
        Ok((summary, gif_bytes))
    }

    /// Cancel an active GIF capture session without exporting.
    pub fn stop_gif_capture(
        &mut self,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<GifCaptureSummary, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let previous = self.gif.take();
        Ok(GifCaptureSummary {
            active: false,
            tab_id: previous.as_ref().map(|session| session.tab_id),
            frame_count: previous.map_or(0, |session| session.frames.len()),
            byte_size: None,
            sha256_hex: None,
            saved_path: None,
        })
    }

    /// List redacted downloads attributed to attached `oms` tabs (confined inside configured
    /// download/workspace root).
    pub fn list_downloads(
        &self,
        tab_id: Option<u64>,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<Vec<RelayDownloadItem>, RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        Ok(self.downloads.list(tab_id))
    }

    /// Attribute a download item against attached `oms` tabs and record its confined path.
    pub fn attribute_download(
        &mut self,
        item: &RelayDownloadItem,
        reported_tab_id: Option<u64>,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(RelayDownloadItem, DownloadOwner), RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        let attached: BTreeSet<u64> = self.ownership.attached_tab_ids().into_iter().collect();
        let root = self.effective_download_root();
        Ok(self.downloads.record_download(
            item,
            reported_tab_id,
            &attached,
            root.as_deref(),
            now_unix_ms(),
        ))
    }

    /// Clear tracked download history.
    pub fn clear_downloads(
        &mut self,
        relay_endpoint: &str,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<(), RelayError> {
        self.policy
            .authorize_relay_access(relay_endpoint, granted_capabilities)?;
        self.downloads.clear();
        Ok(())
    }

    /// Return the current URL for `tab_id` if tracked (for pre-flight `invocation_capabilities`).
    pub fn tab_url(&self, tab_id: u64) -> Option<&str> {
        self.tabs.get(&tab_id).map(|tab| tab.url.as_str())
    }

    /// Return the effective confined download directory (configured `download_dir`, falling back
    /// to `workspace_root`).
    pub fn effective_download_root(&self) -> Option<PathBuf> {
        self.download_dir
            .clone()
            .or_else(|| self.workspace_root.clone())
    }

    /// Borrow the underlying [`DownloadAttributor`].
    pub const fn download_attributor(&self) -> &DownloadAttributor {
        &self.downloads
    }

    /// Return currently tracked tabs by id.
    pub fn tracked_tab(&self, tab_id: u64) -> Option<&TabSnapshot> {
        self.tabs.get(&tab_id)
    }

    /// Request the extension to group `tab_ids` under the user-owned `oms` tab group.
    pub fn queue_group_tabs(&mut self, tab_ids: Vec<u64>) {
        if tab_ids.is_empty() {
            return;
        }
        self.enqueue_rpc(RelayRpcOp::Group {
            tab_ids,
            title: self.ownership.group_title().to_owned(),
            color: DEFAULT_TAB_GROUP_COLOR.to_owned(),
        });
    }

    fn require_tab(&self, tab_id: u64) -> Result<TabSnapshot, RelayError> {
        self.tabs
            .get(&tab_id)
            .cloned()
            .ok_or_else(|| RelayError::NotFound(format!("Chrome tab {tab_id} not found")))
    }

    fn clear_detached_tab_state(&mut self, tab_id: u64) {
        self.snapshots.remove(&tab_id);
        self.downloads.disarm_tab(tab_id);
        if self
            .teach
            .as_ref()
            .is_some_and(|session| session.tab_id == tab_id)
        {
            self.teach = None;
        }
        if self
            .gif
            .as_ref()
            .is_some_and(|session| session.tab_id == tab_id)
        {
            self.gif = None;
        }
    }

    fn revalidate_attached_or_clear(
        &mut self,
        tab: &TabSnapshot,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<AttachedTabState, RelayError> {
        match self
            .ownership
            .revalidate_attached_tab(tab, &self.policy, granted_capabilities)
        {
            Ok(attached) => Ok(attached),
            Err(error) => {
                if !self.ownership.is_attached(tab.tab_id) {
                    self.clear_detached_tab_state(tab.tab_id);
                }
                Err(error)
            }
        }
    }

    fn ingest_tab_snapshot(&mut self, tab: TabSnapshot) -> Result<(), RelayError> {
        if !self.tabs.contains_key(&tab.tab_id) && self.tabs.len() >= MAX_TRACKED_TABS {
            return Err(RelayError::LimitExceeded {
                resource: "tabs",
                limit: MAX_TRACKED_TABS,
            });
        }
        self.downloads
            .record_tab(tab.tab_id, &tab.url, tab.opener_tab_id);
        let revoked = self.ownership.observe_tab(&tab, &self.policy);
        if revoked.is_some() {
            self.clear_detached_tab_state(tab.tab_id);
            self.enqueue_rpc(RelayRpcOp::Detach { tab_id: tab.tab_id });
        } else if self.snapshots.get(&tab.tab_id).is_some_and(|cached| {
            !self
                .policy
                .validate_tab_url(&tab.url)
                .is_ok_and(|origin| cached.authorized_origin == origin.as_str())
        }) {
            self.snapshots.remove(&tab.tab_id);
        }
        self.tabs.insert(tab.tab_id, tab);
        Ok(())
    }

    fn ingest_teach_step(&mut self, step: &TeachStep) -> Result<(), RelayError> {
        let Some(session) = self.teach.as_mut() else {
            return Err(RelayError::Conflict(
                "received Teach step while no Teach recording is active".to_owned(),
            ));
        };
        if session.tab_id != step.tab_id {
            return Err(RelayError::TabOwnershipDenied {
                tab_id: step.tab_id,
                reason: format!("Teach recording is bound to tab {}", session.tab_id),
            });
        }
        if session.steps.len() >= self.max_teach_steps {
            return Err(RelayError::LimitExceeded {
                resource: "teach_steps",
                limit: self.max_teach_steps,
            });
        }
        let mut sanitized = step.redacted();
        sanitized.seq = session.next_seq;
        session.next_seq = session.next_seq.saturating_add(1);
        session.steps.push(sanitized);
        Ok(())
    }

    fn ingest_gif_frame(&mut self, tab_id: u64, frame: &GifFrameInput) -> Result<(), RelayError> {
        let Some(session) = self.gif.as_mut() else {
            return Err(RelayError::Conflict(
                "received GIF frame while no GIF capture session is active".to_owned(),
            ));
        };
        if session.tab_id != tab_id {
            return Err(RelayError::TabOwnershipDenied {
                tab_id,
                reason: format!("GIF capture is bound to tab {}", session.tab_id),
            });
        }
        if session.frames.len() >= self.max_gif_frames {
            return Err(RelayError::LimitExceeded {
                resource: "gif_frames",
                limit: self.max_gif_frames,
            });
        }
        let mut validated = validate_and_quantize_frame(frame, self.max_gif_bytes)?;
        validated.caption = validated.caption.as_deref().map(redact_freeform_text);
        session.frames.push(validated);
        Ok(())
    }

    fn handle_untrusted_panel_call(id: u64, call: PanelCallOp) -> RelayProtocolMessage {
        match call {
            PanelCallOp::CollabHosts => RelayProtocolMessage::CallResult {
                id,
                ok: true,
                result: Some(json!({ "hosts": [], "approval_authority": "none" })),
                error: None,
            },
            PanelCallOp::CollabLink { instance_id } => RelayProtocolMessage::CallResult {
                id,
                ok: false,
                result: None,
                error: Some(format!(
                    "collab host `{instance_id}` is not registered in this standalone relay"
                )),
            },
            PanelCallOp::Installs => RelayProtocolMessage::CallResult {
                id,
                ok: true,
                result: Some(json!({ "installs": [] })),
                error: None,
            },
            PanelCallOp::PastSessions { .. } => RelayProtocolMessage::CallResult {
                id,
                ok: true,
                result: Some(json!({ "sessions": [] })),
                error: None,
            },
            PanelCallOp::Custom { name, .. } => RelayProtocolMessage::CallResult {
                id,
                ok: false,
                result: None,
                error: Some(format!(
                    "side panel operation `{name}` is denied (RFC-0001 R16)"
                )),
            },
        }
    }

    fn enqueue_rpc(&mut self, request: RelayRpcOp) {
        let id = self.next_rpc_id;
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        if self.outbound_messages.len() >= MAX_OUTBOUND_QUEUE {
            let _ = self.outbound_messages.pop_front();
        }
        self.outbound_messages
            .push_back(RelayProtocolMessage::RpcRequest { id, request });
    }
}
