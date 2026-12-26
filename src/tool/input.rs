//! Structured argument schema and parser for [`crate::BrowserRelayTool`].

use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::protocol::{GifFrameInput, RelayDownloadItem, TeachStepKind};

/// Actions exposed by [`crate::BrowserRelayTool`] (`oms_sdk::Tool`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserRelayAction {
    Tabs,
    AttachTab,
    DetachTab,
    Snapshot,
    TeachRecord,
    GifCapture,
    Downloads,
}

/// Sub-operation for `teach_record`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeachRecordOp {
    Start,
    RecordStep,
    Status,
    Stop,
}

/// Sub-operation for `gif_capture`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GifCaptureOp {
    Start,
    AddFrame,
    Export,
    Stop,
}

/// Sub-operation for `downloads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadsOp {
    List,
    Attribute,
    Clear,
}

/// Deserialized tool arguments for [`crate::BrowserRelayTool`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BrowserRelayToolInput {
    pub action: BrowserRelayAction,
    #[serde(default)]
    pub tab_id: Option<u64>,
    #[serde(default)]
    pub op: Option<String>,
    #[serde(default)]
    pub step_kind: Option<TeachStepKind>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub frame: Option<GifFrameInput>,
    #[serde(default)]
    pub save_path: Option<String>,
    #[serde(default)]
    pub download: Option<RelayDownloadItem>,
}

pub(crate) fn parse_tool_input(arguments: &Value) -> Result<BrowserRelayToolInput, SdkError> {
    serde_json::from_value(arguments.clone())
        .map_err(|error| SdkError::InvalidArgument(format!("invalid browser_relay input: {error}")))
}

pub(crate) fn parse_teach_op(raw: Option<&str>) -> Result<TeachRecordOp, SdkError> {
    match raw.unwrap_or("status").trim().to_ascii_lowercase().as_str() {
        "start" => Ok(TeachRecordOp::Start),
        "record_step" | "step" => Ok(TeachRecordOp::RecordStep),
        "status" => Ok(TeachRecordOp::Status),
        "stop" => Ok(TeachRecordOp::Stop),
        other => Err(SdkError::InvalidArgument(format!(
            "unknown teach_record op `{other}` (expected start | record_step | status | stop)"
        ))),
    }
}

pub(crate) fn parse_gif_op(raw: Option<&str>) -> Result<GifCaptureOp, SdkError> {
    match raw.unwrap_or("start").trim().to_ascii_lowercase().as_str() {
        "start" => Ok(GifCaptureOp::Start),
        "add_frame" | "frame" => Ok(GifCaptureOp::AddFrame),
        "export" => Ok(GifCaptureOp::Export),
        "stop" => Ok(GifCaptureOp::Stop),
        other => Err(SdkError::InvalidArgument(format!(
            "unknown gif_capture op `{other}` (expected start | add_frame | export | stop)"
        ))),
    }
}

pub(crate) fn parse_downloads_op(raw: Option<&str>) -> Result<DownloadsOp, SdkError> {
    match raw.unwrap_or("list").trim().to_ascii_lowercase().as_str() {
        "list" => Ok(DownloadsOp::List),
        "attribute" => Ok(DownloadsOp::Attribute),
        "clear" => Ok(DownloadsOp::Clear),
        other => Err(SdkError::InvalidArgument(format!(
            "unknown downloads op `{other}` (expected list | attribute | clear)"
        ))),
    }
}

/// JSON Schema advertised by [`crate::BrowserRelayTool::descriptor`].
pub(crate) fn browser_relay_input_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "tabs",
                    "attach_tab",
                    "detach_tab",
                    "snapshot",
                    "teach_record",
                    "gif_capture",
                    "downloads"
                ],
                "description": "Browser relay action to execute."
            },
            "tab_id": {
                "type": "integer",
                "minimum": 0,
                "description": "Chrome tab ID enrolled in the user-owned `oms` tab group."
            },
            "op": {
                "type": "string",
                "description": "Sub-operation for teach_record (start|record_step|status|stop), gif_capture (start|add_frame|export|stop), or downloads (list|attribute|clear)."
            },
            "step_kind": {
                "type": "string",
                "enum": ["navigate", "click", "input", "key_press", "select", "scroll"],
                "description": "Teach step kind when action=teach_record and op=record_step."
            },
            "url": {
                "type": "string",
                "description": "Optional URL associated with a teach_record step."
            },
            "selector": {
                "type": "string",
                "description": "Optional DOM selector associated with a teach_record step."
            },
            "label": {
                "type": "string",
                "description": "Optional human-readable label for a teach_record step."
            },
            "value": {
                "type": "string",
                "description": "Optional value captured by a teach_record step (redacted if secret-like)."
            },
            "frame": {
                "type": "object",
                "description": "RGB frame payload for gif_capture op=add_frame.",
                "properties": {
                    "width": { "type": "integer", "minimum": 1 },
                    "height": { "type": "integer", "minimum": 1 },
                    "delay_cs": { "type": "integer", "minimum": 1 },
                    "caption": { "type": "string" },
                    "rgb_base64": { "type": "string" }
                },
                "required": ["width", "height", "rgb_base64"]
            },
            "save_path": {
                "type": "string",
                "description": "Relative workspace path for saving exported GIF bytes (requires FsWrite capability)."
            },
            "download": {
                "type": "object",
                "description": "Chrome download item for downloads op=attribute."
            }
        }
    })
}
