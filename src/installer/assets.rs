//! Embedded Manifest V3 Chrome extension assets, build digest stamping, and Chromium path-based
//! extension ID calculation (`crx_file::id_util::GenerateIdForPath`).

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::{error::RelayError, installer::profiles::ChromiumPlatform};

/// Embedded Manifest V3 `manifest.json` template (deliberately carries no `key` field so Chrome
/// derives a stable path-based extension ID that survives in-place updates).
pub const EMBEDDED_MANIFEST_JSON: &str = r#"{
  "manifest_version": 3,
  "name": "oms",
  "version": "0.2.0",
  "description": "oms browser relay: connects explicitly grouped oms Chrome tabs to the local OMS native host.",
  "minimum_chrome_version": "120",
  "permissions": [
    "debugger",
    "tabs",
    "tabGroups",
    "storage",
    "alarms",
    "scripting",
    "downloads",
    "contentSettings",
    "sidePanel",
    "nativeMessaging",
    "offscreen"
  ],
  "host_permissions": [
    "http://*/*",
    "https://*/*"
  ],
  "background": {
    "service_worker": "background.js"
  },
  "side_panel": {
    "default_path": "panel.html"
  },
  "action": {
    "default_title": "oms"
  },
  "commands": {
    "toggle-side-panel": {
      "description": "Open oms",
      "suggested_key": {
        "default": "Ctrl+E",
        "mac": "Command+E"
      }
    }
  }
}
"#;

/// Embedded MV3 background service worker connecting to the `sh.oms.browser` native host,
/// tracking the user-owned `oms` tab group, and enforcing `R16` untrusted panel separation.
pub const EMBEDDED_BACKGROUND_JS: &str = r#"// OMS Chrome Browser Relay MV3 service worker.
// Security: only tabs enrolled in the user-owned "oms" tab group are exposed to relay attach.
// Security (R16): side panel UI is strictly untrusted and never approves host tool grants.
const NATIVE_HOST = "sh.oms.browser";
const OMS_GROUP_TITLE = "oms";

let nativePort = null;

async function snapshotTab(tab) {
  let groupTitle = null;
  if (typeof tab.groupId === "number" && tab.groupId >= 0) {
    try {
      const group = await chrome.tabGroups.get(tab.groupId);
      groupTitle = group && typeof group.title === "string" ? group.title : null;
    } catch (_err) {
      groupTitle = null;
    }
  }
  return {
    tab_id: tab.id,
    url: tab.url || "",
    title: tab.title || "",
    active: Boolean(tab.active),
    discarded: Boolean(tab.discarded),
    window_id: tab.windowId,
    pinned: Boolean(tab.pinned),
    group_id: typeof tab.groupId === "number" ? tab.groupId : -1,
    group_title: groupTitle,
    opener_tab_id: typeof tab.openerTabId === "number" ? tab.openerTabId : null,
    status: tab.status || null
  };
}

function sendRelayLine(message) {
  if (!nativePort) return;
  nativePort.postMessage({ t: "relay", line: JSON.stringify(message) });
}

async function sendHello() {
  const tabs = await chrome.tabs.query({});
  const snapshots = [];
  for (const tab of tabs) {
    if (typeof tab.id === "number") {
      snapshots.push(await snapshotTab(tab));
    }
  }
  sendRelayLine({
    t: "hello",
    user_agent: navigator.userAgent,
    browser_version: navigator.appVersion,
    tabs: snapshots,
    attached_tab_ids: [],
    omp_version: typeof OMS_INSTALL_VERSION === "string" ? OMS_INSTALL_VERSION : null,
    oms_build: typeof OMS_INSTALL_BUILD === "string" ? OMS_INSTALL_BUILD : null
  });
}

function connectNativeHost() {
  if (nativePort) return;
  nativePort = chrome.runtime.connectNative(NATIVE_HOST);
  nativePort.onDisconnect.addListener(() => {
    nativePort = null;
  });
  nativePort.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== "object") return;
    if (msg.t === "linked") {
      void sendHello();
    }
  });
  nativePort.postMessage({ t: "link", extension_id: chrome.runtime.id });
}

chrome.runtime.onInstalled.addListener(() => {
  connectNativeHost();
});

chrome.runtime.onStartup.addListener(() => {
  connectNativeHost();
});

chrome.tabs.onUpdated.addListener((_tabId, _changeInfo, tab) => {
  if (!nativePort || typeof tab.id !== "number") return;
  void snapshotTab(tab).then((snap) => sendRelayLine({ t: "tab_updated", tab: snap }));
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (!nativePort) return;
  sendRelayLine({ t: "tab_removed", tab_id: tabId });
});
"#;

/// Embedded MV3 side-panel HTML page (`R16`: untrusted UI; never approves host grants).
pub const EMBEDDED_PANEL_HTML: &str = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="color-scheme" content="dark light" />
    <title>oms</title>
    <link rel="stylesheet" href="panel.css" />
  </head>
  <body>
    <main id="root" data-approval-authority="none">
      <h1>oms Browser Relay</h1>
      <p id="status">Side panel displays tab group status only. Host tool approvals occur exclusively in the trusted OMS terminal.</p>
    </main>
    <script type="module" src="panel.js"></script>
  </body>
</html>
"#;

/// Embedded MV3 side-panel script (`R16` untrusted UI).
pub const EMBEDDED_PANEL_JS: &str = r#"// Untrusted side-panel UI (RFC-0001 R16): read-only status display; never issues host approvals.
const statusEl = document.getElementById("status");
if (statusEl && chrome && chrome.runtime && chrome.runtime.id) {
  statusEl.dataset.extensionId = chrome.runtime.id;
}
"#;

/// Embedded MV3 side-panel stylesheet.
pub const EMBEDDED_PANEL_CSS: &str = r"body {
  font-family: system-ui, -apple-system, sans-serif;
  margin: 12px;
  line-height: 1.4;
}
h1 {
  font-size: 1rem;
  margin: 0 0 8px 0;
}
";

/// Embedded MV3 offscreen document HTML for GIF frame handoff.
pub const EMBEDDED_OFFSCREEN_HTML: &str = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>oms GIF export</title>
    <script type="module" src="offscreen.js"></script>
  </head>
  <body></body>
</html>
"#;

/// Embedded MV3 offscreen document script.
pub const EMBEDDED_OFFSCREEN_JS: &str = r#"// Offscreen helper for bounded GIF capture frame handoff.
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message && message.oms === "encode-gif") {
    sendResponse({ ok: false, error: "host-side GIF encoding active" });
  }
});
"#;

/// Embedded Teach demonstration recorder content script (redacts password inputs on capture).
pub const EMBEDDED_RECORDER_JS: &str = r#"// Teach recorder content script (redacts password inputs before emitting steps).
(() => {
  const isSecretInput = (el) => {
    if (!el || el.tagName !== "INPUT") return false;
    const kind = (el.type || "").toLowerCase();
    return kind === "password" || kind === "hidden";
  };
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.oms === "teach" && msg.op === "start") {
      window.__omsTeachActive = true;
      sendResponse(true);
    } else if (msg && msg.oms === "teach" && msg.op === "stop") {
      window.__omsTeachActive = false;
      sendResponse(true);
    }
  });
  document.addEventListener("change", (ev) => {
    if (!window.__omsTeachActive) return;
    const target = ev.target;
    const value = isSecretInput(target) ? "[REDACTED]" : String(target && target.value || "");
    chrome.runtime.sendMessage({ oms: "teach-step", kind: "input", value });
  }, true);
})();
"#;

/// Version and build stamp declared at the top of an installed `background.js`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionStamp {
    pub oms_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oms_build: Option<String>,
}

/// Ordered list of managed filenames published by [`crate::ExtensionInstaller::sync_extension_assets`].
///
/// Auxiliary files are published first, `manifest.json` second-to-last, and `background.js` last
/// so an interrupted write never exposes a broken manifest or mismatched worker stamp.
pub const MANAGED_EXTENSION_FILES: &[&str] = &[
    "panel.css",
    "panel.html",
    "panel.js",
    "offscreen.html",
    "offscreen.js",
    "recorder.js",
    "manifest.json",
    "background.js",
];

/// Compute the deterministic SHA-256 build digest of all unstamped embedded MV3 extension assets.
pub fn embedded_extension_build_digest() -> String {
    let mut hasher = Sha256::new();
    for (name, content) in unstamped_embedded_assets() {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(content.as_bytes());
        hasher.update(b"\0");
    }
    let full_hex = hex::encode(hasher.finalize());
    full_hex.get(..16).unwrap_or(&full_hex).to_owned()
}

/// Return the complete map of stamped MV3 extension asset files (`filename -> UTF-8 bytes`) ready
/// to be atomically written into an extension directory.
pub fn embedded_extension_assets(
    oms_version: &str,
) -> Result<BTreeMap<String, Vec<u8>>, RelayError> {
    let build = embedded_extension_build_digest();
    let mut out = BTreeMap::new();
    for (name, content) in unstamped_embedded_assets() {
        let rendered = match name {
            "manifest.json" => stamp_extension_manifest(content, oms_version)?,
            "background.js" => stamp_background_script(content, oms_version, &build)?,
            _ => content.to_owned(),
        };
        out.insert(name.to_owned(), rendered.into_bytes());
    }
    Ok(out)
}

fn unstamped_embedded_assets() -> [(&'static str, &'static str); 8] {
    [
        ("background.js", EMBEDDED_BACKGROUND_JS),
        ("manifest.json", EMBEDDED_MANIFEST_JSON),
        ("offscreen.html", EMBEDDED_OFFSCREEN_HTML),
        ("offscreen.js", EMBEDDED_OFFSCREEN_JS),
        ("panel.css", EMBEDDED_PANEL_CSS),
        ("panel.html", EMBEDDED_PANEL_HTML),
        ("panel.js", EMBEDDED_PANEL_JS),
        ("recorder.js", EMBEDDED_RECORDER_JS),
    ]
}

/// Stamp `version_name` into `manifest.json` so `chrome://extensions` displays the OMS version.
pub fn stamp_extension_manifest(
    manifest_json: &str,
    oms_version: &str,
) -> Result<String, RelayError> {
    let mut parsed: Map<String, Value> = serde_json::from_str(manifest_json).map_err(|error| {
        RelayError::Protocol(format!("embedded manifest.json is invalid JSON: {error}"))
    })?;
    parsed.insert(
        "version_name".to_owned(),
        Value::String(oms_version.to_owned()),
    );
    let mut formatted = serde_json::to_string_pretty(&parsed).map_err(|error| {
        RelayError::Protocol(format!("failed formatting stamped manifest.json: {error}"))
    })?;
    formatted.push('\n');
    Ok(formatted)
}

/// Prepend `OMS_INSTALL_VERSION` and `OMS_INSTALL_BUILD` declarations to `background.js`.
pub fn stamp_background_script(
    script: &str,
    oms_version: &str,
    build: &str,
) -> Result<String, RelayError> {
    let version_lit = serde_json::to_string(oms_version).map_err(|error| {
        RelayError::Protocol(format!("failed encoding extension version stamp: {error}"))
    })?;
    let build_lit = serde_json::to_string(build).map_err(|error| {
        RelayError::Protocol(format!("failed encoding extension build stamp: {error}"))
    })?;
    Ok(format!(
        "const OMS_INSTALL_VERSION = {version_lit};\nconst OMS_INSTALL_BUILD = {build_lit};\n{script}"
    ))
}

/// Parse an [`ExtensionStamp`] from the header of an installed `background.js`, if stamped.
pub fn read_extension_stamp(script: &str) -> Option<ExtensionStamp> {
    let mut lines = script.lines();
    let first = lines.next()?;
    let version_raw = first
        .strip_prefix("const OMS_INSTALL_VERSION = ")?
        .strip_suffix(';')?;
    let oms_version: String = serde_json::from_str(version_raw).ok()?;
    let oms_build = lines
        .next()
        .and_then(|line| line.strip_prefix("const OMS_INSTALL_BUILD = "))
        .and_then(|rest| rest.strip_suffix(';'))
        .and_then(|raw| serde_json::from_str::<String>(raw).ok());
    Some(ExtensionStamp {
        oms_version,
        oms_build,
    })
}

/// Compute Chromium's deterministic unpacked extension ID (`[a-p]{32}`) from an absolute
/// directory path, matching Chromium's `crx_file::id_util::GenerateIdForPath`.
///
/// On Linux and macOS, hashes the UTF-8 path bytes. On Windows, uppercases a leading drive letter
/// and hashes the UTF-16LE code units. The first 128 bits of the SHA-256 digest are mapped from
/// nibbles `0..=15` to ASCII letters `'a'..='p'`.
pub fn extension_id_for_path(absolute_path: &Path, platform: ChromiumPlatform) -> String {
    let path_str = absolute_path.to_string_lossy();
    let digest = match platform {
        ChromiumPlatform::Windows => {
            let normalized = uppercase_windows_drive(&path_str);
            let mut utf16_bytes = Vec::with_capacity(normalized.len().saturating_mul(2));
            for unit in normalized.encode_utf16() {
                utf16_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            Sha256::digest(&utf16_bytes)
        }
        ChromiumPlatform::Linux | ChromiumPlatform::MacOs => Sha256::digest(path_str.as_bytes()),
    };

    let mut out = String::with_capacity(32);
    for &byte in digest.iter().take(16) {
        let hi = (byte >> 4) & 0x0F;
        let lo = byte & 0x0F;
        out.push(char::from(b'a'.saturating_add(hi)));
        out.push(char::from(b'a'.saturating_add(lo)));
    }
    out
}

fn uppercase_windows_drive(raw: &str) -> String {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let Some(second) = chars.next() else {
        return raw.to_owned();
    };
    if first.is_ascii_lowercase() && second == ':' {
        let mut out = String::with_capacity(raw.len());
        out.push(first.to_ascii_uppercase());
        out.push(':');
        out.push_str(chars.as_str());
        out
    } else {
        raw.to_owned()
    }
}
