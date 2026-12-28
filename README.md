# oms-tool-browser-relay

Pure-Rust, opt-in Chrome Browser Relay tool, native messaging host, MV3 extension installer, and local relay bridge for OMS.

## Overview

`oms-tool-browser-relay` allows OMS sessions to attach to explicitly enrolled tabs in an existing Chromium browser via the `oms` Manifest V3 extension without launching Chrome with `--remote-debugging-port`.

### Components

- **Relay Bridge & Protocol (`RelayBridge`, `RelayProtocolMessage`, `TabSnapshot`, `TabGroupOwnership`)**: Enforces user-owned `oms` tab-group membership and granted-origin fencing on every tab operation, tracks attributed downloads, records Teach steps, and encodes bounded GIF captures.
- **Local Relay Server (`RelayServer`)**: Binds exclusively to a per-user `0o600` local IPC socket/named pipe (`oms-platform-ipc`) or loopback `127.0.0.1` protected by a constant-time per-session bearer nonce.
- **Chrome Native Messaging Host (`NativeMessagingHost` & `oms-browser-relay-host` binary)**: Implements Chrome's 4-byte little-endian length-prefixed JSON stdio framing with a hard 1 MiB pre-allocation frame cap and chunked outbound delivery.
- **MV3 Extension Installer (`ExtensionInstaller`)**: Discovers Chromium profiles, writes atomic private native host manifests (`oms_platform_user::private::replace_file`), syncs embedded MV3 extension assets, reports install status, and uninstalls managed files cleanly.
- **OMS Tool (`BrowserRelayTool` & `oms-tool-browser-relay` binary)**: Implements `oms_sdk::Tool` with actions `tabs`, `attach_tab`, `detach_tab`, `snapshot`, `teach_record`, `gif_capture`, and `downloads`, plus `build_rpc_server(BrowserRelayConfig) -> RpcToolServer`.

## Security Invariants

- `#![forbid(unsafe_code)]` across library and binaries (`trust_class = "confined_native"`).
- **Tab-group & origin fencing**: Only unpinned tabs explicitly enrolled in the user-owned `oms` tab group and matching a granted `http`/`https` origin may be attached or inspected. `chrome://`, `chrome-extension://`, `file://`, `devtools://`, `javascript:`, `data:`, and cloud-metadata / link-local / private-network origins fail closed.
- **Fail-closed capability enforcement**: Empty `granted_capabilities` immediately returns `CapabilityDenied` on every `BrowserRelayTool` invocation.
- **Approval authority isolation (`R16`)**: Side-panel UI messages are strictly untrusted and can never approve host tool grants or bypass `TrustedApprovalChannel`.
- **Credential & token redaction (`CS-55`)**: Cookies, `Authorization` headers, storage tokens, and secret URL query/fragment parameters are redacted in snapshots, teach steps, download records, and diagnostics.
- **Bounded memory & framing (`CS-37`)**: Native messaging frames check the 1 MiB length cap prior to buffer allocation; GIF captures, teach recordings, snapshots, and download histories enforce hard caps.
