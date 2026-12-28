//! Tests for `RelayServer` (per-user `0o600` local IPC and loopback constant-time bearer auth),
//! `NativeMessagingHost` (4-byte LE framing + hard 1 MiB pre-allocation cap + chunking + `R16`),
//! and `ExtensionInstaller` (profile discovery, atomic private manifests, asset sync, uninstall).

use std::{fs, path::Path, sync::Arc};

use futures_util::SinkExt as _;
use oms_platform_ipc::LocalStream;
use oms_tool_browser_relay::{
    ChromiumBrowserKind, ChromiumPlatform, ExtensionInstaller, InstallerConfig, LocalIpcAuthFrame,
    LocalIpcAuthReply, MAX_NATIVE_MESSAGE_BYTES, NATIVE_HOST_NAME, NATIVE_OUTBOUND_CHUNK_LIMIT,
    NativeHostConfig, NativeHostInbound, NativeHostOutbound, NativeMessagingHost,
    ProfileDiscoveryLocations, RelayBoundEndpoint, RelayBridge, RelayError, RelayPolicy,
    RelayProtocolMessage, RelayServer, RelayTransportConfig, SessionBearerToken, TabSnapshot,
    encode_native_frame, extension_id_for_path, read_native_frame, split_outbound_line,
    write_native_frame,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::Mutex,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message as WsMessage, client::IntoClientRequest as _},
};

fn valid_ext_id() -> String {
    "abcdefghijklmnopabcdefghijklmnop".to_owned()
}

#[test]
fn session_bearer_token_redacts_debug_and_verifies_in_constant_time() {
    let token = SessionBearerToken::generate().expect("generate nonce");
    let debug_repr = format!("{token:?}");
    assert!(debug_repr.contains("REDACTED"));
    assert!(!debug_repr.contains(token.expose_secret()));

    assert!(token.verify(token.expose_secret()));
    assert!(token.verify_authorization_header(&format!("Bearer {}", token.expose_secret())));
    assert!(token.verify_authorization_header(&format!("bearer {}", token.expose_secret())));
    assert!(!token.verify("wrong-token"));
    assert!(!token.verify(""));
    assert!(!token.verify_authorization_header(&format!("Basic {}", token.expose_secret())));

    assert!(SessionBearerToken::from_secret("too-short").is_err());
    assert!(SessionBearerToken::from_secret("a".repeat(32) + "\n").is_err());
}

#[tokio::test]
async fn native_messaging_rejects_over_one_mib_header_before_allocating() {
    // Declare a 4 GiB payload with ZERO trailing bytes — if the reader attempted to allocate
    // before checking the 1 MiB ceiling, this would OOM or fail on EOF instead of FrameTooLarge.
    let declared_4gib = u32::MAX.to_le_bytes();
    let mut cursor = std::io::Cursor::new(declared_4gib.as_slice());
    let err = read_native_frame(&mut cursor, MAX_NATIVE_MESSAGE_BYTES)
        .await
        .expect_err("4 GiB length header must fail closed before allocation");
    assert_eq!(
        err,
        RelayError::FrameTooLarge {
            actual: usize::try_from(u32::MAX).unwrap(),
            max: MAX_NATIVE_MESSAGE_BYTES,
        }
    );

    // One byte over 1 MiB also fails closed pre-allocation.
    let over_cap = u32::try_from(MAX_NATIVE_MESSAGE_BYTES + 1)
        .unwrap()
        .to_le_bytes();
    let mut cursor_over = std::io::Cursor::new(over_cap.as_slice());
    let err_over = read_native_frame(&mut cursor_over, MAX_NATIVE_MESSAGE_BYTES)
        .await
        .expect_err("1 MiB + 1 must be rejected");
    assert_eq!(
        err_over,
        RelayError::FrameTooLarge {
            actual: MAX_NATIVE_MESSAGE_BYTES + 1,
            max: MAX_NATIVE_MESSAGE_BYTES,
        }
    );

    // Zero-length frame fails closed as protocol error.
    let zero_len = 0_u32.to_le_bytes();
    let mut cursor_zero = std::io::Cursor::new(zero_len.as_slice());
    assert!(matches!(
        read_native_frame(&mut cursor_zero, MAX_NATIVE_MESSAGE_BYTES).await,
        Err(RelayError::Protocol(_))
    ));
}

#[test]
fn native_outbound_line_splitter_chunks_large_multibyte_utf8_under_chrome_limit() {
    let huge_line = "🦀".repeat(350_000); // 1.4 MB UTF-8 > 900 KiB chunk limit
    let chunks = split_outbound_line(true, &huge_line, 42).expect("chunk large line");
    assert!(chunks.len() >= 2);

    let mut reassembled = String::new();
    for (idx, frame) in chunks.iter().enumerate() {
        let encoded = serde_json::to_vec(frame).expect("serialize chunk");
        assert!(
            encoded.len() <= NATIVE_OUTBOUND_CHUNK_LIMIT,
            "chunk {idx} exceeded limit: {}",
            encoded.len()
        );
        match frame {
            NativeHostOutbound::Chunk {
                relay,
                id,
                index,
                last,
                data,
            } => {
                assert!(*relay);
                assert_eq!(*id, 42);
                assert_eq!(*index, idx);
                assert_eq!(*last, idx + 1 == chunks.len());
                reassembled.push_str(data);
            }
            other => panic!("expected Chunk variant, got {other:?}"),
        }
    }
    assert_eq!(reassembled, huge_line);
}

#[tokio::test]
async fn native_messaging_host_links_extension_and_blocks_r16_panel_approval_over_open_port() {
    let ext_id = valid_ext_id();
    let bridge = Arc::new(Mutex::new(RelayBridge::new(RelayPolicy::new())));
    let host = NativeMessagingHost::new(
        NativeHostConfig::new().with_allowed_extension_ids(vec![ext_id.clone()]),
        Arc::clone(&bridge),
    );

    let hello = RelayProtocolMessage::Hello {
        user_agent: "Chrome/130".to_owned(),
        browser_version: "130.0".to_owned(),
        tabs: vec![TabSnapshot {
            tab_id: 9,
            url: "https://example.com/app".to_owned(),
            title: "App".to_owned(),
            active: true,
            discarded: false,
            window_id: 1,
            pinned: false,
            group_id: Some(3),
            group_title: Some("oms".to_owned()),
            opener_tab_id: None,
            status: Some("complete".to_owned()),
        }],
        attached_tab_ids: Vec::new(),
        instance_id: None,
        browser_session: None,
        omp_version: None,
        oms_build: None,
    };

    let mut inbound_bytes = Vec::new();
    for msg in [
        NativeHostInbound::Link {
            extension_id: ext_id.clone(),
        },
        NativeHostInbound::Relay {
            line: serde_json::to_string(&hello).unwrap(),
        },
        NativeHostInbound::Ping,
    ] {
        let encoded = encode_native_frame(&serde_json::to_vec(&msg).unwrap()).unwrap();
        inbound_bytes.extend_from_slice(&encoded);
    }

    let mut reader = std::io::Cursor::new(inbound_bytes);
    let mut out_buf = Vec::new();
    host.run_loop(&mut reader, &mut out_buf)
        .await
        .expect("native link loop");

    let mut out_reader = std::io::Cursor::new(out_buf);
    let first_reply = read_native_frame(&mut out_reader, MAX_NATIVE_MESSAGE_BYTES)
        .await
        .expect("read linked")
        .expect("linked payload");
    let decoded: NativeHostOutbound = serde_json::from_slice(&first_reply).unwrap();
    assert_eq!(decoded, NativeHostOutbound::Linked);
    assert!(bridge.lock().await.is_ready());

    // Open port rejects side-panel approval injection (`R16`).
    let dir = TempDir::new().expect("temp cwd");
    let mut open_bytes = Vec::new();
    for msg in [
        NativeHostInbound::Open {
            cwd: dir.path().display().to_string(),
            extension_id: ext_id,
            resume: None,
        },
        NativeHostInbound::Rpc {
            line: json!({ "type": "approve_tool", "approval_id": "forged" }).to_string(),
        },
    ] {
        open_bytes
            .extend_from_slice(&encode_native_frame(&serde_json::to_vec(&msg).unwrap()).unwrap());
    }
    let mut open_reader = std::io::Cursor::new(open_bytes);
    let mut open_out = Vec::new();
    let err = host
        .run_loop(&mut open_reader, &mut open_out)
        .await
        .expect_err("R16 must reject side-panel approval over open port");
    assert!(matches!(err, RelayError::ApprovalAuthorityViolation(_)));
}

#[tokio::test]
async fn loopback_relay_server_enforces_bearer_nonce_origin_fencing_and_ws_hello() {
    let bridge = Arc::new(Mutex::new(RelayBridge::new(RelayPolicy::new())));
    let server = RelayServer::start(
        RelayTransportConfig::LoopbackTcp { port: 0 },
        Arc::clone(&bridge),
    )
    .await
    .expect("start loopback relay server");

    let RelayBoundEndpoint::LoopbackTcp(addr) = server.endpoint().clone() else {
        panic!("expected loopback tcp endpoint");
    };
    assert!(addr.ip().is_loopback());

    // Missing Authorization -> 401 Unauthorized.
    let unauth_resp = send_raw_http(
        addr,
        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(unauth_resp.starts_with("HTTP/1.1 401 "), "{unauth_resp}");

    // Wrong bearer token -> 401 Unauthorized.
    let wrong_resp = send_raw_http(
        addr,
        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong-nonce\r\n\r\n",
    )
    .await;
    assert!(wrong_resp.starts_with("HTTP/1.1 401 "), "{wrong_resp}");

    // Valid bearer token + browser Origin header -> 403 Forbidden (CSRF defense).
    let bearer = server.bearer_token().expose_secret().to_owned();
    let csrf_resp = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nOrigin: https://evil.example\r\n\r\n"
        ),
    )
    .await;
    assert!(csrf_resp.starts_with("HTTP/1.1 403 "), "{csrf_resp}");

    // Valid bearer token before extension connects -> 503 Service Unavailable.
    let before_hello = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
        ),
    )
    .await;
    assert!(before_hello.starts_with("HTTP/1.1 503 "), "{before_hello}");

    // Connect authenticated `/ext` WebSocket with valid Chrome extension origin.
    let ws_url = format!("ws://{addr}/ext");
    let mut ws_req = ws_url.into_client_request().expect("ws request");
    ws_req.headers_mut().insert(
        "Authorization",
        format!("Bearer {bearer}").parse().expect("auth header"),
    );
    ws_req.headers_mut().insert(
        "Origin",
        format!("chrome-extension://{}", valid_ext_id())
            .parse()
            .expect("origin header"),
    );
    let (mut ws_stream, _) = connect_async(ws_req).await.expect("connect /ext ws");
    let hello = RelayProtocolMessage::Hello {
        user_agent: "Chrome/130".to_owned(),
        browser_version: "130.0".to_owned(),
        tabs: Vec::new(),
        attached_tab_ids: Vec::new(),
        instance_id: None,
        browser_session: None,
        omp_version: None,
        oms_build: None,
    };
    ws_stream
        .send(WsMessage::Text(
            serde_json::to_string(&hello).unwrap().into(),
        ))
        .await
        .expect("send hello");
    ws_stream.close(None).await.expect("close ws");

    // Wait briefly for bridge handshake ingestion.
    for _ in 0..20 {
        if bridge.lock().await.is_ready() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(bridge.lock().await.is_ready());

    let after_hello = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
        ),
    )
    .await;
    assert!(after_hello.starts_with("HTTP/1.1 200 "), "{after_hello}");

    server.shutdown().await;
}

async fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write http");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read http");
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn local_ipc_relay_server_enforces_owner_only_socket_and_bearer_auth() {
    let temp = TempDir::new().expect("temp ipc dir");
    let socket_path = temp.path().join("private").join("relay.sock");
    let bridge = Arc::new(Mutex::new(RelayBridge::new(RelayPolicy::new())));
    let server = RelayServer::start(
        RelayTransportConfig::LocalIpc {
            socket_path: socket_path.clone(),
        },
        Arc::clone(&bridge),
    )
    .await
    .expect("start local IPC server");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let parent_mode = fs::metadata(socket_path.parent().unwrap())
            .expect("parent meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            parent_mode & 0o077,
            0,
            "IPC parent directory must be owner-only"
        );
    }

    // Wrong bearer token rejected on local IPC.
    {
        let mut client = LocalStream::connect(&socket_path)
            .await
            .expect("connect ipc");
        let bad_auth = serde_json::to_vec(&LocalIpcAuthFrame {
            bearer: "wrong-nonce".to_owned(),
            extension_id: Some(valid_ext_id()),
        })
        .unwrap();
        write_native_frame(&mut client, &bad_auth)
            .await
            .expect("write bad auth");
        let reply_bytes = read_native_frame(&mut client, MAX_NATIVE_MESSAGE_BYTES)
            .await
            .expect("read reply")
            .expect("reply payload");
        let reply: LocalIpcAuthReply = serde_json::from_slice(&reply_bytes).unwrap();
        assert!(!reply.ok);
    }

    // Valid bearer token accepted and delivers Hello to bridge.
    {
        let mut client = LocalStream::connect(&socket_path)
            .await
            .expect("connect ipc");
        let good_auth = serde_json::to_vec(&LocalIpcAuthFrame {
            bearer: server.bearer_token().expose_secret().to_owned(),
            extension_id: Some(valid_ext_id()),
        })
        .unwrap();
        write_native_frame(&mut client, &good_auth)
            .await
            .expect("write auth");
        let reply_bytes = read_native_frame(&mut client, MAX_NATIVE_MESSAGE_BYTES)
            .await
            .expect("read auth reply")
            .expect("reply payload");
        let reply: LocalIpcAuthReply = serde_json::from_slice(&reply_bytes).unwrap();
        assert!(reply.ok);

        let hello = serde_json::to_vec(&RelayProtocolMessage::Hello {
            user_agent: "Chrome/130".to_owned(),
            browser_version: "130.0".to_owned(),
            tabs: Vec::new(),
            attached_tab_ids: Vec::new(),
            instance_id: None,
            browser_session: None,
            omp_version: None,
            oms_build: None,
        })
        .unwrap();
        write_native_frame(&mut client, &hello)
            .await
            .expect("send hello");
    }

    for _ in 0..20 {
        if bridge.lock().await.is_ready() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(bridge.lock().await.is_ready());
    server.shutdown().await;
}

#[test]
fn extension_installer_syncs_assets_discovers_profiles_writes_atomic_manifests_and_uninstalls() {
    let temp = TempDir::new().expect("temp installer root");
    let platform = ChromiumPlatform::Linux;
    let host_bin = temp.path().join("bin").join("oms-browser-relay-host");
    let config =
        InstallerConfig::isolated(temp.path(), &host_bin, platform).with_oms_version("0.2.5");
    let installer = ExtensionInstaller::new(config);

    // Sync embedded MV3 extension assets.
    let first_sync = installer
        .sync_extension_assets()
        .expect("first extension sync");
    assert_eq!(first_sync.written_files.len(), 8);
    assert_eq!(first_sync.unchanged_files, Vec::<String>::new());
    assert_eq!(first_sync.extension_id.len(), 32);

    // Manifest intentionally omits `key` so Chrome preserves path-based ID across updates.
    let manifest_raw =
        fs::read_to_string(first_sync.extension_dir.join("manifest.json")).expect("read manifest");
    let manifest_json: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest_json["manifest_version"], 3);
    assert_eq!(manifest_json["version_name"], "0.2.5");
    assert!(manifest_json.get("key").is_none());

    // Side panel declares `R16` non-authority.
    let panel_html =
        fs::read_to_string(first_sync.extension_dir.join("panel.html")).expect("read panel");
    assert!(panel_html.contains("data-approval-authority=\"none\""));

    // Second sync is idempotent (0 rewritten files).
    let second_sync = installer
        .sync_extension_assets()
        .expect("second extension sync");
    assert_eq!(second_sync.written_files, Vec::<String>::new());
    assert_eq!(second_sync.unchanged_files.len(), 8);

    // Seed synthetic Chromium profile loading this unpacked extension ID.
    let chrome_dir = temp
        .path()
        .join("home")
        .join(".config")
        .join("google-chrome");
    fs::create_dir_all(chrome_dir.join("Default")).expect("create chrome profile");
    fs::write(
        chrome_dir.join("Local State"),
        json!({
            "profile": {
                "info_cache": {
                    "Default": { "name": "Work Profile" }
                }
            }
        })
        .to_string(),
    )
    .expect("write Local State");
    fs::write(
        chrome_dir.join("Default").join("Preferences"),
        json!({
            "extensions": {
                "ui": { "developer_mode": true },
                "settings": {
                    first_sync.extension_id.clone(): {
                        "location": 4,
                        "state": 1,
                        "disable_reasons": []
                    }
                }
            }
        })
        .to_string(),
    )
    .expect("write Preferences");

    // Profile discovery finds Work Profile with extension loaded & enabled.
    let profiles = installer
        .discover_chromium_profiles()
        .expect("discover profiles");
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].browser, ChromiumBrowserKind::Chrome);
    assert_eq!(profiles[0].display_name, "Work Profile");
    assert!(profiles[0].extension_loaded);
    assert!(profiles[0].extension_enabled);
    assert!(profiles[0].developer_mode);

    // Atomic native host manifest install rejects malformed extension IDs and succeeds on valid ID.
    assert!(installer.install_native_host_manifest(&[]).is_err());
    assert!(
        installer
            .install_native_host_manifest(&["invalid-id".to_owned()])
            .is_err()
    );

    let host_report = installer
        .install_native_host_manifest(std::slice::from_ref(&first_sync.extension_id))
        .expect("install native host manifest");
    assert_eq!(host_report.host_name, NATIVE_HOST_NAME);
    assert!(host_report.launcher_path.is_file());
    assert_ne!(host_report.manifest_paths, Vec::<std::path::PathBuf>::new());

    let written_manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&host_report.manifest_paths[0]).unwrap()).unwrap();
    assert_eq!(written_manifest["name"], NATIVE_HOST_NAME);
    assert_eq!(written_manifest["type"], "stdio");
    assert_eq!(
        written_manifest["allowed_origins"][0],
        format!("chrome-extension://{}/", first_sync.extension_id)
    );

    // Status reflects complete installation.
    let status = installer.status().expect("status");
    assert!(status.extension_installed);
    assert!(status.launcher_present);
    assert_ne!(status.installed_manifests, Vec::<std::path::PathBuf>::new());
    assert_eq!(status.profiles.len(), 1);

    // Add an unrelated user file inside extension_dir to confirm uninstall leaves it untouched.
    let user_note = first_sync.extension_dir.join("user-note.txt");
    fs::write(&user_note, "keep me").expect("write user note");

    // Uninstall removes only managed manifests, launcher, and embedded extension files.
    let uninstall = installer.uninstall().expect("uninstall");
    assert!(uninstall.removed_launcher);
    assert_ne!(
        uninstall.removed_manifests,
        Vec::<std::path::PathBuf>::new()
    );
    assert_eq!(uninstall.removed_extension_files.len(), 8);
    assert!(
        user_note.is_file(),
        "unrelated user file must survive uninstall"
    );

    let status_after = installer.status().expect("status after uninstall");
    assert!(!status_after.extension_installed);
    assert!(!status_after.launcher_present);
    assert_eq!(
        status_after.installed_manifests,
        Vec::<std::path::PathBuf>::new()
    );
}

#[test]
fn extension_id_derivation_is_deterministic_across_unix_and_windows_drive_casing() {
    let unix_a = extension_id_for_path(Path::new("/home/user/.oms/ext"), ChromiumPlatform::Linux);
    let unix_b = extension_id_for_path(Path::new("/home/user/.oms/ext"), ChromiumPlatform::MacOs);
    assert_eq!(unix_a, unix_b);
    assert_eq!(unix_a.len(), 32);
    assert!(unix_a.bytes().all(|byte| (b'a'..=b'p').contains(&byte)));

    let win_lower =
        extension_id_for_path(Path::new("c:\\Users\\oms\\ext"), ChromiumPlatform::Windows);
    let win_upper =
        extension_id_for_path(Path::new("C:\\Users\\oms\\ext"), ChromiumPlatform::Windows);
    assert_eq!(win_lower, win_upper);
    assert_eq!(win_lower.len(), 32);

    // ProfileDiscoveryLocations builds isolated macOS and Windows roots cleanly.
    let mac = ProfileDiscoveryLocations::isolated(ChromiumPlatform::MacOs, "/tmp/mac-home");
    assert!(
        mac.browser_user_data_dirs()
            .iter()
            .any(|(kind, dir)| *kind == ChromiumBrowserKind::Chrome
                && dir.ends_with("Library/Application Support/Google/Chrome"))
    );

    let win = ProfileDiscoveryLocations::isolated(ChromiumPlatform::Windows, "/tmp/win-home");
    assert!(
        win.browser_user_data_dirs()
            .iter()
            .any(|(kind, dir)| *kind == ChromiumBrowserKind::Chrome
                && dir.ends_with("Google/Chrome/User Data"))
    );
}
