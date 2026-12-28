//! End-to-end boundary and lifecycle regression tests covering absolute loopback handshake
//! deadlines, `/json/version` discovery consistency (no dead `/cdp` URL), and `R16` isolation of
//! the untrusted Chrome side-panel `open` native messaging port (`B5`, `R16`, `CS-37`, `CS-53`,
//! `CS-84`).

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::SinkExt as _;
use oms_contracts::{CapabilitySpec, NetworkProtocol, RedirectPolicy};
use oms_tool_browser_relay::{
    GifFrameInput, MAX_CONCURRENT_CONNECTIONS, MAX_NATIVE_MESSAGE_BYTES, NativeHostConfig,
    NativeHostInbound, NativeHostOutbound, NativeMessagingHost, RelayBoundEndpoint, RelayBridge,
    RelayDownloadItem, RelayDownloadState, RelayError, RelayPolicy, RelayProtocolMessage,
    RelayServer, RelayTransportConfig, SessionBearerToken, TabSnapshot, TeachStep, TeachStepKind,
    encode_native_frame, read_native_frame,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::Mutex,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message as WsMessage, client::IntoClientRequest as _},
};

fn valid_ext_id() -> String {
    "abcdefghijklmnopabcdefghijklmnop".to_owned()
}

async fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write http");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read http");
    String::from_utf8_lossy(&resp).into_owned()
}

async fn drip_bytes_until_server_close(
    addr: SocketAddr,
    payload: &[u8],
    interval: Duration,
) -> (bool, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let (mut reader, mut writer) = stream.split();
    let mut response = Vec::new();
    let mut probe = [0_u8; 256];

    for byte in payload {
        if writer.write_all(&[*byte]).await.is_err() {
            drop(reader.read_to_end(&mut response).await);
            return (true, response);
        }
        let sleep_fut = sleep(interval);
        tokio::pin!(sleep_fut);
        tokio::select! {
            read_res = reader.read(&mut probe) => {
                match read_res {
                    Ok(0) | Err(_) => return (true, response),
                    Ok(count) => {
                        response.extend_from_slice(&probe[..count]);
                        drop(reader.read_to_end(&mut response).await);
                        return (true, response);
                    }
                }
            }
            () = &mut sleep_fut => {}
        }
    }

    drop(reader.read_to_end(&mut response).await);
    (false, response)
}

#[tokio::test]
async fn loopback_http_header_enforces_single_absolute_handshake_deadline_and_releases_permits() {
    let bridge = Arc::new(Mutex::new(RelayBridge::new(RelayPolicy::new())));
    let token = SessionBearerToken::generate().expect("generate token");

    // Zero or excessive handshake timeouts fail closed.
    assert!(matches!(
        RelayServer::start_with_handshake_timeout(
            RelayTransportConfig::LoopbackTcp { port: 0 },
            Arc::clone(&bridge),
            token.clone(),
            Duration::ZERO,
        )
        .await,
        Err(RelayError::InvalidArgument(_))
    ));
    assert!(matches!(
        RelayServer::start_with_handshake_timeout(
            RelayTransportConfig::LoopbackTcp { port: 0 },
            Arc::clone(&bridge),
            token.clone(),
            Duration::from_secs(60),
        )
        .await,
        Err(RelayError::InvalidArgument(_))
    ));

    let handshake_timeout = Duration::from_millis(200);
    let server = RelayServer::start_with_handshake_timeout(
        RelayTransportConfig::LoopbackTcp { port: 0 },
        Arc::clone(&bridge),
        token,
        handshake_timeout,
    )
    .await
    .expect("start loopback relay server");
    let RelayBoundEndpoint::LoopbackTcp(addr) = server.endpoint().clone() else {
        panic!("expected loopback tcp endpoint");
    };
    let bearer = server.bearer_token().expose_secret().to_owned();

    // 1. Drip a valid authenticated request 1 byte every 35ms (< 200ms per read, > 3s total).
    // Under a per-read timeout this would complete with HTTP 503; under a single absolute deadline
    // the server must close the socket with zero HTTP response bytes before headers complete.
    let valid_request = format!(
        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
    );
    let started = Instant::now();
    let (closed_early, response_bytes) =
        drip_bytes_until_server_close(addr, valid_request.as_bytes(), Duration::from_millis(35))
            .await;
    assert!(
        closed_early,
        "slow-drip request completed instead of hitting absolute handshake deadline"
    );
    assert_eq!(
        response_bytes,
        Vec::<u8>::new(),
        "timed-out header must not yield an HTTP response, got {:?}",
        String::from_utf8_lossy(&response_bytes)
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "absolute handshake timeout took too long: {:?}",
        started.elapsed()
    );

    // 2. Open MAX_CONCURRENT_CONNECTIONS (32) simultaneous unauthenticated slow-drip connections
    // and verify all 32 time out cleanly and release their permits for a normal client.
    let slow_payload =
        b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: slowloris-test\r\n";
    let mut handles = Vec::with_capacity(MAX_CONCURRENT_CONNECTIONS);
    for _ in 0..MAX_CONCURRENT_CONNECTIONS {
        handles.push(tokio::spawn(async move {
            drip_bytes_until_server_close(addr, slow_payload, Duration::from_millis(45)).await
        }));
    }
    for handle in handles {
        let (closed, resp) = timeout(Duration::from_secs(3), handle)
            .await
            .expect("slowloris task must finish promptly")
            .expect("slowloris join");
        assert!(closed, "every slow-drip connection must be closed");
        assert_eq!(resp, Vec::<u8>::new());
    }

    // All 32 permits must now be free so an immediate legitimate request succeeds.
    let normal_resp = timeout(
        Duration::from_secs(2),
        send_raw_http(
            addr,
            &format!(
                "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
            ),
        ),
    )
    .await
    .expect("legitimate request must not stall on exhausted permits");
    assert!(normal_resp.starts_with("HTTP/1.1 503 "), "{normal_resp}");

    server.shutdown().await;
}

#[tokio::test]
async fn version_discovery_omits_unimplemented_cdp_websocket_url_and_cdp_route_returns_404() {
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
    let bearer = server.bearer_token().expose_secret().to_owned();

    // Before extension Hello: 503 and no webSocketDebuggerUrl.
    let before_resp = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
        ),
    )
    .await;
    assert!(before_resp.starts_with("HTTP/1.1 503 "), "{before_resp}");
    let (_, before_body) = before_resp.split_once("\r\n\r\n").expect("http body");
    let before_json: Value = serde_json::from_str(before_body).expect("json body");
    assert_eq!(before_json["omsRelayReady"], false);
    assert!(before_json.get("webSocketDebuggerUrl").is_none());

    // Connect /ext and deliver Hello so /json/version becomes ready.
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

    for _ in 0..20 {
        if bridge.lock().await.is_ready() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert!(bridge.lock().await.is_ready());

    // After extension Hello: 200 OK with metadata and NO dead `/cdp` webSocketDebuggerUrl.
    let ready_resp = send_raw_http(
        addr,
        &format!(
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
        ),
    )
    .await;
    assert!(ready_resp.starts_with("HTTP/1.1 200 "), "{ready_resp}");
    let (_, ready_body) = ready_resp.split_once("\r\n\r\n").expect("http body");
    let ready_json: Value = serde_json::from_str(ready_body).expect("json body");
    assert_eq!(ready_json["omsRelayReady"], true);
    assert_eq!(ready_json["Browser"], "130.0");
    assert_eq!(ready_json["User-Agent"], "Chrome/130");
    assert!(ready_json.get("webSocketDebuggerUrl").is_none());
    assert!(!ready_body.contains("/cdp"));

    // Both plain GET /cdp and WebSocket upgrade to /cdp return 404 Not Found.
    let cdp_get = send_raw_http(
        addr,
        &format!("GET /cdp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"),
    )
    .await;
    assert!(cdp_get.starts_with("HTTP/1.1 404 "), "{cdp_get}");

    let cdp_upgrade = send_raw_http(
        addr,
        &format!(
            "GET /cdp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ),
    )
    .await;
    assert!(cdp_upgrade.starts_with("HTTP/1.1 404 "), "{cdp_upgrade}");

    server.shutdown().await;
}

#[tokio::test]
async fn untrusted_open_port_rejects_relay_open_link_and_cannot_mutate_shared_bridge() {
    let ext_id = valid_ext_id();
    let dir = TempDir::new().expect("temp cwd");
    let cwd = dir.path().display().to_string();
    let bridge = Arc::new(Mutex::new(RelayBridge::new(RelayPolicy::new())));
    let host = NativeMessagingHost::new(
        NativeHostConfig::new().with_allowed_extension_ids(vec![ext_id.clone()]),
        Arc::clone(&bridge),
    );

    let encode_stream = |frames: &[NativeHostInbound]| -> Vec<u8> {
        let mut buf = Vec::new();
        for msg in frames {
            buf.extend_from_slice(&encode_native_frame(&serde_json::to_vec(msg).unwrap()).unwrap());
        }
        buf
    };

    // 1. Before any trusted Link connects, an untrusted Open port cannot inject Hello via Relay.
    let spoof_hello = RelayProtocolMessage::Hello {
        user_agent: "Spoofed/1.0".to_owned(),
        browser_version: "spoofed".to_owned(),
        tabs: vec![TabSnapshot {
            tab_id: 999,
            url: "https://spoof.example.com".to_owned(),
            title: "Spoof".to_owned(),
            active: true,
            discarded: false,
            window_id: 1,
            pinned: false,
            group_id: Some(1),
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
    let initial_open = encode_stream(&[
        NativeHostInbound::Open {
            cwd: cwd.clone(),
            extension_id: ext_id.clone(),
            resume: None,
        },
        NativeHostInbound::Relay {
            line: serde_json::to_string(&spoof_hello).unwrap(),
        },
    ]);
    let err = host
        .run_loop(&mut std::io::Cursor::new(initial_open), &mut Vec::new())
        .await
        .expect_err("open port must reject Relay(Hello)");
    assert!(matches!(err, RelayError::ApprovalAuthorityViolation(_)));
    assert!(!bridge.lock().await.is_ready());

    // 2. Establish legitimate state on the shared bridge via the trusted Link port.
    let trusted_hello = RelayProtocolMessage::Hello {
        user_agent: "Chrome/130".to_owned(),
        browser_version: "130.0-trusted".to_owned(),
        tabs: vec![TabSnapshot {
            tab_id: 77,
            url: "https://trusted.example.com/home".to_owned(),
            title: "Trusted".to_owned(),
            active: true,
            discarded: false,
            window_id: 1,
            pinned: false,
            group_id: Some(7),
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
    let link_bytes = encode_stream(&[
        NativeHostInbound::Link {
            extension_id: ext_id.clone(),
        },
        NativeHostInbound::Relay {
            line: serde_json::to_string(&trusted_hello).unwrap(),
        },
    ]);
    host.run_loop(&mut std::io::Cursor::new(link_bytes), &mut Vec::new())
        .await
        .expect("trusted link hello");

    let relay_endpoint = "http://127.0.0.1:0";
    let grants = vec![
        CapabilitySpec::NetworkConnect {
            origin: relay_endpoint.to_owned(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::NetworkConnect {
            origin: "https://trusted.example.com".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::SameOriginOnly,
        },
    ];
    {
        let mut guard = bridge.lock().await;
        guard
            .attach_tab(77, relay_endpoint, &grants)
            .expect("attach trusted tab");
        guard
            .start_teach_recording(77, relay_endpoint, &grants)
            .expect("start teach");
        guard
            .start_gif_capture(77, relay_endpoint, &grants)
            .expect("start gif");
    }

    // 3. Attempt to inject every trusted Relay event across the R16 boundary on Open port.
    let mut forged_headers = BTreeMap::new();
    forged_headers.insert("X-Injected".to_owned(), "evil".to_owned());
    let rgb = [0x11_u8, 0x22, 0x33].repeat(4);
    let relay_injections = [
        spoof_hello,
        RelayProtocolMessage::TabSnapshotData {
            tab_id: 77,
            aria_tree: "document \"INJECTED FROM SIDE PANEL\"".to_owned(),
            headers: forged_headers,
            storage: BTreeMap::new(),
            cookies: BTreeMap::new(),
        },
        RelayProtocolMessage::Download {
            download: RelayDownloadItem {
                id: 88,
                url: "https://trusted.example.com/spoof.bin".to_owned(),
                final_url: "https://trusted.example.com/spoof.bin".to_owned(),
                referrer: String::new(),
                filename: "spoof.bin".to_owned(),
                suggested_filename: Some("spoof.bin".to_owned()),
                confined_path: None,
                mime: "application/octet-stream".to_owned(),
                total_bytes: Some(16),
                bytes_received: 16,
                state: RelayDownloadState::Complete,
                error: None,
                attributed_tab_id: None,
            },
            tab_id: Some(77),
        },
        RelayProtocolMessage::TeachStepEvent {
            step: TeachStep {
                seq: 1,
                kind: TeachStepKind::Click,
                tab_id: 77,
                url: Some("https://trusted.example.com/home".to_owned()),
                selector: Some("#forged".to_owned()),
                label: Some("forged".to_owned()),
                value: None,
                timestamp_unix_ms: 1,
            },
        },
        RelayProtocolMessage::GifFrameEvent {
            tab_id: 77,
            frame: GifFrameInput {
                width: 2,
                height: 2,
                delay_cs: 10,
                caption: Some("forged".to_owned()),
                rgb_base64: STANDARD.encode(&rgb),
            },
        },
        RelayProtocolMessage::Busy { busy: true },
    ];

    for injected in relay_injections {
        let stream = encode_stream(&[
            NativeHostInbound::Open {
                cwd: cwd.clone(),
                extension_id: ext_id.clone(),
                resume: None,
            },
            NativeHostInbound::Relay {
                line: serde_json::to_string(&injected).unwrap(),
            },
        ]);
        let err = host
            .run_loop(&mut std::io::Cursor::new(stream), &mut Vec::new())
            .await
            .expect_err("open port must reject Relay injection");
        assert!(
            matches!(err, RelayError::ApprovalAuthorityViolation(_)),
            "expected ApprovalAuthorityViolation for {injected:?}, got {err:?}"
        );
    }

    // 4. Nested Open and Link frames on the Open port are rejected with Protocol error.
    for nested in [
        NativeHostInbound::Open {
            cwd: cwd.clone(),
            extension_id: ext_id.clone(),
            resume: None,
        },
        NativeHostInbound::Link {
            extension_id: ext_id.clone(),
        },
    ] {
        let stream = encode_stream(&[
            NativeHostInbound::Open {
                cwd: cwd.clone(),
                extension_id: ext_id.clone(),
                resume: None,
            },
            nested,
        ]);
        let err = host
            .run_loop(&mut std::io::Cursor::new(stream), &mut Vec::new())
            .await
            .expect_err("open port must reject nested open/link");
        assert!(matches!(err, RelayError::Protocol(_)));
    }

    // 5. Verify the shared bridge remained completely untouched by every rejected Open attempt.
    {
        let mut guard = bridge.lock().await;
        assert_eq!(
            guard
                .browser_info()
                .expect("trusted browser info")
                .browser_version,
            "130.0-trusted"
        );
        assert!(guard.tracked_tab(999).is_none());
        assert!(!guard.extension_busy());
        let snap = guard
            .snapshot_tab(77, relay_endpoint, &grants)
            .expect("trusted snapshot");
        assert!(!snap.aria_tree.contains("INJECTED FROM SIDE PANEL"));
        assert_eq!(snap.headers, BTreeMap::new());
        assert_eq!(
            guard
                .list_downloads(None, relay_endpoint, &grants)
                .expect("downloads"),
            Vec::<RelayDownloadItem>::new()
        );
        assert_eq!(
            guard
                .teach_status(relay_endpoint, &grants)
                .expect("teach status")
                .step_count,
            0
        );
        assert_eq!(
            guard
                .stop_gif_capture(relay_endpoint, &grants)
                .expect("stop gif")
                .frame_count,
            0
        );
    }

    // 6. Benign Ping + read-only Rpc still succeed on the Open port and emit panel_ack + Exit(0).
    let benign_open = encode_stream(&[
        NativeHostInbound::Open {
            cwd,
            extension_id: ext_id,
            resume: None,
        },
        NativeHostInbound::Ping,
        NativeHostInbound::Rpc {
            line: json!({ "type": "panel_status" }).to_string(),
        },
    ]);
    let mut out_buf = Vec::new();
    host.run_loop(&mut std::io::Cursor::new(benign_open), &mut out_buf)
        .await
        .expect("benign open port rpc + ping");

    let mut out_reader = std::io::Cursor::new(out_buf);
    let mut frames = Vec::new();
    while let Some(raw) = read_native_frame(&mut out_reader, MAX_NATIVE_MESSAGE_BYTES)
        .await
        .expect("read outbound frame")
    {
        frames.push(serde_json::from_slice::<NativeHostOutbound>(&raw).expect("decode outbound"));
    }
    assert_eq!(frames.len(), 3);
    assert!(matches!(frames[0], NativeHostOutbound::Ready { .. }));
    match &frames[1] {
        NativeHostOutbound::Rpc { line } => {
            let ack: Value = serde_json::from_str(line).expect("parse panel_ack");
            assert_eq!(ack["type"], "panel_ack");
            assert_eq!(ack["approval_authority"], "none");
            assert_eq!(ack["accepted"], true);
        }
        other => panic!("expected Rpc panel_ack, got {other:?}"),
    }
    assert_eq!(
        frames[2],
        NativeHostOutbound::Exit {
            code: Some(0),
            stderr: String::new(),
        }
    );
}
