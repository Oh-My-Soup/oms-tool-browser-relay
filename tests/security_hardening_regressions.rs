//! Regression tests covering freeform secret redaction bypasses, terminal escape sanitization,
//! relay endpoint & `RedirectPolicy::DenyAll` enforcement, Teredo IPv6 SSRF blocking, and
//! bounded snapshot metadata maps (`CS-34`, `CS-37`, `CS-55`, `CS-84`).

use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_contracts::{
    BranchId, CapabilitySpec, LogicalCallId, NetworkProtocol, RedirectPolicy, ResourceHandleId,
    SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, Tool as _,
    ToolExecutionContext,
};
use oms_tool_browser_relay::{
    BROWSER_RELAY_TOOL_ID, BrowserRelayConfig, BrowserRelayTool, DownloadOwner, GifFrameInput,
    MAX_SNAPSHOT_KEY_BYTES, MAX_SNAPSHOT_MAP_ENTRIES, MAX_SNAPSHOT_VALUE_BYTES,
    REDACTED_PLACEHOLDER, RELAY_CAPABILITY_HANDLE, RelayBridge, RelayDownloadItem,
    RelayDownloadState, RelayError, RelayPolicy, RelayProtocolMessage, TabContentSnapshot,
    TabSnapshot, TeachStep, TeachStepKind, redact_freeform_text, validate_relay_url,
};
use serde_json::json;

fn enrolled_tab(tab_id: u64, url: &str, title: &str) -> TabSnapshot {
    TabSnapshot {
        tab_id,
        url: url.to_owned(),
        title: title.to_owned(),
        active: true,
        discarded: false,
        window_id: 1,
        pinned: false,
        group_id: Some(7),
        group_title: Some("oms".to_owned()),
        opener_tab_id: None,
        status: Some("complete".to_owned()),
    }
}

#[test]
fn freeform_redaction_blocks_double_space_tab_json_bypasses_and_strips_terminal_escapes() {
    let cases = [
        ("Bearer  sk-secret-double-space", "sk-secret-double-space"),
        ("Bearer\topaque-tab-token", "opaque-tab-token"),
        ("Basic   dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
        (
            r#"{"api_key":"sk-ant-secret1234567890"}"#,
            "sk-ant-secret1234567890",
        ),
        (
            r#"{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature12345"}"#,
            "eyJhbGciOiJIUzI1NiJ9",
        ),
        (
            r#"{"note":"sk-ant-unkeyed1234567890"}"#,
            "sk-ant-unkeyed1234567890",
        ),
        (
            r#"prefix {"cookie": "sid=top-secret-val", "ok": "visible"} suffix"#,
            "top-secret-val",
        ),
    ];

    for (raw, secret) in cases {
        let scrubbed = redact_freeform_text(raw);
        assert!(
            !scrubbed.contains(secret),
            "redaction bypassed for `{raw}`: leaked `{secret}` in `{scrubbed}`"
        );
        assert!(
            scrubbed.contains(REDACTED_PLACEHOLDER),
            "expected redaction marker in `{scrubbed}` for `{raw}`"
        );
    }

    // Terminal escape sequences (ANSI CSI, OSC 8 hyperlink, C1, Unicode bidi overrides) are
    // stripped across TabSnapshot.title, TabContentSnapshot.aria_tree, and TeachStep fields.
    let raw_escape = "\x1b[31mRed\x1b[0m \x1b]8;;https://evil.example\x07Click\x1b\\ \u{202E}spoof";
    let tab = enrolled_tab(1, "https://app.example.com/home", raw_escape).redacted();
    assert!(!tab.title.contains('\x1b'));
    assert!(!tab.title.contains('\u{202E}'));
    assert_eq!(tab.title, "Red Click spoof");

    let snap = TabContentSnapshot {
        tab: tab.clone(),
        authorized_origin: "https://app.example.com".to_owned(),
        aria_tree: format!("{raw_escape} Bearer  secret-tok-999"),
        headers: BTreeMap::new(),
        storage: BTreeMap::new(),
        cookies: BTreeMap::new(),
        captured_at_unix_ms: 1,
    }
    .redacted();
    assert!(!snap.aria_tree.contains('\x1b'));
    assert!(!snap.aria_tree.contains('\u{202E}'));
    assert!(!snap.aria_tree.contains("secret-tok-999"));

    let step = TeachStep {
        seq: 1,
        kind: TeachStepKind::Input,
        tab_id: 1,
        url: Some("https://app.example.com/form?token=url-secret".to_owned()),
        selector: Some(format!("#btn{raw_escape}")),
        label: Some(raw_escape.to_owned()),
        value: Some(r#"{"api_key":"sk-ant-teach-secret12345"}"#.to_owned()),
        timestamp_unix_ms: 1,
    }
    .redacted();
    assert!(!step.selector.as_deref().unwrap().contains('\x1b'));
    assert!(!step.selector.as_deref().unwrap().contains('\u{202E}'));
    assert!(!step.label.as_deref().unwrap().contains('\x1b'));
    assert!(
        !step
            .value
            .as_deref()
            .unwrap()
            .contains("sk-ant-teach-secret12345")
    );
    assert!(!step.url.as_deref().unwrap().contains("url-secret"));
}

#[test]
fn authorize_relay_access_rejects_non_loopback_malformed_and_non_deny_all_grants() {
    let policy = RelayPolicy::new();
    let spawn_grant = vec![CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(RELAY_CAPABILITY_HANDLE).unwrap()],
        allow_network: false,
    }];
    let loopback_deny_all = vec![CapabilitySpec::NetworkConnect {
        origin: "http://127.0.0.1:9444".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    }];
    let loopback_same_origin = vec![CapabilitySpec::NetworkConnect {
        origin: "http://127.0.0.1:9444".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    }];
    let loopback_allow_listed = vec![CapabilitySpec::NetworkConnect {
        origin: "http://127.0.0.1:9444".to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::AllowListedOrigins {
            origins: vec!["http://127.0.0.1:9444".to_owned()],
        },
    }];

    // Non-loopback or malformed relay_endpoint fails closed even with ProcessSpawn or valid grant.
    for bad_endpoint in [
        "https://evil.example:9444",
        "http://169.254.169.254:80",
        "not a valid url",
        "",
        "http://user:pass@127.0.0.1:9444",
    ] {
        assert!(
            matches!(
                policy.authorize_relay_access(bad_endpoint, &spawn_grant),
                Err(RelayError::CapabilityDenied(_))
            ),
            "ProcessSpawn must not permit non-loopback/malformed endpoint `{bad_endpoint}`"
        );
        assert!(
            matches!(
                policy.authorize_relay_access(bad_endpoint, &loopback_deny_all),
                Err(RelayError::CapabilityDenied(_))
            ),
            "NetworkConnect must not permit non-loopback/malformed endpoint `{bad_endpoint}`"
        );
    }

    // Non-DenyAll redirect policies fail closed on the relay control channel.
    assert!(matches!(
        policy.authorize_relay_access("http://127.0.0.1:9444", &loopback_same_origin),
        Err(RelayError::CapabilityDenied(_))
    ));
    assert!(matches!(
        policy.authorize_relay_access("http://127.0.0.1:9444", &loopback_allow_listed),
        Err(RelayError::CapabilityDenied(_))
    ));

    // Exact loopback endpoint + RedirectPolicy::DenyAll (or ProcessSpawn) succeeds.
    assert!(
        policy
            .authorize_relay_access("http://127.0.0.1:9444", &loopback_deny_all)
            .is_ok()
    );
    assert!(
        policy
            .authorize_relay_access("http://127.0.0.1:9444", &spawn_grant)
            .is_ok()
    );
    // Port mismatch on concrete endpoint fails closed.
    assert!(matches!(
        policy.authorize_relay_access("http://127.0.0.1:9555", &loopback_deny_all),
        Err(RelayError::CapabilityDenied(_))
    ));
}

#[test]
fn teredo_ipv6_embedded_metadata_loopback_and_private_addresses_fail_closed() {
    let teredo_urls = [
        // Client IPv4 = !0x5601:!0x5601 = 169.254.169.254 (AWS/GCP/Azure IMDS).
        "http://[2001:0:4136:e378:8000:63bf:5601:5601]/latest/meta-data/",
        // Client IPv4 = !0x80ff:!0xfffe = 127.0.0.1 (loopback).
        "http://[2001:0:4136:e378:8000:63bf:80ff:fffe]/admin",
        // Client IPv4 = !0xf5ff:!0xfffe = 10.0.0.1 (RFC1918 private).
        "http://[2001:0:4136:e378:8000:63bf:f5ff:fffe]/internal",
        // Server IPv4 = 169.254.169.254 (seg2=0xa9fe, seg3=0xa9fe).
        "http://[2001:0:a9fe:a9fe:8000:63bf:fefe:fefe]/",
    ];

    for url in teredo_urls {
        let err = validate_relay_url(url, false, false)
            .expect_err("Teredo IPv6 embedding blocked IPv4 must fail closed");
        assert!(
            matches!(err, RelayError::SsrfBlocked { .. }),
            "expected SsrfBlocked for `{url}`, got {err:?}"
        );
    }

    // Teredo targeting IMDS remains blocked even if loopback and private networks are opted in.
    assert!(matches!(
        validate_relay_url(
            "http://[2001:0:4136:e378:8000:63bf:5601:5601]/latest/meta-data/",
            true,
            true
        ),
        Err(RelayError::SsrfBlocked { .. })
    ));
}

#[test]
fn tab_snapshot_data_enforces_map_entry_and_key_value_byte_bounds() {
    let mut bridge = RelayBridge::new(RelayPolicy::new());
    bridge
        .handle_extension_message(RelayProtocolMessage::Hello {
            user_agent: "Chrome/130".to_owned(),
            browser_version: "130.0".to_owned(),
            tabs: vec![enrolled_tab(
                10,
                "https://app.example.com/page",
                "Example Page",
            )],
            attached_tab_ids: Vec::new(),
            instance_id: None,
            browser_session: None,
            omp_version: None,
            oms_build: None,
        })
        .expect("hello");

    let grants = vec![
        CapabilitySpec::NetworkConnect {
            origin: "http://127.0.0.1:0".to_owned(),
            protocol: NetworkProtocol::Tcp,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::NetworkConnect {
            origin: "https://app.example.com".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::SameOriginOnly,
        },
    ];
    bridge
        .attach_tab(10, "http://127.0.0.1:0", &grants)
        .expect("attach");

    // Exceeding MAX_SNAPSHOT_MAP_ENTRIES fails closed on headers, storage, and cookies.
    let mut huge_map = BTreeMap::new();
    for idx in 0..=MAX_SNAPSHOT_MAP_ENTRIES {
        huge_map.insert(format!("k-{idx}"), "v".to_owned());
    }

    for (headers, storage, cookies, expected_resource) in [
        (
            huge_map.clone(),
            BTreeMap::new(),
            BTreeMap::new(),
            "snapshot_headers",
        ),
        (
            BTreeMap::new(),
            huge_map.clone(),
            BTreeMap::new(),
            "snapshot_storage",
        ),
        (
            BTreeMap::new(),
            BTreeMap::new(),
            huge_map,
            "snapshot_cookies",
        ),
    ] {
        let err = bridge
            .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
                tab_id: 10,
                aria_tree: "document".to_owned(),
                headers,
                storage,
                cookies,
            })
            .expect_err("oversized snapshot map must fail closed");
        assert_eq!(
            err,
            RelayError::LimitExceeded {
                resource: expected_resource,
                limit: MAX_SNAPSHOT_MAP_ENTRIES,
            }
        );
    }

    // Oversized individual keys and values are truncated cleanly within bounds.
    let mut big_entry = BTreeMap::new();
    big_entry.insert(
        "h".repeat(MAX_SNAPSHOT_KEY_BYTES + 100),
        "v".repeat(MAX_SNAPSHOT_VALUE_BYTES + 100),
    );
    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 10,
            aria_tree: "document".to_owned(),
            headers: big_entry,
            storage: BTreeMap::new(),
            cookies: BTreeMap::new(),
        })
        .expect("bounded map accepted");

    let snap = bridge
        .snapshot_tab(10, "http://127.0.0.1:0", &grants)
        .expect("snapshot");
    let (key, val) = snap.headers.iter().next().expect("one header");
    assert!(key.len() <= MAX_SNAPSHOT_KEY_BYTES + "…".len());
    assert!(val.len() <= MAX_SNAPSHOT_VALUE_BYTES + "…".len());
}

#[tokio::test]
async fn cross_origin_navigation_and_detach_clear_cached_snapshots_without_relabeling() {
    let origin_a = "https://origin-a.example.com";
    let origin_b = "https://origin-b.example.com";
    let relay_endpoint = "http://127.0.0.1:0";
    let relay_grant = CapabilitySpec::NetworkConnect {
        origin: relay_endpoint.to_owned(),
        protocol: NetworkProtocol::Tcp,
        redirect_policy: RedirectPolicy::DenyAll,
    };
    let grant_a = CapabilitySpec::NetworkConnect {
        origin: origin_a.to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    };
    let grant_b = CapabilitySpec::NetworkConnect {
        origin: origin_b.to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    };
    let grants_both = vec![relay_grant.clone(), grant_a.clone(), grant_b.clone()];
    let grants_b_only = vec![relay_grant.clone(), grant_b];

    let mut bridge = RelayBridge::new(RelayPolicy::new());
    bridge
        .handle_extension_message(RelayProtocolMessage::Hello {
            user_agent: "Chrome/130".to_owned(),
            browser_version: "130.0".to_owned(),
            tabs: vec![enrolled_tab(
                42,
                "https://origin-a.example.com/private",
                "Origin A Account",
            )],
            attached_tab_ids: Vec::new(),
            instance_id: None,
            browser_session: None,
            omp_version: None,
            oms_build: None,
        })
        .expect("hello");

    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("attach on origin A");

    let mut headers_a = BTreeMap::new();
    headers_a.insert("X-Origin-Marker".to_owned(), "origin-a-header".to_owned());
    let mut storage_a = BTreeMap::new();
    storage_a.insert("account_label".to_owned(), "origin-a-storage".to_owned());
    let mut cookies_a = BTreeMap::new();
    cookies_a.insert("origin_a_cookie".to_owned(), "secret-a".to_owned());

    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 42,
            aria_tree: "main \"Origin A Private Tree\"".to_owned(),
            headers: headers_a,
            storage: storage_a,
            cookies: cookies_a,
        })
        .expect("ingest origin A snapshot");

    // Confirm origin A snapshot is served while attached on origin A.
    let snap_a = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot origin A");
    assert_eq!(snap_a.authorized_origin, origin_a);
    assert!(snap_a.aria_tree.contains("Origin A Private Tree"));
    assert_eq!(
        snap_a.headers.get("X-Origin-Marker").map(String::as_str),
        Some("origin-a-header")
    );
    assert_eq!(
        snap_a.storage.get("account_label").map(String::as_str),
        Some("origin-a-storage")
    );
    assert!(snap_a.cookies.contains_key("origin_a_cookie"));

    // 1. Cross-origin navigation A -> B revokes attachment and purges cached origin A snapshot.
    let _ = bridge.drain_outbound();
    bridge
        .handle_extension_message(RelayProtocolMessage::TabUpdated {
            tab: enrolled_tab(42, "https://origin-b.example.com/landing", "Origin B Home"),
        })
        .expect("cross-origin update");
    assert!(!bridge.ownership().is_attached(42));
    assert_eq!(bridge.drain_outbound().len(), 1);

    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("reattach on origin B");
    let snap_b = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot origin B");
    assert_eq!(snap_b.authorized_origin, origin_b);
    assert_eq!(snap_b.tab.url, "https://origin-b.example.com/landing");
    assert!(!snap_b.aria_tree.contains("Origin A Private Tree"));
    assert!(snap_b.headers.is_empty());
    assert!(snap_b.storage.is_empty());
    assert!(snap_b.cookies.is_empty());

    // 2. Explicit detach_tab clears cached snapshot before navigating B -> A and reattaching.
    let mut headers_b = BTreeMap::new();
    headers_b.insert("X-Origin-B".to_owned(), "origin-b-header".to_owned());
    let mut storage_b = BTreeMap::new();
    storage_b.insert("b_key".to_owned(), "origin-b-storage".to_owned());
    let mut cookies_b = BTreeMap::new();
    cookies_b.insert("origin_b_cookie".to_owned(), "secret-b".to_owned());
    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 42,
            aria_tree: "main \"Origin B Cached Tree\"".to_owned(),
            headers: headers_b,
            storage: storage_b,
            cookies: cookies_b,
        })
        .expect("ingest origin B snapshot");

    assert!(
        bridge
            .detach_tab(42, relay_endpoint, &grants_both)
            .expect("detach tab")
    );
    bridge
        .handle_extension_message(RelayProtocolMessage::TabUpdated {
            tab: enrolled_tab(42, "https://origin-a.example.com/fresh", "Origin A Fresh"),
        })
        .expect("navigate back to A while detached");
    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("reattach on origin A");
    let snap_a_fresh = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot origin A after detach");
    assert_eq!(snap_a_fresh.authorized_origin, origin_a);
    assert!(!snap_a_fresh.aria_tree.contains("Origin B Cached Tree"));
    assert!(snap_a_fresh.headers.is_empty());
    assert!(snap_a_fresh.storage.is_empty());
    assert!(snap_a_fresh.cookies.is_empty());

    // 3. Extension-initiated Detached event clears cached snapshot even when reattaching same origin.
    let mut cookies_stale = BTreeMap::new();
    cookies_stale.insert("stale_cookie".to_owned(), "stale-val".to_owned());
    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 42,
            aria_tree: "main \"Pre-Detach Snapshot\"".to_owned(),
            headers: BTreeMap::new(),
            storage: BTreeMap::new(),
            cookies: cookies_stale,
        })
        .expect("ingest pre-detach snapshot");
    bridge
        .handle_extension_message(RelayProtocolMessage::Detached {
            tab_id: 42,
            reason: "canceled_by_user".to_owned(),
            relay_initiated: false,
            url: None,
        })
        .expect("handle extension detached");
    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("reattach on origin A");
    let snap_after_ext_detach = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot after extension detach");
    assert!(
        !snap_after_ext_detach
            .aria_tree
            .contains("Pre-Detach Snapshot")
    );
    assert!(snap_after_ext_detach.cookies.is_empty());

    // 4. Revocation during snapshot_tab revalidation (dropped origin A grant) clears cached state.
    let mut headers_revoked = BTreeMap::new();
    headers_revoked.insert("X-Before-Revoke".to_owned(), "stale".to_owned());
    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 42,
            aria_tree: "main \"Before Grant Revoke\"".to_owned(),
            headers: headers_revoked,
            storage: BTreeMap::new(),
            cookies: BTreeMap::new(),
        })
        .expect("ingest before grant revoke");
    let revoked_err = bridge
        .snapshot_tab(42, relay_endpoint, &grants_b_only)
        .expect_err("snapshot without origin A grant must fail closed");
    assert!(matches!(revoked_err, RelayError::OriginNotGranted { .. }));
    assert!(!bridge.ownership().is_attached(42));
    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("reattach after grant restored");
    let snap_after_revoke = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot after reattach");
    assert!(!snap_after_revoke.aria_tree.contains("Before Grant Revoke"));
    assert!(snap_after_revoke.headers.is_empty());

    // 5. End-to-end BrowserRelayTool A -> B navigation never relabels or leaks origin A payload.
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());
    {
        let mut guard = tool.bridge().lock().await;
        guard
            .handle_extension_message(RelayProtocolMessage::Hello {
                user_agent: "Chrome/130".to_owned(),
                browser_version: "130.0".to_owned(),
                tabs: vec![enrolled_tab(
                    77,
                    "https://origin-a.example.com/secret",
                    "Origin A Secret",
                )],
                attached_tab_ids: Vec::new(),
                instance_id: None,
                browser_session: None,
                omp_version: None,
                oms_build: None,
            })
            .expect("tool hello");
    }
    let ctx = || ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("regression test")),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    };
    let invoke = |args| ToolInvocation {
        logical_call_id: LogicalCallId::new(1),
        tool_id: BROWSER_RELAY_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::new(1),
        branch_id: BranchId::new(1),
        turn_id: TurnId::new(1),
        binding: None,
        granted_capabilities: grants_both.clone(),
    };

    tool.execute(
        invoke(json!({ "action": "attach_tab", "tab_id": 77 })),
        ctx(),
    )
    .await
    .expect("tool attach origin A");
    {
        let mut guard = tool.bridge().lock().await;
        let mut storage = BTreeMap::new();
        storage.insert("tenant".to_owned(), "origin-a-only".to_owned());
        guard
            .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
                tab_id: 77,
                aria_tree: "region \"Origin A Tool Payload\"".to_owned(),
                headers: BTreeMap::new(),
                storage,
                cookies: BTreeMap::new(),
            })
            .expect("tool ingest snapshot A");
        guard
            .handle_extension_message(RelayProtocolMessage::TabUpdated {
                tab: enrolled_tab(77, "https://origin-b.example.com/public", "Origin B Public"),
            })
            .expect("tool navigate A -> B");
    }
    tool.execute(
        invoke(json!({ "action": "attach_tab", "tab_id": 77 })),
        ctx(),
    )
    .await
    .expect("tool reattach origin B");
    let tool_snap_b = tool
        .execute(invoke(json!({ "action": "snapshot", "tab_id": 77 })), ctx())
        .await
        .expect("tool snapshot origin B");
    assert_eq!(tool_snap_b.details_json["authorized_origin"], origin_b);
    let rendered = tool_snap_b.details_json.to_string();
    assert!(!rendered.contains("Origin A Tool Payload"));
    assert!(!rendered.contains("origin-a-only"));
    assert_eq!(tool_snap_b.details_json["storage"], json!({}));

    // 6. Reconnect Hello purges cached snapshots, stale attachments, download arming, and
    // active Teach/GIF sessions (both when the same-origin tab remains and when it vanishes).
    let mut pre_hello_headers = BTreeMap::new();
    pre_hello_headers.insert("X-Pre-Hello".to_owned(), "stale-reconnect".to_owned());
    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 42,
            aria_tree: "main \"Pre-Hello Snapshot\"".to_owned(),
            headers: pre_hello_headers,
            storage: BTreeMap::new(),
            cookies: BTreeMap::new(),
        })
        .expect("ingest pre-hello snapshot");
    bridge
        .start_teach_recording(42, relay_endpoint, &grants_both)
        .expect("start teach before hello reconnect");
    bridge
        .start_gif_capture(42, relay_endpoint, &grants_both)
        .expect("start gif before hello reconnect");
    bridge
        .handle_extension_message(RelayProtocolMessage::Busy { busy: true })
        .expect("mark busy before hello reconnect");
    assert!(bridge.ownership().is_attached(42));
    assert!(bridge.extension_busy());

    // 6a. Same-origin tab 42 stays present across Hello reconnect with attached_tab_ids: [].
    bridge
        .handle_extension_message(RelayProtocolMessage::Hello {
            user_agent: "Chrome/130".to_owned(),
            browser_version: "130.0".to_owned(),
            tabs: vec![
                enrolled_tab(42, "https://origin-a.example.com/fresh", "Origin A Fresh"),
                enrolled_tab(55, "https://origin-b.example.com/live", "Origin B Live"),
            ],
            attached_tab_ids: Vec::new(),
            instance_id: None,
            browser_session: None,
            omp_version: None,
            oms_build: None,
        })
        .expect("hello reconnect with same-origin tab");
    assert!(!bridge.ownership().is_attached(42));
    assert_eq!(bridge.ownership().attached_tab_ids(), Vec::<u64>::new());
    assert!(!bridge.extension_busy());
    assert!(matches!(
        bridge.snapshot_tab(42, relay_endpoint, &grants_both),
        Err(RelayError::TabOwnershipDenied { tab_id: 42, .. })
    ));
    let teach_after_hello = bridge
        .teach_status(relay_endpoint, &grants_both)
        .expect("teach status after hello");
    assert!(!teach_after_hello.active);
    assert_eq!(teach_after_hello.tab_id, None);
    assert!(matches!(
        bridge.handle_extension_message(RelayProtocolMessage::TeachStepEvent {
            step: TeachStep {
                seq: 1,
                kind: TeachStepKind::Click,
                tab_id: 42,
                url: Some("https://origin-a.example.com/fresh".to_owned()),
                selector: Some("#stale".to_owned()),
                label: None,
                value: None,
                timestamp_unix_ms: 1,
            },
        }),
        Err(RelayError::Conflict(_))
    ));
    let rgb = [0x11_u8, 0x22, 0x33].repeat(4);
    assert!(matches!(
        bridge.handle_extension_message(RelayProtocolMessage::GifFrameEvent {
            tab_id: 42,
            frame: GifFrameInput {
                width: 2,
                height: 2,
                delay_cs: 10,
                caption: None,
                rgb_base64: STANDARD.encode(&rgb),
            },
        }),
        Err(RelayError::Conflict(_))
    ));

    // Download referencing tab 42 after Hello must NOT attribute to stale attachment/arming.
    let post_hello_dl = RelayDownloadItem {
        id: 404,
        url: "https://origin-a.example.com/report.csv".to_owned(),
        final_url: "https://origin-a.example.com/report.csv".to_owned(),
        referrer: String::new(),
        filename: "report.csv".to_owned(),
        suggested_filename: Some("report.csv".to_owned()),
        confined_path: None,
        mime: "text/csv".to_owned(),
        total_bytes: Some(64),
        bytes_received: 64,
        state: RelayDownloadState::Complete,
        error: None,
        attributed_tab_id: None,
    };
    let (dl_item, dl_owner) = bridge
        .attribute_download(&post_hello_dl, Some(42), relay_endpoint, &grants_both)
        .expect("attribute post-hello download");
    assert_eq!(dl_item.attributed_tab_id, None);
    assert!(
        matches!(dl_owner, DownloadOwner::None { .. }),
        "stale tab 42 must not own downloads after Hello reconnect, got {dl_owner:?}"
    );

    // Live tab 55 can start Teach and GIF sessions cleanly (no Conflict lockup from old tab 42).
    bridge
        .attach_tab(55, relay_endpoint, &grants_both)
        .expect("attach live tab 55");
    bridge
        .start_teach_recording(55, relay_endpoint, &grants_both)
        .expect("start teach on tab 55");
    bridge
        .start_gif_capture(55, relay_endpoint, &grants_both)
        .expect("start gif on tab 55");
    bridge
        .stop_teach_recording(relay_endpoint, &grants_both)
        .expect("stop teach on tab 55");
    bridge
        .stop_gif_capture(relay_endpoint, &grants_both)
        .expect("stop gif on tab 55");

    // Reattaching tab 42 on same origin after Hello must not serve pre-Hello cached snapshot.
    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("reattach tab 42 after hello");
    let snap_after_hello = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot tab 42 after hello");
    assert!(!snap_after_hello.aria_tree.contains("Pre-Hello Snapshot"));
    assert_eq!(snap_after_hello.headers, BTreeMap::new());

    // 6b. Attached tab absent from Hello.tabs cannot stay attached when its ID is later reused.
    bridge
        .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
            tab_id: 42,
            aria_tree: "main \"Before Vanish\"".to_owned(),
            headers: BTreeMap::new(),
            storage: BTreeMap::new(),
            cookies: BTreeMap::new(),
        })
        .expect("ingest before vanish");
    bridge
        .start_teach_recording(42, relay_endpoint, &grants_both)
        .expect("start teach before vanish");
    bridge
        .start_gif_capture(42, relay_endpoint, &grants_both)
        .expect("start gif before vanish");
    bridge
        .handle_extension_message(RelayProtocolMessage::Hello {
            user_agent: "Chrome/130".to_owned(),
            browser_version: "130.0".to_owned(),
            tabs: Vec::new(),
            attached_tab_ids: Vec::new(),
            instance_id: None,
            browser_session: None,
            omp_version: None,
            oms_build: None,
        })
        .expect("hello reconnect with empty tab list");
    assert_eq!(bridge.ownership().attached_tab_ids(), Vec::<u64>::new());
    bridge
        .handle_extension_message(RelayProtocolMessage::TabCreated {
            tab: enrolled_tab(42, "https://origin-a.example.com/reused", "Reused Tab 42"),
        })
        .expect("reuse tab id 42");
    assert!(!bridge.ownership().is_attached(42));
    assert!(matches!(
        bridge.snapshot_tab(42, relay_endpoint, &grants_both),
        Err(RelayError::TabOwnershipDenied { tab_id: 42, .. })
    ));
    bridge
        .attach_tab(42, relay_endpoint, &grants_both)
        .expect("explicitly attach reused tab 42");
    let snap_reused = bridge
        .snapshot_tab(42, relay_endpoint, &grants_both)
        .expect("snapshot reused tab 42");
    assert!(!snap_reused.aria_tree.contains("Before Vanish"));
}
