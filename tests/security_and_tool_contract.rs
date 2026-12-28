//! Security boundary, capability-grant, tab-group ownership, redaction, `R16`, and
//! `BrowserRelayTool` end-to-end contract tests (`CS-84`).

use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_contracts::{
    BranchId, CapabilitySpec, FsConstraints, LogicalCallId, NetworkProtocol, RedirectPolicy,
    RelativeResourcePath, ResourceHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_browser_relay::{
    BROWSER_RELAY_TOOL_ID, BrowserRelayConfig, BrowserRelayTool, DownloadOwner, GifFrameInput,
    MODULE_ID, PanelCallOp, REDACTED_PLACEHOLDER, RELAY_CAPABILITY_HANDLE, RelayBridge,
    RelayDownloadItem, RelayDownloadState, RelayError, RelayPolicy, RelayProtocolMessage,
    TabSnapshot, build_rpc_server, handshake_info, module_manifest_toml,
};
use oms_wire::WireLimits;
use serde_json::{Value, json};
use tempfile::TempDir;

fn dummy_context() -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unit test")),
        progress: ProgressReporter::noop(LogicalCallId::new(1)),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn make_invocation(args: Value, granted: Vec<CapabilitySpec>) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(1),
        tool_id: BROWSER_RELAY_TOOL_ID.to_owned(),
        arguments_json: args,
        session_id: SessionId::new(1),
        branch_id: BranchId::new(1),
        turn_id: TurnId::new(1),
        binding: None,
        granted_capabilities: granted,
    }
}

fn relay_control_grant() -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(RELAY_CAPABILITY_HANDLE).unwrap()],
        allow_network: false,
    }
}

fn https_origin_grant(origin: &str) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin: origin.to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    }
}

fn fs_write_grant(subpath: &str, max_bytes: u64) -> CapabilitySpec {
    CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: Some(RelativeResourcePath::parse(subpath).unwrap()),
        max_write_bytes: Some(max_bytes),
    }
}

fn oms_tab(tab_id: u64, url: &str) -> TabSnapshot {
    TabSnapshot {
        tab_id,
        url: url.to_owned(),
        title: format!("Tab {tab_id}"),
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

async fn seed_hello(tool: &BrowserRelayTool, tabs: Vec<TabSnapshot>) {
    let mut bridge = tool.bridge().lock().await;
    bridge
        .handle_extension_message(RelayProtocolMessage::Hello {
            user_agent: "Mozilla/5.0 Chrome/130.0".to_owned(),
            browser_version: "Chrome/130.0".to_owned(),
            tabs,
            attached_tab_ids: Vec::new(),
            instance_id: Some("inst-1".to_owned()),
            browser_session: Some("sess-1".to_owned()),
            omp_version: Some("0.1.0".to_owned()),
            oms_build: Some("build-1".to_owned()),
        })
        .expect("hello message");
}

#[tokio::test]
async fn empty_granted_capabilities_fail_closed_across_every_tool_action() {
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());
    seed_hello(&tool, vec![oms_tab(10, "https://docs.example.com/guide")]).await;

    let payloads = [
        json!({ "action": "tabs" }),
        json!({ "action": "attach_tab", "tab_id": 10 }),
        json!({ "action": "detach_tab", "tab_id": 10 }),
        json!({ "action": "snapshot", "tab_id": 10 }),
        json!({ "action": "teach_record", "op": "status" }),
        json!({ "action": "gif_capture", "op": "stop" }),
        json!({ "action": "downloads", "op": "list" }),
    ];

    for payload in payloads {
        let err = tool
            .execute(
                make_invocation(payload.clone(), Vec::new()),
                dummy_context(),
            )
            .await
            .expect_err("empty granted_capabilities must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for {payload}, got {err:?}"
        );
    }

    // An unrelated FsRead grant must also fail closed without a relay capability.
    let unrelated = vec![CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").unwrap(),
        subpath: None,
        constraints: FsConstraints::default(),
    }];
    let err = tool
        .execute(
            make_invocation(json!({ "action": "tabs" }), unrelated),
            dummy_context(),
        )
        .await
        .expect_err("unrelated grant must not satisfy relay capability");
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn tab_group_ownership_rejects_ungrouped_foreign_group_pinned_and_discarded_tabs() {
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());

    let ungrouped = TabSnapshot {
        group_id: Some(-1),
        group_title: None,
        ..oms_tab(1, "https://app.example.com/a")
    };
    let foreign_group = TabSnapshot {
        group_id: Some(99),
        group_title: Some("Personal".to_owned()),
        ..oms_tab(2, "https://app.example.com/b")
    };
    let pinned_spoof = TabSnapshot {
        pinned: true,
        ..oms_tab(3, "https://app.example.com/c")
    };
    let discarded = TabSnapshot {
        discarded: true,
        ..oms_tab(4, "https://app.example.com/d")
    };
    let enrolled = oms_tab(5, "https://app.example.com/e");

    seed_hello(
        &tool,
        vec![ungrouped, foreign_group, pinned_spoof, discarded, enrolled],
    )
    .await;

    let grants = vec![
        relay_control_grant(),
        https_origin_grant("https://app.example.com"),
    ];

    for denied_id in [1_u64, 2, 3, 4] {
        let err = tool
            .execute(
                make_invocation(
                    json!({ "action": "attach_tab", "tab_id": denied_id }),
                    grants.clone(),
                ),
                dummy_context(),
            )
            .await
            .expect_err("ineligible tab must be denied");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for tab {denied_id}, got {err:?}"
        );
    }

    // Tab 5 is unpinned, active, enrolled in `oms`, and matches the granted origin.
    let ok = tool
        .execute(
            make_invocation(
                json!({ "action": "attach_tab", "tab_id": 5 }),
                grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect("enrolled tab in oms group must attach");
    assert!(!ok.is_error);

    // Dragging tab 5 out of the `oms` group immediately revokes attachment.
    {
        let mut bridge = tool.bridge().lock().await;
        let moved_out = TabSnapshot {
            group_id: Some(-1),
            group_title: None,
            ..oms_tab(5, "https://app.example.com/e")
        };
        bridge
            .handle_extension_message(RelayProtocolMessage::TabUpdated { tab: moved_out })
            .expect("tab update");
        assert!(!bridge.ownership().is_attached(5));
        assert!(
            !bridge.drain_outbound().is_empty(),
            "revoking ownership must queue a Detach RPC"
        );
    }

    let after_revoke = tool
        .execute(
            make_invocation(json!({ "action": "snapshot", "tab_id": 5 }), grants),
            dummy_context(),
        )
        .await
        .expect_err("snapshot after leaving oms group must fail closed");
    assert!(matches!(after_revoke, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn forbidden_schemes_and_cloud_metadata_or_link_local_origins_fail_closed() {
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());

    let hostile_urls = [
        "chrome://settings/passwords",
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/panel.html",
        "file:///etc/passwd",
        "devtools://devtools/bundled/inspector.html",
        "javascript:alert(document.cookie)",
        "data:text/html,<script>alert(1)</script>",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://192.0.0.192/opc/v2/instance/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]/status",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://127.0.0.1:9222/json",
        "http://10.0.0.1/admin",
        "https://user:pass@app.example.com/secret",
    ];

    let mut tabs = Vec::new();
    for (idx, url) in hostile_urls.iter().enumerate() {
        tabs.push(oms_tab(100 + idx as u64, url));
    }
    tabs.push(oms_tab(500, "https://safe.example.com/dashboard"));
    seed_hello(&tool, tabs).await;

    let grants = vec![
        relay_control_grant(),
        https_origin_grant("https://safe.example.com"),
        CapabilitySpec::NetworkConnect {
            origin: "http://169.254.169.254".to_owned(),
            protocol: NetworkProtocol::Http,
            redirect_policy: RedirectPolicy::DenyAll,
        },
    ];

    // Listing visible tabs hides ALL hostile/internal tabs and exposes only `safe.example.com`.
    let listed = tool
        .execute(
            make_invocation(json!({ "action": "tabs" }), grants.clone()),
            dummy_context(),
        )
        .await
        .expect("list tabs");
    let visible = listed.details_json["tabs"].as_array().expect("tabs array");
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0]["tab"]["tab_id"], 500);

    // Every hostile tab fails closed on attach_tab even when enrolled in the `oms` group.
    for (idx, url) in hostile_urls.iter().enumerate() {
        let tab_id = 100 + idx as u64;
        let err = tool
            .execute(
                make_invocation(
                    json!({ "action": "attach_tab", "tab_id": tab_id }),
                    grants.clone(),
                ),
                dummy_context(),
            )
            .await
            .expect_err("hostile URL must fail closed");
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for `{url}`, got {err:?}"
        );
    }

    // Ungranted public origin also fails closed.
    let ungranted_err = tool
        .execute(
            make_invocation(
                json!({ "action": "attach_tab", "tab_id": 500 }),
                vec![relay_control_grant()],
            ),
            dummy_context(),
        )
        .await
        .expect_err("ungranted origin must be denied");
    assert!(matches!(ungranted_err, SdkError::CapabilityDenied(_)));
}

#[test]
fn side_panel_cannot_approve_host_tool_grants_under_r16() {
    let mut bridge = RelayBridge::new(RelayPolicy::new());

    let approval_attempts = [
        RelayProtocolMessage::PanelCall {
            id: 1,
            call: PanelCallOp::Custom {
                name: "approve_tool".to_owned(),
                payload: json!({ "approval_id": "req-1" }),
            },
        },
        RelayProtocolMessage::PanelCall {
            id: 2,
            call: PanelCallOp::Custom {
                name: "panel_sync".to_owned(),
                payload: json!({ "nested": { "approval_decision": "approved_once" } }),
            },
        },
        RelayProtocolMessage::PanelCall {
            id: 3,
            call: PanelCallOp::Custom {
                name: "grant_capability".to_owned(),
                payload: json!({ "cap": "fs_write" }),
            },
        },
    ];

    for attempt in approval_attempts {
        let err = bridge
            .handle_extension_message(attempt)
            .expect_err("R16 must block side-panel host approvals");
        assert!(
            matches!(err, RelayError::ApprovalAuthorityViolation(_)),
            "expected ApprovalAuthorityViolation, got {err:?}"
        );
    }

    // Benign read-only panel calls succeed and explicitly declare `approval_authority: none`.
    let reply = bridge
        .handle_extension_message(RelayProtocolMessage::PanelCall {
            id: 4,
            call: PanelCallOp::CollabHosts,
        })
        .expect("read-only panel call allowed")
        .expect("call result emitted");
    match &reply {
        RelayProtocolMessage::CallResult {
            id,
            ok,
            result: Some(res),
            error: None,
        } => {
            assert_eq!(*id, 4);
            assert!(*ok);
            assert_eq!(res["approval_authority"], "none");
        }
        other => panic!("expected CallResult with approval_authority=none, got {other:?}"),
    }
    // Diagnostic JSON redaction conservatively scrubs any key containing `auth`.
    assert_eq!(
        reply.redacted_diagnostic_json()["result"]["approval_authority"],
        REDACTED_PLACEHOLDER
    );
}

#[tokio::test]
async fn snapshot_teach_and_downloads_redact_cookies_authorization_and_storage_tokens() {
    let workdir = TempDir::new().expect("temp workspace");
    let config = BrowserRelayConfig::new()
        .with_workspace_root(workdir.path())
        .with_download_dir(workdir.path());
    let tool = BrowserRelayTool::new(config);

    let secret_url = "https://portal.example.com/cb?page=1&api_key=sk-test-secret-0123456789#access_token=frag-jwt-secret";
    seed_hello(&tool, vec![oms_tab(42, secret_url)]).await;

    let grants = vec![
        relay_control_grant(),
        https_origin_grant("https://portal.example.com"),
    ];

    tool.execute(
        make_invocation(
            json!({ "action": "attach_tab", "tab_id": 42 }),
            grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("attach");

    // Feed extension snapshot data containing cookies, Authorization header, and storage token.
    {
        let mut bridge = tool.bridge().lock().await;
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_owned(),
            "Bearer sk-test-bearer-0123456789".to_owned(),
        );
        headers.insert("Cookie".to_owned(), "sid=super-secret-cookie".to_owned());
        headers.insert("Content-Type".to_owned(), "text/html".to_owned());

        let mut storage = BTreeMap::new();
        storage.insert(
            "auth_token".to_owned(),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature12345".to_owned(),
        );
        storage.insert("theme".to_owned(), "dark".to_owned());

        let mut cookies = BTreeMap::new();
        cookies.insert("session_id".to_owned(), "raw-cookie-val-999".to_owned());

        bridge
            .handle_extension_message(RelayProtocolMessage::TabSnapshotData {
                tab_id: 42,
                aria_tree: "heading Authorization: Bearer sk-test-inline-0123456789".to_owned(),
                headers,
                storage,
                cookies,
            })
            .expect("ingest snapshot");
    }

    let snap = tool
        .execute(
            make_invocation(
                json!({ "action": "snapshot", "tab_id": 42 }),
                grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect("snapshot");
    let rendered = snap.details_json.to_string();
    for secret in [
        "sk-test-secret-0123456789",
        "frag-jwt-secret",
        "sk-test-bearer-0123456789",
        "super-secret-cookie",
        "eyJhbGciOiJIUzI1NiJ9",
        "raw-cookie-val-999",
        "sk-test-inline-0123456789",
    ] {
        assert!(
            !rendered.contains(secret),
            "snapshot leaked `{secret}`: {rendered}"
        );
    }
    assert_eq!(
        snap.details_json["headers"]["Authorization"],
        REDACTED_PLACEHOLDER
    );
    assert_eq!(
        snap.details_json["cookies"]["session_id"],
        REDACTED_PLACEHOLDER
    );
    assert_eq!(snap.details_json["storage"]["theme"], "dark");

    // Teach record redacts secret token values and URLs.
    tool.execute(
        make_invocation(
            json!({ "action": "teach_record", "op": "start", "tab_id": 42 }),
            grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("teach start");
    tool.execute(
        make_invocation(
            json!({
                "action": "teach_record",
                "op": "record_step",
                "tab_id": 42,
                "step_kind": "input",
                "url": secret_url,
                "selector": "#token-box",
                "value": "Bearer sk-test-teach-9876543210"
            }),
            grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("teach step");
    let stopped = tool
        .execute(
            make_invocation(
                json!({ "action": "teach_record", "op": "stop" }),
                grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect("teach stop");
    let teach_json = stopped.details_json.to_string();
    assert!(!teach_json.contains("sk-test-teach-9876543210"));
    assert!(!teach_json.contains("sk-test-secret-0123456789"));
    assert_eq!(stopped.details_json["step_count"], 1);

    // Download attribution confines filenames and redacts URLs.
    let dl_item = RelayDownloadItem {
        id: 7,
        url: "https://portal.example.com/export.csv?sig=secret-sig-val".to_owned(),
        final_url: "https://portal.example.com/export.csv?sig=secret-sig-val".to_owned(),
        referrer: secret_url.to_owned(),
        filename: "/tmp/../../etc/evil.csv".to_owned(),
        suggested_filename: Some("../../.git/config".to_owned()),
        confined_path: None,
        mime: "text/csv".to_owned(),
        total_bytes: Some(128),
        bytes_received: 128,
        state: RelayDownloadState::Complete,
        error: None,
        attributed_tab_id: None,
    };
    let attributed = tool
        .execute(
            make_invocation(
                json!({
                    "action": "downloads",
                    "op": "attribute",
                    "tab_id": 42,
                    "download": dl_item
                }),
                grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect("attribute download");
    assert_eq!(
        attributed.details_json["owner"],
        serde_json::to_value(DownloadOwner::Tab { tab_id: 42 }).unwrap()
    );
    let dl_rendered = attributed.details_json.to_string();
    assert!(!dl_rendered.contains("secret-sig-val"));
    let confined = attributed.details_json["download"]["confined_path"]
        .as_str()
        .expect("confined path");
    assert!(!confined.contains(".."));
}

#[tokio::test]
async fn gif_capture_encodes_valid_gif89a_and_enforces_fs_write_confinement() {
    let workdir = TempDir::new().expect("temp workspace");
    let config = BrowserRelayConfig::new().with_workspace_root(workdir.path());
    let tool = BrowserRelayTool::new(config);
    seed_hello(&tool, vec![oms_tab(11, "https://demo.example.com/app")]).await;

    let base_grants = vec![
        relay_control_grant(),
        https_origin_grant("https://demo.example.com"),
    ];

    tool.execute(
        make_invocation(
            json!({ "action": "attach_tab", "tab_id": 11 }),
            base_grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("attach");

    tool.execute(
        make_invocation(
            json!({ "action": "gif_capture", "op": "start", "tab_id": 11 }),
            base_grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("gif start");

    // 4x4 solid RGB frame (4 * 4 * 3 = 48 bytes).
    let rgb = [0x22_u8, 0x88, 0xCC].repeat(16);
    let frame = GifFrameInput {
        width: 4,
        height: 4,
        delay_cs: 10,
        caption: Some("frame 1".to_owned()),
        rgb_base64: STANDARD.encode(&rgb),
    };
    tool.execute(
        make_invocation(
            json!({
                "action": "gif_capture",
                "op": "add_frame",
                "tab_id": 11,
                "frame": frame
            }),
            base_grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("add frame");

    // Exporting to workspace without FsWrite capability fails closed.
    let denied = tool
        .execute(
            make_invocation(
                json!({
                    "action": "gif_capture",
                    "op": "export",
                    "save_path": "captures/demo.gif"
                }),
                base_grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect_err("export without FsWrite must fail closed");
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));

    // Exporting with traversal path `../escape.gif` fails closed even with FsWrite.
    let mut grants_with_write = base_grants;
    grants_with_write.push(fs_write_grant("captures", 1024 * 1024));
    let escaped = tool
        .execute(
            make_invocation(
                json!({
                    "action": "gif_capture",
                    "op": "export",
                    "save_path": "../escape.gif"
                }),
                grants_with_write.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect_err("path traversal must fail closed");
    assert!(matches!(escaped, SdkError::InvalidArgument(_)));

    // Exporting inside granted workspace subdir succeeds and writes valid GIF89a bytes.
    std::fs::create_dir_all(workdir.path().join("captures")).expect("create captures dir");
    let exported = tool
        .execute(
            make_invocation(
                json!({
                    "action": "gif_capture",
                    "op": "export",
                    "save_path": "captures/demo.gif"
                }),
                grants_with_write,
            ),
            dummy_context(),
        )
        .await
        .expect("export gif");
    assert_eq!(exported.details_json["frame_count"], 1);
    let gif_bytes = std::fs::read(workdir.path().join("captures/demo.gif")).expect("read gif");
    assert!(gif_bytes.starts_with(b"GIF89a"));
    assert_eq!(gif_bytes.last(), Some(&0x3B));
}

#[test]
fn rpc_server_and_module_manifest_advertise_confined_native_identity() {
    let manifest = module_manifest_toml();
    assert!(manifest.contains("module_id = \"oms/tool-browser-relay\""));
    assert!(manifest.contains("trust_class = \"confined_native\""));

    let info = handshake_info(&WireLimits::default());
    assert_eq!(info.module_id, MODULE_ID);

    let _server = build_rpc_server(BrowserRelayConfig::new());
}

#[tokio::test]
async fn cross_origin_or_internal_navigation_auto_revokes_attached_tab() {
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());
    seed_hello(&tool, vec![oms_tab(21, "https://app.example.com/start")]).await;

    let grants = vec![
        relay_control_grant(),
        https_origin_grant("https://app.example.com"),
    ];
    tool.execute(
        make_invocation(
            json!({ "action": "attach_tab", "tab_id": 21 }),
            grants.clone(),
        ),
        dummy_context(),
    )
    .await
    .expect("attach");

    // Tab navigates cross-origin while remaining in the `oms` tab group.
    {
        let mut bridge = tool.bridge().lock().await;
        let _ = bridge.drain_outbound();
        let moved_origin = oms_tab(21, "https://evil.example.org/phish");
        bridge
            .handle_extension_message(RelayProtocolMessage::TabUpdated { tab: moved_origin })
            .expect("tab update");
        assert!(!bridge.ownership().is_attached(21));
        assert_eq!(bridge.drain_outbound().len(), 1);
    }

    let denied = tool
        .execute(
            make_invocation(json!({ "action": "snapshot", "tab_id": 21 }), grants),
            dummy_context(),
        )
        .await
        .expect_err("snapshot must fail after cross-origin navigation");
    assert!(matches!(denied, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn download_attribution_follows_opener_lineage_and_refuses_ambiguous_origins() {
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());
    let tab_a = oms_tab(1, "https://files.example.com/a");
    let tab_b = oms_tab(2, "https://files.example.com/b");
    let popup_from_a = TabSnapshot {
        opener_tab_id: Some(1),
        group_id: Some(-1),
        group_title: None,
        ..oms_tab(3, "https://cdn.example.com/dl")
    };
    seed_hello(&tool, vec![tab_a, tab_b, popup_from_a]).await;

    let grants = vec![
        relay_control_grant(),
        https_origin_grant("https://files.example.com"),
    ];
    for tab_id in [1_u64, 2] {
        tool.execute(
            make_invocation(
                json!({ "action": "attach_tab", "tab_id": tab_id }),
                grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect("attach");
    }

    // Popup (tab 3) opened by driven tab 1 attributes cleanly via opener lineage to tab 1.
    let popup_dl = RelayDownloadItem {
        id: 50,
        url: "https://cdn.example.com/report.pdf".to_owned(),
        final_url: "https://cdn.example.com/report.pdf".to_owned(),
        referrer: String::new(),
        filename: "report.pdf".to_owned(),
        suggested_filename: Some("report.pdf".to_owned()),
        confined_path: None,
        mime: "application/pdf".to_owned(),
        total_bytes: Some(512),
        bytes_received: 512,
        state: RelayDownloadState::Complete,
        error: None,
        attributed_tab_id: None,
    };
    let res_popup = tool
        .execute(
            make_invocation(
                json!({
                    "action": "downloads",
                    "op": "attribute",
                    "tab_id": 3,
                    "download": popup_dl
                }),
                grants.clone(),
            ),
            dummy_context(),
        )
        .await
        .expect("popup download attribution");
    assert_eq!(
        res_popup.details_json["owner"],
        serde_json::to_value(DownloadOwner::Tab { tab_id: 1 }).unwrap()
    );

    // Unreported download matching BOTH armed tabs 1 and 2 on `files.example.com` is Ambiguous.
    let ambiguous_dl = RelayDownloadItem {
        id: 51,
        url: "https://files.example.com/bundle.zip".to_owned(),
        final_url: "https://files.example.com/bundle.zip".to_owned(),
        referrer: "https://files.example.com/".to_owned(),
        filename: "bundle.zip".to_owned(),
        suggested_filename: Some("bundle.zip".to_owned()),
        confined_path: None,
        mime: "application/zip".to_owned(),
        total_bytes: Some(1024),
        bytes_received: 1024,
        state: RelayDownloadState::Complete,
        error: None,
        attributed_tab_id: None,
    };
    let res_ambiguous = tool
        .execute(
            make_invocation(
                json!({
                    "action": "downloads",
                    "op": "attribute",
                    "download": ambiguous_dl
                }),
                grants,
            ),
            dummy_context(),
        )
        .await
        .expect("ambiguous download attribution");
    assert_eq!(
        res_ambiguous.details_json["owner"],
        serde_json::to_value(DownloadOwner::Ambiguous {
            tab_ids: vec![1, 2],
        })
        .unwrap()
    );
}

#[tokio::test]
async fn invocation_capabilities_and_cancellation_behave_fail_closed() {
    let tool = BrowserRelayTool::new(BrowserRelayConfig::new());
    seed_hello(
        &tool,
        vec![
            oms_tab(7, "https://docs.example.com/api"),
            oms_tab(8, "chrome://extensions"),
        ],
    )
    .await;

    let caps = tool
        .invocation_capabilities(&json!({ "action": "attach_tab", "tab_id": 7 }))
        .expect("valid attach_tab capabilities");
    assert!(caps.iter().any(|cap| matches!(
        cap,
        CapabilitySpec::NetworkConnect {
            origin,
            protocol: NetworkProtocol::Https,
            ..
        } if origin == "https://docs.example.com"
    )));

    let gif_caps = tool
        .invocation_capabilities(&json!({
            "action": "gif_capture",
            "op": "export",
            "tab_id": 7,
            "save_path": "out/run.gif"
        }))
        .expect("gif export capabilities");
    assert!(
        gif_caps
            .iter()
            .any(|cap| matches!(cap, CapabilitySpec::FsWrite { .. }))
    );

    assert!(
        tool.invocation_capabilities(&json!({ "action": "attach_tab", "tab_id": 8 }))
            .is_err(),
        "chrome:// tab must fail closed during pre-flight invocation_capabilities"
    );

    let footprint = tool
        .invocation_footprint(&json!({ "action": "attach_tab", "tab_id": 7 }))
        .expect("tab footprint");
    assert_eq!(footprint.exclusive_lock_keys, vec!["browser-relay-tab:7"]);

    // Pre-cancelled signal returns SdkError::Cancelled before execution.
    let (tx, signal) = CancelSignal::channel();
    tx.send(true).expect("cancel");
    let ctx = ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unit test")),
        progress: ProgressReporter::noop(LogicalCallId::new(2)),
        cancel: signal,
        earlier_settled: EarlierSettled::default(),
    };
    let err = tool
        .execute(
            make_invocation(json!({ "action": "tabs" }), vec![relay_control_grant()]),
            ctx,
        )
        .await
        .expect_err("cancelled call must fail");
    assert!(matches!(err, SdkError::Cancelled(_)));
}
