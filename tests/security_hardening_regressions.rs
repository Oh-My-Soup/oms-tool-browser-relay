//! Regression tests covering freeform secret redaction bypasses, terminal escape sanitization,
//! relay endpoint & `RedirectPolicy::DenyAll` enforcement, Teredo IPv6 SSRF blocking, and
//! bounded snapshot metadata maps (`CS-34`, `CS-37`, `CS-55`, `CS-84`).

use std::collections::BTreeMap;

use oms_contracts::{CapabilitySpec, NetworkProtocol, RedirectPolicy, ResourceHandleId};
use oms_tool_browser_relay::{
    MAX_SNAPSHOT_KEY_BYTES, MAX_SNAPSHOT_MAP_ENTRIES, MAX_SNAPSHOT_VALUE_BYTES,
    REDACTED_PLACEHOLDER, RELAY_CAPABILITY_HANDLE, RelayBridge, RelayError, RelayPolicy,
    RelayProtocolMessage, TabContentSnapshot, TabSnapshot, TeachStep, TeachStepKind,
    redact_freeform_text, validate_relay_url,
};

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
