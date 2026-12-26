//! `oms-tool-browser-relay` — Standalone confined Protobuf stdio RPC server binary for OMS.

#![forbid(unsafe_code)]

use std::{
    env,
    io::{self, Write as _},
    path::PathBuf,
    process::ExitCode,
};

use oms_contracts::ConnectionEpoch;
use oms_sdk::{parse_connection_epoch, run_stdio_server};
use oms_tool_browser_relay::{
    BrowserRelayConfig, RelayPolicy, is_loopback_relay_endpoint, serve_tool_stdio,
};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    relay_endpoint: Option<String>,
    ipc_socket_path: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    download_dir: Option<PathBuf>,
    group_title: Option<String>,
    allow_loopback_pages: bool,
    allow_private_networks: bool,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut relay_endpoint = None;
    let mut ipc_socket_path = None;
    let mut workspace_root = None;
    let mut download_dir = None;
    let mut group_title = None;
    let mut allow_loopback_pages = false;
    let mut allow_private_networks = false;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_connection_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_connection_epoch(val)?;
        } else if arg == "--relay-endpoint" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --relay-endpoint".to_owned())?;
            relay_endpoint = Some(val);
        } else if let Some(val) = arg.strip_prefix("--relay-endpoint=") {
            relay_endpoint = Some(val.to_owned());
        } else if arg == "--ipc-socket-path" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --ipc-socket-path".to_owned())?;
            ipc_socket_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--ipc-socket-path=") {
            ipc_socket_path = Some(PathBuf::from(val));
        } else if arg == "--workspace-root" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-root".to_owned())?;
            workspace_root = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-root=") {
            workspace_root = Some(PathBuf::from(val));
        } else if arg == "--download-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --download-dir".to_owned())?;
            download_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--download-dir=") {
            download_dir = Some(PathBuf::from(val));
        } else if arg == "--group-title" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --group-title".to_owned())?;
            group_title = Some(val);
        } else if let Some(val) = arg.strip_prefix("--group-title=") {
            group_title = Some(val.to_owned());
        } else if arg == "--allow-loopback-pages" {
            allow_loopback_pages = true;
        } else if arg == "--allow-private-networks" {
            allow_private_networks = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    Ok(CliOptions {
        connection_epoch,
        relay_endpoint,
        ipc_socket_path,
        workspace_root,
        download_dir,
        group_title,
        allow_loopback_pages,
        allow_private_networks,
    })
}

fn write_stderr_line(message: &str) {
    let mut stderr = io::stderr();
    if writeln!(stderr, "oms-tool-browser-relay: {message}").is_err() {}
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            write_stderr_line(&msg);
            return ExitCode::from(2);
        }
    };

    let mut policy = RelayPolicy::new()
        .with_allow_loopback_pages(opts.allow_loopback_pages)
        .with_allow_private_networks(opts.allow_private_networks);
    if let Some(title) = opts.group_title {
        match policy.with_required_group_title(title) {
            Ok(updated) => policy = updated,
            Err(error) => {
                write_stderr_line(&error.to_string());
                return ExitCode::from(2);
            }
        }
    }

    let mut config = BrowserRelayConfig::new().with_policy(policy);
    if let Some(endpoint) = opts.relay_endpoint {
        if !is_loopback_relay_endpoint(&endpoint) {
            write_stderr_line(&format!(
                "refusing non-loopback --relay-endpoint `{endpoint}`"
            ));
            return ExitCode::from(2);
        }
        config = config.with_relay_endpoint(endpoint);
    }
    if let Some(socket) = opts.ipc_socket_path {
        config = config.with_ipc_socket_path(socket);
    }
    if let Some(root) = opts.workspace_root {
        config = config.with_workspace_root(root);
    }
    if let Some(dir) = opts.download_dir {
        config = config.with_download_dir(dir);
    }

    run_stdio_server(
        "oms-tool-browser-relay",
        serve_tool_stdio(config, opts.connection_epoch),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn cli_parser_accepts_defaults_and_rejects_unknown_flags() {
        let defaults = parse_cli_args(args(&["oms-tool-browser-relay"])).expect("defaults");
        assert_eq!(defaults.connection_epoch, ConnectionEpoch::initial());
        assert!(!defaults.allow_loopback_pages);
        assert!(!defaults.allow_private_networks);

        let configured = parse_cli_args(args(&[
            "oms-tool-browser-relay",
            "--connection-epoch=3",
            "--relay-endpoint=http://127.0.0.1:9444",
            "--workspace-root=/tmp/work",
            "--download-dir=/tmp/dl",
            "--group-title=oms",
            "--allow-loopback-pages",
        ]))
        .expect("configured");
        assert_eq!(configured.connection_epoch, ConnectionEpoch::new(3));
        assert_eq!(
            configured.relay_endpoint.as_deref(),
            Some("http://127.0.0.1:9444")
        );
        assert!(configured.allow_loopback_pages);

        assert!(parse_cli_args(args(&["oms-tool-browser-relay", "--bad-flag"])).is_err());
        assert!(
            parse_cli_args(args(&["oms-tool-browser-relay", "--connection-epoch", "0"])).is_err()
        );
    }
}
