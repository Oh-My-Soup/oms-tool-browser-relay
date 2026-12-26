//! `oms-browser-relay-host` — Chrome Native Messaging Host stdio binary.
//!
//! Speaks Chrome's 4-byte little-endian length-prefixed UTF-8 JSON framing exclusively on
//! `stdin`/`stdout` with a hard 1 MiB pre-allocation frame cap; all diagnostics go strictly to
//! `stderr`.

#![forbid(unsafe_code)]

use std::{
    env,
    io::{self, Write as _},
    process::ExitCode,
    sync::Arc,
};

use oms_tool_browser_relay::{
    MAX_NATIVE_MESSAGE_BYTES, NativeHostConfig, NativeMessagingHost, RelayBridge, RelayPolicy,
    is_valid_extension_id,
};
use tokio::sync::Mutex;

struct HostCliOptions {
    max_frame_bytes: usize,
    allowed_extension_ids: Vec<String>,
}

fn parse_host_args<I>(args: I) -> Result<HostCliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut max_frame_bytes = MAX_NATIVE_MESSAGE_BYTES;
    let mut allowed_extension_ids = Vec::new();

    while let Some(arg) = iter.next() {
        // Chrome passes the calling `chrome-extension://<id>/` origin (and on Windows an HWND
        // flag) as positional arguments when starting a native messaging host; ignore those
        // positional arguments safely while validating explicit flags.
        if arg.starts_with("chrome-extension://") || arg.starts_with("--parent-window=") {
            continue;
        }
        if arg == "--max-frame-bytes" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --max-frame-bytes".to_owned())?;
            max_frame_bytes = val
                .parse::<usize>()
                .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?;
        } else if let Some(val) = arg.strip_prefix("--max-frame-bytes=") {
            max_frame_bytes = val
                .parse::<usize>()
                .map_err(|error| format!("invalid --max-frame-bytes `{val}`: {error}"))?;
        } else if arg == "--allow-extension-id" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --allow-extension-id".to_owned())?;
            if !is_valid_extension_id(&val) {
                return Err(format!("invalid extension id `{val}`"));
            }
            allowed_extension_ids.push(val);
        } else if let Some(val) = arg.strip_prefix("--allow-extension-id=") {
            if !is_valid_extension_id(val) {
                return Err(format!("invalid extension id `{val}`"));
            }
            allowed_extension_ids.push(val.to_owned());
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    Ok(HostCliOptions {
        max_frame_bytes,
        allowed_extension_ids,
    })
}

fn write_stderr_line(message: &str) {
    let mut stderr = io::stderr();
    if writeln!(stderr, "oms-browser-relay-host: {message}").is_err() {}
}

fn main() -> ExitCode {
    let opts = match parse_host_args(env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            write_stderr_line(&msg);
            return ExitCode::from(2);
        }
    };

    let config = NativeHostConfig::new()
        .with_max_frame_bytes(opts.max_frame_bytes)
        .with_allowed_extension_ids(opts.allowed_extension_ids);
    let bridge = Arc::new(Mutex::new(RelayBridge::new(RelayPolicy::default())));
    let host = NativeMessagingHost::new(config, bridge);

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            write_stderr_line(&format!("failed building Tokio runtime: {error}"));
            return ExitCode::from(1);
        }
    };

    match runtime.block_on(host.run_stdio()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            write_stderr_line(&error.to_string());
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn host_cli_ignores_chrome_origin_arg_and_validates_extension_ids() {
        let valid_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let parsed = parse_host_args(args(&[
            "oms-browser-relay-host",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
            "--parent-window=0",
            "--max-frame-bytes=65536",
            &format!("--allow-extension-id={valid_id}"),
        ]))
        .expect("valid host args");
        assert_eq!(parsed.max_frame_bytes, 65_536);
        assert_eq!(parsed.allowed_extension_ids, vec![valid_id.to_owned()]);

        assert!(
            parse_host_args(args(&[
                "oms-browser-relay-host",
                "--allow-extension-id=not-a-valid-id",
            ]))
            .is_err()
        );
    }
}
