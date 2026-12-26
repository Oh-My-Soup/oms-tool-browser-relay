//! Cross-platform Chromium user-data and profile discovery (`CS-37`, `CS-48`).
//!
//! Reads `Local State`, `Preferences`, and `Secure Preferences` read-only with bounded file size
//! caps without modifying browser profiles.

use std::{
    fs::{self, File},
    io::Read as _,
    path::{Path, PathBuf},
};

use oms_platform_user::{config_home, data_home, home_dir};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::RelayError;

/// Maximum bytes read from any Chromium `Local State` or `Preferences` file (`CS-37`).
const MAX_CHROME_PREFS_BYTES: u64 = 8 * 1024 * 1024;

/// Chrome `ManifestLocation::kUnpacked` numeric code recorded for unpacked extensions.
const UNPACKED_MANIFEST_LOCATION: i64 = 4;

/// Target operating system layout for Chromium profile and native messaging host paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromiumPlatform {
    Linux,
    MacOs,
    Windows,
}

impl ChromiumPlatform {
    /// Detect the compile-time target OS platform.
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

/// Supported Chromium-family browsers whose profiles and `NativeMessagingHosts` directories are
/// discovered by [`crate::ExtensionInstaller`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChromiumBrowserKind {
    Chrome,
    ChromeBeta,
    ChromeDev,
    ChromeCanary,
    Chromium,
    Brave,
    Helium,
}

impl ChromiumBrowserKind {
    /// All supported Chromium browser kinds in preference order.
    pub const ALL: &'static [Self] = &[
        Self::Chrome,
        Self::ChromeBeta,
        Self::ChromeDev,
        Self::ChromeCanary,
        Self::Chromium,
        Self::Brave,
        Self::Helium,
    ];

    /// Human-readable display name for this browser.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::ChromeBeta => "Google Chrome Beta",
            Self::ChromeDev => "Google Chrome Dev",
            Self::ChromeCanary => "Google Chrome Canary",
            Self::Chromium => "Chromium",
            Self::Brave => "Brave",
            Self::Helium => "Helium",
        }
    }

    fn relative_user_data_segments(self, platform: ChromiumPlatform) -> &'static [&'static str] {
        match (self, platform) {
            (Self::Chrome, ChromiumPlatform::Linux) => &["google-chrome"],
            (Self::Chrome, ChromiumPlatform::MacOs) => &["Google", "Chrome"],
            (Self::Chrome, ChromiumPlatform::Windows) => &["Google", "Chrome", "User Data"],
            (Self::ChromeBeta, ChromiumPlatform::Linux) => &["google-chrome-beta"],
            (Self::ChromeBeta, ChromiumPlatform::MacOs) => &["Google", "Chrome Beta"],
            (Self::ChromeBeta, ChromiumPlatform::Windows) => {
                &["Google", "Chrome Beta", "User Data"]
            }
            (Self::ChromeDev, ChromiumPlatform::Linux) => &["google-chrome-unstable"],
            (Self::ChromeDev, ChromiumPlatform::MacOs) => &["Google", "Chrome Dev"],
            (Self::ChromeDev, ChromiumPlatform::Windows) => &["Google", "Chrome Dev", "User Data"],
            (Self::ChromeCanary, ChromiumPlatform::Linux) => &["google-chrome-canary"],
            (Self::ChromeCanary, ChromiumPlatform::MacOs) => &["Google", "Chrome Canary"],
            (Self::ChromeCanary, ChromiumPlatform::Windows) => {
                &["Google", "Chrome SxS", "User Data"]
            }
            (Self::Chromium, ChromiumPlatform::Linux) => &["chromium"],
            (Self::Chromium, ChromiumPlatform::MacOs) => &["Chromium"],
            (Self::Chromium, ChromiumPlatform::Windows) => &["Chromium", "User Data"],
            (Self::Brave, ChromiumPlatform::Linux | ChromiumPlatform::MacOs) => {
                &["BraveSoftware", "Brave-Browser"]
            }
            (Self::Brave, ChromiumPlatform::Windows) => {
                &["BraveSoftware", "Brave-Browser", "User Data"]
            }
            (Self::Helium, ChromiumPlatform::Linux | ChromiumPlatform::MacOs) => {
                &["net.imput.helium"]
            }
            (Self::Helium, ChromiumPlatform::Windows) => &["imput", "Helium", "User Data"],
        }
    }
}

/// Configurable platform and base directory roots for deterministic Chromium profile discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileDiscoveryLocations {
    pub platform: ChromiumPlatform,
    pub home_dir: Option<PathBuf>,
    pub config_home: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
}

impl Default for ProfileDiscoveryLocations {
    fn default() -> Self {
        Self {
            platform: ChromiumPlatform::current(),
            home_dir: home_dir(),
            config_home: config_home(),
            local_app_data: data_home(),
        }
    }
}

impl ProfileDiscoveryLocations {
    /// Construct isolated discovery locations rooted under a caller-supplied directory (ideal for
    /// deterministic tests without reading the real user's home directory).
    pub fn isolated(platform: ChromiumPlatform, root: impl Into<PathBuf>) -> Self {
        let base = root.into();
        match platform {
            ChromiumPlatform::Linux => Self {
                platform,
                home_dir: Some(base.clone()),
                config_home: Some(base.join(".config")),
                local_app_data: None,
            },
            ChromiumPlatform::MacOs => Self {
                platform,
                home_dir: Some(base),
                config_home: None,
                local_app_data: None,
            },
            ChromiumPlatform::Windows => Self {
                platform,
                home_dir: Some(base.clone()),
                config_home: None,
                local_app_data: Some(base.join("AppData").join("Local")),
            },
        }
    }

    /// Resolve the Chromium user-data directory for every supported browser kind.
    pub fn browser_user_data_dirs(&self) -> Vec<(ChromiumBrowserKind, PathBuf)> {
        let Some(base) = self.platform_base_dir() else {
            return Vec::new();
        };
        ChromiumBrowserKind::ALL
            .iter()
            .map(|&browser| {
                let mut dir = base.clone();
                for segment in browser.relative_user_data_segments(self.platform) {
                    dir.push(segment);
                }
                (browser, dir)
            })
            .collect()
    }

    fn platform_base_dir(&self) -> Option<PathBuf> {
        match self.platform {
            ChromiumPlatform::Linux => self
                .config_home
                .clone()
                .or_else(|| self.home_dir.as_ref().map(|home| home.join(".config"))),
            ChromiumPlatform::MacOs => self
                .home_dir
                .as_ref()
                .map(|home| home.join("Library").join("Application Support")),
            ChromiumPlatform::Windows => self.local_app_data.clone().or_else(|| {
                self.home_dir
                    .as_ref()
                    .map(|home| home.join("AppData").join("Local"))
            }),
        }
    }
}

/// Discovered Chromium browser profile and its `oms` unpacked extension installation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromiumProfileInfo {
    pub browser: ChromiumBrowserKind,
    pub browser_name: String,
    pub user_data_dir: PathBuf,
    pub profile_dir_name: String,
    pub profile_dir: PathBuf,
    pub display_name: String,
    pub native_messaging_hosts_dir: PathBuf,
    pub extension_loaded: bool,
    pub extension_enabled: bool,
    pub developer_mode: bool,
}

/// Discover Chromium browser profiles under `locations` and inspect whether `extension_id` is
/// loaded and enabled in each profile (strictly read-only).
pub fn discover_chromium_profiles(
    locations: &ProfileDiscoveryLocations,
    extension_id: Option<&str>,
) -> Result<Vec<ChromiumProfileInfo>, RelayError> {
    let mut profiles = Vec::new();
    for (browser, user_data_dir) in locations.browser_user_data_dirs() {
        let local_state_path = user_data_dir.join("Local State");
        let Some(local_state) = read_json_bounded(&local_state_path)? else {
            continue;
        };
        let Some(info_cache) = local_state
            .pointer("/profile/info_cache")
            .and_then(Value::as_object)
        else {
            continue;
        };

        let nmh_dir = user_data_dir.join("NativeMessagingHosts");
        for (profile_dir_name, meta) in info_cache {
            if !is_safe_profile_dirname(profile_dir_name) {
                continue;
            }
            let display_name = meta
                .get("name")
                .and_then(Value::as_str)
                .map_or_else(|| profile_dir_name.clone(), str::to_owned);
            let profile_dir = user_data_dir.join(profile_dir_name);
            let (extension_loaded, extension_enabled, developer_mode) =
                inspect_profile_extension_state(&profile_dir, extension_id)?;
            profiles.push(ChromiumProfileInfo {
                browser,
                browser_name: browser.display_name().to_owned(),
                user_data_dir: user_data_dir.clone(),
                profile_dir_name: profile_dir_name.clone(),
                profile_dir,
                display_name,
                native_messaging_hosts_dir: nmh_dir.clone(),
                extension_loaded,
                extension_enabled,
                developer_mode,
            });
        }
    }
    Ok(profiles)
}

fn is_safe_profile_dirname(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && !name.chars().any(char::is_control)
}

fn inspect_profile_extension_state(
    profile_dir: &Path,
    extension_id: Option<&str>,
) -> Result<(bool, bool, bool), RelayError> {
    let prefs = read_json_bounded(&profile_dir.join("Preferences"))?;
    let secure = read_json_bounded(&profile_dir.join("Secure Preferences"))?;

    let dev_mode_secure = secure
        .as_ref()
        .and_then(|val| val.pointer("/extensions/ui/developer_mode"))
        .and_then(Value::as_bool);
    let dev_mode_prefs = prefs
        .as_ref()
        .and_then(|val| val.pointer("/extensions/ui/developer_mode"))
        .and_then(Value::as_bool);
    let developer_mode = dev_mode_secure.or(dev_mode_prefs).unwrap_or(false);

    let Some(ext_id) = extension_id else {
        return Ok((false, false, developer_mode));
    };

    let ext_settings = secure
        .as_ref()
        .and_then(|val| extract_extension_settings(val, ext_id))
        .or_else(|| {
            prefs
                .as_ref()
                .and_then(|val| extract_extension_settings(val, ext_id))
        });

    let Some(settings) = ext_settings else {
        return Ok((false, false, developer_mode));
    };

    let loaded = settings
        .get("location")
        .and_then(Value::as_i64)
        .is_some_and(|loc| loc == UNPACKED_MANIFEST_LOCATION);
    let disabled_by_state = settings
        .get("state")
        .and_then(Value::as_i64)
        .is_some_and(|state| state == 0);
    let disabled_by_reasons = settings.get("disable_reasons").is_some_and(|reasons| {
        if let Some(arr) = reasons.as_array() {
            !arr.is_empty()
        } else {
            reasons.as_i64().is_some_and(|bits| bits != 0)
        }
    });
    let enabled = loaded && !disabled_by_state && !disabled_by_reasons;
    Ok((loaded, enabled, developer_mode))
}

fn extract_extension_settings<'a>(root: &'a Value, ext_id: &str) -> Option<&'a Value> {
    root.get("extensions")?
        .get("settings")?
        .get(ext_id)
        .filter(|val| val.is_object())
}

fn read_json_bounded(path: &Path) -> Result<Option<Value>, RelayError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_CHROME_PREFS_BYTES {
        return Err(RelayError::LimitExceeded {
            resource: "chromium_prefs_bytes",
            limit: usize::try_from(MAX_CHROME_PREFS_BYTES).unwrap_or(usize::MAX),
        });
    }
    let Ok(file) = File::open(path) else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_CHROME_PREFS_BYTES.saturating_add(1));
    if limited.read_to_end(&mut buf).is_err() {
        return Ok(None);
    }
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_CHROME_PREFS_BYTES {
        return Err(RelayError::LimitExceeded {
            resource: "chromium_prefs_bytes",
            limit: usize::try_from(MAX_CHROME_PREFS_BYTES).unwrap_or(usize::MAX),
        });
    }
    Ok(serde_json::from_slice(&buf).ok())
}
