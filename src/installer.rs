//! Chrome MV3 extension installer and atomic native messaging host manifest manager
//! (`CS-48`, `CS-49`).
//!
//! Uses [`oms_platform_user::private::create_dir_all`] and
//! [`oms_platform_user::private::replace_file`] so native messaging manifests, launcher scripts,
//! and extension assets are written atomically with owner-only permissions and symlink refusal.

pub mod assets;
pub mod profiles;

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use oms_platform_user::{canonicalize, private};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub use self::{
    assets::{
        EMBEDDED_BACKGROUND_JS, EMBEDDED_MANIFEST_JSON, ExtensionStamp, MANAGED_EXTENSION_FILES,
        embedded_extension_assets, embedded_extension_build_digest, extension_id_for_path,
        read_extension_stamp, stamp_background_script, stamp_extension_manifest,
    },
    profiles::{
        ChromiumBrowserKind, ChromiumPlatform, ChromiumProfileInfo, ProfileDiscoveryLocations,
        discover_chromium_profiles as discover_profiles_at,
    },
};
use crate::{
    error::RelayError,
    protocol::{NATIVE_HOST_NAME, is_valid_extension_id},
};

/// Configuration for [`ExtensionInstaller`].
#[derive(Debug, Clone)]
pub struct InstallerConfig {
    /// Directory where unpacked MV3 extension assets are synced.
    pub extension_dir: PathBuf,
    /// Directory holding the native messaging launcher script and Windows manifest file.
    pub host_state_dir: PathBuf,
    /// Absolute path to the `oms-browser-relay-host` binary invoked by Chrome.
    pub native_host_binary: PathBuf,
    /// Platform and user-data discovery locations.
    pub locations: ProfileDiscoveryLocations,
    /// OMS version stamped into `manifest.json` (`version_name`) and `background.js`.
    pub oms_version: String,
    /// Optional explicit list of `NativeMessagingHosts` directories to target instead of
    /// discovered platform Chromium browser directories.
    pub manifest_target_dirs: Option<Vec<PathBuf>>,
}

impl InstallerConfig {
    /// Construct an isolated installer configuration rooted beneath `root_dir` (for tests and
    /// custom prefix installs).
    pub fn isolated(
        root_dir: impl Into<PathBuf>,
        native_host_binary: impl Into<PathBuf>,
        platform: ChromiumPlatform,
    ) -> Self {
        let base = root_dir.into();
        Self {
            extension_dir: base.join("extension"),
            host_state_dir: base.join("host"),
            native_host_binary: native_host_binary.into(),
            locations: ProfileDiscoveryLocations::isolated(platform, base.join("home")),
            oms_version: env!("CARGO_PKG_VERSION").to_owned(),
            manifest_target_dirs: None,
        }
    }

    /// Override the explicit list of `NativeMessagingHosts` directories written by
    /// [`ExtensionInstaller::install_native_host_manifest`].
    pub fn with_manifest_target_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.manifest_target_dirs = Some(dirs);
        self
    }

    /// Override the OMS version string stamped into installed extension files.
    pub fn with_oms_version(mut self, version: impl Into<String>) -> Self {
        self.oms_version = version.into();
        self
    }
}

/// Summary returned by [`ExtensionInstaller::sync_extension_assets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSyncReport {
    pub extension_dir: PathBuf,
    pub extension_id: String,
    pub oms_version: String,
    pub build_digest: String,
    pub written_files: Vec<String>,
    pub unchanged_files: Vec<String>,
}

/// Summary returned by [`ExtensionInstaller::install_native_host_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHostInstallReport {
    pub host_name: String,
    pub launcher_path: PathBuf,
    pub allowed_extension_ids: Vec<String>,
    pub manifest_paths: Vec<PathBuf>,
}

/// Overall installation status returned by [`ExtensionInstaller::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionInstallStatus {
    pub extension_dir: PathBuf,
    pub extension_installed: bool,
    pub extension_id: Option<String>,
    pub installed_stamp: Option<ExtensionStamp>,
    pub embedded_build_digest: String,
    pub launcher_path: PathBuf,
    pub launcher_present: bool,
    pub installed_manifests: Vec<PathBuf>,
    pub profiles: Vec<ChromiumProfileInfo>,
}

/// Summary returned by [`ExtensionInstaller::uninstall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub removed_manifests: Vec<PathBuf>,
    pub removed_launcher: bool,
    pub removed_extension_files: Vec<String>,
}

/// Manages Chromium profile discovery, atomic private native host manifest installation, MV3
/// extension asset syncing, status inspection, and clean uninstall.
#[derive(Debug, Clone)]
pub struct ExtensionInstaller {
    config: InstallerConfig,
}

impl ExtensionInstaller {
    /// Construct an [`ExtensionInstaller`] from `config`.
    pub const fn new(config: InstallerConfig) -> Self {
        Self { config }
    }

    /// Borrow the active [`InstallerConfig`].
    pub const fn config(&self) -> &InstallerConfig {
        &self.config
    }

    /// Discover installed Chromium browser profiles and whether the synced extension ID is loaded.
    pub fn discover_chromium_profiles(&self) -> Result<Vec<ChromiumProfileInfo>, RelayError> {
        let ext_id = self.current_extension_id();
        discover_profiles_at(&self.config.locations, ext_id.as_deref())
    }

    /// Atomically sync all embedded MV3 extension assets into `extension_dir` using
    /// [`oms_platform_user::private::replace_file`] (`CS-49`).
    ///
    /// Publishes auxiliary assets first, `manifest.json` second-to-last, and `background.js` last
    /// so Chrome never observes a partially written manifest or mismatched build stamp.
    pub fn sync_extension_assets(&self) -> Result<ExtensionSyncReport, RelayError> {
        private::create_dir_all(&self.config.extension_dir).map_err(|error| {
            RelayError::Io(format!(
                "failed creating private extension directory `{}`: {error}",
                self.config.extension_dir.display()
            ))
        })?;

        let canonical_dir = canonicalize(&self.config.extension_dir).map_err(|error| {
            RelayError::Io(format!(
                "failed canonicalizing extension directory `{}`: {error}",
                self.config.extension_dir.display()
            ))
        })?;
        let assets = embedded_extension_assets(&self.config.oms_version)?;
        let build_digest = embedded_extension_build_digest();

        let mut written_files = Vec::new();
        let mut unchanged_files = Vec::new();

        for &file_name in MANAGED_EXTENSION_FILES {
            let Some(desired_bytes) = assets.get(file_name) else {
                continue;
            };
            let target = canonical_dir.join(file_name);
            let unchanged = match fs::read(&target) {
                Ok(existing) => existing == *desired_bytes,
                Err(_) => false,
            };
            if unchanged {
                unchanged_files.push(file_name.to_owned());
                continue;
            }
            private::replace_file(&target, desired_bytes).map_err(|error| {
                RelayError::Io(format!(
                    "failed atomically writing extension asset `{}`: {error}",
                    target.display()
                ))
            })?;
            written_files.push(file_name.to_owned());
        }

        let extension_id = extension_id_for_path(&canonical_dir, self.config.locations.platform);
        Ok(ExtensionSyncReport {
            extension_dir: canonical_dir,
            extension_id,
            oms_version: self.config.oms_version.clone(),
            build_digest,
            written_files,
            unchanged_files,
        })
    }

    /// Atomically install the Chrome native messaging launcher and `sh.oms.browser.json`
    /// manifest(s) using [`oms_platform_user::private::replace_file`] (`CS-49`).
    ///
    /// Fails closed if `allowed_extension_ids` is empty or contains any malformed extension ID.
    pub fn install_native_host_manifest(
        &self,
        allowed_extension_ids: &[String],
    ) -> Result<NativeHostInstallReport, RelayError> {
        if allowed_extension_ids.is_empty() {
            return Err(RelayError::InvalidArgument(
                "at least one valid Chrome extension ID is required to install native host manifest"
                    .to_owned(),
            ));
        }

        let mut unique_ids = BTreeSet::new();
        for ext_id in allowed_extension_ids {
            if !is_valid_extension_id(ext_id) {
                return Err(RelayError::InvalidArgument(format!(
                    "invalid Chrome extension ID `{ext_id}` (expected 32 characters in a-p)"
                )));
            }
            unique_ids.insert(ext_id.clone());
        }

        let binary_str = self.config.native_host_binary.to_string_lossy();
        if binary_str.trim().is_empty() || binary_str.chars().any(char::is_control) {
            return Err(RelayError::InvalidArgument(
                "native_host_binary path must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }

        private::create_dir_all(&self.config.host_state_dir).map_err(|error| {
            RelayError::Io(format!(
                "failed creating private host state directory `{}`: {error}",
                self.config.host_state_dir.display()
            ))
        })?;
        let canonical_state = canonicalize(&self.config.host_state_dir).map_err(|error| {
            RelayError::Io(format!(
                "failed canonicalizing host state directory `{}`: {error}",
                self.config.host_state_dir.display()
            ))
        })?;

        let launcher_path = launcher_file_path(&canonical_state, self.config.locations.platform);
        let launcher_content = render_launcher_script(&binary_str, self.config.locations.platform);
        private::replace_file(&launcher_path, launcher_content.as_bytes()).map_err(|error| {
            RelayError::Io(format!(
                "failed atomically writing native host launcher `{}`: {error}",
                launcher_path.display()
            ))
        })?;
        #[cfg(unix)]
        mark_launcher_executable(&launcher_path)?;

        let sorted_ids: Vec<String> = unique_ids.into_iter().collect();
        let allowed_origins: Vec<String> = sorted_ids
            .iter()
            .map(|ext_id| format!("chrome-extension://{ext_id}/"))
            .collect();
        let manifest_doc = json!({
            "name": NATIVE_HOST_NAME,
            "description": "oms browser native messaging host",
            "path": launcher_path.display().to_string(),
            "type": "stdio",
            "allowed_origins": allowed_origins,
        });
        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest_doc).map_err(|error| {
            RelayError::Protocol(format!("failed serializing native host manifest: {error}"))
        })?;
        manifest_bytes.push(b'\n');

        let targets = self.resolve_manifest_targets(&canonical_state);
        let mut written_paths = Vec::with_capacity(targets.len());
        for target_path in targets {
            if let Some(parent) = target_path.parent() {
                private::create_dir_all(parent).map_err(|error| {
                    RelayError::Io(format!(
                        "failed creating NativeMessagingHosts directory `{}`: {error}",
                        parent.display()
                    ))
                })?;
            }
            private::replace_file(&target_path, &manifest_bytes).map_err(|error| {
                RelayError::Io(format!(
                    "failed atomically writing native host manifest `{}`: {error}",
                    target_path.display()
                ))
            })?;
            written_paths.push(target_path);
        }

        Ok(NativeHostInstallReport {
            host_name: NATIVE_HOST_NAME.to_owned(),
            launcher_path,
            allowed_extension_ids: sorted_ids,
            manifest_paths: written_paths,
        })
    }

    /// Inspect current installation status across the extension directory, native host manifests,
    /// and discovered Chromium browser profiles.
    pub fn status(&self) -> Result<ExtensionInstallStatus, RelayError> {
        let extension_id = self.current_extension_id();
        let manifest_exists = self.config.extension_dir.join("manifest.json").is_file();
        let installed_stamp = fs::read_to_string(self.config.extension_dir.join("background.js"))
            .ok()
            .and_then(|src| read_extension_stamp(&src));

        let state_dir = canonicalize(&self.config.host_state_dir)
            .unwrap_or_else(|_| self.config.host_state_dir.clone());
        let launcher_path = launcher_file_path(&state_dir, self.config.locations.platform);
        let launcher_present = launcher_path.is_file();

        let installed_manifests = self
            .resolve_manifest_targets(&state_dir)
            .into_iter()
            .filter(|path| path.is_file())
            .collect();

        let profiles = discover_profiles_at(&self.config.locations, extension_id.as_deref())?;

        Ok(ExtensionInstallStatus {
            extension_dir: self.config.extension_dir.clone(),
            extension_installed: manifest_exists && installed_stamp.is_some(),
            extension_id,
            installed_stamp,
            embedded_build_digest: embedded_extension_build_digest(),
            launcher_path,
            launcher_present,
            installed_manifests,
            profiles,
        })
    }

    /// Remove managed native host manifests, launcher script, and managed MV3 extension files
    /// without touching unrelated user files.
    pub fn uninstall(&self) -> Result<UninstallReport, RelayError> {
        let state_dir = canonicalize(&self.config.host_state_dir)
            .unwrap_or_else(|_| self.config.host_state_dir.clone());
        let mut removed_manifests = Vec::new();
        for target in self.resolve_manifest_targets(&state_dir) {
            if remove_regular_file_if_present(&target)? {
                removed_manifests.push(target);
            }
        }

        let launcher_path = launcher_file_path(&state_dir, self.config.locations.platform);
        let removed_launcher = remove_regular_file_if_present(&launcher_path)?;

        let mut removed_extension_files = Vec::new();
        for &file_name in MANAGED_EXTENSION_FILES {
            let target = self.config.extension_dir.join(file_name);
            if remove_regular_file_if_present(&target)? {
                removed_extension_files.push(file_name.to_owned());
            }
        }

        Ok(UninstallReport {
            removed_manifests,
            removed_launcher,
            removed_extension_files,
        })
    }

    fn current_extension_id(&self) -> Option<String> {
        let canonical = canonicalize(&self.config.extension_dir).ok()?;
        if !canonical.is_dir() {
            return None;
        }
        Some(extension_id_for_path(
            &canonical,
            self.config.locations.platform,
        ))
    }

    fn resolve_manifest_targets(&self, state_dir: &Path) -> Vec<PathBuf> {
        let filename = format!("{NATIVE_HOST_NAME}.json");
        if let Some(custom_dirs) = &self.config.manifest_target_dirs {
            return custom_dirs.iter().map(|dir| dir.join(&filename)).collect();
        }
        if self.config.locations.platform == ChromiumPlatform::Windows {
            return vec![state_dir.join(filename)];
        }
        self.config
            .locations
            .browser_user_data_dirs()
            .into_iter()
            .map(|(_, dir)| dir.join("NativeMessagingHosts").join(&filename))
            .collect()
    }
}

fn launcher_file_path(state_dir: &Path, platform: ChromiumPlatform) -> PathBuf {
    let name = match platform {
        ChromiumPlatform::Windows => "native-host.cmd",
        ChromiumPlatform::Linux | ChromiumPlatform::MacOs => "native-host",
    };
    state_dir.join(name)
}

fn render_launcher_script(binary_path: &str, platform: ChromiumPlatform) -> String {
    match platform {
        ChromiumPlatform::Windows => {
            let escaped = binary_path.replace('%', "%%");
            format!(
                "@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"{escaped}\"\r\nexit /b %errorlevel%\r\n"
            )
        }
        ChromiumPlatform::Linux | ChromiumPlatform::MacOs => {
            let escaped = binary_path.replace('\'', "'\\''");
            format!("#!/bin/sh\nexec '{escaped}'\n")
        }
    }
}

fn remove_regular_file_if_present(path: &Path) -> Result<bool, RelayError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(RelayError::Io(format!(
                "failed inspecting `{}` during uninstall: {error}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RelayError::InvalidArgument(format!(
            "refusing to remove non-regular or symlink entry `{}`",
            path.display()
        )));
    }
    fs::remove_file(path).map_err(|error| {
        RelayError::Io(format!(
            "failed removing `{}` during uninstall: {error}",
            path.display()
        ))
    })?;
    Ok(true)
}

#[cfg(unix)]
fn mark_launcher_executable(path: &Path) -> Result<(), RelayError> {
    use std::os::unix::fs::PermissionsExt as _;

    let perms = fs::Permissions::from_mode(0o700);
    fs::set_permissions(path, perms).map_err(|error| {
        RelayError::Io(format!(
            "failed marking native host launcher `{}` executable: {error}",
            path.display()
        ))
    })
}
