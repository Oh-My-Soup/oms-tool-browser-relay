//! Workspace-confined Chrome download attribution and safe file path helpers
//! (`CS-34`, `CS-37`, `CS-48`, `CS-49`).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::{
    ConfinedRoot, WorkspaceBoundary, is_reserved_metadata_component, names::is_portable_name,
    validate_relative_path,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    error::RelayError,
    policy::NormalizedOrigin,
    protocol::{MAX_TRACKED_DOWNLOADS, RelayDownloadItem},
};

/// Grace period after a tab stops active work during which a triggered download may still start.
pub const DOWNLOAD_ARM_GRACE_MS: u64 = 30_000;

/// Maximum opener lineage hops followed when attributing popups (`CS-37`).
const MAX_OPENER_DEPTH: usize = 16;

/// Maximum sanitized download filename length in bytes.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 200;

/// Attribution verdict for a Chrome download item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DownloadOwner {
    Tab { tab_id: u64 },
    Ambiguous { tab_ids: Vec<u64> },
    None { reason: String },
}

#[derive(Debug, Clone)]
struct TabLineageEntry {
    url: String,
    opener_tab_id: Option<u64>,
}

/// Attributes Chrome downloads to attached `oms` tabs without guessing and confines suggested
/// download filenames to a configured workspace/download root (`CS-34`, `CS-37`).
#[derive(Debug, Clone, Default)]
pub struct DownloadAttributor {
    tabs: BTreeMap<u64, TabLineageEntry>,
    armed_until_ms: BTreeMap<u64, u64>,
    downloads: VecDeque<RelayDownloadItem>,
    owners: BTreeMap<u64, DownloadOwner>,
}

impl DownloadAttributor {
    /// Record or update a tab's URL and opener relationship for download attribution.
    pub fn record_tab(&mut self, tab_id: u64, url: &str, opener_tab_id: Option<u64>) {
        self.tabs.insert(
            tab_id,
            TabLineageEntry {
                url: url.to_owned(),
                opener_tab_id,
            },
        );
    }

    /// Arm a driven tab for download attribution until `now_ms + DOWNLOAD_ARM_GRACE_MS`.
    pub fn arm_tab(&mut self, tab_id: u64, now_ms: u64) {
        self.armed_until_ms
            .insert(tab_id, now_ms.saturating_add(DOWNLOAD_ARM_GRACE_MS));
    }

    /// Remove a tab from active armed state.
    pub fn disarm_tab(&mut self, tab_id: u64) {
        self.armed_until_ms.remove(&tab_id);
    }

    /// Attribute an incoming Chrome download item and retain a redacted, bounded record.
    pub fn record_download(
        &mut self,
        item: &RelayDownloadItem,
        reported_tab_id: Option<u64>,
        attached_tabs: &BTreeSet<u64>,
        confined_download_root: Option<&Path>,
        now_ms: u64,
    ) -> (RelayDownloadItem, DownloadOwner) {
        let owner = self.attribute(item, reported_tab_id, attached_tabs, now_ms);
        let attributed_tab_id = match &owner {
            DownloadOwner::Tab { tab_id } => Some(*tab_id),
            DownloadOwner::Ambiguous { .. } | DownloadOwner::None { .. } => None,
        };

        let raw_name = item
            .suggested_filename
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .or_else(|| {
                Path::new(&item.filename)
                    .file_name()
                    .and_then(|name| name.to_str())
            })
            .unwrap_or("download.bin");
        let safe_name = sanitize_download_filename(raw_name);
        let confined_path = confined_download_root.and_then(|root| {
            resolve_confined_download_path(root, &safe_name)
                .ok()
                .map(|path| path.display().to_string())
        });

        let mut sanitized = item.redacted();
        sanitized.suggested_filename = Some(safe_name);
        sanitized.confined_path = confined_path;
        sanitized.attributed_tab_id = attributed_tab_id;

        self.owners.insert(sanitized.id, owner.clone());
        if let Some(existing) = self
            .downloads
            .iter_mut()
            .find(|entry| entry.id == sanitized.id)
        {
            *existing = sanitized.clone();
        } else {
            if self.downloads.len() >= MAX_TRACKED_DOWNLOADS {
                if let Some(evicted) = self.downloads.pop_front() {
                    self.owners.remove(&evicted.id);
                }
            }
            self.downloads.push_back(sanitized.clone());
        }
        (sanitized, owner)
    }

    /// Determine which attached `oms` tab (if any) owns `item` without guessing across multiple
    /// matching armed tabs.
    pub fn attribute(
        &self,
        item: &RelayDownloadItem,
        reported_tab_id: Option<u64>,
        attached_tabs: &BTreeSet<u64>,
        now_ms: u64,
    ) -> DownloadOwner {
        if let Some(reporter) = reported_tab_id {
            for candidate in self.lineage(reporter) {
                if attached_tabs.contains(&candidate) {
                    return DownloadOwner::Tab { tab_id: candidate };
                }
            }
            return DownloadOwner::None {
                reason: "download originated in a tab not driven by oms".to_owned(),
            };
        }

        let mut download_origins = BTreeSet::new();
        for url in [&item.referrer, &item.url, &item.final_url] {
            if let Some(origin) = origin_key(url) {
                download_origins.insert(origin);
            }
        }

        let matched: Vec<u64> = self
            .armed_until_ms
            .iter()
            .filter(|(tab_id, until)| **until >= now_ms && attached_tabs.contains(tab_id))
            .map(|(tab_id, _)| *tab_id)
            .filter(|tab_id| {
                self.related_origins(*tab_id)
                    .iter()
                    .any(|origin| download_origins.contains(origin))
            })
            .collect();

        match matched.as_slice() {
            [single] => DownloadOwner::Tab { tab_id: *single },
            [] => DownloadOwner::None {
                reason: "neither page report nor origin matched an attached oms tab".to_owned(),
            },
            _ => DownloadOwner::Ambiguous { tab_ids: matched },
        }
    }

    /// List retained downloads, optionally filtered to a single attributed tab.
    pub fn list(&self, tab_id: Option<u64>) -> Vec<RelayDownloadItem> {
        self.downloads
            .iter()
            .filter(|entry| tab_id.is_none_or(|wanted| entry.attributed_tab_id == Some(wanted)))
            .cloned()
            .collect()
    }

    /// Look up the recorded attribution verdict for download `download_id`.
    pub fn owner(&self, download_id: u64) -> Option<&DownloadOwner> {
        self.owners.get(&download_id)
    }

    /// Clear all retained download records.
    pub fn clear(&mut self) {
        self.downloads.clear();
        self.owners.clear();
    }

    fn lineage(&self, start_tab_id: u64) -> Vec<u64> {
        let mut chain = Vec::new();
        let mut current = Some(start_tab_id);
        while let Some(tab_id) = current {
            if chain.len() >= MAX_OPENER_DEPTH || chain.contains(&tab_id) {
                break;
            }
            chain.push(tab_id);
            current = self.tabs.get(&tab_id).and_then(|entry| entry.opener_tab_id);
        }
        chain
    }

    fn related_origins(&self, root_tab_id: u64) -> Vec<String> {
        let mut origins = Vec::new();
        if let Some(root) = self.tabs.get(&root_tab_id) {
            if let Some(origin) = origin_key(&root.url) {
                origins.push(origin);
            }
        }
        for (&candidate_id, entry) in &self.tabs {
            if candidate_id != root_tab_id && self.lineage(candidate_id).contains(&root_tab_id) {
                if let Some(origin) = origin_key(&entry.url) {
                    origins.push(origin);
                }
            }
        }
        origins
    }
}

fn origin_key(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    NormalizedOrigin::from_url(&parsed)
        .ok()
        .map(|orig| orig.as_str().to_owned())
}

/// Sanitize a suggested browser download filename into a single portable, non-escaping filename
/// safe across Linux, macOS, and Windows (`CS-48`).
pub fn sanitize_download_filename(raw: &str) -> String {
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or_default().trim();
    let mut cleaned = String::with_capacity(tail.len().min(MAX_DOWNLOAD_FILENAME_LEN));
    for ch in tail.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
        if cleaned.len() >= MAX_DOWNLOAD_FILENAME_LEN {
            break;
        }
    }
    let trimmed = cleaned.trim_matches(|ch: char| ch == '.' || ch == ' ');
    if trimmed.is_empty() || !is_portable_name(trimmed) || is_reserved_metadata_component(trimmed) {
        "download.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Resolve a sanitized filename strictly inside a verified confinement root directory (`CS-48`).
pub fn resolve_confined_download_path(root: &Path, filename: &str) -> Result<PathBuf, RelayError> {
    let safe_name = sanitize_download_filename(filename);
    let boundary = WorkspaceBoundary::new(root).map_err(|error| {
        RelayError::InvalidArgument(format!(
            "download root `{}` is not a valid confined directory: {error}",
            root.display()
        ))
    })?;
    let contained = boundary.resolve(Path::new(&safe_name)).map_err(|error| {
        RelayError::InvalidArgument(format!(
            "download path `{safe_name}` escaped confinement root `{}`: {error}",
            root.display()
        ))
    })?;
    Ok(contained.absolute)
}

/// Validate a relative workspace save path and write bytes atomically via [`ConfinedRoot`]
/// (`CS-34`, `CS-48`, `CS-49`).
pub fn write_confined_workspace_artifact(
    workspace_root: &Path,
    relative_path: &str,
    bytes: &[u8],
) -> Result<(RelativeResourcePath, PathBuf), RelayError> {
    let normalized = if cfg!(windows) {
        relative_path.replace('\\', "/")
    } else {
        relative_path.to_owned()
    };
    let parsed_rel = RelativeResourcePath::parse(&normalized).map_err(|error| {
        RelayError::InvalidArgument(format!("invalid workspace path `{relative_path}`: {error}"))
    })?;
    let components = validate_relative_path(parsed_rel.as_str()).map_err(|error| {
        RelayError::InvalidArgument(format!("invalid workspace path `{relative_path}`: {error}"))
    })?;
    if components.is_empty() {
        return Err(RelayError::InvalidArgument(
            "workspace artifact path must name a file, not the root directory".to_owned(),
        ));
    }
    for component in &components {
        if !is_portable_name(component) || is_reserved_metadata_component(component) {
            return Err(RelayError::InvalidArgument(format!(
                "workspace path `{relative_path}` contains forbidden segment `{component}`"
            )));
        }
    }

    let confined = ConfinedRoot::open(workspace_root).map_err(|error| {
        RelayError::Io(format!(
            "failed opening confined workspace root `{}`: {error}",
            workspace_root.display()
        ))
    })?;
    confined
        .write_file_atomic(parsed_rel.as_str(), bytes, true, true)
        .map_err(|error| {
            RelayError::Io(format!(
                "failed writing confined artifact `{}`: {error}",
                parsed_rel.as_str()
            ))
        })?;
    let canonical_root = WorkspaceBoundary::new(workspace_root)
        .ok()
        .and_then(|boundary| boundary.canonical_root().map(std::borrow::Cow::into_owned))
        .unwrap_or_else(|| workspace_root.to_path_buf());
    let mut full_path = canonical_root;
    for segment in components {
        full_path.push(segment);
    }
    Ok((parsed_rel, full_path))
}
