//! User-owned `oms` tab-group ownership and granted-origin fencing (`R13`, `B5`, `CS-34`).
//!
//! The agent may only attach to, inspect, or record tabs that:
//! 1. Are unpinned (Chrome cannot group pinned tabs without unpinning them).
//! 2. Belong to the user-owned `oms` Chrome tab group (verified by group title or registered
//!    per-window `oms` group ID).
//! 3. Display a validated `http://` or `https://` origin (never `chrome://`, `file://`,
//!    `devtools://`, `javascript:`, cloud metadata, or link-local) explicitly covered by the
//!    invocation's `granted_capabilities`.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};

use crate::{
    error::RelayError,
    policy::{DEFAULT_TAB_GROUP_TITLE, NormalizedOrigin, RelayPolicy, redact_sensitive_url},
    protocol::TabSnapshot,
};

/// Active attachment record for a tab currently attached by the relay bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedTabState {
    pub tab_id: u64,
    pub window_id: u64,
    pub group_id: i64,
    pub authorized_origin: NormalizedOrigin,
    pub attached_at_unix_ms: u64,
}

/// Reason a tab cannot be accessed by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabIneligibilityReason {
    PinnedTab,
    NotInOmsGroup,
    ForbiddenSchemeOrOrigin,
    OriginNotGranted,
    DiscardedTab,
}

/// Summary describing a tab's ownership and authorization status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabOwnershipSummary {
    pub tab: TabSnapshot,
    pub in_oms_group: bool,
    pub attached: bool,
    pub eligible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ineligibility_reason: Option<TabIneligibilityReason>,
}

/// Tracks the user-owned `oms` tab group across Chrome windows and fences all relay tab
/// attachments to enrolled tabs on granted origins (`R13`, `B5`).
#[derive(Debug, Clone)]
pub struct TabGroupOwnership {
    group_title: String,
    oms_group_ids_by_window: BTreeMap<u64, BTreeSet<i64>>,
    enrolled_tabs: BTreeSet<u64>,
    attached_tabs: BTreeMap<u64, AttachedTabState>,
}

impl Default for TabGroupOwnership {
    fn default() -> Self {
        Self::new(DEFAULT_TAB_GROUP_TITLE)
    }
}

impl TabGroupOwnership {
    /// Create a tab-group ownership tracker requiring tabs to reside in `group_title`
    /// (defaults to `"oms"` when empty).
    pub fn new(group_title: impl Into<String>) -> Self {
        let raw = group_title.into();
        let trimmed = raw.trim();
        let effective = if trimmed.is_empty() {
            DEFAULT_TAB_GROUP_TITLE.to_owned()
        } else {
            trimmed.to_owned()
        };
        Self {
            group_title: effective,
            oms_group_ids_by_window: BTreeMap::new(),
            enrolled_tabs: BTreeSet::new(),
            attached_tabs: BTreeMap::new(),
        }
    }

    /// Configured user-owned Chrome tab group title (default `"oms"`).
    pub fn group_title(&self) -> &str {
        &self.group_title
    }

    /// Register a Chrome `group_id` in `window_id` as an instance of the user-owned `oms` group.
    pub fn register_oms_group(&mut self, window_id: u64, group_id: i64) -> Result<(), RelayError> {
        if group_id < 0 {
            return Err(RelayError::InvalidArgument(format!(
                "tab group id must be non-negative, got {group_id}"
            )));
        }
        self.oms_group_ids_by_window
            .entry(window_id)
            .or_default()
            .insert(group_id);
        Ok(())
    }

    /// Check whether `tab` currently belongs to the user-owned `oms` tab group.
    ///
    /// Returns `false` fail-closed for pinned tabs, ungrouped tabs (`None` or `< 0`), or tabs
    /// belonging to any other Chrome tab group.
    pub fn is_in_oms_group(&self, tab: &TabSnapshot) -> bool {
        if tab.pinned {
            return false;
        }
        let Some(group_id) = tab.group_id.filter(|gid| *gid >= 0) else {
            return false;
        };
        match tab.group_title.as_deref() {
            Some(title) => title == self.group_title,
            None => self
                .oms_group_ids_by_window
                .get(&tab.window_id)
                .is_some_and(|known| known.contains(&group_id)),
        }
    }

    /// Synchronize ownership state with a fresh [`TabSnapshot`] from the extension.
    ///
    /// If the user dragged a previously attached tab out of the `oms` group, pinned it, or
    /// navigated it to a forbidden scheme/origin, its attachment is immediately revoked and
    /// `Some(revocation_reason)` is returned so the bridge detaches `chrome.debugger`.
    pub fn observe_tab(&mut self, tab: &TabSnapshot, policy: &RelayPolicy) -> Option<String> {
        if !tab.pinned {
            if let (Some(group_id), Some(title)) = (tab.group_id, tab.group_title.as_deref()) {
                if group_id >= 0 && title == self.group_title {
                    self.oms_group_ids_by_window
                        .entry(tab.window_id)
                        .or_default()
                        .insert(group_id);
                }
            }
        }

        let in_group = self.is_in_oms_group(tab);
        if in_group {
            self.enrolled_tabs.insert(tab.tab_id);
        } else {
            self.enrolled_tabs.remove(&tab.tab_id);
        }

        if let Some(attached) = self.attached_tabs.get(&tab.tab_id).cloned() {
            if !in_group {
                self.attached_tabs.remove(&tab.tab_id);
                return Some(format!(
                    "tab {} left user-owned `{}` tab group; attachment revoked",
                    tab.tab_id, self.group_title
                ));
            }
            match policy.validate_tab_url(&tab.url) {
                Ok(current_origin) if current_origin == attached.authorized_origin => {
                    if let Some(group_id) = tab.group_id.filter(|gid| *gid >= 0) {
                        if let Some(entry) = self.attached_tabs.get_mut(&tab.tab_id) {
                            entry.window_id = tab.window_id;
                            entry.group_id = group_id;
                        }
                    }
                }
                Ok(new_origin) => {
                    self.attached_tabs.remove(&tab.tab_id);
                    return Some(format!(
                        "tab {} navigated cross-origin from `{}` to `{}`; attachment revoked",
                        tab.tab_id,
                        attached.authorized_origin.as_str(),
                        new_origin.as_str()
                    ));
                }
                Err(error) => {
                    self.attached_tabs.remove(&tab.tab_id);
                    return Some(format!(
                        "tab {} navigated to disallowed URL ({error}); attachment revoked",
                        tab.tab_id
                    ));
                }
            }
        }
        None
    }

    /// Remove all enrollment and attachment state for a closed tab.
    pub fn remove_tab(&mut self, tab_id: u64) -> bool {
        self.enrolled_tabs.remove(&tab_id);
        self.attached_tabs.remove(&tab_id).is_some()
    }

    /// Verify that `tab` is eligible for relay access under `policy` and `granted_capabilities`.
    ///
    /// Enforces:
    /// 1. Non-empty `granted_capabilities` (fail closed).
    /// 2. Unpinned membership in the user-owned `oms` tab group.
    /// 3. Not discarded.
    /// 4. Valid non-SSRF `http`/`https` origin explicitly granted in `granted_capabilities`.
    pub fn verify_tab_access(
        &self,
        tab: &TabSnapshot,
        policy: &RelayPolicy,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<NormalizedOrigin, RelayError> {
        if granted_capabilities.is_empty() {
            return Err(RelayError::CapabilityDenied(
                "tab access denied: granted_capabilities is empty (fail-closed)".to_owned(),
            ));
        }

        if tab.pinned {
            return Err(RelayError::TabOwnershipDenied {
                tab_id: tab.tab_id,
                reason: "pinned tabs cannot be enrolled in the `oms` tab group".to_owned(),
            });
        }

        if !self.is_in_oms_group(tab) {
            return Err(RelayError::TabOwnershipDenied {
                tab_id: tab.tab_id,
                reason: format!(
                    "tab is not in the user-owned `{}` tab group (url={})",
                    self.group_title,
                    redact_sensitive_url(&tab.url)
                ),
            });
        }

        if tab.discarded {
            return Err(RelayError::TabOwnershipDenied {
                tab_id: tab.tab_id,
                reason: "tab is discarded by Chrome and cannot answer debugger calls".to_owned(),
            });
        }

        policy.authorize_tab_origin(&tab.url, granted_capabilities)
    }

    /// Attach `tab` after enforcing `oms` tab-group ownership and granted-origin checks.
    pub fn attach_tab(
        &mut self,
        tab: &TabSnapshot,
        policy: &RelayPolicy,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<AttachedTabState, RelayError> {
        let authorized_origin = self.verify_tab_access(tab, policy, granted_capabilities)?;
        let group_id =
            tab.group_id
                .filter(|gid| *gid >= 0)
                .ok_or_else(|| RelayError::TabOwnershipDenied {
                    tab_id: tab.tab_id,
                    reason: format!("tab lacks an active `{}` tab group id", self.group_title),
                })?;
        self.enrolled_tabs.insert(tab.tab_id);
        let state = AttachedTabState {
            tab_id: tab.tab_id,
            window_id: tab.window_id,
            group_id,
            authorized_origin,
            attached_at_unix_ms: now_unix_ms(),
        };
        self.attached_tabs.insert(tab.tab_id, state.clone());
        Ok(state)
    }

    /// Re-verify an already attached tab before performing any snapshot, Teach, or GIF operation.
    ///
    /// Automatically revokes attachment if the tab left the `oms` group or navigated to an
    /// ungranted or disallowed URL.
    pub fn revalidate_attached_tab(
        &mut self,
        tab: &TabSnapshot,
        policy: &RelayPolicy,
        granted_capabilities: &[CapabilitySpec],
    ) -> Result<AttachedTabState, RelayError> {
        let Some(existing) = self.attached_tabs.get(&tab.tab_id).cloned() else {
            return Err(RelayError::TabOwnershipDenied {
                tab_id: tab.tab_id,
                reason: "tab is not attached; call `attach_tab` first".to_owned(),
            });
        };

        let verified_origin = match self.verify_tab_access(tab, policy, granted_capabilities) {
            Ok(origin) => origin,
            Err(error) => {
                self.attached_tabs.remove(&tab.tab_id);
                return Err(error);
            }
        };

        if verified_origin != existing.authorized_origin {
            self.attached_tabs.remove(&tab.tab_id);
            return Err(RelayError::OriginNotGranted {
                origin: verified_origin.as_str().to_owned(),
                url: redact_sensitive_url(&tab.url),
            });
        }

        Ok(existing)
    }

    /// Detach a tab by id, returning the previous [`AttachedTabState`] if attached.
    pub fn detach_tab(&mut self, tab_id: u64) -> Option<AttachedTabState> {
        self.attached_tabs.remove(&tab_id)
    }

    /// Return whether `tab_id` is currently attached.
    pub fn is_attached(&self, tab_id: u64) -> bool {
        self.attached_tabs.contains_key(&tab_id)
    }

    /// Return all currently attached tab ids.
    pub fn attached_tab_ids(&self) -> Vec<u64> {
        self.attached_tabs.keys().copied().collect()
    }

    /// Return the attachment record for `tab_id`, if attached.
    pub fn attached_state(&self, tab_id: u64) -> Option<&AttachedTabState> {
        self.attached_tabs.get(&tab_id)
    }

    /// Produce redacted ownership summaries for tabs visible to the agent.
    ///
    /// Forbidden browser-internal tabs (`chrome://`, `devtools://`, `file://`, `chrome-extension://`,
    /// cloud-metadata/link-local) are filtered out completely so internal browser pages are never
    /// exposed to the agent (`R13`, `B5`).
    pub fn summarize_visible_tabs(
        &self,
        tabs: &[TabSnapshot],
        policy: &RelayPolicy,
        granted_capabilities: &[CapabilitySpec],
    ) -> Vec<TabOwnershipSummary> {
        let mut summaries = Vec::new();
        for tab in tabs {
            // Hide browser-internal, file, devtools, javascript, and metadata pages completely.
            if policy.validate_tab_url(&tab.url).is_err() {
                continue;
            }
            let in_oms_group = self.is_in_oms_group(tab);
            let attached = self.is_attached(tab.tab_id);
            let (eligible, ineligibility_reason) = if tab.pinned {
                (false, Some(TabIneligibilityReason::PinnedTab))
            } else if !in_oms_group {
                (false, Some(TabIneligibilityReason::NotInOmsGroup))
            } else if tab.discarded {
                (false, Some(TabIneligibilityReason::DiscardedTab))
            } else if policy
                .authorize_tab_origin(&tab.url, granted_capabilities)
                .is_err()
            {
                (false, Some(TabIneligibilityReason::OriginNotGranted))
            } else {
                (true, None)
            };
            summaries.push(TabOwnershipSummary {
                tab: tab.redacted(),
                in_oms_group,
                attached,
                eligible,
                ineligibility_reason,
            });
        }
        summaries
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}
