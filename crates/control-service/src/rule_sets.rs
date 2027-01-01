//! Lazy rule-set loading for the control service.
//!
//! A set is parsed the first time a rule references it and cached by set id.
//! A failed load is cached as an error too, so a corrupt or missing file is
//! not re-read on every packet; the failure is reported once through the
//! alert path by the caller. Updating or deleting a set invalidates its
//! cache entry (and bumps `routing_revision`).
//!
//! `SetCache` implements `policy_engine::SetIndex`: lookups only consult the
//! cache. The caller loads referenced sets first (`ensure`), so the packet
//! path never parses a file.

use std::collections::HashMap;
use std::net::IpAddr;

use core_types::{normalize_set_id, RuleSetFormat, RuleSetMeta};
use policy_engine::{SetError, SetIndex};
use rule_set::{Domains, IpRanges};

/// A parsed, merged set entry ready for matching.
#[derive(Debug, Clone)]
pub enum LoadedSet {
    Geoip(IpRanges),
    Geosite(Domains),
}

impl LoadedSet {
    pub fn format(&self) -> RuleSetFormat {
        match self {
            LoadedSet::Geoip(_) => RuleSetFormat::Geoip,
            LoadedSet::Geosite(_) => RuleSetFormat::Geosite,
        }
    }
}

/// Source of the raw `.dat` bytes for a set row. Production reads the
/// daemon's copy at `RuleSetMeta::source_path`; tests inject a counting fake.
pub trait SetFileLoader: Send {
    fn read(&self, meta: &RuleSetMeta) -> Result<Vec<u8>, String>;
}

/// Reads the file at `meta.source_path`.
#[derive(Debug, Default)]
pub struct FsLoader;

impl SetFileLoader for FsLoader {
    fn read(&self, meta: &RuleSetMeta) -> Result<Vec<u8>, String> {
        std::fs::read(&meta.source_path).map_err(|e| format!("{}: {e}", meta.source_path))
    }
}

/// Parse the raw bytes of a set and pick the entry named by `meta.id`.
///
/// Fails with `SetError::Corrupt` when the file does not parse or does not
/// contain the entry; `Missing` is reserved for "no row / no file".
pub fn parse_entry(meta: &RuleSetMeta, bytes: &[u8]) -> Result<LoadedSet, SetError> {
    let Some((format, code)) = core_types::parse_set_id(&meta.id) else {
        return Err(SetError::Corrupt {
            set_id: meta.id.clone(),
            reason: "set id has no geoip/geosite prefix".to_string(),
        });
    };
    if format != meta.format {
        return Err(SetError::Corrupt {
            set_id: meta.id.clone(),
            reason: format!(
                "set id says {} but the row format is {}",
                format.as_str(),
                meta.format.as_str()
            ),
        });
    }
    match format {
        RuleSetFormat::Geoip => match rule_set::parse_geoip(bytes) {
            Ok(file) => file
                .get(&code)
                .cloned()
                .map(LoadedSet::Geoip)
                .ok_or_else(|| SetError::Corrupt {
                    set_id: meta.id.clone(),
                    reason: format!("entry {code:?} not found in file"),
                }),
            Err(e) => Err(SetError::Corrupt {
                set_id: meta.id.clone(),
                reason: e.to_string(),
            }),
        },
        RuleSetFormat::Geosite => match rule_set::parse_geosite(bytes) {
            Ok(file) => file
                .get(&code)
                .cloned()
                .map(LoadedSet::Geosite)
                .ok_or_else(|| SetError::Corrupt {
                    set_id: meta.id.clone(),
                    reason: format!("entry {code:?} not found in file"),
                }),
            Err(e) => Err(SetError::Corrupt {
                set_id: meta.id.clone(),
                reason: e.to_string(),
            }),
        },
    }
}

/// Cache of loaded sets keyed by canonical set id.
pub struct SetCache {
    entries: HashMap<String, Result<LoadedSet, SetError>>,
    loader: Box<dyn SetFileLoader>,
}

impl Default for SetCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SetCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            loader: Box::new(FsLoader),
        }
    }

    pub fn with_loader(loader: Box<dyn SetFileLoader>) -> Self {
        Self {
            entries: HashMap::new(),
            loader,
        }
    }

    fn key(set_id: &str) -> String {
        normalize_set_id(set_id).unwrap_or_else(|| set_id.to_string())
    }

    /// Load `meta` unless it is already cached. Returns `Err` only when a
    /// **new** load attempt failed: a cached failure returns `Ok(())` so the
    /// caller reports the broken set once (counter + alert), not per packet.
    /// Matching then reads the cached error through `SetIndex::available`.
    pub fn ensure(&mut self, meta: &RuleSetMeta) -> Result<(), SetError> {
        let key = Self::key(&meta.id);
        if self.entries.contains_key(&key) {
            return Ok(());
        }
        let raw = match self.loader.read(meta) {
            Ok(bytes) => parse_entry(meta, &bytes),
            // A row whose file is gone is `Missing`: the set is listed but
            // unusable.
            Err(_) => Err(SetError::Missing {
                set_id: key.clone(),
            }),
        };
        let outcome = raw.as_ref().map(|_| ()).map_err(Clone::clone);
        self.entries.insert(key, raw);
        outcome
    }

    /// True when `set_id` is cached and parsed successfully.
    pub fn is_loaded(&self, set_id: &str) -> bool {
        matches!(self.entries.get(&Self::key(set_id)), Some(Ok(_)))
    }

    /// Record a load outcome directly (used by import to prime the cache).
    pub fn insert_loaded(&mut self, set_id: &str, set: LoadedSet) {
        self.entries.insert(Self::key(set_id), Ok(set));
    }

    /// Cache "no row for this id" so the packet path does not re-query the
    /// repository for every packet. Importing the set replaces the entry.
    pub fn mark_missing(&mut self, set_id: &str) {
        self.entries.insert(
            Self::key(set_id),
            Err(SetError::Missing {
                set_id: Self::key(set_id),
            }),
        );
    }

    /// Forget one set so the next reference reloads it.
    pub fn invalidate(&mut self, set_id: &str) {
        self.entries.remove(&Self::key(set_id));
    }

    /// Ids of sets currently loaded successfully (display / dialog path).
    pub fn loaded_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, v)| v.is_ok())
            .map(|(k, _)| k.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Current error for a set id, if it failed to load.
    pub fn error_for(&self, set_id: &str) -> Option<SetError> {
        match self.entries.get(&Self::key(set_id)) {
            Some(Err(e)) => Some(e.clone()),
            _ => None,
        }
    }

    /// True when `set_id` is cached (either way).
    pub fn contains(&self, set_id: &str) -> bool {
        self.entries.contains_key(&Self::key(set_id))
    }
}

impl SetIndex for SetCache {
    fn available(&self, set_id: &str) -> Result<(), SetError> {
        let key = Self::key(set_id);
        match self.entries.get(&key) {
            None => Err(SetError::Missing { set_id: key }),
            Some(Err(e)) => Err(e.clone()),
            Some(Ok(_)) => Ok(()),
        }
    }

    fn contains_ip(&self, set_id: &str, ip: &str) -> Result<bool, SetError> {
        let key = Self::key(set_id);
        match self.entries.get(&key) {
            None => Err(SetError::Missing { set_id: key }),
            Some(Err(e)) => Err(e.clone()),
            Some(Ok(LoadedSet::Geoip(ranges))) => {
                let Ok(addr) = ip.parse::<IpAddr>() else {
                    return Ok(false);
                };
                Ok(ranges.contains(addr))
            }
            Some(Ok(LoadedSet::Geosite(_))) => Err(SetError::WrongKind { set_id: key }),
        }
    }

    fn contains_domain(&self, set_id: &str, host: &str) -> Result<bool, SetError> {
        let key = Self::key(set_id);
        match self.entries.get(&key) {
            None => Err(SetError::Missing { set_id: key }),
            Some(Err(e)) => Err(e.clone()),
            Some(Ok(LoadedSet::Geosite(domains))) => Ok(domains.contains(host)),
            Some(Ok(LoadedSet::Geoip(_))) => Err(SetError::WrongKind { set_id: key }),
        }
    }
}

/// Number of entries in a parsed set: merged IP ranges for geoip, domain
/// entries (suffix + full + regex) for geosite.
pub fn set_entry_count(set: &LoadedSet) -> usize {
    match set {
        LoadedSet::Geoip(ranges) => ranges.len(),
        LoadedSet::Geosite(domains) => domains.len() + domains.regex_len(),
    }
}
