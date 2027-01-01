//! v2fly rule-set catalog for the Settings → Rule sets tab.
//!
//! The Settings process (not the daemon) downloads the two upstream files
//! once per day into the user's cache, checks each file against the
//! release's published `.sha256sum`, extracts the set list, and lets the
//! user import one set. Import goes through the existing
//! `ControlRequest::UpdateRuleSet` with the cached local path, so the daemon
//! still never touches the network: it reads a local file, copies it under
//! its data directory, and records digest and entry count.
//!
//! Nothing here is on the policy path. A download failure only leaves the
//! catalog empty; rules keep matching whatever sets the daemon already has.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_types::RuleSetFormat;
use serde::{Deserialize, Serialize};

use crate::https;

/// Per-connection read timeout for the `.dat` download (23 MB).
pub const DAT_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for the small `.sha256sum` sidecar.
pub const CHECKSUM_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a cached file is reused before downloading again.
pub const CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// Redirects followed for a `latest/download/...` URL: GitHub redirects to
/// the release tag and then to the asset host.
const MAX_REDIRECTS: usize = 6;

const ACCEPT_DAT: &str = "application/octet-stream";
const ACCEPT_TEXT: &str = "text/plain";

/// Caps the `.dat` download at the same limit the daemon enforces on import.
pub const MAX_DAT_BYTES: usize = 128 * 1024 * 1024;

/// One upstream source. `file_name` is the asset name in the release.
#[derive(Debug, Clone, Copy)]
pub struct CatalogSource {
    pub format: RuleSetFormat,
    pub file_name: &'static str,
    pub url: &'static str,
    pub checksum_url: &'static str,
    /// Size shown in the dialog before the download starts.
    pub approx_mb: u32,
}

pub const GEOIP_SOURCE: CatalogSource = CatalogSource {
    format: RuleSetFormat::Geoip,
    file_name: "geoip.dat",
    url: "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
    checksum_url: "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat.sha256sum",
    approx_mb: 23,
};

pub const GEOSITE_SOURCE: CatalogSource = CatalogSource {
    format: RuleSetFormat::Geosite,
    file_name: "dlc.dat",
    url: "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
    checksum_url:
        "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat.sha256sum",
    approx_mb: 3,
};

pub fn source_for(format: RuleSetFormat) -> &'static CatalogSource {
    match format {
        RuleSetFormat::Geoip => &GEOIP_SOURCE,
        RuleSetFormat::Geosite => &GEOSITE_SOURCE,
    }
}

/// One set (category) inside a `.dat` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSet {
    pub code: String,
    pub format: RuleSetFormat,
    /// Merged IP ranges for geoip, domains + regexes for geosite.
    pub entry_count: usize,
}

impl CatalogSet {
    /// Full set id used by rules, e.g. `geoip:ir`.
    pub fn id(&self) -> String {
        format!("{}:{}", self.format.as_str(), self.code)
    }

    /// What the count means, for the list row.
    pub fn count_label(&self) -> String {
        match self.format {
            RuleSetFormat::Geoip => format!("{} ranges", self.entry_count),
            RuleSetFormat::Geosite => format!("{} entries", self.entry_count),
        }
    }
}

/// A downloaded and verified file plus the sets it contains.
#[derive(Debug, Clone)]
pub struct Catalog {
    pub digest: String,
    pub fetched_at_secs: u64,
    /// Local path of the cached file; passed to `UpdateRuleSet`.
    pub path: PathBuf,
    pub byte_len: usize,
    pub sets: Vec<CatalogSet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheMeta {
    digest: String,
    fetched_at_secs: u64,
}

/// Directory the catalog files are cached in.
///
/// `NETKEEP_RULE_SET_CATALOG` overrides the whole path so tests never touch
/// the real cache.
pub fn cache_dir() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("NETKEEP_RULE_SET_CATALOG") {
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    if let Ok(base) = std::env::var("XDG_CACHE_HOME") {
        if !base.is_empty() {
            return Some(PathBuf::from(base).join("netkeep").join("rule-set-catalog"));
        }
    }
    std::env::var("HOME")
        .ok()
        .filter(|home| !home.is_empty())
        .map(|home| PathBuf::from(home).join(".cache/netkeep/rule-set-catalog"))
}

/// Extract the SHA-256 for `file_name` from a `sha256sum` text file.
///
/// The format is one `<64 hex chars>  <name>` per line; a leading `*` (binary
/// mode) before the name is accepted. Fails when no line names the file or
/// the digest is not 64 hex characters.
pub fn parse_sha256sum(text: &str, file_name: &str) -> Result<String, String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((digest, name)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let name = name.trim().trim_start_matches('*');
        if name != file_name {
            continue;
        }
        let digest = digest.trim().to_ascii_lowercase();
        if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(digest);
        }
        return Err(format!(
            "digest for {file_name} is not a SHA-256 hex string"
        ));
    }
    Err(format!("the checksum file has no entry for {file_name}"))
}

/// Check `bytes` against the published digest and list the sets inside.
///
/// The parse runs on the verified bytes; a file that does not parse as the
/// expected format is rejected rather than shown.
pub fn verify_and_list(
    source: &CatalogSource,
    bytes: &[u8],
    checksum_text: &str,
) -> Result<(String, Vec<CatalogSet>), String> {
    let expected = parse_sha256sum(checksum_text, source.file_name)?;
    let actual = rule_set::digest_hex(bytes);
    if actual != expected {
        return Err(format!(
            "{} digest mismatch: expected {expected}, got {actual}",
            source.file_name
        ));
    }
    let sets = list_sets(source.format, bytes)?;
    Ok((actual, sets))
}

/// Parse a `.dat` file and list its sets sorted by code.
pub fn list_sets(format: RuleSetFormat, bytes: &[u8]) -> Result<Vec<CatalogSet>, String> {
    match format {
        RuleSetFormat::Geoip => {
            let parsed =
                rule_set::parse_geoip(bytes).map_err(|e| format!("not a geoip file: {e}"))?;
            Ok(parsed
                .codes()
                .into_iter()
                .map(|code| CatalogSet {
                    code: code.to_string(),
                    format: RuleSetFormat::Geoip,
                    entry_count: parsed.get(code).map(|r| r.len()).unwrap_or(0),
                })
                .collect())
        }
        RuleSetFormat::Geosite => {
            let parsed =
                rule_set::parse_geosite(bytes).map_err(|e| format!("not a geosite file: {e}"))?;
            Ok(parsed
                .codes()
                .into_iter()
                .map(|code| CatalogSet {
                    code: code.to_string(),
                    format: RuleSetFormat::Geosite,
                    entry_count: parsed
                        .get(code)
                        .map(|d| d.len() + d.regex_len())
                        .unwrap_or(0),
                })
                .collect())
        }
    }
}

/// Download the `.sha256sum` and the `.dat` from the upstream release.
pub fn fetch_source(source: &CatalogSource) -> Result<(Vec<u8>, Vec<CatalogSet>, String), String> {
    let checksum = https::get_following_redirects(
        source.checksum_url,
        ACCEPT_TEXT,
        CHECKSUM_TIMEOUT,
        1024,
        MAX_REDIRECTS,
    )?;
    let checksum_text = String::from_utf8_lossy(&checksum).into_owned();
    let bytes = https::get_following_redirects(
        source.url,
        ACCEPT_DAT,
        DAT_TIMEOUT,
        MAX_DAT_BYTES,
        MAX_REDIRECTS,
    )?;
    let (digest, sets) = verify_and_list(source, &bytes, &checksum_text)?;
    Ok((bytes, sets, digest))
}

/// Load the cached catalog for `format`, downloading only when missing,
/// stale (`fetched_at + CACHE_TTL_SECS <= now`), corrupt, or `refresh` is set.
///
/// `fetch` is injected so tests never touch the network.
pub fn load_or_fetch(
    format: RuleSetFormat,
    cache_dir: &Path,
    refresh: bool,
    now_secs: u64,
    fetch: impl FnOnce(&CatalogSource) -> Result<(Vec<u8>, Vec<CatalogSet>, String), String>,
) -> Result<Catalog, String> {
    let source = source_for(format);
    let file_path = cache_dir.join(source.file_name);
    let meta_path = cache_dir.join(format!("{}.meta.json", source.file_name));

    if !refresh {
        if let Ok(cached) = load_cached(source, &file_path, &meta_path, now_secs) {
            return Ok(cached);
        }
    }

    let (bytes, sets, digest) = fetch(source)?;
    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("cannot create {}: {e}", cache_dir.display()))?;
    let tmp = file_path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &file_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace {}: {e}", file_path.display())
    })?;
    let meta = CacheMeta {
        digest: digest.clone(),
        fetched_at_secs: now_secs,
    };
    let meta_bytes = serde_json::to_vec(&meta).map_err(|e| format!("serialize cache meta: {e}"))?;
    fs::write(&meta_path, meta_bytes).map_err(|e| format!("write {}: {e}", meta_path.display()))?;
    Ok(Catalog {
        digest,
        fetched_at_secs: now_secs,
        path: file_path,
        byte_len: bytes.len(),
        sets,
    })
}

fn load_cached(
    source: &CatalogSource,
    file_path: &Path,
    meta_path: &Path,
    now_secs: u64,
) -> Result<Catalog, String> {
    let meta_bytes = fs::read(meta_path).map_err(|e| format!("no cache meta: {e}"))?;
    let meta: CacheMeta =
        serde_json::from_slice(&meta_bytes).map_err(|e| format!("bad cache meta: {e}"))?;
    if now_secs >= meta.fetched_at_secs.saturating_add(CACHE_TTL_SECS) {
        return Err("cached catalog is stale".to_string());
    }
    let bytes = fs::read(file_path).map_err(|e| format!("no cached file: {e}"))?;
    if rule_set::digest_hex(&bytes) != meta.digest {
        return Err("cached file does not match its recorded digest".to_string());
    }
    let sets = list_sets(source.format, &bytes)?;
    Ok(Catalog {
        digest: meta.digest,
        fetched_at_secs: meta.fetched_at_secs,
        path: file_path.to_path_buf(),
        byte_len: bytes.len(),
        sets,
    })
}

/// `YYYY-MM-DD` in UTC for an epoch timestamp. Storage and UI stay UTC, so
/// no local timezone is involved.
pub fn format_utc_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Human-readable byte count: `2.4 MB`, `640 KB`.
pub fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

/// Short digest for list rows: first 6 and last 4 hex chars.
pub fn short_digest(digest: &str) -> String {
    if digest.len() <= 12 {
        return digest.to_string();
    }
    format!("{}…{}", &digest[..6], &digest[digest.len() - 4..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn geoip_bytes() -> Vec<u8> {
        rule_set::encode::geoip_file(&[
            (
                "ir",
                vec![
                    rule_set::encode::cidr(Ipv4Addr::new(91, 108, 4, 0).into(), 22),
                    rule_set::encode::cidr(Ipv4Addr::new(149, 154, 160, 0).into(), 20),
                ],
            ),
            (
                "cn",
                vec![rule_set::encode::cidr(Ipv4Addr::new(1, 0, 1, 0).into(), 24)],
            ),
        ])
    }

    fn geosite_bytes() -> Vec<u8> {
        rule_set::encode::geosite_file(&[(
            "ads",
            vec![
                rule_set::encode::domain(2, "doubleclick.net"),
                rule_set::encode::domain(3, "ads.example.com"),
            ],
        )])
    }

    fn checksum_for(file_name: &str, bytes: &[u8]) -> String {
        format!("{}  {file_name}\n", rule_set::digest_hex(bytes))
    }

    #[test]
    fn parses_the_matching_checksum_line() {
        let text = "aaaa  other.dat\n799f86272a7d1671c19d4b377e6ff991d29a19afc5db40ab2a1992fc503027e5  dlc.dat\n";
        assert_eq!(
            parse_sha256sum(text, "dlc.dat").unwrap(),
            "799f86272a7d1671c19d4b377e6ff991d29a19afc5db40ab2a1992fc503027e5"
        );
        let hex64 = "ab".repeat(32);
        assert_eq!(
            parse_sha256sum(&format!("{hex64} *geoip.dat\n"), "geoip.dat").unwrap(),
            hex64
        );
        let err = parse_sha256sum("abc123 *geoip.dat\n", "geoip.dat").unwrap_err();
        assert!(err.contains("not a SHA-256"), "{err}");
    }

    #[test]
    fn checksum_line_for_another_file_is_rejected() {
        let err = parse_sha256sum("aaaa  other.dat\n", "dlc.dat").unwrap_err();
        assert!(err.contains("no entry for dlc.dat"), "{err}");
    }

    #[test]
    fn verify_rejects_a_digest_mismatch() {
        let bytes = geoip_bytes();
        let wrong = checksum_for("geoip.dat", b"different bytes");
        let err = verify_and_list(&GEOIP_SOURCE, &bytes, &wrong).unwrap_err();
        assert!(err.contains("digest mismatch"), "{err}");
    }

    #[test]
    fn verify_lists_geoip_sets_with_range_counts() {
        let bytes = geoip_bytes();
        let checksum = checksum_for("geoip.dat", &bytes);
        let (digest, sets) = verify_and_list(&GEOIP_SOURCE, &bytes, &checksum).unwrap();
        assert_eq!(digest, rule_set::digest_hex(&bytes));
        let ids: Vec<String> = sets.iter().map(CatalogSet::id).collect();
        assert_eq!(ids, vec!["geoip:cn", "geoip:ir"]);
        let ir = sets.iter().find(|s| s.code == "ir").unwrap();
        assert_eq!(ir.entry_count, 2);
        assert_eq!(ir.count_label(), "2 ranges");
    }

    #[test]
    fn verify_lists_geosite_sets_with_domain_counts() {
        let bytes = geosite_bytes();
        let checksum = checksum_for("dlc.dat", &bytes);
        let (_, sets) = verify_and_list(&GEOSITE_SOURCE, &bytes, &checksum).unwrap();
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].id(), "geosite:ads");
        assert_eq!(sets[0].entry_count, 2);
        assert_eq!(sets[0].count_label(), "2 entries");
    }

    #[test]
    fn a_file_of_the_wrong_format_is_rejected() {
        let bytes = geosite_bytes();
        let checksum = checksum_for("geoip.dat", &bytes);
        let err = verify_and_list(&GEOIP_SOURCE, &bytes, &checksum).unwrap_err();
        assert!(err.contains("not a geoip file"), "{err}");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("netkeep-catalog-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn first_load_fetches_and_second_load_reuses_the_cache() {
        let dir = temp_dir("fresh");
        let bytes = geoip_bytes();
        let calls = std::cell::Cell::new(0);
        let first = load_or_fetch(RuleSetFormat::Geoip, &dir, false, 1_000, |_| {
            calls.set(calls.get() + 1);
            Ok((
                bytes.clone(),
                list_sets(RuleSetFormat::Geoip, &bytes)?,
                rule_set::digest_hex(&bytes),
            ))
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(first.digest, rule_set::digest_hex(&bytes));
        assert!(first.path.ends_with("geoip.dat"));

        let second = load_or_fetch(RuleSetFormat::Geoip, &dir, false, 2_000, |_| {
            panic!("a fresh cache must not download again")
        })
        .unwrap();
        assert_eq!(second.fetched_at_secs, 1_000);
        assert_eq!(second.sets.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stale_cache_downloads_again() {
        let dir = temp_dir("stale");
        let bytes = geoip_bytes();
        load_or_fetch(RuleSetFormat::Geoip, &dir, false, 1_000, |_| {
            Ok((
                bytes.clone(),
                list_sets(RuleSetFormat::Geoip, &bytes)?,
                rule_set::digest_hex(&bytes),
            ))
        })
        .unwrap();
        let refreshed = load_or_fetch(
            RuleSetFormat::Geoip,
            &dir,
            false,
            1_000 + CACHE_TTL_SECS,
            |_| {
                Ok((
                    bytes.clone(),
                    list_sets(RuleSetFormat::Geoip, &bytes)?,
                    rule_set::digest_hex(&bytes),
                ))
            },
        )
        .unwrap();
        assert_eq!(refreshed.fetched_at_secs, 1_000 + CACHE_TTL_SECS);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tampered_cache_file_is_not_served() {
        let dir = temp_dir("tampered");
        let bytes = geoip_bytes();
        load_or_fetch(RuleSetFormat::Geoip, &dir, false, 1_000, |_| {
            Ok((
                bytes.clone(),
                list_sets(RuleSetFormat::Geoip, &bytes)?,
                rule_set::digest_hex(&bytes),
            ))
        })
        .unwrap();
        fs::write(dir.join("geoip.dat"), b"tampered").unwrap();
        let again = load_or_fetch(RuleSetFormat::Geoip, &dir, false, 2_000, |_| {
            Ok((
                bytes.clone(),
                list_sets(RuleSetFormat::Geoip, &bytes)?,
                rule_set::digest_hex(&bytes),
            ))
        })
        .unwrap();
        assert_eq!(fs::read(dir.join("geoip.dat")).unwrap(), bytes);
        assert_eq!(again.digest, rule_set::digest_hex(&bytes));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_forces_a_download_even_when_fresh() {
        let dir = temp_dir("refresh");
        let bytes = geoip_bytes();
        load_or_fetch(RuleSetFormat::Geoip, &dir, false, 1_000, |_| {
            Ok((
                bytes.clone(),
                list_sets(RuleSetFormat::Geoip, &bytes)?,
                rule_set::digest_hex(&bytes),
            ))
        })
        .unwrap();
        let refreshed = load_or_fetch(RuleSetFormat::Geoip, &dir, true, 2_000, |_| {
            Ok((
                bytes.clone(),
                list_sets(RuleSetFormat::Geoip, &bytes)?,
                rule_set::digest_hex(&bytes),
            ))
        })
        .unwrap();
        assert_eq!(refreshed.fetched_at_secs, 2_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_epoch_seconds_as_utc_dates() {
        assert_eq!(format_utc_date(0), "1970-01-01");
        assert_eq!(format_utc_date(1_797_724_800), "2026-12-20");
        assert_eq!(format_utc_date(1_798_761_600), "2027-01-01");
        assert_eq!(format_utc_date(1_798_761_600 - 86_400), "2026-12-31");
    }

    /// Live network check against the real v2fly releases. Run with
    /// `cargo test -p netkeep-gpui rule_set_catalog_fetches_from_v2fly -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs network access to github.com"]
    fn rule_set_catalog_fetches_from_v2fly() {
        let dir = temp_dir("live");
        let geoip = load_or_fetch(RuleSetFormat::Geoip, &dir, true, 1_000, fetch_source)
            .expect("geoip download");
        assert_eq!(geoip.digest.len(), 64);
        assert!(geoip.sets.len() > 200, "geoip sets: {}", geoip.sets.len());
        assert!(
            geoip.sets.iter().any(|s| s.code == "ir"),
            "geoip:ir missing"
        );
        let geosite = load_or_fetch(RuleSetFormat::Geosite, &dir, true, 1_000, |s| {
            fetch_source(s)
        })
        .expect("geosite download");
        assert_eq!(geosite.digest.len(), 64);
        assert!(
            geosite.sets.len() > 1000,
            "geosite sets: {}",
            geosite.sets.len()
        );
        assert!(
            geosite.sets.iter().any(|s| s.code == "category-ads"),
            "geosite:category-ads missing"
        );
        println!(
            "geoip: {} sets, {} bytes; geosite(dlc.dat): {} sets, {} bytes",
            geoip.sets.len(),
            geoip.byte_len,
            geosite.sets.len(),
            geosite.byte_len
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_byte_counts() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2_470_400), "2.4 MB");
        assert_eq!(format_bytes(23_429_025), "22.3 MB");
        assert_eq!(format_bytes(130 * 1024), "130 KB");
    }

    #[test]
    fn short_digest_keeps_head_and_tail() {
        let d = "8f3a91c0e2b47d58a1f0c2d1aabbccdd";
        assert_eq!(short_digest(d), "8f3a91…ccdd");
        assert_eq!(short_digest("abc"), "abc");
    }
}
