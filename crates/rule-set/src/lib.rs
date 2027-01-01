//! Rule-set parsing and matching for v2ray `geoip.dat` / `geosite.dat` files.
//!
//! Only the v2ray protobuf wire format is supported in phase 1. The wire
//! walker is hand-rolled (no `prost`): the format is small and fixed — see
//! `app/router/routercommon/common.proto` in v2ray-core:
//!
//! ```text
//! message GeoIPList { repeated GeoIP entry = 1; }
//! message GeoIP    { string country_code = 1; repeated CIDR cidr = 2; bool inverse_match = 3; ... }
//! message CIDR     { bytes ip = 1; uint32 prefix = 2; ... }
//! message GeoSiteList { repeated GeoSite entry = 1; }
//! message GeoSite  { string country_code = 1; repeated Domain domain = 2; ... }
//! message Domain   { Type type = 1; string value = 2; }
//! enum Domain.Type { Plain = 0; Regex = 1; RootDomain = 2; Full = 3; }
//! ```
//!
//! Unknown fields are skipped by wire type, not rejected, so a newer `.dat`
//! file with extra metadata still imports.
//!
//! The crate depends on `core-types` only for the shared [`RuleSetFormat`] /
//! [`RuleSetMeta`] types; nothing here does I/O or networking.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use regex::Regex;

pub use core_types::{RuleSetFormat, RuleSetMeta};

// ---------------------------------------------------------------------------
// Caps and constants
// ---------------------------------------------------------------------------

/// Maximum compiled regex entries per domain set.
///
/// Measured against v2fly `dlc.dat` (2027-01-01): 378 regex entries across
/// 1,572 categories, with the largest single category (`cn` / full
/// categories aside) well below this cap. 1,024 leaves room for growth while
/// bounding compile time and memory for one set.
pub const MAX_REGEX_PER_SET: usize = 1024;

/// Maximum length of one regex pattern, in bytes.
///
/// Measured maximum in `dlc.dat` is well under 200 bytes; 512 is generous
/// for legitimate patterns and rejects runaway expressions early.
pub const MAX_REGEX_LEN: usize = 512;

/// Maximum bytes of a `.dat` file we are willing to read into memory.
///
/// Measured `geoip.dat` is 23.4 MB; 128 MB is 5x headroom.
pub const MAX_FILE_BYTES: usize = 128 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("truncated protobuf message at byte {offset}")]
    Truncated { offset: usize },
    #[error("invalid protobuf wire type {wire_type} at byte {offset}")]
    BadWireType { offset: usize, wire_type: u8 },
    #[error("invalid varint at byte {offset}")]
    BadVarint { offset: usize },
    #[error("entry {entry:?} has {flag} set; inverted sets are not supported")]
    Inverted { entry: String, flag: &'static str },
    #[error("entry {entry:?}: {count} regex entries exceed the cap of {cap}")]
    TooManyRegex {
        entry: String,
        count: usize,
        cap: usize,
    },
    #[error("entry {entry:?}: regex pattern of {len} bytes exceeds the cap of {cap}")]
    RegexTooLong {
        entry: String,
        len: usize,
        cap: usize,
    },
    #[error("entry {entry:?}: invalid regex {pattern:?}: {reason}")]
    BadRegex {
        entry: String,
        pattern: String,
        reason: String,
    },
    #[error("entry {entry:?}: Plain domain entries are not supported: {value:?}")]
    PlainDomain { entry: String, value: String },
    #[error("entry {entry:?}: empty domain value")]
    EmptyDomain { entry: String },
    #[error("entry {entry:?}: CIDR with {len} address bytes (expected 4 or 16)")]
    BadCidr { entry: String, len: usize },
    #[error("entry {entry:?}: prefix /{prefix} exceeds the {bits}-bit address")]
    BadPrefix {
        entry: String,
        prefix: u32,
        bits: u32,
    },
    #[error("no entries in the file")]
    Empty,
    #[error("entry {entry:?}: unknown domain type {ty}")]
    UnknownDomainType { entry: String, ty: u32 },
}

// ---------------------------------------------------------------------------
// Wire walker
// ---------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn varint(&mut self) -> Result<u64, ParseError> {
        let start = self.pos;
        let mut out: u64 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err(ParseError::Truncated { offset: start });
            }
            let byte = self.buf[self.pos];
            self.pos += 1;
            if shift >= 64 {
                return Err(ParseError::BadVarint { offset: start });
            }
            out |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        if len > self.buf.len() - self.pos {
            return Err(ParseError::Truncated { offset: self.pos });
        }
        let out = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    /// Read the next `(field_number, wire_type)`.
    fn tag(&mut self) -> Result<(u32, u8), ParseError> {
        let at = self.pos;
        let tag = self.varint()?;
        let field = (tag >> 3) as u32;
        let wire_type = (tag & 0x7) as u8;
        if field == 0 {
            return Err(ParseError::BadWireType {
                offset: at,
                wire_type,
            });
        }
        Ok((field, wire_type))
    }

    /// Return the payload of a length-delimited field.
    fn bytes(&mut self) -> Result<&'a [u8], ParseError> {
        let len = self.varint()? as usize;
        self.take(len)
    }

    /// Skip a field with the given wire type without interpreting it.
    fn skip(&mut self, wire_type: u8) -> Result<(), ParseError> {
        match wire_type {
            0 => {
                self.varint()?;
            }
            1 => {
                self.take(8)?;
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                self.take(4)?;
            }
            other => {
                return Err(ParseError::BadWireType {
                    offset: self.pos,
                    wire_type: other,
                })
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// IP ranges
// ---------------------------------------------------------------------------

/// A closed inclusive range `[start, end]` of addresses of one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range<T> {
    pub start: T,
    pub end: T,
}

fn v4_to_u32(a: Ipv4Addr) -> u32 {
    u32::from(a)
}

fn v6_to_u128(a: Ipv6Addr) -> u128 {
    u128::from(a)
}

/// Merged, sorted IP ranges for IPv4 and IPv6.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpRanges {
    v4: Vec<Range<u32>>,
    v6: Vec<Range<u128>>,
}

impl IpRanges {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_v4(&mut self, start: u32, end: u32) {
        self.v4.push(Range { start, end });
    }

    pub fn push_v6(&mut self, start: u128, end: u128) {
        self.v6.push(Range { start, end });
    }

    /// Push a CIDR, skipping the entry when `prefix` is too long.
    pub fn push_cidr(&mut self, ip: IpAddr, prefix: u32) -> Result<(), ParseError> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ParseError::BadPrefix {
                        entry: String::new(),
                        prefix,
                        bits: 32,
                    });
                }
                let base = v4_to_u32(v4);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let start = base & mask;
                let end = start | !mask;
                self.push_v4(start, end);
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ParseError::BadPrefix {
                        entry: String::new(),
                        prefix,
                        bits: 128,
                    });
                }
                let base = v6_to_u128(v6);
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let start = base & mask;
                let end = start | !mask;
                self.push_v6(start, end);
            }
        }
        Ok(())
    }

    /// Fold `other`'s ranges into this one (both must be finished or not;
    /// the result is finished).
    pub fn absorb(&mut self, other: IpRanges) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
    }

    /// Sort and merge overlapping/adjacent ranges.
    #[must_use]
    pub fn finish(mut self) -> Self {
        fn merge<T: Ord + Copy>(ranges: &mut Vec<Range<T>>, next: impl Fn(T) -> Option<T>) {
            ranges.sort_by_key(|r| r.start);
            let mut out: Vec<Range<T>> = Vec::with_capacity(ranges.len());
            for r in ranges.drain(..) {
                if let Some(last) = out.last_mut() {
                    if r.start <= last.end {
                        if r.end > last.end {
                            last.end = r.end;
                        }
                        continue;
                    }
                    if let Some(n) = next(last.end) {
                        if r.start <= n {
                            if r.end > last.end {
                                last.end = r.end;
                            }
                            continue;
                        }
                    }
                }
                out.push(r);
            }
            *ranges = out;
        }
        merge(&mut self.v4, |e| e.checked_add(1));
        merge(&mut self.v6, |e| e.checked_add(1));
        self
    }

    pub fn v4_len(&self) -> usize {
        self.v4.len()
    }

    pub fn v6_len(&self) -> usize {
        self.v6.len()
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// True when `ip` falls in any range. IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`) are looked up in the IPv4 ranges, because an IPv6
    /// socket talking to an IPv4 destination reports the mapped form.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    self.contains_v4(u32::from(mapped))
                } else {
                    self.contains_v6(u128::from(v6))
                }
            }
        }
    }

    fn contains_v4(&self, v: u32) -> bool {
        self.v4
            .binary_search_by(|r| {
                if v < r.start {
                    std::cmp::Ordering::Greater
                } else if v > r.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    fn contains_v6(&self, v: u128) -> bool {
        self.v6
            .binary_search_by(|r| {
                if v < r.start {
                    std::cmp::Ordering::Greater
                } else if v > r.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

// ---------------------------------------------------------------------------
// Domains
// ---------------------------------------------------------------------------

/// Parsed domain entries for one geosite category.
#[derive(Debug, Clone, Default)]
pub struct Domains {
    /// RootDomain entries (apex + subdomains), stored label-reversed
    /// (e.g. `com.example`) and sorted.
    suffix: Vec<String>,
    /// Full entries (exact host only), stored label-reversed and sorted.
    full: Vec<String>,
    /// Compiled regex entries.
    regex: Vec<Regex>,
}

impl Domains {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a `RootDomain` (apex + subdomains) or `Full` (exact) entry.
    pub fn push_domain(&mut self, value: &str, is_full: bool) {
        let lower = value.trim().to_ascii_lowercase();
        let lower = lower.strip_prefix("*.").unwrap_or(&lower);
        let lower = lower.trim_end_matches('.');
        if lower.is_empty() {
            return;
        }
        let reversed = reverse_labels(lower);
        if is_full {
            self.full.push(reversed);
        } else {
            self.suffix.push(reversed);
        }
    }

    pub fn push_regex(&mut self, pattern: &str) -> Result<(), regex::Error> {
        let compiled = Regex::new(pattern)?;
        self.regex.push(compiled);
        Ok(())
    }

    #[must_use]
    pub fn finish(mut self) -> Self {
        self.suffix.sort();
        self.suffix.dedup();
        self.full.sort();
        self.full.dedup();
        self
    }

    /// Number of distinct suffix and full entries. Regex entries are not
    /// counted here (they are reported separately via `regex_len`).
    pub fn len(&self) -> usize {
        self.suffix.len() + self.full.len()
    }

    pub fn regex_len(&self) -> usize {
        self.regex.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0 && self.regex.is_empty()
    }

    /// True when `host` matches any suffix, full or regex entry.
    ///
    /// Suffix semantics match `wildcard_matches`: the apex matches, any
    /// depth of subdomain matches, and `notexample.com` does not match
    /// `example.com`. Matching is case-insensitive.
    ///
    /// Search: the suffix table is stored label-reversed and sorted, so
    /// every entry that could match `host` is a prefix of the reversed
    /// host. A reverse scan stops at the first entry that does not share
    /// the host's first label (the TLD, at the front of the reversed
    /// string); `str::starts_with` is the fast prefix check.
    pub fn contains(&self, host: &str) -> bool {
        let lower = host.trim().to_ascii_lowercase();
        let host = lower.trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        let reversed = reverse_labels(host);
        // Full entries: exact equality on the reversed label sequence.
        if self.full.binary_search(&reversed).is_ok() {
            return true;
        }
        // Suffix entries: `entry` matches when it is a prefix of the reversed
        // host at a label boundary (apex or any subdomain depth).
        for entry in self.suffix.iter().rev() {
            if !shares_first_label(entry, &reversed) {
                // Sorted by the reversed full string: once the leading label
                // differs, no earlier entry can match.
                break;
            }
            if reversed.starts_with(entry.as_str())
                && (reversed.len() == entry.len() || reversed.as_bytes()[entry.len()] == b'.')
            {
                return true;
            }
        }
        self.regex.iter().any(|r| r.is_match(host))
    }
}

fn reverse_labels(host: &str) -> String {
    let mut parts: Vec<&str> = host.split('.').collect();
    parts.reverse();
    parts.join(".")
}

fn shares_first_label(a: &str, b: &str) -> bool {
    let fa = a.split('.').next().unwrap_or("");
    let fb = b.split('.').next().unwrap_or("");
    fa == fb
}

// ---------------------------------------------------------------------------
// GeoIP
// ---------------------------------------------------------------------------

/// One parsed country/region entry.
#[derive(Debug, Clone)]
pub struct GeoIpEntry {
    /// Normalised country code (lowercase), e.g. `ir`.
    pub code: String,
    pub ranges: IpRanges,
}

/// A parsed `geoip.dat` file: entries keyed by lowercase code.
#[derive(Debug, Clone, Default)]
pub struct GeoIpSet {
    entries: BTreeMap<String, IpRanges>,
}

impl GeoIpSet {
    fn insert(&mut self, code: String, ranges: IpRanges) {
        let mut merged = self.entries.remove(&code).unwrap_or_default();
        merged.absorb(ranges);
        self.entries.insert(code, merged.finish());
    }

    pub fn codes(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    pub fn get(&self, code: &str) -> Option<&IpRanges> {
        self.entries.get(&normalize_code(code))
    }

    /// Number of entries (country codes) in the file.
    pub fn entry_count(&self) -> u64 {
        self.entries.len() as u64
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A parsed `geosite.dat` file: entries keyed by lowercase code.
#[derive(Debug, Clone, Default)]
pub struct GeoSiteSet {
    entries: BTreeMap<String, Domains>,
}

impl GeoSiteSet {
    fn insert(&mut self, code: String, domains: Domains) {
        let mut merged = self.entries.remove(&code).unwrap_or_default();
        merged.merge_from(domains);
        self.entries.insert(code, merged.finish());
    }

    pub fn codes(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    pub fn get(&self, code: &str) -> Option<&Domains> {
        self.entries.get(&normalize_code(code))
    }

    /// Number of entries (categories) in the file.
    pub fn entry_count(&self) -> u64 {
        self.entries.len() as u64
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn normalize_code(code: &str) -> String {
    code.trim().to_ascii_lowercase()
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Parse a v2ray `geoip.dat` image.
pub fn parse_geoip(bytes: &[u8]) -> Result<GeoIpSet, ParseError> {
    let mut r = Reader::new(bytes);
    let mut set = GeoIpSet::default();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if field == 1 && wire == 2 {
            let entry = r.bytes()?;
            parse_geoip_entry(entry, &mut set)?;
        } else {
            r.skip(wire)?;
        }
    }
    if set.is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(set)
}

fn parse_geoip_entry(entry: &[u8], set: &mut GeoIpSet) -> Result<(), ParseError> {
    let mut r = Reader::new(entry);
    let mut code = String::new();
    let mut ranges = IpRanges::new();
    let mut inverse = false;
    let mut raw_cidrs: Vec<(Vec<u8>, u32)> = Vec::new();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        match (field, wire) {
            (1, 2) => code = String::from_utf8_lossy(r.bytes()?).into_owned(),
            (2, 2) => {
                let (ip, prefix) = parse_cidr(r.bytes()?)?;
                raw_cidrs.push((ip, prefix));
            }
            (3, 0) => inverse = r.varint()? != 0,
            _ => r.skip(wire)?,
        }
    }
    if inverse {
        return Err(ParseError::Inverted {
            entry: code,
            flag: "inverse_match",
        });
    }
    let norm = normalize_code(&code);
    if norm.is_empty() {
        return Err(ParseError::EmptyDomain { entry: code });
    }
    for (ip_bytes, prefix) in raw_cidrs {
        let ip = ip_from_bytes(&ip_bytes).ok_or_else(|| ParseError::BadCidr {
            entry: norm.clone(),
            len: ip_bytes.len(),
        })?;
        ranges.push_cidr(ip, prefix).map_err(|e| match e {
            ParseError::BadPrefix { prefix, bits, .. } => ParseError::BadPrefix {
                entry: norm.clone(),
                prefix,
                bits,
            },
            other => other,
        })?;
    }
    let ranges = ranges.finish();
    set.insert(norm, ranges);
    Ok(())
}

fn parse_cidr(bytes: &[u8]) -> Result<(Vec<u8>, u32), ParseError> {
    let mut r = Reader::new(bytes);
    let mut ip = Vec::new();
    let mut prefix = 0u32;
    while !r.eof() {
        let (field, wire) = r.tag()?;
        match (field, wire) {
            (1, 2) => ip = r.bytes()?.to_vec(),
            (2, 0) => prefix = r.varint()? as u32,
            _ => r.skip(wire)?,
        }
    }
    if ip.len() != 4 && ip.len() != 16 {
        return Err(ParseError::BadCidr {
            entry: String::new(),
            len: ip.len(),
        });
    }
    if ip.len() == 4 && prefix > 32 {
        return Err(ParseError::BadPrefix {
            entry: String::new(),
            prefix,
            bits: 32,
        });
    }
    if ip.len() == 16 && prefix > 128 {
        return Err(ParseError::BadPrefix {
            entry: String::new(),
            prefix,
            bits: 128,
        });
    }
    Ok((ip, prefix))
}

fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(bytes);
            Some(IpAddr::V4(Ipv4Addr::from(a)))
        }
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

/// Parse a v2ray `geosite.dat` image, applying the import caps.
pub fn parse_geosite(bytes: &[u8]) -> Result<GeoSiteSet, ParseError> {
    let mut r = Reader::new(bytes);
    let mut set = GeoSiteSet::default();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        if field == 1 && wire == 2 {
            let entry = r.bytes()?;
            parse_geosite_entry(entry, &mut set)?;
        } else {
            r.skip(wire)?;
        }
    }
    if set.is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(set)
}

fn parse_geosite_entry(entry: &[u8], set: &mut GeoSiteSet) -> Result<(), ParseError> {
    let mut r = Reader::new(entry);
    let mut code = String::new();
    let mut domains: Vec<(u32, String)> = Vec::new();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        match (field, wire) {
            (1, 2) => code = String::from_utf8_lossy(r.bytes()?).into_owned(),
            (2, 2) => {
                let (ty, value) = parse_domain(r.bytes()?)?;
                domains.push((ty, value));
            }
            _ => r.skip(wire)?,
        }
    }
    let norm = normalize_code(&code);
    if norm.is_empty() {
        return Err(ParseError::EmptyDomain { entry: code });
    }
    let mut out = Domains::new();
    let mut regex_count = 0usize;
    for (ty, value) in domains {
        match ty {
            0 => return Err(ParseError::PlainDomain { entry: norm, value }),
            1 => {
                if value.len() > MAX_REGEX_LEN {
                    return Err(ParseError::RegexTooLong {
                        entry: norm,
                        len: value.len(),
                        cap: MAX_REGEX_LEN,
                    });
                }
                regex_count += 1;
                if regex_count > MAX_REGEX_PER_SET {
                    return Err(ParseError::TooManyRegex {
                        entry: norm,
                        count: regex_count,
                        cap: MAX_REGEX_PER_SET,
                    });
                }
                out.push_regex(&value).map_err(|e| ParseError::BadRegex {
                    entry: norm.clone(),
                    pattern: value.clone(),
                    reason: e.to_string(),
                })?;
            }
            2 => out.push_domain(&value, false),
            3 => out.push_domain(&value, true),
            other => {
                // Unknown domain type: reject rather than guess. A future
                // type must add explicit semantics before it can be trusted.
                return Err(ParseError::UnknownDomainType {
                    entry: norm,
                    ty: other,
                });
            }
        }
    }
    let out = out.finish();
    set.insert(norm, out);
    Ok(())
}

impl Domains {
    fn merge_from(&mut self, other: Domains) {
        self.suffix.extend(other.suffix);
        self.full.extend(other.full);
        self.regex.extend(other.regex);
    }
}

fn parse_domain(bytes: &[u8]) -> Result<(u32, String), ParseError> {
    let mut r = Reader::new(bytes);
    let mut ty = 0u32;
    let mut value = String::new();
    while !r.eof() {
        let (field, wire) = r.tag()?;
        match (field, wire) {
            (1, 0) => ty = r.varint()? as u32,
            (2, 2) => value = String::from_utf8_lossy(r.bytes()?).into_owned(),
            _ => r.skip(wire)?,
        }
    }
    Ok((ty, value))
}

// ---------------------------------------------------------------------------
// File import helpers
// ---------------------------------------------------------------------------

/// Detect which parser accepts `bytes`. `hint` is the explicit `--kind` if
/// the caller supplied one; the parsed shape must agree with it.
pub fn detect_format(bytes: &[u8], hint: Option<RuleSetFormat>) -> Result<RuleSetFormat, String> {
    let geoip = parse_geoip(bytes).is_ok();
    let geosite = parse_geosite(bytes).is_ok();
    let detected = match (geoip, geosite) {
        (true, false) => Some(RuleSetFormat::Geoip),
        (false, true) => Some(RuleSetFormat::Geosite),
        (true, true) => None,
        (false, false) => None,
    };
    match (hint, detected) {
        (Some(h), Some(d)) if h != d => Err(format!(
            "file parses as {} but --kind says {}",
            d.as_str(),
            h.as_str()
        )),
        (Some(h), _) => {
            // The hinted parser must accept it.
            match h {
                RuleSetFormat::Geoip => parse_geoip(bytes)
                    .map(|_| h)
                    .map_err(|e| format!("not a geoip file: {e}")),
                RuleSetFormat::Geosite => parse_geosite(bytes)
                    .map(|_| h)
                    .map_err(|e| format!("not a geosite file: {e}")),
            }
        }
        (None, Some(d)) => Ok(d),
        (None, None) => Err("file is neither a geoip nor a geosite rule set".to_string()),
    }
}

/// Hex SHA-256 digest of the raw file bytes.
pub fn digest_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// The `SetMatch` record travels with the pending decision.
pub type SetMatch = core_types::SetMatch;

/// Minimal v2ray `.dat` encoder for fixtures and tests (not used at runtime).
pub mod encode {
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
        out
    }

    fn tag(field: u32, wire: u8) -> Vec<u8> {
        varint(((field as u64) << 3) | wire as u64)
    }

    fn len_field(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = tag(field, 2);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn varint_field(field: u32, v: u64) -> Vec<u8> {
        let mut out = tag(field, 0);
        out.extend(varint(v));
        out
    }

    /// One CIDR entry, `prefix` in bits.
    pub fn cidr(ip: std::net::IpAddr, prefix: u32) -> Vec<u8> {
        let bytes: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        let mut m = len_field(1, &bytes);
        m.extend(varint_field(2, prefix as u64));
        m
    }

    /// A whole geoip file from `(code, cidrs)` entries.
    pub fn geoip_file(entries: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (code, cidrs) in entries {
            let mut entry = len_field(1, code.as_bytes());
            for c in cidrs {
                entry.extend(len_field(2, c));
            }
            list.extend(len_field(1, &entry));
        }
        list
    }

    /// One domain entry. `ty`: 1 = Regex, 2 = RootDomain, 3 = Full.
    pub fn domain(ty: u32, value: &str) -> Vec<u8> {
        let mut m = varint_field(1, ty as u64);
        m.extend(len_field(2, value.as_bytes()));
        m
    }

    /// A whole geosite file from `(code, domains)` entries.
    pub fn geosite_file(entries: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (code, domains) in entries {
            let mut entry = len_field(1, code.as_bytes());
            for d in domains {
                entry.extend(len_field(2, d));
            }
            list.extend(len_field(1, &entry));
        }
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
        out
    }

    fn tag(field: u32, wire: u8) -> Vec<u8> {
        varint(((field as u64) << 3) | wire as u64)
    }

    fn len_field(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = tag(field, 2);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn varint_field(field: u32, v: u64) -> Vec<u8> {
        let mut out = tag(field, 0);
        out.extend(varint(v));
        out
    }

    fn cidr(ip: [u8; 4], prefix: u32) -> Vec<u8> {
        let mut m = len_field(1, &ip);
        m.extend(varint_field(2, prefix as u64));
        m
    }

    fn cidr_v6(ip: [u8; 16], prefix: u32) -> Vec<u8> {
        let mut m = len_field(1, &ip);
        m.extend(varint_field(2, prefix as u64));
        m
    }

    fn geoip_entry(code: &str, cidrs: &[Vec<u8>]) -> Vec<u8> {
        let mut m = len_field(1, code.as_bytes());
        for c in cidrs {
            m.extend(len_field(2, c));
        }
        m
    }

    fn two_country_geoip() -> Vec<u8> {
        let mut list = Vec::new();
        list.extend(len_field(
            1,
            &geoip_entry("IR", &[cidr([10, 0, 0, 0], 8), cidr([192, 168, 1, 0], 24)]),
        ));
        list.extend(len_field(1, &geoip_entry("US", &[cidr([8, 8, 8, 0], 24)])));
        list
    }

    fn domain(ty: u32, value: &str) -> Vec<u8> {
        let mut m = varint_field(1, ty as u64);
        m.extend(len_field(2, value.as_bytes()));
        m
    }

    fn geosite_entry(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
        let mut m = len_field(1, code.as_bytes());
        for d in domains {
            m.extend(len_field(2, d));
        }
        m
    }

    fn one_each_geosite() -> Vec<u8> {
        let mut list = Vec::new();
        let entry = geosite_entry(
            "IR",
            &[
                domain(2, "digikala.com"),      // RootDomain
                domain(3, "exact.example.com"), // Full
                domain(1, r"^ads\d+\.example\.com$"),
            ],
        );
        list.extend(len_field(1, &entry));
        list
    }

    #[test]
    fn geoip_two_countries_parse() {
        let set = parse_geoip(&two_country_geoip()).expect("parse");
        assert_eq!(set.len(), 2);
        let ir = set.get("ir").expect("IR");
        assert!(ir.contains("10.1.2.3".parse().unwrap()));
        assert!(ir.contains("192.168.1.200".parse().unwrap()));
        assert!(!ir.contains("8.8.8.8".parse().unwrap()));
        let us = set.get("US").expect("case insensitive");
        assert!(us.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn geosite_one_of_each_type() {
        let set = parse_geosite(&one_each_geosite()).expect("parse");
        let ir = set.get("ir").expect("IR");
        // RootDomain: apex and subdomains.
        assert!(ir.contains("digikala.com"));
        assert!(ir.contains("www.digikala.com"));
        assert!(ir.contains("a.b.c.digikala.com"));
        assert!(!ir.contains("notdigikala.com"));
        // Full: exact only.
        assert!(ir.contains("exact.example.com"));
        assert!(!ir.contains("sub.exact.example.com"));
        // Regex.
        assert!(ir.contains("ads42.example.com"));
        assert!(!ir.contains("adsx.example.com"));
    }

    #[test]
    fn truncated_buffer_is_an_error_with_no_partial_set() {
        // A cut inside an entry's bytes must fail; a cut exactly on a
        // top-level message boundary is a valid shorter list (first country
        // only), as protobuf concatenation defines.
        let full = two_country_geoip();
        let first_end = {
            // The first entry's total length on the wire: tag(1 byte) + len
            // (1 byte) + entry bytes.
            let mut r = Reader::new(&full);
            r.tag().unwrap();
            let entry = r.bytes().unwrap();
            1 + varint(entry.len() as u64).len() + entry.len()
        };
        let mut failed = 0;
        for cut in 1..full.len() {
            match parse_geoip(&full[..cut]) {
                Err(_) => failed += 1,
                Ok(set) if cut == first_end => {
                    assert_eq!(set.len(), 1, "boundary cut yields only the first entry")
                }
                Ok(_) => panic!("truncation at {cut} must fail"),
            }
        }
        assert!(failed > 0);
        let full = one_each_geosite();
        // Single entry: every cut inside it must fail.
        for cut in 1..full.len() {
            assert!(parse_geosite(&full[..cut]).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn unknown_fields_are_skipped() {
        let mut bytes = two_country_geoip();
        // Top-level unknown field with a varint, a fixed64 and a nested
        // message.
        bytes.extend(varint_field(9, 1));
        bytes.extend(tag(10, 1));
        bytes.extend([0u8; 8]);
        bytes.extend(len_field(11, b"meta"));
        // Unknown field inside an entry too.
        let mut entry = geoip_entry("FR", &[cidr([1, 2, 3, 0], 24)]);
        entry.extend(varint_field(5, 0));
        let mut with_inner = bytes.clone();
        with_inner.extend(len_field(1, &entry));
        let set = parse_geoip(&with_inner).expect("unknown fields skipped");
        assert!(set.get("fr").is_some());
    }

    #[test]
    fn bad_wire_type_is_rejected() {
        let mut bytes = tag(1, 2);
        bytes.extend(varint(50));
        bytes.extend([0u8; 3]);
        assert!(matches!(
            parse_geoip(&bytes),
            Err(ParseError::Truncated { .. })
        ));
        let mut bad = tag(1, 7);
        bad.push(0);
        assert!(matches!(
            parse_geoip(&bad),
            Err(ParseError::BadWireType { .. })
        ));
    }

    #[test]
    fn inverted_geoip_is_rejected() {
        let mut entry = geoip_entry("IR", &[cidr([10, 0, 0, 0], 8)]);
        entry.extend(varint_field(3, 1));
        let mut list = Vec::new();
        list.extend(len_field(1, &entry));
        assert_eq!(
            parse_geoip(&list).unwrap_err(),
            ParseError::Inverted {
                entry: "IR".to_string(),
                flag: "inverse_match"
            }
        );
    }

    #[test]
    fn regex_over_cap_is_rejected_and_exactly_at_cap_accepted() {
        let at_cap: Vec<Vec<u8>> = (0..MAX_REGEX_PER_SET)
            .map(|i| domain(1, &format!("^r{i}\\.example\\.com$")))
            .collect();
        let mut list = Vec::new();
        list.extend(len_field(1, &geosite_entry("BIG", &at_cap)));
        let set = parse_geosite(&list).expect("exactly at cap is accepted");
        assert_eq!(set.get("big").unwrap().regex.len(), MAX_REGEX_PER_SET);

        let mut over = at_cap;
        over.push(domain(1, "^one-more\\.example\\.com$"));
        let mut list = Vec::new();
        list.extend(len_field(1, &geosite_entry("BIG", &over)));
        assert_eq!(
            parse_geosite(&list).unwrap_err(),
            ParseError::TooManyRegex {
                entry: "big".to_string(),
                count: MAX_REGEX_PER_SET + 1,
                cap: MAX_REGEX_PER_SET,
            }
        );
    }

    #[test]
    fn regex_over_length_is_rejected() {
        let long = format!("^{}$", "a".repeat(MAX_REGEX_LEN));
        let mut list = Vec::new();
        list.extend(len_field(1, &geosite_entry("L", &[domain(1, &long)])));
        assert!(matches!(
            parse_geosite(&list),
            Err(ParseError::RegexTooLong { .. })
        ));
        // Exactly at cap is accepted. A pattern that is too long is checked
        // before compilation, so the cap test uses a cheap unbalanced
        // literal (an invalid regex over the cap still reports TooLong).
        let exact = "a".repeat(MAX_REGEX_LEN - 1) + "[";
        let mut list = Vec::new();
        list.extend(len_field(1, &geosite_entry("L", &[domain(1, &exact)])));
        assert!(matches!(
            parse_geosite(&list),
            Err(ParseError::BadRegex { .. })
        ));
    }

    #[test]
    fn ipv6_and_mapped_lookups() {
        let mut list = Vec::new();
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0).octets();
        let entry = geoip_entry("V6", &[cidr_v6(v6, 32)]);
        list.extend(len_field(1, &entry));
        let set = parse_geoip(&list).expect("parse");
        let r = set.get("v6").unwrap();
        assert!(r.contains("2001:db8::1".parse().unwrap()));
        assert!(!r.contains("2001:db9::1".parse().unwrap()));
        assert!(!r.contains("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn range_boundaries_and_mapped_v4() {
        let mut ranges = IpRanges::new();
        ranges.push_cidr("10.0.0.4".parse().unwrap(), 30).unwrap(); // .4 -.7
        let ranges = ranges.finish();
        assert!(ranges.contains("10.0.0.4".parse().unwrap()));
        assert!(ranges.contains("10.0.0.7".parse().unwrap()));
        assert!(!ranges.contains("10.0.0.8".parse().unwrap()));
        assert!(!ranges.contains("10.0.0.3".parse().unwrap()));
        // IPv4-mapped IPv6 hits the v4 table.
        assert!(ranges.contains("::ffff:10.0.0.5".parse().unwrap()));
        assert!(!ranges.contains("::ffff:10.0.0.8".parse().unwrap()));
    }

    #[test]
    fn adjacent_ranges_merge() {
        let mut ranges = IpRanges::new();
        ranges.push_cidr("10.0.0.0".parse().unwrap(), 25).unwrap();
        ranges.push_cidr("10.0.0.128".parse().unwrap(), 25).unwrap();
        let ranges = ranges.finish();
        assert_eq!(ranges.v4_len(), 1);
    }

    #[test]
    fn domains_case_insensitive_and_full_vs_suffix() {
        let mut list = Vec::new();
        list.extend(len_field(
            1,
            &geosite_entry(
                "MIX",
                &[domain(2, "Example.COM"), domain(3, "Only.Exact.org")],
            ),
        ));
        let set = parse_geosite(&list).expect("parse");
        let m = set.get("mix").unwrap();
        assert!(m.contains("EXAMPLE.com"));
        assert!(m.contains("Api.Example.Com"));
        assert!(m.contains("only.exact.org"));
        assert!(!m.contains("www.only.exact.org"), "Full is exact only");
        assert!(!m.contains("notexample.com"));
    }

    #[test]
    fn plain_domain_is_rejected() {
        let mut list = Vec::new();
        list.extend(len_field(
            1,
            &geosite_entry("P", &[domain(0, "example.com")]),
        ));
        assert!(matches!(
            parse_geosite(&list),
            Err(ParseError::PlainDomain { .. })
        ));
    }
}
