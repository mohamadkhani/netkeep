use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// What an access rule decides. Routing is a separate list (`RouteRule`):
/// routing never grants or denies access, and an access rule never picks an
/// egress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Allow,
    Deny,
    Ask,
}

impl RuleAction {
    /// Access rules written before the access/routing split could carry
    /// `Route`. Converting them at the wire boundary (`ControlRequest`) is the
    /// deprecation window; storage migrates them eagerly instead.
    pub fn from_legacy_wire(s: &str) -> Option<Self> {
        match s {
            "Allow" => Some(RuleAction::Allow),
            "Deny" => Some(RuleAction::Deny),
            "Ask" => Some(RuleAction::Ask),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RouteTarget {
    Tun(String),
    Device(String),
    /// Route traffic through a managed proxy (references `ProxyConfig.id`).
    Proxy(String),
}

impl RouteTarget {
    /// Whether an interface target is usable, judged from its `operstate`.
    ///
    /// TUN devices commonly report `unknown` rather than `up`, so both mean
    /// usable. Anything else — including an interface that does not exist —
    /// means traffic must not be sent through it.
    pub fn interface_is_up(operstate: &str) -> bool {
        let state = operstate.trim();
        state == "up" || state == "unknown"
    }

    /// Read `/sys/class/net/<name>/operstate` for a `Tun`/`Device` target.
    ///
    /// Returns `None` for `Proxy` targets, whose availability is the proxy's
    /// own `enabled` flag rather than a netdev state.
    pub fn interface_operstate(&self) -> Option<String> {
        match self {
            RouteTarget::Tun(name) | RouteTarget::Device(name) => Some(
                std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
                    .unwrap_or_default(),
            ),
            RouteTarget::Proxy(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleDuration {
    UntilRestart,
    Permanent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DestinationMatcher {
    IpExact(String),
    Cidr(String),
    DomainExact(String),
    DomainWildcard(String),
    /// Matches any destination — only valid when a process constraint is present.
    Any,
    /// Matches destinations belonging to an imported rule set, e.g.
    /// `geoip:ir` or `geosite:ir`. The set is resolved by id against the
    /// daemon's `SetIndex`; the matching semantics (IP ranges or domains)
    /// depend on the set's format. A missing or corrupt set fails closed on
    /// an access rule (see `policy_engine::SetError`).
    RuleSet {
        set_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub duration: RuleDuration,
    pub process_name: Option<String>,
    /// Full path to the process executable (e.g. `/usr/bin/curl`). Used as
    /// the primary match key when present — more unique than basename alone
    /// and immune to comm-name truncation.
    #[serde(default)]
    pub process_exe: Option<String>,
    pub destination: DestinationMatcher,
    /// Ordinal precedence; higher = evaluated first when multiple rules match.
    /// Seeded at creation from the built-in restriction ladder
    /// (`policy_engine::seed_priority`) and refined by user reordering via
    /// midpoint insertion. Never shown or entered as a number in the UI.
    /// See the priority ladder (fractional rule priority).
    #[serde(default = "default_priority")]
    pub priority: f64,
}

fn default_priority() -> f64 {
    1.0
}

/// A routing rule: when its condition matches an *allowed* flow, the flow
/// exits through `egress_id`. Routing rules never allow or deny traffic; they
/// are consulted only after access resolved to `Allow`. First match wins
/// (highest `priority`, then greater `id`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteRule {
    pub id: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Process name the rule pins. `None` means any app; when set, the flow
    /// must prove the same name (an unattributed flow never matches).
    #[serde(default)]
    pub process_name: Option<String>,
    /// Full executable path the rule pins (the stronger key when present).
    #[serde(default)]
    pub process_exe: Option<String>,
    pub destination: DestinationMatcher,
    /// References an `Egress.id`. The first available target of that egress
    /// is used at enforcement time; if the egress or all its targets are
    /// unavailable the packet is dropped (fail closed).
    pub egress_id: String,
    #[serde(default = "default_duration")]
    pub duration: RuleDuration,
    /// Ordinal precedence; higher = evaluated first. The ladder seeds it the
    /// same way as access rules (`policy_engine::seed_priority`).
    #[serde(default = "default_priority")]
    pub priority: f64,
}

fn default_enabled() -> bool {
    true
}

fn default_duration() -> RuleDuration {
    RuleDuration::UntilRestart
}

/// Phase-1 rule-set file formats. One `geoip.dat` / `geosite.dat` file holds
/// many named sets (e.g. `geoip:ir`, `geosite:ads`); a rule references one
/// set by its id (`<format>:<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetFormat {
    Geoip,
    Geosite,
}

impl RuleSetFormat {
    /// Lowercase prefix used in set ids and on the CLI.
    pub fn as_str(self) -> &'static str {
        match self {
            RuleSetFormat::Geoip => "geoip",
            RuleSetFormat::Geosite => "geosite",
        }
    }

    /// Parse `geoip` / `geosite` (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "geoip" => Some(RuleSetFormat::Geoip),
            "geosite" => Some(RuleSetFormat::Geosite),
            _ => None,
        }
    }
}

/// Parse a set id like `geoip:ir` / `geosite:ads` into `(format, code)`.
/// The code is lowercased; ids with an unknown prefix, an empty code or a
/// second colon return `None`.
pub fn parse_set_id(set_id: &str) -> Option<(RuleSetFormat, String)> {
    let (prefix, code) = set_id.split_once(':')?;
    let format = RuleSetFormat::parse(prefix)?;
    let code = code.trim();
    if code.is_empty() || code.contains(':') {
        return None;
    }
    Some((format, code.to_ascii_lowercase()))
}

/// Canonical stored form of a set id (`geoip:ir`), or `None` when the prefix
/// is unknown.
pub fn normalize_set_id(set_id: &str) -> Option<String> {
    parse_set_id(set_id).map(|(f, c)| format!("{}:{c}", f.as_str()))
}

/// One imported set: the `rule_sets` row plus a copy of the source file.
///
/// `id` is `<format>:<code>` in lowercase (e.g. `geoip:ir`). `digest` is the
/// hex SHA-256 of the file bytes `source_path` points at; a change of digest
/// invalidates the daemon's cached parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetMeta {
    pub id: String,
    pub name: String,
    pub format: RuleSetFormat,
    pub source_path: String,
    pub digest: String,
    /// Number of entries in the set (CIDRs merged for geoip, domains for
    /// geosite). Display-only.
    pub entry_count: u64,
    pub updated_at_secs: u64,
}

/// A loaded set the flow belongs to (display-only, for the decision dialog).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetMatch {
    pub set_id: String,
    pub set_type: RuleSetFormat,
    pub entry_count: u64,
}

/// Creation-time choice for process-only rules (destination = `Any`).
///
/// A `process + Any` rule has no destination restriction, so the ladder
/// can't rank it by destination specificity. Instead the creator picks one
/// of two slots: `High` (base 7, the common case — "this process matters")
/// or `Low` (base 2, "background/telemetry process"). Rules created via the
/// plain `AddRule` request default to `High`. See the priority ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProcessPriority {
    /// Ladder base 7 — "this process matters" (default for plain `AddRule`).
    #[default]
    High,
    /// Ladder base 2 — "background/telemetry process".
    Low,
}

/// Provenance of `FlowContext::destination_domain`.
///
/// Only `Sni` and `Host` are *in-band* observations for this connection: the
/// name was read from the packet being classified. Everything else is a prior
/// or a hint, so it must never decide a TLS connection before the ClientHello
/// arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum DomainSource {
    /// No domain is known.
    #[default]
    None,
    /// TLS `server_name` extension in this packet's ClientHello.
    Sni,
    /// `Host:` header in this packet's plaintext HTTP request.
    Host,
    /// Learned from DNS or from a shared cache hit — a prior for the IP, not
    /// an observation for this connection.
    Dns,
    /// User-declared intent, e.g. `ssh user@host` from `/proc/<pid>/cmdline`.
    Cmdline,
}

impl DomainSource {
    /// Whether the name came from the packet being classified. In-band names
    /// may resolve a flow immediately; every other source is deferred until
    /// the ClientHello supplies the authoritative SNI.
    pub fn is_in_band(self) -> bool {
        matches!(self, DomainSource::Sni | DomainSource::Host)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProcessOrigin {
    /// No process could be proven for this socket. The flow may be anyone's.
    #[default]
    Unresolved,
    /// The resolver read the owning process from `/proc`.
    Proved,
    /// The socket has no user-space owner, and the scan that established this
    /// was complete (no permission errors): a kernel service owns it, such as
    /// the `nfsd` threads behind an NFS mount.
    Kernel,
}

/// Health of a single egress target as the daemon currently sees it.
///
/// Device/Tun states come from netlink link events (with `/sys/class/net`
/// as the initial snapshot); Proxy states come from `ProxyConfig.enabled`
/// and the last connectivity test. A target that is not `Up` is skipped by
/// `first_available_target()`, so the egress falls through to its next target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetState {
    /// Device/Tun interface is up, or Proxy is enabled and its last test passed.
    Up,
    /// Device/Tun interface exists but is not up.
    Down,
    /// Device/Tun interface does not exist (never created, or removed).
    Absent,
    /// Proxy is disabled in configuration.
    Disabled,
    /// Proxy's last manual test failed.
    Unreachable,
}

impl TargetState {
    /// Short label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            TargetState::Up => "up",
            TargetState::Down => "down",
            TargetState::Absent => "absent",
            TargetState::Disabled => "disabled",
            TargetState::Unreachable => "unreachable",
        }
    }

    /// Whether traffic may be routed through a target in this state.
    pub fn is_available(self) -> bool {
        matches!(self, TargetState::Up)
    }
}

/// Shared target health map, written by the daemon's netlink listener and read
/// by route resolution and the UI.
///
/// The daemon used to read `/sys/class/net/<name>/operstate` at decision time.
/// That says "up" again as soon as the recreated interface is named `wlan0`,
/// even though the kernel dropped the routes in our policy table when the old
/// interface was deleted. Tracking the state from events keeps enough history
/// to know that the table needs repairing.
#[derive(Debug, Default)]
pub struct TargetHealth {
    links: std::collections::HashMap<String, LinkInfo>,
    /// Proxy id → last manual test result (`Up` after a pass, `Unreachable`
    /// after a failure). `None` means no test has run yet.
    proxy_tests: std::collections::HashMap<String, TargetState>,
    /// Device currently holding the IPv4/IPv6 default route in table `main`.
    default_route_device: Option<String>,
    /// Gateway address of that default route, when it has one.
    default_route_gateway: Option<String>,
}

/// Interface name → (ifindex, operstate) as last reported by the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: u32,
    pub state: TargetState,
}

impl TargetHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initial snapshot from `/sys/class/net`: every TUN and physical NIC,
    /// so the first decision does not read the filesystem.
    pub fn snapshot_links(&mut self) {
        self.links.clear();
        let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            let ifindex = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let operstate = std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
                .unwrap_or_default();
            self.links.insert(
                name,
                LinkInfo {
                    ifindex,
                    state: if RouteTarget::interface_is_up(&operstate) {
                        TargetState::Up
                    } else {
                        TargetState::Down
                    },
                },
            );
        }
        let (device, gateway) = read_default_route();
        self.default_route_device = device;
        self.default_route_gateway = gateway;
    }

    /// State of a Device or Tun target. `Tun` and `Device` share the same
    /// interface name space, so both look up the same entry. A name never
    /// seen is `Absent`.
    pub fn link_state(&self, name: &str) -> TargetState {
        self.links
            .get(name)
            .map(|info| info.state)
            .unwrap_or(TargetState::Absent)
    }

    /// Interface name for a kernel ifindex, if the map has seen it.
    pub fn device_for_ifindex(&self, ifindex: u32) -> Option<String> {
        self.links
            .iter()
            .find(|(_, info)| info.ifindex == ifindex)
            .map(|(name, _)| name.clone())
    }

    /// Record the result of a manual proxy test. A pass makes the proxy `Up`;
    /// a failure makes it `Unreachable`, which `first_available_target` skips.
    pub fn record_proxy_test(&mut self, id: &str, passed: bool) {
        self.proxy_tests.insert(
            id.to_string(),
            if passed {
                TargetState::Up
            } else {
                TargetState::Unreachable
            },
        );
    }

    /// Forget a proxy's last test result. Called when the proxy is edited or
    /// deleted so a corrected proxy is not stuck `Unreachable` until a manual
    /// re-test.
    pub fn clear_proxy_test(&mut self, id: &str) {
        self.proxy_tests.remove(id);
    }

    /// State of a target given its proxy record. Device/Tun come from the link
    /// map; Proxy is `Disabled` when `proxy_enabled` is false, otherwise the
    /// last test result. A proxy that is enabled and has never been tested is
    /// `Up` — matching the historical rule that `enabled` alone makes it
    /// available for routing.
    pub fn state_of(&self, target: &RouteTarget, proxy_enabled: bool) -> TargetState {
        match target {
            RouteTarget::Tun(name) | RouteTarget::Device(name) => self.link_state(name),
            RouteTarget::Proxy(id) => {
                if !proxy_enabled {
                    return TargetState::Disabled;
                }
                self.proxy_tests.get(id).copied().unwrap_or(TargetState::Up)
            }
        }
    }

    /// Apply a link event from the kernel. Returns true when the map changed
    /// (including an ifindex change: the recreated interface has the same
    /// name and state, but its routes were flushed).
    pub fn apply_link(&mut self, name: &str, ifindex: u32, state: TargetState) -> bool {
        if name == "lo" {
            return false;
        }
        // A rename keeps the ifindex. Drop the old name so it does not stay
        // `Up` forever and keep being chosen as an available target.
        let renamed: Vec<String> = self
            .links
            .iter()
            .filter(|(n, info)| info.ifindex == ifindex && n.as_str() != name)
            .map(|(n, _)| n.clone())
            .collect();
        let mut renamed_default = false;
        for old in renamed {
            self.links.remove(&old);
            if self.default_route_device.as_deref() == Some(old.as_str()) {
                self.default_route_device = None;
                self.default_route_gateway = None;
                renamed_default = true;
            }
        }
        // Recreating an interface (same name, new ifindex) drops its routes in
        // the kernel; forget the old default route so the DHCP route arriving
        // afterwards, even with the same gateway, is reported as a change.
        if self.links.get(name).is_some_and(|o| o.ifindex != ifindex)
            && self.default_route_device.as_deref() == Some(name)
        {
            self.default_route_device = None;
            self.default_route_gateway = None;
        }
        let old = self
            .links
            .insert(name.to_string(), LinkInfo { ifindex, state });
        renamed_default
            || match old {
                Some(o) => !(o.ifindex == ifindex && o.state == state),
                None => true,
            }
    }

    /// Apply a link-deletion event. Returns true when the interface was known.
    pub fn apply_link_deleted(&mut self, name: &str) -> bool {
        if name == "lo" {
            return false;
        }
        // The device's default route disappears with it. Clearing the record
        // makes the new default route report a change even when DHCP hands out
        // the same gateway as before the interface was recreated.
        if self.default_route_device.as_deref() == Some(name) {
            self.default_route_device = None;
            self.default_route_gateway = None;
        }
        self.links.remove(name).is_some()
    }

    /// Record a default-route change (device and/or gateway). Returns true
    /// when either changed.
    pub fn apply_default_route(&mut self, device: Option<String>, gateway: Option<String>) -> bool {
        if self.default_route_device == device && self.default_route_gateway == gateway {
            return false;
        }
        self.default_route_device = device;
        self.default_route_gateway = gateway;
        true
    }
}

/// Read the current IPv4 default route's device and gateway from the kernel.
fn read_default_route() -> (Option<String>, Option<String>) {
    let Ok(out) = std::process::Command::new("ip")
        .args(["route", "get", "8.8.8.8"])
        .output()
    else {
        return (None, None);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut device = None;
    let mut gateway = None;
    let mut iter = text.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "dev" {
            device = iter.next().map(str::to_string);
        } else if tok == "via" {
            gateway = iter.next().map(str::to_string);
        }
    }
    (device, gateway)
}

/// A failure in the data path that the user has to see.
///
/// These used to exist only as `eprintln!` lines in the journal: a proxy that
/// could not be reached, an egress whose DNS servers failed, or a rule that
/// routed a lookup to an egress with no resolvers. The connection simply broke
/// and nothing said why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAlert {
    pub kind: EgressAlertKind,
    /// Proxy or egress id the failure belongs to, when known.
    pub target_id: Option<String>,
    /// Human-readable detail: the error text, the domain, or the destination.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EgressAlertKind {
    /// The proxy could not be reached, or refused the connection.
    Unreachable,
    /// The proxy answered, but its DNS servers failed.
    DnsFailed,
    /// A rule sent this lookup to an egress with no DNS servers configured.
    NoResolver,
    /// The returned addresses all sit inside a configured fake-IP range: the
    /// answer is a block page or a proxy's synthetic address, not the real
    /// host. See [`Egress::fake_ip_ranges`].
    FakeDns,
    /// A rule routed traffic to an egress whose targets exist but none of
    /// them is currently available (no interface up, no proxy enabled).
    NoAvailableTarget,
    /// A rule references a rule set that is missing or failed to load. On an
    /// Access rule the flow is denied (fail closed); the alert tells the user
    /// which set broke.
    RuleSetUnavailable,
    /// A winning routing rule (or the default exit) names an egress that no
    /// longer exists. The flow is dropped. Distinct from `NoAvailableTarget`
    /// because the fix differs: recreate the egress or repoint the rule,
    /// rather than bring an interface up.
    RouteEgressUnavailable,
}

impl EgressAlertKind {
    /// Short label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            EgressAlertKind::Unreachable => "proxy unreachable",
            EgressAlertKind::DnsFailed => "egress DNS failed",
            EgressAlertKind::NoResolver => "egress has no resolver",
            EgressAlertKind::FakeDns => "fake DNS answer",
            EgressAlertKind::NoAvailableTarget => "egress has no available target",
            EgressAlertKind::RuleSetUnavailable => "rule set unavailable",
            EgressAlertKind::RouteEgressUnavailable => "route egress missing",
        }
    }
}

/// Callback handed to the subsystems that can fail (transparent proxy, DNS
/// forwarder). Kept as a plain closure so those crates stay independent of the
/// control service.
pub type EgressAlertSink = std::sync::Arc<dyn Fn(EgressAlert) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowContext {
    pub process_name: Option<String>,
    /// What the process lookup actually established. `process_name: None`
    /// alone cannot tell "the kernel owns this socket" from "the lookup
    /// failed", and those two need different handling: a kernel service has
    /// no app to ask about, while a failed lookup must never be allowed on a
    /// guess.
    #[serde(default)]
    pub process_origin: ProcessOrigin,
    /// Full executable path from `/proc/<pid>/exe` — the unique identity of
    /// the process binary, used for rule matching and stored in the DB.
    #[serde(default)]
    pub process_exe: Option<String>,
    /// User-facing app label resolved from the Arch Linux package database
    /// (`pacman -Qo <exe>`). Displayed alongside `process_name` in the dialog.
    #[serde(default)]
    pub app_name: Option<String>,
    pub source_ip: String,
    pub source_port: u16,
    pub destination_ip: String,
    pub destination_port: u16,
    pub destination_domain: Option<String>,
    /// Reverse-DNS name for `destination_ip`, when the packet gave no name of
    /// its own. A display hint only: it never takes part in rule matching,
    /// because the owner of the reverse zone can claim any name.
    #[serde(default)]
    pub reverse_dns: Option<String>,
    /// Where `destination_domain` came from. Defaults to `None` for rows and
    /// pending decisions written before provenance existed.
    #[serde(default)]
    pub domain_source: DomainSource,
    pub protocol: TransportProtocol,
    pub direction: FlowDirection,
    pub device_label: Option<String>,
    /// True when the classified packet was the TCP SYN (connection
    /// initiation). A SYN never carries a TLS ClientHello, so a flow
    /// classified on its SYN cannot know the destination hostname yet —
    /// used to defer pending decisions until SNI is available.
    #[serde(default)]
    pub tcp_syn: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDecision {
    pub id: String,
    pub flow: FlowContext,
    pub created_at_secs: u64,
    pub deadline_at_secs: u64,
    /// Loaded rule sets the flow belongs to, computed **after** the verdict
    /// for the decision dialog (display only). Never fed into rule matching;
    /// `#[serde(default)]` for pendings stored before rule sets existed.
    #[serde(default)]
    pub matched_sets: Vec<SetMatch>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Quic,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowState {
    Pending,
    Allowed,
    Denied,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEvent {
    pub id: String,
    pub process_name: Option<String>,
    pub device_label: Option<String>,
    pub destination_ip: String,
    pub destination_domain: Option<String>,
    pub protocol: TransportProtocol,
    pub state: FlowState,
    pub timestamp_secs: u64,
    /// Ephemeral source port of the flow's first classified packet.
    /// Identifies the exact local socket — the primary key for verifying
    /// process attribution in tests and diagnostics. Older rows (and any
    /// FlowContext-based producers without a socket) default to 0.
    #[serde(default)]
    pub source_port: u16,
    /// Destination port of the flow. Defaults to 0 for legacy rows.
    #[serde(default)]
    pub destination_port: u16,
}

// ---------------------------------------------------------------------------
// DNS answer ranges
// ---------------------------------------------------------------------------

/// An IPv4/IPv6 range in CIDR form, used to recognise forged DNS answers.
///
/// Block pages and proxy fake-IP pools answer with addresses from a fixed
/// range (`10.10.34.0/24` on Iranian ISPs, `198.18.0.0/15` for Clash-style
/// proxies). An answer is suspicious only when *every* address in it belongs
/// to such a range, so a mixed answer with one real address is still used.
///
/// Parsing accepts a CIDR (`10.10.34.0/24`) or a bare address (`10.10.34.35`,
/// meaning that single host). The ranges are user-configured: a private range
/// is also a valid LAN, so nothing here decides on its own that an answer is
/// fake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpRange {
    network: IpAddr,
    prefix: u8,
}

impl IpRange {
    /// The range as `network/prefix`, normalised to the network address.
    pub fn network(&self) -> IpAddr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `addr` falls inside this range. A v4 address never matches a
    /// v6 range or the other way round.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => prefix_matches(
                u128::from(u32::from(net)),
                u128::from(u32::from(addr)),
                self.prefix,
                32,
            ),
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                prefix_matches(u128::from(net), u128::from(addr), self.prefix, 128)
            }
            _ => false,
        }
    }

    /// A narrow range around `addr` to suggest to the user when no fake-IP
    /// range is configured: a /24 for IPv4 (block pages cluster in one /24) and
    /// a /112 for IPv6 (the observed block-page answers
    /// `2001:4188:2:600:10:10:34:34..36` differ only in the last group).
    pub fn suggested_for(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(_) => Self {
                network: addr,
                prefix: 24,
            }
            .masked(),
            IpAddr::V6(_) => Self {
                network: addr,
                prefix: 112,
            }
            .masked(),
        }
    }

    /// Normalise the network address: clear the host bits so two ranges with
    /// the same meaning compare and print the same.
    fn masked(self) -> Self {
        let network = match self.network {
            IpAddr::V4(v4) => {
                let mask = v4_mask(self.prefix.min(32));
                IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = v6_mask(self.prefix.min(128));
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        Self { network, ..self }
    }
}

impl std::str::FromStr for IpRange {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("empty address range".to_string());
        }
        let (addr_part, prefix_part) = match value.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (value, None),
        };
        let network: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| format!("'{value}' is not an IP address or CIDR"))?;
        let max_prefix = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix_part {
            Some(p) => p
                .trim()
                .parse::<u8>()
                .map_err(|_| format!("'{value}' has an invalid prefix length"))?,
            None => max_prefix,
        };
        if prefix > max_prefix {
            return Err(format!(
                "'{value}' prefix /{prefix} is larger than /{max_prefix}"
            ));
        }
        Ok(Self { network, prefix }.masked())
    }
}

impl std::fmt::Display for IpRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn prefix_matches(network: u128, addr: u128, prefix: u8, width: u8) -> bool {
    let shift = width - prefix.min(width);
    if shift == 128 {
        return true;
    }
    (network >> shift) == (addr >> shift)
}

fn v4_mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p => u32::MAX << (32 - p),
    }
}

fn v6_mask(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        p => u128::MAX << (128 - p),
    }
}

// ---------------------------------------------------------------------------
// Egress — a named, color-coded exit point for routed traffic
// ---------------------------------------------------------------------------

/// An egress represents a named routing destination that traffic can be
/// sent through. Each egress binds to one or more network interfaces
/// (TUN devices, physical NICs, etc.). The special "default" egress
/// (empty targets) means "use the system routing table" (no special routing).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Egress {
    pub id: String,
    pub name: String,
    pub color: String,
    pub targets: Vec<RouteTarget>,
    /// Resolver IPs to use for this egress (e.g. ["1.1.1.1", "8.8.8.8"]).
    /// Empty means use system-default DNS behavior.
    pub dns_servers: Vec<String>,
    /// How to reach `dns_servers`. `None` keeps the historical behaviour:
    /// through the egress's own first target, or — for the system-default
    /// egress, which has no targets — directly over the system route.
    ///
    /// The field exists because a resolver can be reachable on a path the
    /// egress itself does not route: the default DNS list of a censored
    /// network must be asked through a tunnel, not over the ISP link.
    #[serde(default)]
    pub dns_target: Option<RouteTarget>,
    /// Egress the default resolvers are asked through, by id.
    ///
    /// Unlike `dns_target`, this is not a snapshot: the concrete target is
    /// resolved at query time from that egress's ordered target list (first
    /// available target wins), and the egress's own `dns_servers` are used
    /// when it has any. The user picks the path by name ("VPN"), so a tunnel
    /// coming up or a proxy failing needs no settings edit.
    ///
    /// Read from the system-default egress only. `dns_egress_id` wins over
    /// `dns_target` when both are set.
    #[serde(default)]
    pub dns_egress_id: Option<String>,
    /// CIDR ranges whose addresses mark a DNS answer as forged (a block-page
    /// or proxy fake-IP pool). Read from the system-default egress only: the
    /// ranges describe the machine's DNS, not one egress's path. Kept here so
    /// the default row — already the home of the default resolver list — is
    /// edited and saved through one request.
    #[serde(default)]
    pub fake_ip_ranges: Vec<String>,
    pub is_system_default: bool,
    /// Whether the underlying interface is currently up and usable.
    /// Unavailable egresses should still be shown (greyed out) so the user
    /// knows they exist, but traffic must not be routed through them.
    pub is_available: bool,
    /// Per-target health, parallel to `targets`. Empty when the daemon has no
    /// health source (e.g. rows read straight from the database).
    #[serde(default)]
    pub target_states: Vec<TargetState>,
}

// ---------------------------------------------------------------------------
// Proxy — a remote proxy server that can be used as an egress target
// ---------------------------------------------------------------------------

/// Supported proxy protocols.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyProtocol {
    Socks5,
    Http,
    Shadowsocks,
}

/// Authentication configuration for a proxy connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyAuth {
    None,
    Basic { username: String, password: String },
    Shadowsocks { method: String, password: String },
}

/// A managed proxy server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub auth: ProxyAuth,
    pub enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::{IpRange, RouteRule, RouteTarget, RuleAction, RuleDuration, TargetState};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    #[test]
    fn rule_action_wire_form_has_no_route() {
        for (a, text) in [
            (RuleAction::Allow, "\"Allow\""),
            (RuleAction::Deny, "\"Deny\""),
            (RuleAction::Ask, "\"Ask\""),
        ] {
            assert_eq!(serde_json::to_string(&a).unwrap(), text);
        }
        assert!(serde_json::from_str::<RuleAction>("\"Route\"").is_err());
        // The legacy decoder maps only known access actions; "Route" returns None.
        assert_eq!(
            RuleAction::from_legacy_wire("Allow"),
            Some(RuleAction::Allow)
        );
        assert_eq!(RuleAction::from_legacy_wire("Route"), None);
    }

    #[test]
    fn route_rule_json_defaults_enabled_duration_and_priority() {
        let json = r#"{"id":"r1","destination":"Any","egress_id":"eg-vpn"}"#;
        let rule: RouteRule = serde_json::from_str(json).unwrap();
        assert!(rule.enabled);
        assert_eq!(rule.duration, RuleDuration::UntilRestart);
        assert_eq!(rule.priority, 1.0);
        assert_eq!(rule.egress_id, "eg-vpn");
    }

    #[test]
    fn cidr_range_accepts_members_and_rejects_neighbours() {
        let range = IpRange::from_str("10.10.34.0/24").unwrap();
        assert!(range.contains("10.10.34.35".parse().unwrap()));
        assert!(range.contains("10.10.34.0".parse().unwrap()));
        assert!(range.contains("10.10.34.255".parse().unwrap()));
        assert!(!range.contains("10.10.35.1".parse().unwrap()));
        assert!(!range.contains("142.251.145.6".parse().unwrap()));
    }

    #[test]
    fn cidr_network_is_masked_and_printed_normalised() {
        let range = IpRange::from_str("10.10.34.35/24").unwrap();
        assert_eq!(range.network(), IpAddr::V4(Ipv4Addr::new(10, 10, 34, 0)));
        assert_eq!(range.to_string(), "10.10.34.0/24");
        // Two spellings of the same range are the same range.
        assert_eq!(range, IpRange::from_str("10.10.34.7/24").unwrap());
    }

    #[test]
    fn bare_address_is_a_single_host() {
        let range = IpRange::from_str("0.0.0.0").unwrap();
        assert!(range.contains("0.0.0.0".parse().unwrap()));
        assert!(!range.contains("0.0.0.1".parse().unwrap()));
        assert_eq!(range.prefix(), 32);
    }

    #[test]
    fn ipv6_block_page_range_matches_its_hosts_only() {
        let range = IpRange::from_str("2001:4188:2:600:10:10:34::/112").unwrap();
        assert!(range.contains("2001:4188:2:600:10:10:34:34".parse().unwrap()));
        assert!(range.contains("2001:4188:2:600:10:10:34:36".parse().unwrap()));
        assert!(!range.contains("2001:4188:2:600:10:10:35:34".parse().unwrap()));
        // A v4 address never matches a v6 range.
        assert!(!range.contains("10.10.34.35".parse().unwrap()));
    }

    #[test]
    fn invalid_ranges_are_rejected() {
        assert!(IpRange::from_str("").is_err());
        assert!(IpRange::from_str("not-an-ip").is_err());
        assert!(IpRange::from_str("10.10.34.0/33").is_err());
        assert!(IpRange::from_str("10.10.34.0/x").is_err());
        assert!(IpRange::from_str("2001:db8::/129").is_err());
    }

    #[test]
    fn suggestion_widens_a_block_page_address_to_its_block() {
        assert_eq!(
            IpRange::suggested_for(IpAddr::V4(Ipv4Addr::new(10, 10, 34, 35))).to_string(),
            "10.10.34.0/24"
        );
        assert_eq!(
            IpRange::suggested_for(IpAddr::V6(
                "2001:4188:2:600:10:10:34:35".parse::<Ipv6Addr>().unwrap()
            ))
            .to_string(),
            "2001:4188:2:600:10:10:34:0/112"
        );
    }

    #[test]
    fn tun_unknown_operstate_counts_as_up() {
        // TUN devices commonly report "unknown"; treating that as down would
        // make the daemon refuse every VPN egress.
        assert!(RouteTarget::interface_is_up("up"));
        assert!(RouteTarget::interface_is_up("unknown"));
        assert!(RouteTarget::interface_is_up(" up\n"));
        assert!(!RouteTarget::interface_is_up("down"));
        assert!(!RouteTarget::interface_is_up("dormant"));
        assert!(!RouteTarget::interface_is_up(""));
    }

    #[test]
    fn proxy_targets_have_no_netdev_state() {
        assert_eq!(RouteTarget::Proxy("px1".into()).interface_operstate(), None);
        assert!(RouteTarget::Device("definitely-not-an-iface".into())
            .interface_operstate()
            .is_some());
    }

    #[test]
    fn deleting_a_link_forgets_its_default_route_so_same_gateway_is_a_change() {
        use crate::TargetHealth;
        let mut health = TargetHealth::new();
        health.apply_link("wlan0", 55, TargetState::Up);
        assert!(health.apply_default_route(Some("wlan0".into()), Some("192.168.7.1".into())));
        // Interface deleted: the route must be forgotten. Otherwise the DHCP
        // route after recreation with the same gateway compares equal and no
        // DefaultRoute event is emitted (the issue #37 case).
        health.apply_link_deleted("wlan0");
        assert!(
            health.apply_default_route(Some("wlan0".into()), Some("192.168.7.1".into())),
            "same gateway after link deletion must be reported as a change"
        );
    }

    #[test]
    fn recreating_a_link_with_a_new_ifindex_forgets_its_default_route() {
        use crate::TargetHealth;
        let mut health = TargetHealth::new();
        health.apply_link("wlan0", 55, TargetState::Up);
        health.apply_default_route(Some("wlan0".into()), Some("192.168.7.1".into()));
        // Same name, new ifindex: the recreated device's routes were flushed.
        health.apply_link("wlan0", 3, TargetState::Up);
        assert!(
            health.apply_default_route(Some("wlan0".into()), Some("192.168.7.1".into())),
            "the recreated interface's DHCP default route must be reported"
        );
    }

    #[test]
    fn renaming_a_link_drops_the_old_name() {
        use crate::TargetHealth;
        let mut health = TargetHealth::new();
        health.apply_link("eth0", 2, TargetState::Up);
        health.apply_link("enp3s0", 2, TargetState::Up);
        assert_eq!(
            health.link_state("eth0"),
            TargetState::Absent,
            "the old name must not stay Up forever after a rename"
        );
        assert_eq!(health.link_state("enp3s0"), TargetState::Up);
        assert_eq!(health.device_for_ifindex(2).as_deref(), Some("enp3s0"));
    }
}
