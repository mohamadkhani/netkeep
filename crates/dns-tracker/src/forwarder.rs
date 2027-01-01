use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use core_types::{
    Egress, EgressAlert, EgressAlertKind, EgressAlertSink, IpRange, ProxyConfig, RouteTarget,
    TransportProtocol,
};
use flow_classifier::{proc_resolver::ProcProcessResolver, ProcessResolver, SniDnsCache};
use state_store::ProxyRepository;

use crate::tracker::DnsTracker;

/// Timeout for DNS-over-SOCKS5 handshake and TCP exchange.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum DNS message size (standard UDP limit).
const DNS_BUF: usize = 512;

/// DNS RCODE 2 — server failure (RFC 1035 §4.1.1). Returned to the app when
/// egress resolution fails, instead of leaking the query to system DNS.
const RCODE_SERVFAIL: u8 = 2;

/// Comms of well-known local stub/caching resolvers (bpf comm is truncated
/// to 15 bytes, hence `systemd-resolve`). Queries arriving from these are
/// re-attributed to the real app via [`DnsForwarder::resolve_behind_resolver`].
const LOCAL_RESOLVER_COMMS: &[&str] = &[
    "systemd-resolve",
    "dnsmasq",
    "unbound",
    "stubby",
    "dnscrypt-proxy",
    "kresd",
    "pdns-recursor",
    "dohclient",
];

/// Whether `comm` belongs to a local resolver or to this daemon itself.
/// Empty comm (attribution failed) is treated like a resolver so the
/// behind-resolver recovery still gets a chance to name the real app.
fn is_local_resolver_comm(comm: &str) -> bool {
    comm.is_empty()
        || comm.starts_with("netkeep")
        || LOCAL_RESOLVER_COMMS.iter().any(|r| comm.starts_with(r))
}

/// Whether this daemon itself sent the query: daemon queries are always the
/// daemon's own (it never resolves on an app's behalf over port 53), so they
/// keep their identity and must never borrow an app's egress through
/// behind-resolver attribution.
fn is_netkeep_comm(comm: &str) -> bool {
    comm.starts_with("netkeep")
}

/// Decide whether a directly-attributed comm is used as-is instead of
/// looking behind the resolver for the real app.
fn keep_direct_comm(comm: &str) -> bool {
    is_netkeep_comm(comm) || !is_local_resolver_comm(comm)
}

/// Owner to store with a DNS answer in the shared cache.
///
/// A stub resolver (`systemd-resolved`, `dnsmasq`, …) only relays a query; it
/// never opens the app's connection. Recording it as the owner would make
/// [`flow_classifier::SniDnsCache::lookup_for`] refuse the binding for the
/// real app, so a resolver is stored as "no owner" instead. The daemon keeps
/// its own identity: it does open its own connections.
fn cache_owner(process_name: Option<&str>) -> Option<&str> {
    process_name.filter(|name| keep_direct_comm(name))
}

/// Pick the single real app among behind-resolver attribution candidates.
///
/// Returns `Some(comm)` when exactly one distinct non-resolver client is
/// resolving (resolvers and systemd daemons never borrow an egress),
/// `None` for an empty set or several distinct apps — attribution would be
/// a guess, and the query keeps the resolver's identity instead.
fn pick_behind_resolver_comm(candidates: impl IntoIterator<Item = String>) -> Option<String> {
    let mut picked: Option<String> = None;
    for comm in candidates {
        let comm = comm.trim().to_string();
        // Never attribute *to* resolvers, this daemon, or systemd
        // components (networkd/oomd/… hold varlink sessions too).
        if comm.is_empty() || is_local_resolver_comm(&comm) || comm.starts_with("systemd") {
            continue;
        }
        match &picked {
            None => picked = Some(comm),
            Some(existing) if *existing == comm => {}
            Some(_) => return None, // ambiguous — refuse to guess
        }
    }
    picked
}

/// Read a process name from `/proc/<pid>/comm`.
fn comm_for_pid(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

/// A DNS query's resolved client identity.
///
/// The name is always present; the exe path is known only when the identity
/// came from `/proc` (`ProcessInfo::exe`). The eBPF tracker carries a comm
/// name and no path, so its answers legitimately have `exe: None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedApp {
    pub name: String,
    pub exe: Option<String>,
}

impl ResolvedApp {
    fn name_only(name: String) -> Self {
        Self { name, exe: None }
    }
}

/// Dispatch function: given `(process_name, process_exe, domain)`, return the
/// `RouteTarget` and the list of DNS servers to use, or `None` for system DNS.
///
/// The exe is passed separately because a rule that pins `process_exe` can
/// only match when the flow carries the same path; omitting it silently
/// downgraded every exe-pinned `Route` rule to system DNS.
pub type EgressResolver =
    Arc<dyn Fn(&str, Option<&str>, &str) -> Option<(RouteTarget, Vec<String>)> + Send + Sync>;

/// Resolves a `RouteTarget` to its policy-routing fwmark.
/// Returns `None` if no mark is available (fall back to plain UDP).
pub type FwmarkResolver = Arc<dyn Fn(&RouteTarget) -> Option<u32> + Send + Sync>;

/// Servers used when no rule matches, or when the matched egress has no
/// resolvers of its own. Shared with the control service so the settings UI
/// can update it without restarting the forwarder.
///
/// The system-default egress is the single source: its `dns_servers` list is
/// [`DnsDefaults::servers`], `dns_target` says how to reach them, and its
/// `fake_ip_ranges` are the ranges whose answers count as forged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsDefaults {
    pub servers: Vec<String>,
    /// How to reach `servers`. `None` = the direct system path.
    pub target: Option<RouteTarget>,
    /// Egress whose path (first available target) and resolvers the default
    /// DNS uses. Resolved at query time, so a tunnel change needs no edit.
    /// Wins over `target` when set.
    pub egress_id: Option<String>,
    /// Parsed fake-IP ranges. Empty turns replacement off; a forged answer is
    /// still hinted at in the activity log.
    pub fake_ip_ranges: Vec<IpRange>,
}

impl DnsDefaults {
    /// Read the machine-wide DNS settings from the system-default egress.
    /// A range that does not parse is skipped and logged: the write path
    /// (`ControlService::UpsertEgress`) rejects it, so this only happens for a
    /// row edited outside the daemon.
    pub fn from_egress(egress: Option<&Egress>) -> Self {
        let Some(egress) = egress else {
            return Self::default();
        };
        let fake_ip_ranges = egress
            .fake_ip_ranges
            .iter()
            .filter_map(|raw| match raw.parse::<IpRange>() {
                Ok(range) => Some(range),
                Err(e) => {
                    eprintln!("dns-forwarder: ignoring fake-IP range {raw:?}: {e}");
                    None
                }
            })
            .collect();
        Self {
            servers: egress.dns_servers.clone(),
            target: egress.dns_target.clone(),
            egress_id: egress.dns_egress_id.clone(),
            fake_ip_ranges,
        }
    }
}

pub type DefaultDns = Arc<Mutex<DnsDefaults>>;

/// A tunnel-backed resolver the forwarder may retry a forged answer through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackResolver {
    /// Egress name, for the log line and the activity row.
    pub label: String,
    pub target: RouteTarget,
    pub servers: Vec<String>,
}

/// Picks a non-default egress whose resolvers are reached through a tunnel, so
/// a forged answer from the local resolver can be asked again on a path the
/// ISP (or the LAN) does not poison. The argument is the target that produced
/// the forged answer, which must not be picked again; `None` = there is
/// nothing to retry with.
pub type FallbackDns = Arc<dyn Fn(Option<&RouteTarget>) -> Option<FallbackResolver> + Send + Sync>;

/// A named egress resolved to the concrete path its DNS is asked through:
/// first available target, plus the egress's own resolvers (possibly empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDns {
    pub label: String,
    pub target: RouteTarget,
    pub servers: Vec<String>,
}

/// Resolves an egress id to its current DNS path. Used for the default DNS
/// egress, so the stored choice is a name, not a snapshot of a target that
/// can go away.
pub type EgressDnsResolver = Arc<dyn Fn(&str) -> Option<EgressDns> + Send + Sync>;

/// Whether the daemon is currently intercepting packets (NFQUEUE live).
/// Shared with the control service so a tray toggle is seen by the forwarder
/// immediately, without a restart.
pub type InterceptionState = Arc<AtomicBool>;

/// Dependencies the forwarder needs at startup. Grouped so the constructor
/// does not grow a positional argument list as more data-path sinks land.
pub struct DnsForwarderConfig {
    pub tracker: Arc<DnsTrackerSlot>,
    pub egress_resolver: EgressResolver,
    pub fwmark_resolver: FwmarkResolver,
    pub system_dns: Option<SystemDns>,
    pub default_dns: DefaultDns,
    /// Picks a tunnel resolver for a forged answer. `None` in tests and when
    /// the daemon has no egress source.
    pub fallback_dns: Option<FallbackDns>,
    /// Resolves the egress named by the default DNS settings (its current
    /// first available target and own resolvers). `None` in tests.
    pub egress_dns: Option<EgressDnsResolver>,
    pub dns_cache: SniDnsCache,
    pub daemon_mark: u32,
    pub alerts: Option<EgressAlertSink>,
    /// Interception on/off. With interception off the daemon makes no policy
    /// decisions, so the forwarder must not attribute, decide or cache — it
    /// only answers so DNS keeps working.
    pub interception: InterceptionState,
}

/// Which resolvers a query should use, in precedence order.
#[derive(Debug, PartialEq, Eq)]
enum DnsPlan {
    /// The matched egress has its own resolvers.
    Egress,
    /// No egress resolvers, or no rule matched: use the configured default.
    Default,
    /// Nothing configured: use the system resolver.
    System,
}

fn select_dns_plan(egress_dns: Option<&[String]>, defaults: &DnsDefaults) -> DnsPlan {
    // A default DNS egress carries its own resolvers, so an empty server list
    // is still a configured default: requiring the list here sent every query
    // to system DNS and made the egress choice inert.
    let has_default = !defaults.servers.is_empty() || defaults.egress_id.is_some();
    match egress_dns {
        Some(servers) if !servers.is_empty() => DnsPlan::Egress,
        Some(_) if has_default => DnsPlan::Default,
        Some(_) => DnsPlan::System,
        None if has_default => DnsPlan::Default,
        None => DnsPlan::System,
    }
}

/// A DNS response together with the path that produced it. The path decides
/// whether a forged answer may be retried elsewhere (see
/// [`DnsForwarder::guard_forged`]).
#[derive(Debug)]
struct Answer {
    response: Vec<u8>,
    origin: AnswerOrigin,
    /// Concrete target the answer came through, when there was one. The
    /// forged-answer guard uses it to avoid retrying the same path.
    via: Option<RouteTarget>,
}

impl Answer {
    fn new(response: Vec<u8>, origin: AnswerOrigin) -> Self {
        Self {
            response,
            origin,
            via: None,
        }
    }

    fn via(response: Vec<u8>, origin: AnswerOrigin, via: Option<RouteTarget>) -> Self {
        Self {
            response,
            origin,
            via,
        }
    }
}

/// Where an answer came from, in the order the forwarder selects upstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnswerOrigin {
    /// The configured default resolvers over the direct system path.
    DefaultDirect,
    /// The configured default resolvers through their configured target.
    DefaultTarget,
    /// The default DNS through a named egress (its first available target and
    /// own resolvers, when it has any).
    DefaultEgress,
    /// The system resolver — the last resort.
    System,
    /// The system resolver used because the configured default (or its
    /// target) failed. The same path must not be retried for a forged answer.
    SystemFallback,
    /// A rule pinned the query to an egress; the answer came through it.
    Egress,
}

impl AnswerOrigin {
    /// Human wording for the log line and the activity row.
    fn label(self) -> &'static str {
        match self {
            AnswerOrigin::DefaultDirect => "the default DNS",
            AnswerOrigin::DefaultTarget => "the default DNS target",
            AnswerOrigin::DefaultEgress => "the default DNS egress",
            AnswerOrigin::System => "the system resolver",
            AnswerOrigin::SystemFallback => "the system resolver (after the default DNS failed)",
            AnswerOrigin::Egress => "the rule's egress",
        }
    }

    /// Whether the configured default path was already asked for this query.
    fn used_default_path(self) -> bool {
        matches!(
            self,
            AnswerOrigin::DefaultTarget
                | AnswerOrigin::DefaultEgress
                | AnswerOrigin::SystemFallback
        )
    }
}

/// How many hinted domains are remembered before the set is cleared.
const HINT_CACHE_MAX: usize = 512;

/// Whether a `recv_from` error means "try again" rather than "stop serving".
///
/// A blocking socket returns `Interrupted` whenever a signal is delivered to
/// the thread, and `TimedOut`/`WouldBlock` on the configured read timeout.
/// Treating `Interrupted` as fatal killed the forwarder at 18:04:49 on
/// 2026-12-30: the socket closed, systemd-resolved fell back to the ISP
/// resolver, and blocked names went back to the block page. Nothing else in
/// the daemon noticed, because the thread exited cleanly.
fn recv_error_is_retryable(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
    )
}

/// How long a resolved default-DNS egress path is reused before the daemon is
/// asked again.
const EGRESS_DNS_CACHE_TTL: Duration = Duration::from_secs(5);

/// Quiet period after a failed forged-answer retry. A dead tunnel must not be
/// asked once per query: a single page load produces many lookups, and each
/// retry can block a forwarder worker for the whole DNS timeout.
const FORGED_RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// The system DNS address to use when no rule matches.
/// Read from `/etc/resolv.conf` before we bind on port 53.
#[derive(Clone, Debug)]
pub struct SystemDns {
    pub addr: SocketAddr,
}

impl SystemDns {
    /// Parse the first usable `nameserver` line from `/etc/resolv.conf`.
    /// Skips loopback addresses (127.x.x.x, ::1) to avoid a loop when we
    /// own port 53 on loopback. Falls back to `1.1.1.1` if nothing else is found.
    pub fn from_resolv_conf() -> Option<Self> {
        let data = std::fs::read_to_string("/etc/resolv.conf").ok()?;
        for line in data.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                let ip_str = rest.trim();
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    // Skip loopback — that's us; using it would loop.
                    if ip.is_loopback() {
                        continue;
                    }
                    return Some(Self {
                        addr: SocketAddr::new(ip, 53),
                    });
                }
            }
        }
        // Hard fallback so the daemon is never stranded.
        eprintln!(
            "dns-forwarder: no non-loopback nameserver in /etc/resolv.conf; falling back to 1.1.1.1"
        );
        Some(Self {
            addr: "1.1.1.1:53".parse().unwrap(),
        })
    }
}

/// Holder for the eBPF DNS tracker, filled in asynchronously.
///
/// Loading the BPF program costs seconds of kernel verifier time (measured:
/// 9 s on this kernel), so the daemon installs it on a worker thread after
/// enforcement (nftables + NFQUEUE + socket tracker) is already live. Queries
/// that arrive before the slot is filled, or that arrive after the program was
/// rejected, fall through to the SOCK_DIAG//proc paths — the same behaviour as
/// when the program cannot be loaded at all.
#[derive(Default)]
pub struct DnsTrackerSlot(OnceLock<Option<Arc<DnsTracker>>>);

impl DnsTrackerSlot {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Publish the tracker (or `None` when loading failed). Only the first
    /// call has an effect; the slot is read-only afterwards.
    pub fn install(&self, tracker: Option<Arc<DnsTracker>>) {
        let _ = self.0.set(tracker);
    }

    /// The tracker, or `None` while it is still loading or after a failure.
    pub fn get(&self) -> Option<&Arc<DnsTracker>> {
        self.0.get().and_then(Option::as_ref)
    }
}

/// DNS forwarder: listens on `127.0.0.1:53`, identifies the source process
/// via the eBPF tracker, matches against routing rules, and resolves through
/// the correct egress's DNS servers.
pub struct DnsForwarder {
    socket: UdpSocket,
    tracker: Arc<DnsTrackerSlot>,
    proc_resolver: ProcProcessResolver,
    egress_resolver: EgressResolver,
    fwmark_resolver: FwmarkResolver,
    system_dns: Option<SystemDns>,
    /// Configured default resolvers (from the settings UI). Used before
    /// system DNS for unmatched queries and for egresses with no resolvers.
    default_dns: DefaultDns,
    /// Picks a tunnel resolver when the default answer is forged.
    fallback_dns: Option<FallbackDns>,
    /// Resolves the default DNS egress id to its current path.
    egress_dns: Option<EgressDnsResolver>,
    /// Last resolved default-DNS egress, cached briefly. Resolving means a
    /// control-service lock and a full egress listing; that must not happen on
    /// every unmatched lookup, and five seconds of staleness is invisible to
    /// the user while a tunnel comes up.
    egress_dns_cache: Mutex<Option<(Instant, String, Option<EgressDns>)>>,
    /// Domains already hinted at as forged answers, so a name resolved in a
    /// loop does not repeat the hint. Bounded by [`HINT_CACHE_MAX`].
    hinted_domains: Mutex<HashSet<String>>,
    /// When the last forged-answer retry failed. While recent, further forged
    /// answers keep their original reply instead of queueing on a dead tunnel:
    /// one page load asks a dozen names, and each retry can hold a worker for
    /// the whole DNS timeout.
    retry_gate: Mutex<Option<Instant>>,
    dns_cache: SniDnsCache,
    /// Cache of proxy configs keyed by proxy_id to avoid per-query SQLite opens.
    proxy_cache: Arc<Mutex<HashMap<String, ProxyConfig>>>,
    /// Reports data-path failures so the activity log and the tray can show
    /// them. Without it, "the proxy's DNS is down" lives only in the journal.
    alerts: Option<EgressAlertSink>,
    /// Fwmark stamped on all daemon-originated sockets so nftables bypasses
    /// NFQUEUE. Without this, the daemon's own DNS/TCP relay connections are
    /// intercepted and attributed to "netkeep-daemon" instead of the real
    /// application. Set to `ROUTE_MARK_BASE` (20000) by the daemon.
    daemon_mark: u32,
    /// Whether interception is live (see [`InterceptionState`]).
    interception: InterceptionState,
}

impl DnsForwarder {
    /// Create a new forwarder bound to `127.0.0.1:53`.
    ///
    /// `egress_resolver` — called with `(process_name, domain)` to find the
    /// routing target and DNS servers. Returns `None` to use the configured
    /// default DNS, then system DNS if no default is set.
    ///
    /// `fwmark_resolver` — called with `&RouteTarget` to obtain the fwmark for
    /// policy routing (used by Tun egress). Returns `None` to fall back to plain UDP.
    ///
    /// `default_dns` — configured resolvers used before system DNS for
    /// unmatched queries and for egresses without their own resolvers.
    ///
    /// `daemon_mark` — fwmark stamped on all daemon-originated sockets so
    /// nftables bypasses NFQUEUE. Must be `>= ROUTE_MARK_BASE` (20000).
    /// Pass 0 to disable marking (e.g. in tests).
    pub fn bind(config: DnsForwarderConfig) -> std::io::Result<Self> {
        let DnsForwarderConfig {
            tracker,
            egress_resolver,
            fwmark_resolver,
            system_dns,
            default_dns,
            fallback_dns,
            egress_dns,
            dns_cache,
            daemon_mark,
            alerts,
            interception,
        } = config;
        let socket = UdpSocket::bind("127.0.0.1:53")?;
        socket.set_read_timeout(Some(Duration::from_secs(30)))?;
        eprintln!(
            "dns-forwarder: listening on 127.0.0.1:53 (system DNS fallback: {:?}, daemon_mark={daemon_mark})",
            system_dns.as_ref().map(|s| s.addr)
        );
        Ok(Self {
            socket,
            tracker,
            proc_resolver: ProcProcessResolver::new(),
            egress_resolver,
            fwmark_resolver,
            system_dns,
            default_dns,
            fallback_dns,
            egress_dns,
            egress_dns_cache: Mutex::new(None),
            hinted_domains: Mutex::new(HashSet::new()),
            retry_gate: Mutex::new(None),
            dns_cache,
            proxy_cache: Arc::new(Mutex::new(HashMap::new())),
            daemon_mark,
            alerts,
            interception,
        })
    }

    /// Run the query processing loop with a bounded worker pool.
    /// Limits concurrent queries to avoid unbounded thread growth when a
    /// misbehaving process sends DNS queries in a tight loop.
    pub fn run(self) {
        // Maximum simultaneous in-flight DNS queries.
        const MAX_CONCURRENT: usize = 32;
        let sem = Arc::new(Mutex::new(0usize));

        let shared = Arc::new(self);
        loop {
            let mut buf = [0u8; DNS_BUF];
            let (len, peer) = match shared.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if recv_error_is_retryable(e.kind()) => continue,
                Err(e) => {
                    eprintln!("dns-forwarder: recv_from error: {e}");
                    break;
                }
            };

            // Acquire semaphore slot — drop oldest if full rather than spawning unbounded.
            {
                let mut count = sem.lock().unwrap();
                if *count >= MAX_CONCURRENT {
                    // Drop this query — client will retry; DNS is resilient to dropped UDP.
                    continue;
                }
                *count += 1;
            }

            let query = buf[..len].to_vec();
            let fwd = Arc::clone(&shared);
            let sem2 = Arc::clone(&sem);
            std::thread::spawn(move || {
                if let Err(e) = fwd.handle_query(query, peer) {
                    eprintln!("dns-forwarder: query from {peer} failed: {e}");
                }
                // Release semaphore slot.
                *sem2.lock().unwrap() -= 1;
            });
        }
    }

    fn handle_query(&self, query: Vec<u8>, peer: SocketAddr) -> Result<(), String> {
        // Parse domain from query.
        let domain = parse_qname_from_query(&query).unwrap_or_default();
        let defaults = self.defaults();

        // With interception off the daemon makes no policy decisions: there
        // is no rule to honour for this query, so attributing the process,
        // choosing a plan and populating the IP→domain cache are all wasted
        // work — and a misattributed answer cached under an app's name would
        // outlive the toggle. Answer through the same upstream the off state
        // would pick anyway: configured default DNS, then system DNS.
        let interception_on = self.interception.load(Ordering::Relaxed);
        let (answer, app) = if interception_on {
            let app = self.resolve_process(peer, &domain);
            eprintln!(
                "dns-forwarder: {} process={} domain={}",
                peer,
                app.as_ref().map(|a| a.name.as_str()).unwrap_or("?"),
                domain
            );
            (
                self.answer_with_rules(&query, &domain, app.as_ref(), &defaults)?,
                app,
            )
        } else {
            (self.answer_unmatched(&query, &defaults)?, None)
        };

        // A forged answer (block page, proxy fake-IP pool) must be visible
        // even when a rule pinned its path, and retried off the local resolver
        // when the query had no rule to keep it there. `None` means "keep the
        // answer"; the caller owns the bytes and no copy is made.
        let response = self
            .guard_forged(&query, &domain, &defaults, &answer)
            .unwrap_or(answer.response);

        // Populate SniDnsCache: extract (ip, domain, ttl) from DNS response
        // A/AAAA records. TTL-honored so bindings expire with the answer, and
        // tagged with the resolving app so policy lookups can refuse the
        // answer for a different process. A stub resolver only relayed the
        // query — it never opens the connection — so its identity is stored
        // as "no owner" rather than as an owner that would block every app.
        // Interception off answers without recording (see above).
        if interception_on && !domain.is_empty() {
            let answer_owner = cache_owner(app.as_ref().map(|a| a.name.as_str()));
            let pairs = parse_dns_response_ips(&response);
            for (ip, d, ttl) in &pairs {
                self.dns_cache.insert_dns(
                    ip.to_string(),
                    d.as_str(),
                    u64::from(*ttl),
                    answer_owner,
                    None,
                );
            }
            if !pairs.is_empty() {
                eprintln!(
                    "dns-forwarder: cached {} IP→domain mapping(s) for '{}'",
                    pairs.len(),
                    domain
                );
            }
        }

        // Send response back to the application.
        self.socket
            .send_to(&response, peer)
            .map_err(|e| format!("send_to {peer}: {e}"))?;

        Ok(())
    }

    /// A copy of the machine-wide DNS settings (default resolvers, how to
    /// reach them, fake-IP ranges), so a settings change mid-query cannot
    /// switch upstreams half way through.
    fn defaults(&self) -> DnsDefaults {
        self.default_dns
            .lock()
            .map(|defaults| defaults.clone())
            .unwrap_or_default()
    }

    /// Answer a query that no rule covers: the configured default DNS, then
    /// the system resolver.
    fn answer_unmatched(&self, query: &[u8], defaults: &DnsDefaults) -> Result<Answer, String> {
        match select_dns_plan(None, defaults) {
            DnsPlan::Default => self.resolve_via_default(query, defaults),
            _ => self
                .forward_system(query)
                .map(|response| Answer::new(response, AnswerOrigin::System)),
        }
    }

    /// Answer a query with policy enabled: a rule-pinned egress wins, then the
    /// configured default DNS, then system DNS.
    fn answer_with_rules(
        &self,
        query: &[u8],
        domain: &str,
        app: Option<&ResolvedApp>,
        defaults: &DnsDefaults,
    ) -> Result<Answer, String> {
        let Some(app) = app else {
            return match select_dns_plan(None, defaults) {
                DnsPlan::Default => self.resolve_via_default(query, defaults),
                _ => {
                    self.warn_rules_not_evaluated(domain, None);
                    self.forward_system(query)
                        .map(|response| Answer::new(response, AnswerOrigin::System))
                }
            };
        };

        let matched = (self.egress_resolver)(&app.name, app.exe.as_deref(), domain);
        match select_dns_plan(matched.as_ref().map(|(_, dns)| dns.as_slice()), defaults) {
            DnsPlan::Egress => {
                let Some((target, dns_servers)) = matched else {
                    return Err("internal error: egress plan without a match".to_string());
                };
                self.resolve_via_egress(query, &target, &dns_servers)
            }
            DnsPlan::Default => {
                if let Some((target, _)) = matched.as_ref() {
                    eprintln!(
                        "dns-forwarder: egress {target:?} matched for '{domain}' but has no DNS servers configured; using default DNS {:?}",
                        defaults.servers
                    );
                }
                self.resolve_via_default(query, defaults)
            }
            DnsPlan::System => {
                if let Some((target, _)) = matched.as_ref() {
                    // The egress cannot resolve on its own path. Answering
                    // SERVFAIL here used to be the only option, but once
                    // exe-pinned Route rules started matching DNS queries
                    // that turned into a machine-wide outage: every domain
                    // covered by such a rule failed to resolve (1 205
                    // SERVFAIL lines on 2026-11-15, 9 972 on 2026-11-16).
                    // Prefer a working resolver and say so; the query
                    // leaves the egress's path, which is what the old code
                    // was trying to prevent.
                    eprintln!(
                        "dns-forwarder: egress {target:?} matched for '{domain}' but has no DNS servers configured; resolving through system DNS instead (configure DNS servers on this egress, or a default DNS in settings, to keep the query on its path)"
                    );
                    if let Some(alerts) = &self.alerts {
                        alerts(EgressAlert {
                            kind: EgressAlertKind::NoResolver,
                            target_id: Some(route_target_id(target)),
                            detail: domain.to_string(),
                        });
                    }
                } else {
                    self.warn_rules_not_evaluated(domain, Some(&app.name));
                }
                self.forward_system(query)
                    .map(|response| Answer::new(response, AnswerOrigin::System))
            }
        }
    }

    /// Report a forged answer and retry it away from the local resolver.
    ///
    /// Returns `Some(response)` only when a clean answer replaced the forged
    /// one; `None` means "keep the answer you have".
    ///
    /// Runs for every answer, whatever produced it:
    /// * every address inside a configured range → the answer is forged;
    /// * no ranges configured → a *hint* only (log + activity row) when the
    ///   answer looks like a block page, so the user learns which range to
    ///   add. The answer itself is never replaced on a guess.
    ///
    /// A forged answer from a rule-pinned egress is reported, not retried:
    /// the rule chose that path, and asking anywhere else would send the
    /// domain past the rule. An unmatched query is retried through the
    /// configured default target when it was not used yet, otherwise through
    /// the first available tunnel egress. When no clean answer comes back, the
    /// original one is kept — a visible block page beats a DNS outage.
    fn guard_forged(
        &self,
        query: &[u8],
        domain: &str,
        defaults: &DnsDefaults,
        answer: &Answer,
    ) -> Option<Vec<u8>> {
        let Some(fake_ip) = forged_address(&answer.response, &defaults.fake_ip_ranges) else {
            if defaults.fake_ip_ranges.is_empty() {
                self.hint_forged(domain, answer);
            }
            return None;
        };
        let source = answer.origin.label();

        if answer.origin == AnswerOrigin::Egress {
            self.report_fake(
                domain,
                fake_ip,
                source,
                "the answer was kept because a rule pins this domain to that egress — give that \
                 egress its own DNS servers, or remove the rule, to resolve it elsewhere",
            );
            return None;
        }

        let Some((retry_label, target, servers)) =
            self.retry_source(defaults, answer.origin, answer.via.as_ref())
        else {
            self.report_fake(
                domain,
                fake_ip,
                source,
                "no tunnel resolver is available to retry through: configure a default DNS target, \
                 or give a proxy/tun egress its own DNS servers",
            );
            return None;
        };
        if !self.retry_allowed() {
            // The last retry failed moments ago; that failure is already in
            // the log, and a page load must not queue on the same dead tunnel.
            return None;
        }

        match self.send_via_target(query, &target, &servers) {
            Ok(clean) if forged_address(&clean, &defaults.fake_ip_ranges).is_none() => {
                self.note_retry(true);
                let real = answer_addresses(&clean)
                    .first()
                    .map(IpAddr::to_string)
                    .unwrap_or_else(|| "no address".to_string());
                let detail = format!(
                    "{domain} → {fake_ip} from {source} (fake range); retried via {retry_label} → {real}"
                );
                eprintln!("dns-forwarder: fake DNS answer: {detail}");
                self.emit_fake_alert(detail);
                Some(clean)
            }
            Ok(still_forged) => {
                self.note_retry(false);
                let still = forged_address(&still_forged, &defaults.fake_ip_ranges)
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "?".to_string());
                self.report_fake(
                    domain,
                    fake_ip,
                    source,
                    &format!("retried via {retry_label} but that answer is forged too ({still})"),
                );
                None
            }
            Err(e) => {
                self.note_retry(false);
                self.report_fake(
                    domain,
                    fake_ip,
                    source,
                    &format!("retrying via {retry_label} failed: {e}"),
                );
                None
            }
        }
    }

    /// Which resolver to retry a forged default answer through.
    ///
    /// The configured default target comes first when the direct path produced
    /// the forged answer; a tunnel egress is the fallback when no target is
    /// configured or the target is what answered. The same path is never tried
    /// twice.
    fn retry_source(
        &self,
        defaults: &DnsDefaults,
        origin: AnswerOrigin,
        via: Option<&RouteTarget>,
    ) -> Option<(String, RouteTarget, Vec<String>)> {
        if !origin.used_default_path() {
            if let Some(target) = defaults.target.as_ref() {
                if !defaults.servers.is_empty() {
                    return Some((
                        "the configured default DNS target".to_string(),
                        target.clone(),
                        defaults.servers.clone(),
                    ));
                }
            }
        }
        let fallback = (self.fallback_dns.as_ref()?)(via)?;
        // Never ask the path that just answered again: either the target that
        // produced the forged answer, or the configured default target that
        // failed and sent the query to the system resolver.
        let same_path = via == Some(&fallback.target)
            || (origin == AnswerOrigin::SystemFallback
                && defaults.target.as_ref() == Some(&fallback.target));
        if same_path {
            return None;
        }
        Some((fallback.label, fallback.target, fallback.servers))
    }

    /// Hint a *suspected* forged answer when the user has configured no range.
    ///
    /// The hint never changes the answer: a private address can be a real LAN
    /// host, so guessing would break split-horizon DNS. It is limited to
    /// names that cannot be a LAN host (a dotted, non-local-suffix name) and
    /// to ranges a public name can never legitimately resolve to, and it is
    /// reported once per domain.
    fn hint_forged(&self, domain: &str, answer: &Answer) {
        if answer.origin == AnswerOrigin::Egress
            || domain.is_empty()
            || looks_like_local_name(domain)
        {
            return;
        }
        let addrs = answer_addresses(&answer.response);
        if addrs.is_empty() || !addrs.iter().all(|ip| is_common_fake_ip(*ip)) {
            return;
        }
        let first = addrs[0];
        if !self.note_hint(domain) {
            return;
        }
        let suggestion = IpRange::suggested_for(first);
        let detail = format!(
            "{domain} → {first} from {} looks like a block page, not the real host. \
             No fake-IP range is configured; if your provider answers blocked domains with \
             this range, add {suggestion} in Settings → Egress → Default Route (Fake-IP ranges) \
             and Netkeep will retry through a tunnel.",
            answer.origin.label()
        );
        eprintln!("dns-forwarder: suspected fake DNS answer: {detail}");
        self.emit_fake_alert(detail);
    }

    /// Report a forged answer that was kept, with the reason.
    fn report_fake(&self, domain: &str, fake_ip: IpAddr, source: &str, outcome: &str) {
        let detail = format!("{domain} → {fake_ip} from {source} (fake range): {outcome}.");
        eprintln!("dns-forwarder: fake DNS answer: {detail}");
        self.emit_fake_alert(detail);
    }

    fn emit_fake_alert(&self, detail: String) {
        if let Some(alerts) = &self.alerts {
            alerts(EgressAlert {
                kind: EgressAlertKind::FakeDns,
                target_id: Some("default-dns".to_string()),
                detail,
            });
        }
    }

    /// Remember that `domain` was hinted. Returns `false` when it already was,
    /// and starts over once the cache is full so a long-running daemon does
    /// not accumulate names forever.
    fn note_hint(&self, domain: &str) -> bool {
        let Ok(mut hinted) = self.hinted_domains.lock() else {
            return false;
        };
        if hinted.contains(domain) {
            return false;
        }
        if hinted.len() >= HINT_CACHE_MAX {
            hinted.clear();
        }
        hinted.insert(domain.to_string());
        true
    }

    /// Whether a forged-answer retry may run now (see [`FORGED_RETRY_BACKOFF`]).
    fn retry_allowed(&self) -> bool {
        self.retry_gate
            .lock()
            .map(|last| last.is_none_or(|at| at.elapsed() >= FORGED_RETRY_BACKOFF))
            .unwrap_or(true)
    }

    /// Record how the last retry went: a success clears the gate, a failure
    /// (or a second forged answer) starts the backoff.
    fn note_retry(&self, recovered: bool) {
        if let Ok(mut gate) = self.retry_gate.lock() {
            *gate = (!recovered).then(Instant::now);
        }
    }

    /// Surface the wrong-egress hazard: when attribution lands on a local
    /// resolver (or nothing), process-scoped rules were **not** evaluated
    /// and the query falls through to system DNS. Without this line the
    /// fall-through is silent — it reads externally as "my process rules
    /// don't apply to DNS", which is exactly the bug it exists to expose.
    fn warn_rules_not_evaluated(&self, domain: &str, process: Option<&str>) {
        // Resolver/None = process-scoped rules could not be evaluated.
        // netkeep* = a known identity whose rules *were* evaluated (the
        // daemon asking for itself is not an attribution failure).
        let attribution_lost =
            process.is_none_or(|p| !is_netkeep_comm(p) && is_local_resolver_comm(p));
        if attribution_lost {
            eprintln!(
                "dns-forwarder: {domain}: no app attribution (process={process:?}) — \
                 process-scoped rules NOT evaluated, using system DNS"
            );
        }
    }

    /// Identify the source process for a query arriving from `peer`.
    ///
    /// Socket-level attribution names the process owning `peer`'s socket.
    /// When that is a local stub resolver (systemd-resolved, dnsmasq, …) the
    /// real application is hidden behind it, so [`Self::resolve_behind_resolver`]
    /// recovers the app that asked for `domain`.
    fn resolve_process(&self, peer: SocketAddr, domain: &str) -> Option<ResolvedApp> {
        // Try eBPF tracker first (100% accurate, no /proc race).
        let mut direct = None;
        if let Some(tracker) = self.tracker.get() {
            if let SocketAddr::V4(v4) = peer {
                if let Some(info) = tracker.lookup(*v4.ip(), v4.port()) {
                    if !info.comm.is_empty() {
                        direct = Some(ResolvedApp::name_only(info.comm));
                    }
                }
            }
        }

        // Fallback: SOCK_DIAG + /proc scan.
        // The app is blocked on getaddrinfo() so its socket is still open.
        if direct.is_none() {
            if let SocketAddr::V4(v4) = peer {
                let src_ip = v4.ip().to_string();
                if let Some(proc_info) =
                    self.proc_resolver
                        .resolve(&src_ip, v4.port(), TransportProtocol::Udp, None)
                {
                    if !proc_info.name.is_empty() {
                        direct = Some(ResolvedApp {
                            name: proc_info.name,
                            exe: proc_info.exe,
                        });
                    }
                }
            }
        }

        match direct {
            Some(app) if keep_direct_comm(&app.name) => Some(app),
            direct => self.resolve_behind_resolver(domain).or(direct),
        }
    }

    /// Best-effort attribution of a query that arrived from a local stub
    /// resolver: find the app that originally asked for `domain`.
    ///
    /// Layer 1 — eBPF DNS map scan (domain-exact, when the tracker loaded):
    /// the app's query to a UDP stub has dport 53 too, so the map holds an
    /// entry for the app's socket; its current owner is verified via
    /// SOCK_DIAG before use.
    ///
    /// Layer 2 — userspace client scan across both resolver styles:
    /// * **Varlink sessions** to systemd-resolved
    ///   (`/run/systemd/resolve/io.systemd.Resolve`): the modern nss
    ///   `resolve` path — the app has no UDP socket at all, it holds a
    ///   per-call Varlink session while resolved queries us upstream.
    ///   The session's peer (unix-diag `UNIX_DIAG_PEER`) maps to the app pid.
    /// * **Stub-UDP clients**: `/proc` sockets whose remote is loopback:53
    ///   (dnsmasq/unbound setups).
    ///
    /// Candidates from both sources are pooled; exactly one distinct
    /// non-resolver client names the app. Several concurrent resolvers are
    /// ambiguous and we refuse to guess (returns `None`), so the query keeps
    /// the resolver's identity rather than a wrong one.
    fn resolve_behind_resolver(&self, domain: &str) -> Option<ResolvedApp> {
        if let Some(tracker) = self.tracker.get() {
            for candidate in tracker.lookup_all_by_domain(domain) {
                if is_local_resolver_comm(&candidate.info.comm) {
                    continue;
                }
                // Prefer the socket's CURRENT owner — the app is usually
                // still blocked in getaddrinfo(), so SOCK_DIAG sees it.
                if let Some(owner) = self.proc_resolver.resolve(
                    &candidate.src_ip.to_string(),
                    candidate.src_port,
                    TransportProtocol::Udp,
                    None,
                ) {
                    if !owner.name.is_empty() && !is_local_resolver_comm(&owner.name) {
                        return Some(ResolvedApp {
                            name: owner.name,
                            exe: owner.exe,
                        });
                    }
                }
                // Socket already closed: trust the eBPF comm if still alive.
                if candidate.info.pid != 0
                    && std::path::Path::new(&format!("/proc/{}", candidate.info.pid)).exists()
                {
                    return Some(ResolvedApp::name_only(candidate.info.comm));
                }
            }
        }

        // Candidate inodes first, then at most one /proc pass. A per-candidate
        // scan here was the CPU hog on the installed daemon (issue #43): each
        // systemd-resolved query paid 0.4–2 ms for nothing plus up to 31 ms
        // of retry sleeps when no candidate owned the socket.
        use flow_classifier::proc_resolver::{
            candidate_owner_pids, resolved_varlink_client_inodes, stub_resolver_client_inodes,
        };
        let mut inodes = stub_resolver_client_inodes();
        for inode in resolved_varlink_client_inodes() {
            if !inodes.contains(&inode) {
                inodes.push(inode);
            }
        }
        let candidates = candidate_owner_pids(&inodes)
            .into_iter()
            .filter_map(comm_for_pid);
        pick_behind_resolver_comm(candidates).map(ResolvedApp::name_only)
    }

    /// Exchange a query through one target: SOCKS5 for a proxy, SO_MARK for a
    /// tun (so the kernel's policy route applies), SO_BINDTODEVICE otherwise.
    /// Errors are returned as-is; callers decide whether that means SERVFAIL
    /// (rule-pinned) or a fallback (default DNS).
    fn send_via_target(
        &self,
        query: &[u8],
        target: &RouteTarget,
        dns_servers: &[String],
    ) -> Result<Vec<u8>, String> {
        match target {
            RouteTarget::Proxy(id) => self.resolve_via_proxy(query, dns_servers, id),
            RouteTarget::Tun(iface) => {
                let fwmark = (self.fwmark_resolver)(target).unwrap_or(0);
                resolve_via_so_mark(query, dns_servers, iface, fwmark)
            }
            RouteTarget::Device(iface) => {
                resolve_via_bindtodevice(query, dns_servers, iface, self.daemon_mark)
            }
        }
    }

    fn resolve_via_egress(
        &self,
        query: &[u8],
        target: &RouteTarget,
        dns_servers: &[String],
    ) -> Result<Answer, String> {
        let result = self.send_via_target(query, target, dns_servers);
        // Fail closed: never fall back to system DNS when the egress fails.
        // A rule that routes a domain through a private egress (proxy, tun,
        // device) means the caller does not want the local network's resolver
        // to see that domain. Answering SERVFAIL leaks nothing; querying the
        // system DNS would hand the routed domain to the very path the rule
        // steers traffic away from.
        match result {
            Ok(response) => Ok(Answer::via(
                response,
                AnswerOrigin::Egress,
                Some(target.clone()),
            )),
            Err(e) => {
                eprintln!(
                    "dns-forwarder: egress DNS failed via {target:?} (servers: {dns_servers:?}): {e}; answering SERVFAIL (system DNS fallback disabled to prevent domain leak)"
                );
                if let Some(alerts) = &self.alerts {
                    alerts(EgressAlert {
                        kind: EgressAlertKind::DnsFailed,
                        target_id: Some(route_target_id(target)),
                        detail: e.to_string(),
                    });
                }
                let response =
                    build_dns_error_response(query, RCODE_SERVFAIL).ok_or_else(|| {
                        format!(
                            "egress DNS failed ({e}) and malformed query prevented SERVFAIL reply"
                        )
                    })?;
                Ok(Answer::via(
                    response,
                    AnswerOrigin::Egress,
                    Some(target.clone()),
                ))
            }
        }
    }

    fn forward_system(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        let upstream = self
            .system_dns
            .as_ref()
            .ok_or_else(|| "no system DNS configured".to_string())?;
        forward_udp(query, upstream.addr, self.daemon_mark)
    }

    /// Resolve through the configured default DNS servers, on their configured
    /// target when one is set (a censored network's resolver list is often
    /// only honest when asked through the tunnel). A failure is reported and
    /// falls back to the system resolver: the default is an explicit
    /// preference, not a rule-pinned egress, so it must not make the machine
    /// unresolvable when it is temporarily down.
    fn resolve_via_default(&self, query: &[u8], defaults: &DnsDefaults) -> Result<Answer, String> {
        let (route, servers, origin) = self.default_dns_route(defaults);
        let result = match route.as_ref() {
            Some(target) => self.send_via_target(query, target, &servers),
            None => forward_to_servers(query, &servers, self.daemon_mark),
        };
        match result {
            Ok(response) => Ok(Answer::via(response, origin, route)),
            Err(e) => {
                eprintln!(
                    "dns-forwarder: default DNS failed (route: {route:?}, servers: {servers:?}): {e}; using system DNS"
                );
                if let Some(alerts) = &self.alerts {
                    alerts(EgressAlert {
                        kind: EgressAlertKind::DnsFailed,
                        target_id: Some("default-dns".to_string()),
                        detail: format!("default DNS {servers:?}: {e}"),
                    });
                }
                self.forward_system(query)
                    .map(|response| Answer::new(response, AnswerOrigin::SystemFallback))
            }
        }
    }

    /// The default DNS egress's current path, cached for
    /// [`EGRESS_DNS_CACHE_TTL`]. A `None` result is cached too: an egress with
    /// no target up should not cost a service round-trip per lookup.
    fn resolve_default_egress(&self, id: &str) -> Option<EgressDns> {
        let Ok(mut cache) = self.egress_dns_cache.lock() else {
            return self.egress_dns.as_ref().and_then(|resolve| resolve(id));
        };
        if let Some((at, cached_id, resolved)) = cache.as_ref() {
            if cached_id == id && at.elapsed() < EGRESS_DNS_CACHE_TTL {
                return resolved.clone();
            }
        }
        let resolved = self.egress_dns.as_ref().and_then(|resolve| resolve(id));
        *cache = Some((Instant::now(), id.to_string(), resolved.clone()));
        resolved
    }

    /// The concrete path the default resolvers are asked through, and the list
    /// to ask, in precedence order: a named egress (its first available target
    /// and its own resolvers when it has any), a pinned target, then direct.
    fn default_dns_route(
        &self,
        defaults: &DnsDefaults,
    ) -> (Option<RouteTarget>, Vec<String>, AnswerOrigin) {
        if let Some(id) = defaults.egress_id.as_deref() {
            if let Some(egress) = self.resolve_default_egress(id) {
                let servers = if egress.servers.is_empty() {
                    defaults.servers.clone()
                } else {
                    egress.servers
                };
                return (Some(egress.target), servers, AnswerOrigin::DefaultEgress);
            }
            // The chosen egress is gone or has no target up. Say so, then use
            // the pinned target or the direct path instead of failing every
            // lookup; the user can see why the chosen path was skipped.
            eprintln!(
                "dns-forwarder: default DNS egress '{id}' is not available (deleted, or no target up); using the pinned target or the system path"
            );
            if let Some(alerts) = &self.alerts {
                alerts(EgressAlert {
                    kind: EgressAlertKind::NoAvailableTarget,
                    target_id: Some(format!("egress:{id}")),
                    detail: "default DNS egress has no available target".to_string(),
                });
            }
        }
        let origin = if defaults.target.is_some() {
            AnswerOrigin::DefaultTarget
        } else {
            AnswerOrigin::DefaultDirect
        };
        (defaults.target.clone(), defaults.servers.clone(), origin)
    }

    /// Send DNS query via SOCKS5 (DNS-over-SOCKS5).
    /// Uses cached proxy config to avoid per-query SQLite opens.
    fn resolve_via_proxy(
        &self,
        query: &[u8],
        dns_servers: &[String],
        proxy_id: &str,
    ) -> Result<Vec<u8>, String> {
        // Check cache first.
        let proxy = {
            let cache = self.proxy_cache.lock().unwrap();
            cache.get(proxy_id).cloned()
        };
        let proxy = match proxy {
            Some(p) => p,
            None => {
                let db_path = std::env::var("NETKEEP_DB_PATH").unwrap_or_else(|_| {
                    format!(
                        "{}/.config/netkeep/netkeep.db",
                        std::env::var("HOME").unwrap_or_default()
                    )
                });
                let repo = state_store::SqliteRuleRepository::open(&db_path)
                    .map_err(|e| format!("open db: {e}"))?;
                let proxy = repo
                    .get_proxy(proxy_id)
                    .ok_or_else(|| format!("proxy '{proxy_id}' not found"))?;
                self.proxy_cache
                    .lock()
                    .unwrap()
                    .insert(proxy_id.to_string(), proxy.clone());
                proxy
            }
        };

        let mut last_err = String::new();
        for dns_server in dns_servers {
            match dns_over_socks(&proxy, dns_server, query, self.daemon_mark) {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    last_err = format!("{dns_server}: {e}");
                }
            }
        }
        Err(format!("proxy DNS failed ({last_err})"))
    }
}

// ---------------------------------------------------------------------------
// Per-egress DNS resolution helpers
// ---------------------------------------------------------------------------

/// Connect to a DNS server via SOCKS5 and exchange a DNS query.
///
/// Uses TCP DNS (RFC 1035 §4.2.2 — 2-byte message length prefix) because
/// SOCKS5 CONNECT only supports TCP streams. Most public DNS servers (1.1.1.1,
/// 8.8.8.8) accept DNS-over-TCP on port 53.
///
/// `daemon_mark` is set via `SO_MARK` on the TCP socket **before** connect so
/// the SYN and the whole SOCKS handshake bypass NFQUEUE.
fn dns_over_socks(
    proxy: &ProxyConfig,
    dns_server_ip: &str,
    query: &[u8],
    daemon_mark: u32,
) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};

    let mut stream =
        proxy_client::connect_via_proxy(proxy, dns_server_ip, 53, DNS_TIMEOUT, daemon_mark)
            .map_err(|e| format!("socks connect to {dns_server_ip}:53: {e}"))?;

    // `connect_via_proxy` clears I/O timeouts after its handshake (relay-path
    // semantics), but this is a bounded request/response exchange: re-arm
    // DNS_TIMEOUT so a silent proxy/DNS server cannot wedge this worker
    // thread (and its semaphore slot) forever.
    stream
        .set_read_timeout(Some(DNS_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(DNS_TIMEOUT))
        .map_err(|e| e.to_string())?;

    // TCP DNS framing: 2-byte big-endian length prefix, then query.
    let len_prefix = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_prefix).map_err(|e| e.to_string())?;
    stream.write_all(query).map_err(|e| e.to_string())?;
    // Flush to ensure everything is sent before we read.
    stream.flush().map_err(|e| e.to_string())?;

    // Read 2-byte response length.
    let mut resp_len_buf = [0u8; 2];
    stream
        .read_exact(&mut resp_len_buf)
        .map_err(|e| format!("read resp len: {e}"))?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > 65535 {
        return Err(format!("invalid TCP DNS response length: {resp_len}"));
    }

    let mut resp = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("read resp body: {e}"))?;

    Ok(resp)
}

/// Send DNS query with SO_MARK to route it through the fwmark-based policy table.
fn resolve_via_so_mark(
    query: &[u8],
    dns_servers: &[String],
    _iface: &str,
    fwmark: u32,
) -> Result<Vec<u8>, String> {
    use std::os::unix::io::AsRawFd;

    for dns_server in dns_servers {
        let Some(addr) = dns_server_addr(dns_server) else {
            eprintln!("dns-forwarder: invalid tun DNS server '{dns_server}'");
            continue;
        };

        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;

        // Set SO_MARK so the packet follows the fwmark policy route.
        if fwmark != 0 {
            let ret = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &fwmark as *const u32 as *const libc::c_void,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if ret < 0 {
                eprintln!(
                    "dns-forwarder: SO_MARK({fwmark}) failed: {}",
                    std::io::Error::last_os_error()
                );
                // Continue without mark — might still work via default route.
            }
        }

        socket
            .set_read_timeout(Some(DNS_TIMEOUT))
            .map_err(|e| e.to_string())?;

        match socket.send_to(query, addr) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("dns-forwarder: tun DNS send to {dns_server} failed: {e}");
                continue;
            }
        }

        let mut buf = [0u8; DNS_BUF];
        match socket.recv(&mut buf) {
            Ok(n) => return Ok(buf[..n].to_vec()),
            Err(e) => {
                eprintln!("dns-forwarder: tun DNS recv from {dns_server} failed: {e}");
            }
        }
    }
    Err("all tun DNS servers failed".to_string())
}

/// Send DNS query with SO_BINDTODEVICE.
fn resolve_via_bindtodevice(
    query: &[u8],
    dns_servers: &[String],
    iface: &str,
    daemon_mark: u32,
) -> Result<Vec<u8>, String> {
    use std::io;
    use std::os::unix::io::AsRawFd;

    for dns_server in dns_servers {
        let Some(addr) = dns_server_addr(dns_server) else {
            eprintln!("dns-forwarder: invalid device DNS server '{dns_server}'");
            continue;
        };

        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;

        // SO_BINDTODEVICE
        let iface_cstr = std::ffi::CString::new(iface).map_err(|e| e.to_string())?;
        let ret = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                iface_cstr.as_ptr() as *const libc::c_void,
                iface_cstr.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if ret < 0 {
            eprintln!(
                "dns-forwarder: SO_BINDTODEVICE({iface}) failed: {}",
                io::Error::last_os_error()
            );
        }

        // Stamp daemon fwmark so nftables output_early bypasses NFQUEUE.
        if daemon_mark != 0 {
            let ret = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &daemon_mark as *const u32 as *const libc::c_void,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if ret < 0 {
                eprintln!(
                    "dns-forwarder: SO_MARK({daemon_mark}) on bindtodevice socket failed: {}",
                    io::Error::last_os_error()
                );
            }
        }

        socket
            .set_read_timeout(Some(DNS_TIMEOUT))
            .map_err(|e| e.to_string())?;
        match socket.send_to(query, addr) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("dns-forwarder: device DNS send to {dns_server} failed: {e}");
                continue;
            }
        }

        let mut buf = [0u8; DNS_BUF];
        match socket.recv(&mut buf) {
            Ok(n) => return Ok(buf[..n].to_vec()),
            Err(e) => {
                eprintln!("dns-forwarder: device DNS recv from {dns_server} failed: {e}");
            }
        }
    }
    Err(format!("all device DNS servers failed for iface {iface}"))
}

/// Per-attempt timeout for UDP DNS retries.
const UDP_RETRY_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum number of send attempts for a single UDP DNS query.
const UDP_MAX_RETRIES: usize = 2;

/// Parse a configured DNS server. Accepts a bare IP (port 53) or an explicit
/// `IP:port` / `[IPv6]:port` socket address.
fn dns_server_addr(server: &str) -> Option<SocketAddr> {
    let server = server.trim();
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Some(addr);
    }
    let ip: IpAddr = server.parse().ok()?;
    Some(SocketAddr::new(ip, 53))
}

/// Send a query to the first configured server that answers. Servers are
/// tried in order so a dead primary does not hide a working secondary.
fn forward_to_servers(
    query: &[u8],
    servers: &[String],
    daemon_mark: u32,
) -> Result<Vec<u8>, String> {
    let mut last_err = String::new();
    for server in servers {
        let Some(addr) = dns_server_addr(server) else {
            last_err = format!("invalid DNS server '{server}'");
            continue;
        };
        match forward_udp(query, addr, daemon_mark) {
            Ok(response) => return Ok(response),
            Err(e) => last_err = format!("{server}: {e}"),
        }
    }
    if last_err.is_empty() {
        Err("no DNS servers configured".to_string())
    } else {
        Err(last_err)
    }
}

/// Forward a UDP DNS query to `upstream` and return the response.
///
/// Retries up to [`UDP_MAX_RETRIES`] times on timeout (EAGAIN / WouldBlock).
/// DNS over UDP is inherently unreliable; retries are standard client behavior.
///
/// `daemon_mark` is set via `SO_MARK` so the daemon's own DNS packets bypass
/// NFQUEUE. Pass 0 to skip marking (e.g. in tests).
fn forward_udp(query: &[u8], upstream: SocketAddr, daemon_mark: u32) -> Result<Vec<u8>, String> {
    use std::os::unix::io::AsRawFd;

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;

    // Stamp daemon fwmark so nftables output_early bypasses NFQUEUE.
    if daemon_mark != 0 {
        let ret = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &daemon_mark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            eprintln!(
                "dns-forwarder: SO_MARK({daemon_mark}) on forward_udp socket failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    socket
        .set_read_timeout(Some(UDP_RETRY_TIMEOUT))
        .map_err(|e| e.to_string())?;

    let mut last_err = String::new();
    for attempt in 0..=UDP_MAX_RETRIES {
        if attempt > 0 {
            eprintln!(
                "dns-forwarder: retry {attempt}/{} to {upstream}",
                UDP_MAX_RETRIES
            );
        }
        socket
            .send_to(query, upstream)
            .map_err(|e| format!("send to {upstream}: {e}"))?;

        let mut buf = [0u8; DNS_BUF];
        match socket.recv(&mut buf) {
            Ok(n) => return Ok(buf[..n].to_vec()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // Timeout — retry.
                last_err = format!("recv from {upstream}: {e}");
                continue;
            }
            Err(e) => {
                return Err(format!("recv from {upstream}: {e}"));
            }
        }
    }
    Err(format!(
        "recv from {upstream}: {last_err} (after {UDP_MAX_RETRIES} retries)"
    ))
}

// ---------------------------------------------------------------------------
// DNS wire format helpers
// ---------------------------------------------------------------------------

/// Build a minimal DNS response that echoes the query's question section and
/// carries the given RCODE (e.g. [`RCODE_SERVFAIL`]). Lets the forwarder
/// answer with a proper error instead of leaking the query to system DNS or
/// silently timing the client out.
///
/// Returns `None` for malformed input shorter than a DNS header.
fn build_dns_error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Echo exactly the first question (QNAME + QTYPE + QCLASS) when parseable.
    let mut pos = 12usize;
    let question = if skip_name(query, &mut pos).is_some() && pos + 4 <= query.len() {
        Some(query[12..pos + 4].to_vec())
    } else {
        None
    };
    let mut resp = Vec::with_capacity(12 + question.as_ref().map_or(0, Vec::len));
    resp.extend_from_slice(&query[0..2]); // ID — must echo so the client accepts it
    resp.push(query[2] | 0x80); // flags: copy opcode/RD, set QR (is a response)
    resp.push((query[3] & 0xF0) | (rcode & 0x0F)); // preserve Z/AD/CD, set RCODE
    let qdcount: u16 = if question.is_some() { 1 } else { 0 };
    resp.extend_from_slice(&qdcount.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&[0, 0]); // ANCOUNT
    resp.extend_from_slice(&[0, 0]); // NSCOUNT
    resp.extend_from_slice(&[0, 0]); // ARCOUNT
    if let Some(q) = question {
        resp.extend_from_slice(&q);
    }
    Some(resp)
}

/// Extract the QNAME from a DNS query message.
pub fn parse_qname_from_query(data: &[u8]) -> Option<String> {
    if data.len() < 13 {
        return None;
    }
    // Byte 2 bit 7 = QR; must be 0 for a query.
    // We accept both queries and responses for logging.
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *data.get(pos)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            break; // compression pointer — stop
        }
        pos += 1;
        if pos + len > data.len() {
            break;
        }
        let label = std::str::from_utf8(&data[pos..pos + len])
            .unwrap_or("")
            .to_ascii_lowercase();
        labels.push(label);
        pos += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// All A/AAAA addresses in a DNS response.
fn answer_addresses(data: &[u8]) -> Vec<IpAddr> {
    parse_dns_response_ips(data)
        .into_iter()
        .map(|(ip, _, _)| ip)
        .collect()
}

/// The first answer address when **every** A/AAAA record in the response lies
/// inside one of `ranges`.
///
/// "Every", not "any": a poisoned answer that carries one real address is
/// still usable, and replacing it would break a host that really has both a
/// LAN and a public address. An empty answer is not forged — there is nothing
/// to connect to either way.
fn forged_address(response: &[u8], ranges: &[IpRange]) -> Option<IpAddr> {
    if ranges.is_empty() {
        return None;
    }
    let addresses = answer_addresses(response);
    if addresses.is_empty() {
        return None;
    }
    let mut first = None;
    for ip in addresses {
        if !ranges.iter().any(|range| range.contains(ip)) {
            return None;
        }
        first.get_or_insert(ip);
    }
    first
}

/// Ranges where a *public* dotted name can never legitimately resolve, used
/// only to decide whether to hint (never to replace an answer).
///
/// `10.0.0.0/8` and `192.168.0.0/16` are deliberately absent: split-horizon
/// DNS answers public names with LAN addresses on many networks, and a hint
/// for every such answer would be noise. `10.10.34.0/24` is present because it
/// is the block-page range observed across Iranian ISPs.
const HINT_RANGES: &[&str] = &[
    "0.0.0.0/8",     // sinkhole (0.0.0.0 answers)
    "127.0.0.0/8",   // loopback answers for a public name
    "100.64.0.0/10", // CGNAT: never a public host address
    "198.18.0.0/15", // benchmark space used as a proxy fake-IP pool
    "10.10.34.0/24", // block page on Iranian ISPs
];

fn hint_ranges() -> &'static [IpRange] {
    static RANGES: OnceLock<Vec<IpRange>> = OnceLock::new();
    RANGES.get_or_init(|| {
        HINT_RANGES
            .iter()
            .filter_map(|range| range.parse().ok())
            .collect()
    })
}

fn is_common_fake_ip(ip: IpAddr) -> bool {
    hint_ranges().iter().any(|range| range.contains(ip))
}

/// Whether `domain` names something on this machine or the local network
/// (single label, `.local`, `.lan`, …). Those legitimately resolve to private
/// and loopback addresses, so they must never produce a "fake DNS" hint.
fn looks_like_local_name(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if !domain.contains('.') {
        return true;
    }
    const LOCAL_SUFFIXES: &[&str] = &[
        "localhost",
        "local",
        "lan",
        "home",
        "internal",
        "localdomain",
        "home.arpa",
        "invalid",
        "test",
        "onion",
    ];
    LOCAL_SUFFIXES.iter().any(|suffix| {
        domain == *suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|rest| rest.ends_with('.'))
    })
}

/// Parse A/AAAA records from a DNS response, returning
/// `(ip, domain, ttl_secs)` triples.
/// Used to populate the SniDnsCache so subsequent connections to the same IP
/// can be attributed to the domain the application originally queried. The
/// TTL bounds how long the binding stays trustworthy.
fn parse_dns_response_ips(data: &[u8]) -> Vec<(IpAddr, String, u32)> {
    if data.len() < 12 {
        return vec![];
    }
    // Byte 2 bit 7 = QR flag: 1 = response.
    if data[2] & 0x80 == 0 {
        return vec![];
    }
    // Byte 3 bits 0-3 = RCODE: 0 = no error.
    if data[3] & 0x0F != 0 {
        return vec![];
    }

    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    if ancount == 0 {
        return vec![];
    }

    let mut pos = 12;

    // Extract the QNAME (the domain the application queried).
    let domain = match read_name(data, &mut pos) {
        Some(d) if !d.is_empty() => d,
        _ => return vec![],
    };
    // Skip QTYPE (2) + QCLASS (2).
    if pos + 4 > data.len() {
        return vec![];
    }
    pos += 4;

    // Skip additional questions.
    for _ in 1..qdcount {
        if skip_name(data, &mut pos).is_none() {
            return vec![];
        }
        if pos + 4 > data.len() {
            return vec![];
        }
        pos += 4;
    }

    // Parse answer resource records.
    let mut results = Vec::new();
    for _ in 0..ancount {
        if skip_name(data, &mut pos).is_none() {
            break;
        }
        // TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2) = 10 bytes.
        if pos + 10 > data.len() {
            break;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlength = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        pos += 10;

        if pos + rdlength > data.len() {
            break;
        }

        match rtype {
            1 if rdlength == 4 => {
                let ip = IpAddr::from([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                results.push((ip, domain.clone(), ttl));
            }
            28 if rdlength == 16 => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&data[pos..pos + 16]);
                results.push((IpAddr::from(bytes), domain.clone(), ttl));
            }
            _ => {}
        }
        pos += rdlength;
    }
    results
}

/// Read a DNS name (with compression pointer support) from `data` starting at `pos`.
fn read_name(data: &[u8], pos: &mut usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut jump_pos = 0usize;
    let max_jumps = 10; // prevent infinite loops from malicious data

    for _ in 0..max_jumps {
        let len = *data.get(*pos)? as usize;
        if len == 0 {
            if !jumped {
                *pos += 1;
            } else {
                *pos = jump_pos;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer.
            if !jumped {
                jump_pos = *pos + 2;
                jumped = true;
            }
            let offset = ((len & 0x3F) << 8) | (*data.get(*pos + 1)? as usize);
            *pos = offset;
            continue;
        }
        *pos += 1;
        if *pos + len > data.len() {
            return None;
        }
        let label = std::str::from_utf8(&data[*pos..*pos + len])
            .unwrap_or("")
            .to_ascii_lowercase();
        labels.push(label);
        *pos += len;
    }

    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Skip a DNS name (handling compression pointers) without returning it.
fn skip_name(data: &[u8], pos: &mut usize) -> Option<()> {
    let max_jumps = 10;
    for _ in 0..max_jumps {
        let len = *data.get(*pos)? as usize;
        if len == 0 {
            *pos += 1;
            return Some(());
        }
        if len & 0xC0 == 0xC0 {
            *pos += 2;
            return Some(());
        }
        *pos += 1 + len;
    }
    None
}

/// Stable id for a route target, used to group alerts.
fn route_target_id(target: &RouteTarget) -> String {
    match target {
        RouteTarget::Proxy(id) => format!("proxy:{id}"),
        RouteTarget::Tun(name) => format!("tun:{name}"),
        RouteTarget::Device(name) => format!("device:{name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal well-formed A query for `example.com` (RD set).
    fn sample_query() -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&[0xAB, 0xCD]); // ID
        q.extend_from_slice(&[0x01, 0x00]); // flags: standard query, RD=1
        q.extend_from_slice(&[0, 1]); // QDCOUNT = 1
        q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0); // root label
        q.extend_from_slice(&[0, 1]); // QTYPE = A
        q.extend_from_slice(&[0, 1]); // QCLASS = IN
        q
    }

    #[test]
    fn interception_off_forwards_dns_without_process_or_policy_lookup() {
        use std::net::UdpSocket;
        use std::sync::atomic::AtomicBool;

        let upstream = UdpSocket::bind("127.0.0.1:0").expect("bind mock upstream");
        upstream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("set upstream timeout");
        let upstream_addr = upstream.local_addr().expect("upstream address");
        let upstream_thread = std::thread::spawn(move || {
            let mut query = [0u8; DNS_BUF];
            let (len, peer) = upstream.recv_from(&mut query).expect("receive query");
            upstream
                .send_to(&query[..len], peer)
                .expect("echo DNS query");
        });

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind test client");
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("set client timeout");
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind test forwarder socket");
        let forwarder = DnsForwarder {
            socket: server,
            tracker: DnsTrackerSlot::new(),
            proc_resolver: ProcProcessResolver::new(),
            egress_resolver: Arc::new(|_, _, _| {
                panic!("policy lookup must not run while interception is off")
            }),
            fwmark_resolver: Arc::new(|_| None),
            system_dns: Some(SystemDns {
                addr: upstream_addr,
            }),
            default_dns: Arc::new(Mutex::new(DnsDefaults::default())),
            fallback_dns: None,
            egress_dns: None,
            egress_dns_cache: Mutex::new(None),
            hinted_domains: Mutex::new(HashSet::new()),
            retry_gate: Mutex::new(None),
            dns_cache: SniDnsCache::new(),
            proxy_cache: Arc::new(Mutex::new(HashMap::new())),
            alerts: None,
            daemon_mark: 0,
            interception: Arc::new(AtomicBool::new(false)),
        };

        let query = sample_query();
        let peer = client.local_addr().expect("client address");
        forwarder
            .handle_query(query.clone(), peer)
            .expect("forwarder answers query");
        let mut response = [0u8; DNS_BUF];
        let len = client.recv(&mut response).expect("receive answer");
        assert_eq!(&response[..len], query);
        upstream_thread.join().expect("mock upstream exits");
    }

    #[test]
    fn servfail_response_echoes_query() {
        let query = sample_query();
        let resp = build_dns_error_response(&query, RCODE_SERVFAIL).expect("response built");

        // ID echoed.
        assert_eq!(&resp[0..2], &[0xAB, 0xCD]);
        // QR set (response), opcode and RD preserved from the query.
        assert_eq!(resp[2] & 0x80, 0x80, "QR bit must be set");
        assert_eq!(resp[2] & 0x7F, query[2] & 0x7F, "opcode/RD echoed");
        // RCODE = SERVFAIL (2), upper nibble preserved.
        assert_eq!(resp[3] & 0x0F, RCODE_SERVFAIL);
        // Counts: one question, no answers.
        assert_eq!(&resp[4..6], &[0, 1]);
        assert_eq!(&resp[6..12], &[0, 0, 0, 0, 0, 0]);
        // Question section echoed verbatim.
        let question_end = 12 + query.len() - 12;
        assert_eq!(&resp[12..], &query[12..question_end]);
        // The response parses as a name-bearing message and yields no IPs.
        assert_eq!(
            parse_qname_from_query(&resp).as_deref(),
            Some("example.com")
        );
        assert!(parse_dns_response_ips(&resp).is_empty());
    }

    #[test]
    fn error_response_header_only_without_question() {
        // A 12-byte header with QDCOUNT=0 — no question section to echo.
        let query = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let resp = build_dns_error_response(&query, RCODE_SERVFAIL).expect("response built");
        assert_eq!(resp.len(), 12);
        assert_eq!(&resp[4..6], &[0, 0], "QDCOUNT must be 0");
        assert_eq!(resp[3] & 0x0F, RCODE_SERVFAIL);
    }

    #[test]
    fn error_response_rejects_malformed_query() {
        assert!(build_dns_error_response(&[0, 1, 2], RCODE_SERVFAIL).is_none());
    }

    #[test]
    fn resolver_comm_detection() {
        assert!(is_local_resolver_comm("systemd-resolve")); // 15-char comm truncation
        assert!(is_local_resolver_comm("systemd-resolved"));
        assert!(is_local_resolver_comm("dnsmasq"));
        assert!(is_local_resolver_comm("netkeepd"));
        assert!(is_local_resolver_comm("netkeep-daemon"));
        assert!(is_local_resolver_comm(""));
        assert!(!is_local_resolver_comm("chromium"));
        assert!(!is_local_resolver_comm("dig"));
        assert!(!is_local_resolver_comm("curl"));
    }

    /// Which direct attributions are used as-is vs. re-resolved behind the
    /// resolver: real apps keep their name; resolvers trigger recovery; the
    /// daemon itself keeps its identity (it never asks on an app's behalf).
    #[test]
    fn direct_comm_keeps_identity_rules() {
        assert!(keep_direct_comm("chromium"), "real app used as-is");
        assert!(
            keep_direct_comm("netkeepd"),
            "daemon queries stay the daemon's"
        );
        assert!(keep_direct_comm("netkeep-daemon"));
        assert!(
            !keep_direct_comm("systemd-resolved"),
            "resolver → look behind"
        );
        assert!(
            !keep_direct_comm("systemd-resolve"),
            "15-char comm truncation"
        );
        assert!(!keep_direct_comm("dnsmasq"), "resolver → look behind");
        assert!(!keep_direct_comm(""), "unknown → look behind");
    }

    /// A stub resolver must not be stored as the owner of a DNS answer: it
    /// relays the query but never opens the connection, and an owner it did
    /// not have would block the real app's lookup. The daemon keeps its own
    /// identity because it does open its own connections.
    #[test]
    fn dns_answer_owner_is_never_a_resolver() {
        assert_eq!(cache_owner(Some("chromium")), Some("chromium"));
        assert_eq!(cache_owner(Some("systemd-resolved")), None);
        assert_eq!(cache_owner(Some("systemd-resolve")), None);
        assert_eq!(cache_owner(Some("dnsmasq")), None);
        assert_eq!(cache_owner(Some("netkeepd")), Some("netkeepd"));
        assert_eq!(cache_owner(None), None);
    }

    #[test]
    fn behind_resolver_picks_single_app() {
        assert_eq!(
            pick_behind_resolver_comm(["chromium".to_string()]),
            Some("chromium".to_string())
        );
        // Duplicates of one app are still unambiguous.
        assert_eq!(
            pick_behind_resolver_comm(["chromium".to_string(), "chromium".to_string()]),
            Some("chromium".to_string())
        );
        // Resolver/systemd identities are never chosen as the app.
        assert_eq!(pick_behind_resolver_comm(["systemd-resolve".into()]), None);
        assert_eq!(pick_behind_resolver_comm(["systemd-networkd".into()]), None);
        assert_eq!(pick_behind_resolver_comm(["netkeepd".into()]), None);
        assert_eq!(pick_behind_resolver_comm(["".into()]), None);
        assert_eq!(
            pick_behind_resolver_comm(std::iter::empty::<String>()),
            None
        );
        // Two distinct apps resolving concurrently → refuse to guess.
        assert_eq!(
            pick_behind_resolver_comm(["chromium".to_string(), "codex".to_string()]),
            None
        );
    }

    #[test]
    fn dns_plan_prefers_egress_then_default_then_system() {
        let egress = vec!["1.1.1.1".to_string()];
        let default = DnsDefaults {
            servers: vec!["9.9.9.9".to_string()],
            ..Default::default()
        };
        let none = DnsDefaults::default();
        let egress_only = DnsDefaults {
            egress_id: Some("eg-vpn".to_string()),
            ..Default::default()
        };

        // An egress with resolvers always wins.
        assert_eq!(select_dns_plan(Some(&egress), &default), DnsPlan::Egress);
        // An egress without resolvers uses the configured default.
        assert_eq!(select_dns_plan(Some(&[]), &default), DnsPlan::Default);
        // No egress and a configured default → default.
        assert_eq!(select_dns_plan(None, &default), DnsPlan::Default);
        // A chosen default-DNS egress is a configured default even when the
        // server list is empty: its own resolvers answer.
        assert_eq!(select_dns_plan(Some(&[]), &egress_only), DnsPlan::Default);
        assert_eq!(select_dns_plan(None, &egress_only), DnsPlan::Default);
        // Nothing configured → system resolver.
        assert_eq!(select_dns_plan(Some(&[]), &none), DnsPlan::System);
        assert_eq!(select_dns_plan(None, &none), DnsPlan::System);
    }

    /// A signal interrupts a blocking `recv_from`; that must not stop the
    /// forwarder for the rest of the boot (it did on 2026-12-30).
    #[test]
    fn interrupted_recv_is_retried_not_fatal() {
        use std::io::ErrorKind;
        assert!(recv_error_is_retryable(ErrorKind::Interrupted));
        assert!(recv_error_is_retryable(ErrorKind::WouldBlock));
        assert!(recv_error_is_retryable(ErrorKind::TimedOut));
        assert!(!recv_error_is_retryable(ErrorKind::ConnectionRefused));
        assert!(!recv_error_is_retryable(ErrorKind::PermissionDenied));
    }

    #[test]
    fn dns_server_addr_accepts_bare_ip_and_explicit_port() {
        assert_eq!(
            dns_server_addr("1.1.1.1"),
            Some("1.1.1.1:53".parse().unwrap())
        );
        assert_eq!(
            dns_server_addr("1.1.1.1:5353"),
            Some("1.1.1.1:5353".parse().unwrap())
        );
        assert_eq!(dns_server_addr("::1"), Some("[::1]:53".parse().unwrap()));
        assert_eq!(
            dns_server_addr("[::1]:5353"),
            Some("[::1]:5353".parse().unwrap())
        );
        assert_eq!(dns_server_addr("not a server"), None);
    }

    // -------------------------------------------------------------------
    // Forged answers
    // -------------------------------------------------------------------

    /// A response for `example.com` carrying `ips`, built from the sample
    /// query so the ID and question match what the client sent.
    fn response_with_ips(ips: &[&str]) -> Vec<u8> {
        let query = sample_query();
        let mut r = Vec::new();
        r.extend_from_slice(&query[0..2]); // ID
        r.extend_from_slice(&[0x81, 0x80]); // QR + RD + RA
        r.extend_from_slice(&[0, 1]); // QDCOUNT
        r.extend_from_slice(&(ips.len() as u16).to_be_bytes()); // ANCOUNT
        r.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT + ARCOUNT
        r.extend_from_slice(&query[12..]); // question section
        for ip in ips {
            r.extend_from_slice(&[0xC0, 0x0C]); // name → question name
            match ip.parse::<IpAddr>().expect("test IP") {
                IpAddr::V4(v4) => {
                    r.extend_from_slice(&[0, 1, 0, 1]); // A, IN
                    r.extend_from_slice(&60u32.to_be_bytes());
                    r.extend_from_slice(&4u16.to_be_bytes());
                    r.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    r.extend_from_slice(&[0, 28, 0, 1]); // AAAA, IN
                    r.extend_from_slice(&60u32.to_be_bytes());
                    r.extend_from_slice(&16u16.to_be_bytes());
                    r.extend_from_slice(&v6.octets());
                }
            }
        }
        r
    }

    fn ranges(list: &[&str]) -> Vec<IpRange> {
        list.iter()
            .map(|r| r.parse().expect("test range"))
            .collect()
    }

    #[test]
    fn forged_detection_needs_every_answer_address_in_a_range() {
        let fake = ranges(&["10.10.34.0/24"]);
        assert_eq!(
            forged_address(&response_with_ips(&["10.10.34.35"]), &fake),
            Some("10.10.34.35".parse().unwrap())
        );
        // A clean answer is untouched.
        assert_eq!(
            forged_address(&response_with_ips(&["142.251.145.6"]), &fake),
            None
        );
        // One real address keeps the answer usable.
        assert_eq!(
            forged_address(&response_with_ips(&["10.10.34.35", "142.251.145.6"]), &fake),
            None
        );
        // No configured range means no replacement, ever.
        assert_eq!(
            forged_address(&response_with_ips(&["10.10.34.35"]), &[]),
            None
        );
        // An empty answer is not a fake answer.
        assert_eq!(forged_address(&response_with_ips(&[]), &fake), None);
    }

    #[test]
    fn local_names_never_produce_a_fake_dns_hint() {
        for local in [
            "localhost",
            "router",
            "printer.local",
            "nas.lan",
            "daemon.internal",
            "x.home.arpa",
        ] {
            assert!(looks_like_local_name(local), "{local} is local");
        }
        for public in ["example.com", "i.ytimg.com", "sub.example.co.uk"] {
            assert!(!looks_like_local_name(public), "{public} is public");
        }
    }

    /// A fake answer from the default resolver is replaced by the answer a
    /// tunnel resolver gives. Both upstreams are local sockets, so this runs
    /// offline and unprivileged.
    #[test]
    fn forged_default_answer_is_replaced_by_the_tunnel_answer() {
        let forged = response_with_ips(&["10.10.34.35"]);
        let real = response_with_ips(&["142.251.145.6"]);
        let direct_upstream = mock_upstream(forged.clone());
        let tunnel_upstream = mock_upstream(real.clone());

        let alerts: Arc<Mutex<Vec<EgressAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let alerts_sink = Arc::clone(&alerts);
        let alert_sink: EgressAlertSink = Arc::new(move |alert| {
            alerts_sink.lock().unwrap().push(alert);
        });
        let tunnel_addr = tunnel_upstream.to_string();
        let fallback: FallbackDns = Arc::new(move |_via| {
            Some(FallbackResolver {
                label: "eg-vpn".to_string(),
                target: RouteTarget::Tun("lo".into()),
                servers: vec![tunnel_addr.clone()],
            })
        });

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind test client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set client timeout");
        let forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults {
                servers: vec![direct_upstream.to_string()],
                target: None,
                egress_id: None,
                fake_ip_ranges: ranges(&["10.10.34.0/24"]),
            })),
            None,
            Some(fallback),
            Some(alert_sink),
            Arc::new(|_, _, _| None),
        );

        forwarder
            .handle_query(sample_query(), client.local_addr().expect("client address"))
            .expect("forwarder answers query");
        let mut buf = [0u8; DNS_BUF];
        let len = client.recv(&mut buf).expect("receive answer");
        assert_eq!(
            answer_addresses(&buf[..len]),
            vec!["142.251.145.6".parse::<IpAddr>().unwrap()],
            "the tunnel's answer must reach the app"
        );
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts.len(), 1, "one activity row for the fake answer");
        assert_eq!(alerts[0].kind, EgressAlertKind::FakeDns);
        assert!(alerts[0].detail.contains("10.10.34.35"), "{:?}", alerts[0]);
        assert!(
            alerts[0].detail.contains("eg-vpn"),
            "the row names the resolver that recovered: {:?}",
            alerts[0]
        );
    }

    /// With no fake-IP range configured the answer is kept and the activity
    /// log gets a hint naming the range to add — the two-stage behaviour.
    #[test]
    fn forged_answer_without_ranges_is_hinted_not_replaced() {
        let forged = response_with_ips(&["10.10.34.35"]);
        let direct_upstream = mock_upstream(forged.clone());
        let alerts: Arc<Mutex<Vec<EgressAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let alerts_sink = Arc::clone(&alerts);
        let alert_sink: EgressAlertSink = Arc::new(move |alert| {
            alerts_sink.lock().unwrap().push(alert);
        });
        let fallback: FallbackDns =
            Arc::new(|_| panic!("no retry may run without a configured range"));

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind test client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set client timeout");
        let forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults {
                servers: vec![direct_upstream.to_string()],
                target: None,
                egress_id: None,
                fake_ip_ranges: Vec::new(),
            })),
            None,
            Some(fallback),
            Some(alert_sink),
            Arc::new(|_, _, _| None),
        );

        forwarder
            .handle_query(sample_query(), client.local_addr().expect("client address"))
            .expect("forwarder answers query");
        let mut buf = [0u8; DNS_BUF];
        let len = client.recv(&mut buf).expect("receive answer");
        assert_eq!(
            answer_addresses(&buf[..len]),
            vec!["10.10.34.35".parse::<IpAddr>().unwrap()],
            "the answer must not change on a guess"
        );
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, EgressAlertKind::FakeDns);
        assert!(
            alerts[0].detail.contains("10.10.34.0/24"),
            "the hint names the range to configure: {:?}",
            alerts[0]
        );
    }

    /// A rule pinned this domain to an egress; its fake answer is reported but
    /// never replaced, because the replacement would leave the pinned path.
    #[test]
    fn rule_pinned_fake_answer_is_reported_not_retried() {
        let forged = response_with_ips(&["10.10.34.35"]);
        let alerts: Arc<Mutex<Vec<EgressAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let alerts_sink = Arc::clone(&alerts);
        let alert_sink: EgressAlertSink = Arc::new(move |alert| {
            alerts_sink.lock().unwrap().push(alert);
        });
        let fallback: FallbackDns =
            Arc::new(|_| panic!("a rule-pinned answer must not be retried"));
        let forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults {
                servers: Vec::new(),
                target: None,
                egress_id: None,
                fake_ip_ranges: ranges(&["10.10.34.0/24"]),
            })),
            None,
            Some(fallback),
            Some(alert_sink),
            Arc::new(|_, _, _| None),
        );
        let defaults = forwarder.defaults();
        let answer = Answer::new(forged, AnswerOrigin::Egress);

        let response = forwarder.guard_forged(&sample_query(), "example.com", &defaults, &answer);

        assert!(
            response.is_none(),
            "the rule's answer must be kept, not replaced"
        );
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, EgressAlertKind::FakeDns);
        assert!(
            alerts[0].detail.contains("rule pins"),
            "the row says why it was kept: {:?}",
            alerts[0]
        );
    }

    /// A default target that just failed must not be asked again for a forged
    /// answer; the tunnel egress is the retry, and the same path is skipped.
    #[test]
    fn default_dns_egress_is_resolved_once_per_ttl() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in = Arc::clone(&calls);
        let mut forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults::default())),
            None,
            None,
            None,
            Arc::new(|_, _, _| None),
        );
        forwarder.egress_dns = Some(Arc::new(move |id| {
            calls_in.fetch_add(1, AtomicOrdering::SeqCst);
            Some(EgressDns {
                label: id.to_string(),
                target: RouteTarget::Tun("wg0".into()),
                servers: vec!["1.1.1.1".into()],
            })
        }));

        assert!(forwarder.resolve_default_egress("eg-vpn").is_some());
        assert!(forwarder.resolve_default_egress("eg-vpn").is_some());
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            1,
            "a lookup must not cost a service round-trip"
        );
    }

    /// The default DNS follows the chosen egress: its current target and,
    /// when it has any, its own resolvers.
    #[test]
    fn default_dns_asks_the_chosen_egress() {
        let answer = response_with_ips(&["142.251.145.6"]);
        let upstream = mock_upstream(answer.clone());
        let servers = vec![upstream.to_string()];
        let resolver: EgressDnsResolver = Arc::new(move |id| {
            assert_eq!(id, "eg-vpn");
            Some(EgressDns {
                label: "VPN".to_string(),
                target: RouteTarget::Tun("lo".into()),
                servers: servers.clone(),
            })
        });
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind test client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set client timeout");
        let mut forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults {
                servers: vec!["9.9.9.9".into()],
                target: None,
                egress_id: Some("eg-vpn".into()),
                fake_ip_ranges: Vec::new(),
            })),
            None,
            None,
            None,
            Arc::new(|_, _, _| None),
        );
        forwarder.egress_dns = Some(resolver);

        forwarder
            .handle_query(sample_query(), client.local_addr().expect("client address"))
            .expect("forwarder answers query");
        let mut buf = [0u8; DNS_BUF];
        let len = client.recv(&mut buf).expect("receive answer");
        assert_eq!(&buf[..len], answer.as_slice());
    }

    /// A deleted egress (or one with every target down) must not take DNS
    /// down with it: the query uses the pinned/default path and the failure
    /// reaches the activity log.
    #[test]
    fn a_missing_default_dns_egress_falls_back_and_reports() {
        let answer = response_with_ips(&["9.9.9.9"]);
        let upstream = mock_upstream(answer.clone());
        let alerts: Arc<Mutex<Vec<EgressAlert>>> = Arc::new(Mutex::new(Vec::new()));
        let alerts_sink = Arc::clone(&alerts);
        let alert_sink: EgressAlertSink = Arc::new(move |alert| {
            alerts_sink.lock().unwrap().push(alert);
        });
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind test client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set client timeout");
        let mut forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults {
                servers: vec![upstream.to_string()],
                target: None,
                egress_id: Some("eg-gone".into()),
                fake_ip_ranges: Vec::new(),
            })),
            None,
            None,
            Some(alert_sink),
            Arc::new(|_, _, _| None),
        );
        forwarder.egress_dns = Some(Arc::new(|_| None));

        forwarder
            .handle_query(sample_query(), client.local_addr().expect("client address"))
            .expect("forwarder answers query");
        let mut buf = [0u8; DNS_BUF];
        let len = client.recv(&mut buf).expect("receive answer");
        assert_eq!(&buf[..len], answer.as_slice());
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, EgressAlertKind::NoAvailableTarget);
        assert_eq!(alerts[0].target_id.as_deref(), Some("egress:eg-gone"));
    }

    #[test]
    fn a_failed_default_target_is_not_retried_for_a_forged_answer() {
        let defaults = DnsDefaults {
            servers: vec!["1.1.1.1".into()],
            target: Some(RouteTarget::Tun("wg0".into())),
            egress_id: None,
            fake_ip_ranges: Vec::new(),
        };
        let fallback: FallbackDns = Arc::new(|_via| {
            Some(FallbackResolver {
                label: "eg-wg".into(),
                target: RouteTarget::Tun("wg0".into()),
                servers: vec!["1.1.1.1".into()],
            })
        });
        let forwarder = test_forwarder(
            Arc::new(Mutex::new(defaults.clone())),
            None,
            Some(fallback),
            None,
            Arc::new(|_, _, _| None),
        );

        assert!(
            forwarder
                .retry_source(&defaults, AnswerOrigin::SystemFallback, None)
                .is_none(),
            "the path that just failed must not be asked again"
        );
        let direct = forwarder
            .retry_source(&defaults, AnswerOrigin::DefaultDirect, None)
            .expect("a direct forged answer retries through the configured target");
        assert_eq!(direct.1, RouteTarget::Tun("wg0".into()));
    }

    #[test]
    fn a_failed_retry_backs_off_before_trying_again() {
        let forwarder = test_forwarder(
            Arc::new(Mutex::new(DnsDefaults::default())),
            None,
            None,
            None,
            Arc::new(|_, _, _| None),
        );
        assert!(forwarder.retry_allowed());
        forwarder.note_retry(false);
        assert!(
            !forwarder.retry_allowed(),
            "a dead tunnel must not be asked once per query"
        );
        forwarder.note_retry(true);
        assert!(forwarder.retry_allowed(), "recovery lifts the backoff");
    }

    #[test]
    fn dns_defaults_read_the_default_egress() {
        let egress = Egress {
            id: "eg-default".into(),
            name: "Default Route".into(),
            color: "#6b7280".into(),
            targets: Vec::new(),
            dns_servers: vec!["1.1.1.1".into()],
            dns_target: Some(RouteTarget::Proxy("px-vpn".into())),
            dns_egress_id: Some("eg-vpn".into()),
            fake_ip_ranges: vec!["10.10.34.0/24".into(), "not-a-range".into()],
            is_system_default: true,
            is_available: true,
            target_states: Vec::new(),
        };
        let defaults = DnsDefaults::from_egress(Some(&egress));
        assert_eq!(defaults.servers, vec!["1.1.1.1"]);
        assert_eq!(defaults.target, Some(RouteTarget::Proxy("px-vpn".into())));
        assert_eq!(defaults.egress_id.as_deref(), Some("eg-vpn"));
        assert_eq!(
            defaults.fake_ip_ranges,
            ranges(&["10.10.34.0/24"]),
            "an unparseable range is skipped, not fatal"
        );
        assert_eq!(DnsDefaults::from_egress(None), DnsDefaults::default());
    }

    /// Start a one-shot UDP server that answers the first query with
    /// `response`, and return its address.
    fn mock_upstream(response: Vec<u8>) -> SocketAddr {
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("bind mock upstream");
        let addr = upstream.local_addr().expect("upstream address");
        std::thread::spawn(move || {
            let mut query = [0u8; DNS_BUF];
            let (_len, peer) = upstream.recv_from(&mut query).expect("receive query");
            upstream
                .send_to(&response, peer)
                .expect("send mock response");
        });
        addr
    }

    /// A forwarder with interception off: no attribution, no policy — enough
    /// to exercise the upstream and forged-answer paths.
    fn test_forwarder(
        defaults: DefaultDns,
        system_dns: Option<SystemDns>,
        fallback_dns: Option<FallbackDns>,
        alerts: Option<EgressAlertSink>,
        egress_resolver: EgressResolver,
    ) -> DnsForwarder {
        DnsForwarder {
            socket: UdpSocket::bind("127.0.0.1:0").expect("bind test forwarder socket"),
            tracker: DnsTrackerSlot::new(),
            proc_resolver: ProcProcessResolver::new(),
            egress_resolver,
            fwmark_resolver: Arc::new(|_| None),
            system_dns,
            default_dns: defaults,
            fallback_dns,
            egress_dns: None,
            egress_dns_cache: Mutex::new(None),
            hinted_domains: Mutex::new(HashSet::new()),
            retry_gate: Mutex::new(None),
            dns_cache: SniDnsCache::new(),
            proxy_cache: Arc::new(Mutex::new(HashMap::new())),
            alerts,
            daemon_mark: 0,
            interception: Arc::new(AtomicBool::new(false)),
        }
    }
}
