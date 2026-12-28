use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use core_types::{
    EgressAlert, EgressAlertKind, EgressAlertSink, ProxyConfig, RouteTarget, TransportProtocol,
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
pub type DefaultDns = Arc<Mutex<Vec<String>>>;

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

fn select_dns_plan(egress_dns: Option<&[String]>, default_dns: &[String]) -> DnsPlan {
    match egress_dns {
        Some(servers) if !servers.is_empty() => DnsPlan::Egress,
        Some(_) if !default_dns.is_empty() => DnsPlan::Default,
        Some(_) => DnsPlan::System,
        None if !default_dns.is_empty() => DnsPlan::Default,
        None => DnsPlan::System,
    }
}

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
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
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

        // With interception off the daemon makes no policy decisions: there
        // is no rule to honour for this query, so attributing the process,
        // choosing a plan and populating the IP→domain cache are all wasted
        // work — and a misattributed answer cached under an app's name would
        // outlive the toggle. Answer through the same upstream the off state
        // would pick anyway: configured default DNS, then system DNS.
        if !self.interception.load(Ordering::Relaxed) {
            let default_dns = self
                .default_dns
                .lock()
                .map(|servers| servers.clone())
                .unwrap_or_default();
            let response = match select_dns_plan(None, &default_dns) {
                DnsPlan::Default => self.resolve_via_default(&query, &default_dns)?,
                _ => self.forward_system(&query)?,
            };
            return self
                .socket
                .send_to(&response, peer)
                .map(|_| ())
                .map_err(|e| format!("send_to {peer}: {e}"));
        }

        // Identify source process.
        let app = self.resolve_process(peer, &domain);

        eprintln!(
            "dns-forwarder: {} process={} domain={}",
            peer,
            app.as_ref().map(|a| a.name.as_str()).unwrap_or("?"),
            domain
        );

        // Resolve with the egress's own resolvers when it has any. A matched
        // egress with no resolvers, and a query with no matching rule, use the
        // configured default DNS before the network resolver. The default is
        // an explicit user choice; system DNS remains the last resort so a
        // broken default does not take the whole machine offline.
        let default_dns = self
            .default_dns
            .lock()
            .map(|servers| servers.clone())
            .unwrap_or_default();
        let response = if let Some(app) = &app {
            let matched = (self.egress_resolver)(&app.name, app.exe.as_deref(), &domain);
            match select_dns_plan(
                matched.as_ref().map(|(_, dns)| dns.as_slice()),
                &default_dns,
            ) {
                DnsPlan::Egress => {
                    let Some((target, dns_servers)) = matched else {
                        return Err("internal error: egress plan without a match".to_string());
                    };
                    self.resolve_via_egress(&query, &target, &dns_servers)?
                }
                DnsPlan::Default => {
                    if let Some((target, _)) = matched.as_ref() {
                        eprintln!(
                            "dns-forwarder: egress {target:?} matched for '{domain}' but has no DNS servers configured; using default DNS {default_dns:?}"
                        );
                    }
                    self.resolve_via_default(&query, &default_dns)?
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
                                detail: domain.clone(),
                            });
                        }
                    } else {
                        self.warn_rules_not_evaluated(&domain, Some(&app.name));
                    }
                    self.forward_system(&query)?
                }
            }
        } else {
            match select_dns_plan(None, &default_dns) {
                DnsPlan::Default => self.resolve_via_default(&query, &default_dns)?,
                _ => {
                    self.warn_rules_not_evaluated(&domain, None);
                    self.forward_system(&query)?
                }
            }
        };

        // Populate SniDnsCache: extract (ip, domain, ttl) from DNS response
        // A/AAAA records. TTL-honored so bindings expire with the answer, and
        // tagged with the resolving app so policy lookups can refuse the
        // answer for a different process. A stub resolver only relayed the
        // query — it never opens the connection — so its identity is stored
        // as "no owner" rather than as an owner that would block every app.
        if !domain.is_empty() {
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

    fn resolve_via_egress(
        &self,
        query: &[u8],
        target: &RouteTarget,
        dns_servers: &[String],
    ) -> Result<Vec<u8>, String> {
        let result = match target {
            RouteTarget::Proxy(id) => self.resolve_via_proxy(query, dns_servers, id),
            RouteTarget::Tun(iface) => {
                let fwmark = (self.fwmark_resolver)(target).unwrap_or(0);
                resolve_via_so_mark(query, dns_servers, iface, fwmark)
            }
            RouteTarget::Device(iface) => {
                resolve_via_bindtodevice(query, dns_servers, iface, self.daemon_mark)
            }
        };
        // Fail closed: never fall back to system DNS when the egress fails.
        // A rule that routes a domain through a private egress (proxy, tun,
        // device) means the caller does not want the local network's resolver
        // to see that domain. Answering SERVFAIL leaks nothing; querying the
        // system DNS would hand the routed domain to the very path the rule
        // steers traffic away from.
        match result {
            ok @ Ok(_) => ok,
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
                build_dns_error_response(query, RCODE_SERVFAIL).ok_or_else(|| {
                    format!("egress DNS failed ({e}) and malformed query prevented SERVFAIL reply")
                })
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

    /// Resolve through the configured default DNS servers. A failure is
    /// reported and falls back to the system resolver: the default is an
    /// explicit preference, not a rule-pinned egress, so it must not make the
    /// machine unresolvable when it is temporarily down.
    fn resolve_via_default(&self, query: &[u8], dns_servers: &[String]) -> Result<Vec<u8>, String> {
        match forward_to_servers(query, dns_servers, self.daemon_mark) {
            Ok(response) => Ok(response),
            Err(e) => {
                eprintln!(
                    "dns-forwarder: default DNS failed (servers: {dns_servers:?}): {e}; using system DNS"
                );
                if let Some(alerts) = &self.alerts {
                    alerts(EgressAlert {
                        kind: EgressAlertKind::DnsFailed,
                        target_id: Some("default-dns".to_string()),
                        detail: format!("default DNS {dns_servers:?}: {e}"),
                    });
                }
                self.forward_system(query)
            }
        }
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
        let addr: SocketAddr = format!("{dns_server}:53")
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;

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
        let addr: SocketAddr = format!("{dns_server}:53")
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;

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
            default_dns: Arc::new(Mutex::new(Vec::new())),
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
        let default = vec!["9.9.9.9".to_string()];

        // An egress with resolvers always wins.
        assert_eq!(select_dns_plan(Some(&egress), &default), DnsPlan::Egress);
        // An egress without resolvers uses the configured default.
        assert_eq!(select_dns_plan(Some(&[]), &default), DnsPlan::Default);
        // No egress and a configured default → default.
        assert_eq!(select_dns_plan(None, &default), DnsPlan::Default);
        // Nothing configured → system resolver.
        assert_eq!(select_dns_plan(Some(&[]), &[]), DnsPlan::System);
        assert_eq!(select_dns_plan(None, &[]), DnsPlan::System);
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
}
