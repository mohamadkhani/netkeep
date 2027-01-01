use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use core_types::{DomainSource, RuleAction, TransportProtocol};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use flow_classifier::diag;
use flow_classifier::sni::{
    extract_http_host, extract_tls_sni, is_tls_clienthello_packet, starts_with_http_method,
};
use flow_classifier::{Classifier, RawPacket, SniDnsCache};
use metrics::{counter, gauge, histogram};
use nfq::{Queue, Verdict};

use crate::{FlowDecision, FlowRegistrar};

/// 5-tuple key for the per-connection verdict cache.
#[derive(Hash, Eq, PartialEq, Clone)]
struct ConnectionKey {
    src_ip: String,
    src_port: u16,
    dst_ip: String,
    dst_port: u16,
    protocol: TransportProtocol,
}

impl ConnectionKey {
    /// The same connection seen from the peer's side.
    ///
    /// Conntrack treats the reply direction as part of the connection it
    /// answers. Without that, every reply packet looked like a brand-new
    /// unknown flow whose destination is the container or LAN client, which
    /// matched none of the app's rules and raised one dialog per ephemeral
    /// port.
    fn mirror(&self) -> Self {
        Self {
            src_ip: self.dst_ip.clone(),
            src_port: self.dst_port,
            dst_ip: self.src_ip.clone(),
            dst_port: self.src_port,
            protocol: self.protocol,
        }
    }
}

#[derive(Clone, Copy)]
struct CachedVerdict {
    accept: bool,
    fwmark: Option<u32>,
    expires_at: u64,
    routing_revision: u64,
}

/// Cached process attribution keyed by `(dst_ip, dst_port)`.
///
/// When the process resolver succeeds for a connection to server S, we store
/// the resolved process here. Later connections to the same server where
/// proc_resolver loses the /proc race re-use this attribution rather than
/// triggering a new pending decision for the user.
#[derive(Clone, Debug, PartialEq)]
struct CachedProcessAttr {
    process_name: String,
    process_exe: Option<String>,
    app_name: Option<String>,
    pid: Option<u32>,
    expires_at: u64,
    /// Tombstone: this key was seen serving two different processes and must
    /// not restore anyone until it expires.
    poisoned: bool,
}

impl CachedProcessAttr {
    /// Whether two resolutions name the same process. The pid is the
    /// strongest signal, then the executable path, and only then the display
    /// name — two different pids under the same program name are still two
    /// owners, and one of them may be a recycled port.
    fn same_identity(&self, other: &CachedProcessAttr) -> bool {
        if let (Some(a), Some(b)) = (self.pid, other.pid) {
            if a != b {
                return false;
            }
        }
        if let (Some(a), Some(b)) = (&self.process_exe, &other.process_exe) {
            if a != b {
                return false;
            }
        }
        self.process_name == other.process_name
    }
}

/// IP-based attribution cache TTL and cap.
const PROC_ATTR_TTL_SECS: u64 = 900; // 15 min — outlasts most streaming sessions
const PROC_ATTR_MAX: usize = 1024;
// Domain-based attribution cache TTL and cap (longer, CDN IPs rotate more than domains).
const DOMAIN_ATTR_TTL_SECS: u64 = 3600; // 1 hour
const DOMAIN_ATTR_MAX: usize = 512;

/// Layer-0 destination-keyed process-attribution caches.
///
/// Two maps:
/// * `ip`    — `(dst_ip, dst_port) → CachedProcessAttr` (same CDN endpoint).
/// * `domain`— `(domain, dst_port) → CachedProcessAttr` (CDN rotated the IP).
///
/// These caches answer: *"the last process that reached this destination told
/// us who it was — a later packet whose live resolution failed is probably
/// the same process."* That inference is only safe while the destination is
/// used by exactly ONE local process. The moment a second, different process
/// is observed on the same key, the key becomes ambiguous and must never be
/// restored from again (until expiry) — otherwise packets from process B get
/// process A's name (and A's rules). This was a real misattribution source:
/// every local app sharing one DNS resolver, NTP server, or anycast CDN
/// endpoint reused the previous app's name whenever the live lookup raced.
pub(crate) struct AttrCache {
    proc_attr: HashMap<(String, u16), CachedProcessAttr>,
    domain_proc_attr: HashMap<(String, u16), CachedProcessAttr>,
}

impl AttrCache {
    fn new() -> Self {
        Self {
            proc_attr: HashMap::new(),
            domain_proc_attr: HashMap::new(),
        }
    }

    /// Record a successful live resolution for `(dst_ip, dst_port)` and, when
    /// known, `(domain, dst_port)`. A key currently held by a DIFFERENT
    /// process is poisoned (removed) — see the struct doc.
    fn record_success(
        &mut self,
        dst_ip: &str,
        dst_port: u16,
        domain: Option<&str>,
        proc: &flow_classifier::ProcessInfo,
        now_secs: u64,
    ) {
        let entry = CachedProcessAttr {
            process_name: proc.name.clone(),
            process_exe: proc.exe.clone(),
            app_name: proc.app_name.clone(),
            pid: proc.pid,
            expires_at: now_secs + PROC_ATTR_TTL_SECS,
            poisoned: false,
        };
        if self.proc_attr.len() >= PROC_ATTR_MAX {
            self.proc_attr.retain(|_, v| v.expires_at > now_secs);
        }
        Self::insert_unless_ambiguous(
            &mut self.proc_attr,
            (dst_ip.to_string(), dst_port),
            entry,
            now_secs,
        );

        if let Some(domain) = domain {
            if self.domain_proc_attr.len() >= DOMAIN_ATTR_MAX {
                self.domain_proc_attr.retain(|_, v| v.expires_at > now_secs);
            }
            Self::insert_unless_ambiguous(
                &mut self.domain_proc_attr,
                (domain.to_string(), dst_port),
                CachedProcessAttr {
                    expires_at: now_secs + DOMAIN_ATTR_TTL_SECS,
                    process_name: proc.name.clone(),
                    process_exe: proc.exe.clone(),
                    app_name: proc.app_name.clone(),
                    pid: proc.pid,
                    poisoned: false,
                },
                now_secs,
            );
        }
    }

    /// Insert `entry` under `key` unless the key is live and held by a
    /// different process — in that case poison the key for the rest of its
    /// TTL: the key can never prove which process a future unresolved packet
    /// belongs to, and letting the next successful resolve refill it would
    /// reintroduce the same oscillation.
    fn insert_unless_ambiguous(
        map: &mut HashMap<(String, u16), CachedProcessAttr>,
        key: (String, u16),
        entry: CachedProcessAttr,
        now_secs: u64,
    ) {
        let existing = map.get(&key).filter(|e| e.expires_at > now_secs).cloned();
        if let Some(existing) = existing {
            if existing.poisoned {
                // Already ambiguous for this TTL window — never refill.
                return;
            }
            if !existing.same_identity(&entry) {
                diag!(
                    "layer0 key {key:?} AMBIGUOUS ({} pid={:?} vs {} pid={:?}) — \
                     key poisoned for the rest of its TTL; \
                     future resolver misses on this destination stay unknown",
                    existing.process_name,
                    existing.pid,
                    entry.process_name,
                    entry.pid
                );
                let mut tombstone = entry;
                tombstone.expires_at = tombstone.expires_at.max(existing.expires_at);
                tombstone.poisoned = true;
                map.insert(key, tombstone);
                return;
            }
        }
        map.insert(key, entry);
    }

    /// Restore attribution for an unresolved packet.
    ///
    /// With an in-band domain the `(domain, port)` key is the stronger
    /// identity on shared/anycast addresses, so it is consulted first; the IP
    /// key is the fallback. Without one, the IP key keeps its old priority.
    /// Returns `None` when every candidate misses, has expired, or is a
    /// poisoned ambiguity tombstone.
    fn restore(
        &mut self,
        process_origin: core_types::ProcessOrigin,
        dst_ip: &str,
        dst_port: u16,
        domain: Option<&str>,
        in_band_domain: bool,
        now_secs: u64,
    ) -> Option<CachedProcessAttr> {
        // Only a flow with no proven owner may borrow a cached identity.
        // `Kernel` flows have an owner that is deliberately nameless, and a
        // `Proved` flow whose name is missing already carries more evidence
        // than this cache does.
        if process_origin != core_types::ProcessOrigin::Unresolved {
            return None;
        }
        let ip_key = (dst_ip.to_string(), dst_port);
        let domain_key = domain.map(|d| (d.to_string(), dst_port));

        if in_band_domain {
            // The packet itself carried a name. The binding for that name is
            // the only one that can describe this connection; the IP key is a
            // guess across everything that shares the address. Falling back to
            // it here was RC-4 narrowed but not closed: a flow with an SNI
            // could still borrow another app's identity on the same anycast IP.
            return match &domain_key {
                Some(dk) => live_entry(&mut self.domain_proc_attr, dk, now_secs),
                None => live_entry(&mut self.proc_attr, &ip_key, now_secs),
            };
        }

        if let Some(hit) = live_entry(&mut self.proc_attr, &ip_key, now_secs) {
            return Some(hit);
        }
        domain_key.and_then(|dk| live_entry(&mut self.domain_proc_attr, &dk, now_secs))
    }

    fn len(&self) -> (usize, usize) {
        (self.proc_attr.len(), self.domain_proc_attr.len())
    }
}

/// Look up a live, non-poisoned entry, pruning the key when it is dead.
fn live_entry(
    map: &mut HashMap<(String, u16), CachedProcessAttr>,
    key: &(String, u16),
    now_secs: u64,
) -> Option<CachedProcessAttr> {
    let entry = map.get(key).filter(|c| c.expires_at > now_secs).cloned();
    match entry {
        None => {
            map.remove(key);
            None
        }
        Some(c) if c.poisoned => None,
        Some(c) => Some(c),
    }
}

/// Real packet processor that reads from an NFQUEUE and applies verdicts.
///
/// Open with `NfqueueProcessor::open`, then call `run_loop` on a dedicated thread.
/// The loop is intentionally blocking — each `recv` call parks the thread until
/// a packet arrives, so no busy-waiting occurs.
pub struct NfqueueProcessor<C, FR> {
    queue: Queue,
    classifier: C,
    registrar: FR,
    /// Shared cache updated whenever an SNI is extracted from a ClientHello.
    /// Allows subsequent packets (which carry no SNI) to still be matched
    /// against domain-based rules by IP lookup.
    dns_cache: SniDnsCache,
    /// Per-connection verdict cache. Stores the Allow/Deny decision made for the
    /// first classifiable packet of each connection so that retransmits and
    /// subsequent packets get the same verdict immediately without going through
    /// the full classification pipeline. Without this cache, a denied TCP connection
    /// would still pass through: the SYN is accepted (empty payload), completing the
    /// handshake and putting conntrack in "established" state, and then nftables
    /// `ct state established,related accept` would accept all retransmits before
    /// they reach NFQUEUE again.
    decided: HashMap<ConnectionKey, CachedVerdict>,
    /// Layer-0 destination-keyed process attribution caches (see `AttrCache`).
    attr_cache: AttrCache,
}

// Cached decisions expire after 10 minutes. TCP FINs evict the entry early
// (handled below), so this TTL is mostly a backstop for UDP and long-lived flows.
const CACHE_TTL_SECS: u64 = 600;
/// How long the reply direction of a deferred (SNI-less) handshake stays
/// accepted. Long enough for the SYN-ACK and the first data segment, short
/// enough that an unanswered deferral does not turn into a standing permit.
const DEFER_MIRROR_TTL_SECS: u64 = 15;
// Maximum cache entries before a sweep evicts expired entries.
const CACHE_MAX: usize = 8192;

/// Returns `true` for netlink/NFQUEUE errors that indicate the queue binding
/// has been invalidated and the socket needs to be reopened. Specifically:
///
/// - `ENOENT` (2): queue binding invalidated (nftables table flushed,
///   interface removed, kernel module reloaded).
pub(crate) fn is_queue_invalidated_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(e.kind(), ErrorKind::NotFound)
}

/// Returns `true` for netlink/NFQUEUE errors that are expected to be
/// transient and self-correcting without re-opening the socket:
///
/// - `EINTR` (4): interrupted by signal.
/// - `ENOBUFS` (105 on Linux): kernel queue overflow; next recv usually
///   succeeds.
/// - `EAGAIN` / `EWOULDBLOCK` (11): no data available on a non-blocking
///   socket (shouldn't happen with blocking mode, but harmless to retry).
pub(crate) fn is_transient_netlink_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    const ENOBUFS: i32 = 105; // Linux/POSIX
    matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock)
        || e.raw_os_error() == Some(ENOBUFS)
}

impl<C, FR> NfqueueProcessor<C, FR>
where
    C: Classifier,
    FR: FlowRegistrar,
{
    pub fn open(
        queue_num: u16,
        classifier: C,
        registrar: FR,
        dns_cache: SniDnsCache,
    ) -> std::io::Result<Self> {
        let mut queue = Queue::open()?;
        queue.bind(queue_num)?;
        // Ask the kernel to attach NFQA_UID / NFQA_GID to every queued
        // packet: the socket-owner credentials at enqueue time. Race-free
        // (captured from skb->sk while the socket cannot go away) and used
        // by the resolver to disambiguate port-only candidate matches.
        // Forged/misattributed candidates with a different UID can then be
        // rejected before they produce a wrong process name.
        if let Err(e) = queue.set_recv_uid_gid(queue_num, true) {
            eprintln!(
                "nfqueue: could not enable NFQA_UID/GID delivery ({e}) — \
                 process attribution loses the UID cross-check"
            );
        }
        Ok(Self {
            queue,
            classifier,
            registrar,
            dns_cache,
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        })
    }

    /// Blocks indefinitely, processing one packet per iteration.
    ///
    /// **Error handling:**
    /// - Transient errors (EINTR, ENOBUFS, EWOULDBLOCK): retry with
    ///   exponential backoff, no recovery needed.
    /// - `ENOENT` (queue binding invalidated — nftables flushed, interface
    ///   removed): calls `recover()`, then re-opens and re-binds the queue.
    ///   Retries with backoff until recovery succeeds or the daemon exits.
    /// - Fatal errors (EBADF, etc.): returns the error, terminating the loop.
    ///
    /// The `recover` callback should re-apply nftables rules so the kernel
    /// starts delivering packets to the queue number again.  It receives the
    /// queue number in case it needs it.
    pub fn run_loop(
        &mut self,
        queue_num: u16,
        recover: impl Fn(u16) -> Result<(), String>,
    ) -> std::io::Result<()> {
        let mut backoff_ms: u64 = 100;
        const MAX_BACKOFF_MS: u64 = 30_000;
        loop {
            match self.queue.recv() {
                Ok(mut msg) => {
                    backoff_ms = 100;
                    counter!("netkeep.packets.received").increment(1);

                    let start = Instant::now();

                    let now_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();

                    let (verdict, fwmark) = match parse_raw_packet(msg.get_payload()) {
                        None => {
                            counter!("netkeep.packets.parse_failed").increment(1);
                            counter!("netkeep.packets.dropped", "reason" => "parse_failed")
                                .increment(1);
                            (Verdict::Drop, None)
                        }
                        Some(mut raw) => {
                            // Race-free kernel metadata for this exact packet.
                            raw.sk_uid = msg.get_uid();
                            let forwarded = msg.get_hook() == NF_INET_FORWARD;
                            raw.forwarded = forwarded;
                            if forwarded {
                                counter!("netkeep.packets.received", "hook" => "forward")
                                    .increment(1);
                            }
                            self.decide(&raw, now_secs)
                        }
                    };

                    histogram!("netkeep.packet.processing_duration")
                        .record(start.elapsed().as_secs_f64());

                    if let Some(mark) = fwmark {
                        msg.set_nfmark(mark);
                    }
                    msg.set_verdict(verdict);
                    self.queue.verdict(msg)?;
                }
                Err(e) if is_queue_invalidated_error(&e) => {
                    eprintln!(
                        "nfqueue: queue binding lost ({}), re-applying nftables in {}ms",
                        e, backoff_ms
                    );
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    match recover(queue_num) {
                        Ok(()) => {
                            // nftables reapplied — reopen the netlink socket
                            // and rebind to the queue.
                            match self.reopen(queue_num) {
                                Ok(()) => {
                                    eprintln!("nfqueue: queue recovered successfully");
                                    backoff_ms = 100;
                                }
                                Err(reopen_err) => {
                                    eprintln!(
                                        "nfqueue: reopen failed after recovery ({}), retrying",
                                        reopen_err
                                    );
                                    backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
                                }
                            }
                        }
                        Err(recover_err) => {
                            eprintln!(
                                "nfqueue: recovery failed ({}), retrying in {}ms",
                                recover_err, backoff_ms
                            );
                            backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
                        }
                    }
                }
                Err(e) if is_transient_netlink_error(&e) => {
                    eprintln!(
                        "nfqueue: transient recv error ({}), retrying in {}ms",
                        e, backoff_ms
                    );
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Close the current netlink socket, open a fresh one, and bind to the
    /// given queue number. Called after the kernel invalidates the queue
    /// binding (ENOENT).
    ///
    /// The old socket MUST be unbound and dropped before binding the new one
    /// — the kernel only allows one process to bind to a given queue number
    /// at a time. Without the explicit `unbind`, `Queue::open()` + `bind()`
    /// returns `EPERM` because the old fd still holds the binding.
    fn reopen(&mut self, queue_num: u16) -> std::io::Result<()> {
        // Explicitly release the kernel queue binding before opening a new
        // socket. If unbind fails (e.g. socket already dead) we still proceed
        // — the Drop will close the fd anyway.
        let _ = self.queue.unbind(queue_num);
        // Drop the old queue (closes the netlink fd) before binding the new
        // one. Without this the kernel rejects the bind with EPERM.
        self.queue = Queue::open()?;
        self.queue.bind(queue_num)?;
        Ok(())
    }

    fn decide(&mut self, raw: &RawPacket, now_secs: u64) -> (Verdict, Option<u32>) {
        // Always pass loopback and DNS through without touching the cache.
        if is_loopback(&raw.dst_ip) || raw.dst_port == 53 {
            counter!("netkeep.packets.accepted", "reason" => "loopback").increment(1);
            return (Verdict::Accept, None);
        }

        // ICMP/ICMPv6 (protocol=Other, src_port=0) reaches here only if the
        // nftables bypass rule is somehow missing. Accept immediately — the
        // process resolver cannot match port-less packets and NDP in particular
        // must never be blocked.
        if matches!(raw.protocol, TransportProtocol::Other) {
            counter!("netkeep.packets.accepted", "reason" => "icmp").increment(1);
            return (Verdict::Accept, None);
        }

        let key = ConnectionKey {
            src_ip: raw.src_ip.clone(),
            src_port: raw.src_port,
            dst_ip: raw.dst_ip.clone(),
            dst_port: raw.dst_port,
            protocol: raw.protocol,
        };

        // A new TCP connection may reuse the tuple of a connection whose FIN
        // bypassed NFQUEUE. Recheck edited egresses on SYNs and UDP datagrams,
        // while keeping established TCP streams on their original route.
        let routing_revision = if raw.tcp_syn || raw.protocol != TransportProtocol::Tcp {
            let revision = self.registrar.routing_revision();
            if self
                .decided
                .get(&key)
                .is_some_and(|cached| cached.routing_revision != revision)
            {
                self.decided.remove(&key);
            }
            Some(revision)
        } else {
            None
        };

        // FIN/RST — connection is closing/resetting. Evict the cached verdict so
        // that a future connection reusing the same 5-tuple gets a fresh decision.
        if raw.tcp_fin || raw.tcp_rst {
            let mut removed = self.decided.remove(&key).is_some();
            if raw.forwarded && self.decided.remove(&key.mirror()).is_some() {
                removed = true;
            }
            if removed {
                counter!("netkeep.verdict.cache.evictions", "reason" => "fin_rst").increment(1);
            }
            return (Verdict::Accept, None);
        }

        // Pure ACK (mid-connection, no SYN) — no application payload, nothing
        // new to classify. Return the cached verdict if one exists; otherwise
        // accept. Do NOT evict the cache: pure ACKs flow freely in established
        // connections and evicting here would force full re-classification on
        // the next data segment, which re-runs the /proc resolver and can
        // return process=None when the proc lookup races with a brief
        // fd-visibility gap.
        //
        // SYNs are NOT short-circuited even though they're payload-empty: the
        // SYN is the conntrack-NEW packet, and any NAT decision (e.g. our
        // POSTROUTING masquerade for routed marks) is locked in at NEW time.
        // If the SYN goes unmarked, the conntrack records a no-NAT mapping
        // and the connection is permanently nailed to whichever interface the
        // kernel's pre-rule routing chose — typically the VPN. A later data
        // packet getting a routing mark cannot undo that. So we must classify
        // SYNs and stamp the mark on packet 1.
        if raw.tcp_payload_empty && !raw.tcp_syn {
            if let Some(cached) = self.decided.get(&key) {
                if cached.expires_at > now_secs {
                    counter!("netkeep.packets.accepted", "reason" => "pure_ack").increment(1);
                    let v = if cached.accept {
                        Verdict::Accept
                    } else {
                        Verdict::Drop
                    };
                    return (v, cached.fwmark);
                }
                self.decided.remove(&key);
            }
            return (Verdict::Accept, None);
        }

        // Fast path: return cached verdict if still valid.
        if let Some(cached) = self.decided.get(&key) {
            if cached.expires_at > now_secs {
                counter!("netkeep.packets.accepted", "reason" => "cache_hit").increment(1);
                let v = if cached.accept {
                    Verdict::Accept
                } else {
                    Verdict::Drop
                };
                return (v, cached.fwmark);
            }
            self.decided.remove(&key);
        }

        // Slow path: classify the connection for the first time.
        let slow_start = Instant::now();
        let proto_str = match raw.protocol {
            TransportProtocol::Tcp => "tcp",
            TransportProtocol::Udp => "udp",
            TransportProtocol::Quic => "quic",
            TransportProtocol::Other => "other",
        };
        diag!(
            "pkt {proto_str} {}:{} -> {}:{} syn={} fin={} rst={}",
            raw.src_ip,
            raw.src_port,
            raw.dst_ip,
            raw.dst_port,
            raw.tcp_syn,
            raw.tcp_fin,
            raw.tcp_rst
        );
        let mut flow = self.classifier.classify(raw);

        // Record the in-band hint with the live process identity. Inserting
        // after classification keeps the binding scoped to the process that
        // actually owns this socket, and the port keeps an HTTPS name from
        // describing an unrelated non-TLS connection to the same IP.
        if let Some(sni) = &raw.sni_hint {
            self.dns_cache.insert_in_band(
                raw.dst_ip.clone(),
                raw.dst_port,
                sni.clone(),
                raw.domain_hint_source,
                flow.process_name.as_deref(),
                flow.process_exe.as_deref(),
            );
        }

        if flow.process_name.is_none() {
            // Live resolution failed for this packet. Layer-0 can only
            // *guess* the process from the destination — and for forwarded
            // packets (no local socket: containers without an eBPF entry,
            // LAN clients behind this host) any restored local process name
            // would be flatly wrong. Never restore for forwarded traffic.
            //
            // The same holds for a flow the resolver proved belongs to the
            // kernel: it has no user-space owner, so lending it a cached app
            // identity would let kernel traffic (NFS :2049, cifs :445) match
            // that app's Allow/Route/Deny rule.
            if !raw.forwarded {
                if let Some(c) = self.attr_cache.restore(
                    flow.process_origin,
                    &raw.dst_ip,
                    raw.dst_port,
                    flow.destination_domain.as_deref(),
                    flow.domain_source.is_in_band(),
                    now_secs,
                ) {
                    let cache_kind = "ip|domain";
                    diag!(
                        "layer0 {}:{} restored name={:?} ({cache_kind}) — \
                         live resolution FAILED for this packet",
                        raw.dst_ip,
                        raw.dst_port,
                        c.process_name
                    );
                    flow.process_name = Some(c.process_name.clone());
                    flow.process_exe = c.process_exe.clone();
                    flow.app_name = c.app_name.clone();
                }
            } else {
                diag!(
                    "layer0 {}:{} skipped restore — packet is FORWARDED \
                     (no local socket can own it)",
                    raw.dst_ip,
                    raw.dst_port
                );
            }
        } else {
            // Successful resolution — populate both caches.
            self.attr_cache.record_success(
                &raw.dst_ip,
                raw.dst_port,
                flow.destination_domain.as_deref(),
                &flow_classifier::ProcessInfo {
                    name: flow.process_name.clone().unwrap_or_default(),
                    exe: flow.process_exe.clone(),
                    app_name: flow.app_name.clone(),
                    pid: None,
                },
                now_secs,
            );
        }

        let register_start = Instant::now();
        let flow_name = flow.process_name.clone();
        let decision = self.registrar.register(flow, now_secs);
        diag!(
            "flow {proto_str} {}:{} -> {}:{} process={:?} verdict={}",
            raw.src_ip,
            raw.src_port,
            raw.dst_ip,
            raw.dst_port,
            flow_name,
            verdict_label(&decision),
        );
        histogram!("netkeep.registration.duration").record(register_start.elapsed().as_secs_f64());
        histogram!("netkeep.decision.slow_path.duration")
            .record(slow_start.elapsed().as_secs_f64());

        // Only cache definitive decisions. Pending/Ask flows must NOT be cached:
        // sweep_pending will resolve them shortly and the next retransmit must
        // re-classify to pick up the newly installed rule.
        // A failed-exit drop (missing egress, no available target) is never
        // cached: the next packet retries, so bringing the egress back takes
        // effect without waiting for a revision bump.
        let should_cache = matches!(
            &decision,
            FlowDecision::Immediate(RuleAction::Allow, _)
                | FlowDecision::Immediate(RuleAction::Deny, _)
                | FlowDecision::RuleSetUnavailable
        );

        let fwmark = match &decision {
            FlowDecision::Immediate(RuleAction::Allow, Some(target)) => {
                self.registrar.route_mark(target)
            }
            _ => None,
        };

        // A selected target is not enough: accepting without its routing mark
        // lets the packet follow system routing. Do not cache setup failures,
        // so retransmissions can retry installing the same target's route.
        if matches!(
            &decision,
            FlowDecision::Immediate(RuleAction::Allow, Some(_))
        ) && fwmark.is_none()
        {
            counter!("netkeep.packets.dropped", "reason" => "route_setup_failed").increment(1);
            diag!("route setup failed for {decision:?}; dropping without caching");
            return (Verdict::Drop, None);
        }

        let verdict = match &decision {
            FlowDecision::Immediate(RuleAction::Allow, _) | FlowDecision::DeferSni => {
                Verdict::Accept
            }
            _ => Verdict::Drop,
        };

        if should_cache {
            if self.decided.len() >= CACHE_MAX {
                let before = self.decided.len();
                self.decided.retain(|_, v| v.expires_at > now_secs);
                let evicted = before - self.decided.len();
                if evicted > 0 {
                    counter!("netkeep.verdict.cache.evictions", "reason" => "expiry_sweep")
                        .increment(evicted as u64);
                }
            }
            let cached = CachedVerdict {
                accept: matches!(verdict, Verdict::Accept),
                fwmark,
                expires_at: now_secs + CACHE_TTL_SECS,
                routing_revision: routing_revision
                    .unwrap_or_else(|| self.registrar.routing_revision()),
            };
            self.decided.insert(key.clone(), cached);

            // Forwarded traffic (containers, VMs, LAN clients) reaches us in
            // both directions. The reply's destination is the container, so it
            // matches none of the rules written for the app, and every new
            // ephemeral port used to raise its own dialog. Cache the reply
            // direction with the same verdict so the connection is decided once.
            //
            // The mirror never carries a fwmark: the mark steers the outbound
            // socket into an egress, and stamping it on the returning packet
            // would reroute traffic that is already arriving.
            if raw.forwarded {
                self.decided.insert(
                    key.mirror(),
                    CachedVerdict {
                        fwmark: None,
                        ..cached
                    },
                );
                counter!("netkeep.verdict.cache.mirror").increment(1);
            }
        }

        // DeferSni accepts the handshake without a verdict: the ClientHello
        // that can decide the connection has not arrived yet. The server's
        // SYN-ACK comes *before* it, in the reply direction, where no local
        // socket exists (the app lives in the container's network namespace).
        // Without this entry that packet looked like a brand-new unattributed
        // flow, and the daemon raised a dialog for a connection it had already
        // let through.
        //
        // The window is short on purpose: it covers the handshake, not the
        // transfer, and it only opens for traffic whose SYN we accepted.
        if !should_cache && matches!(&decision, FlowDecision::DeferSni) && raw.forwarded {
            self.decided.insert(
                key.mirror(),
                CachedVerdict {
                    accept: true,
                    fwmark: None,
                    expires_at: now_secs + DEFER_MIRROR_TTL_SECS,
                    routing_revision: routing_revision
                        .unwrap_or_else(|| self.registrar.routing_revision()),
                },
            );
            counter!("netkeep.verdict.cache.deferred_mirror").increment(1);
        }

        gauge!("netkeep.verdict.cache.entries").set(self.decided.len() as f64);
        let (ip_entries, domain_entries) = self.attr_cache.len();
        gauge!("netkeep.proc.attr.cache.entries", "cache" => "ip").set(ip_entries as f64);
        gauge!("netkeep.proc.attr.cache.entries", "cache" => "domain").set(domain_entries as f64);

        match &decision {
            FlowDecision::Immediate(RuleAction::Allow, Some(_)) => {
                counter!("netkeep.packets.accepted", "reason" => "rule_route").increment(1);
            }
            FlowDecision::Immediate(RuleAction::Allow, None) => {
                counter!("netkeep.packets.accepted", "reason" => "rule_allow").increment(1);
            }
            FlowDecision::DeferSni => {
                counter!("netkeep.packets.accepted", "reason" => "defer_sni").increment(1);
            }
            FlowDecision::Immediate(RuleAction::Deny, _) => {
                counter!("netkeep.packets.dropped", "reason" => "rule_deny").increment(1);
            }
            FlowDecision::Pending { .. } => {
                counter!("netkeep.packets.dropped", "reason" => "pending").increment(1);
            }
            FlowDecision::NoAvailableTarget => {
                counter!("netkeep.packets.dropped", "reason" => "no_target").increment(1);
            }
            FlowDecision::RouteEgressMissing => {
                counter!("netkeep.packets.dropped", "reason" => "route_egress_missing")
                    .increment(1);
            }
            FlowDecision::Immediate(RuleAction::Ask, _) => {
                counter!("netkeep.packets.dropped", "reason" => "ask").increment(1);
            }
            FlowDecision::RuleSetUnavailable => {
                counter!("netkeep.packets.dropped", "reason" => "rule_set_unavailable")
                    .increment(1);
            }
        }

        (verdict, fwmark)
    }
}

/// Short verdict label for diag lines.
fn verdict_label(decision: &FlowDecision) -> &'static str {
    match decision {
        FlowDecision::Immediate(RuleAction::Allow, Some(_)) => "route",
        FlowDecision::Immediate(RuleAction::Allow, None) => "allow",
        FlowDecision::Immediate(RuleAction::Deny, _) => "deny",
        FlowDecision::Immediate(RuleAction::Ask, _) => "ask",
        FlowDecision::RouteEgressMissing => "route-egress-missing",
        FlowDecision::NoAvailableTarget => "route-no-target",
        FlowDecision::Pending { .. } => "pending",
        FlowDecision::DeferSni => "defer-sni",
        FlowDecision::RuleSetUnavailable => "rule-set-unavailable",
    }
}

fn is_loopback(ip: &str) -> bool {
    // IPv4 loopback: 127.0.0.0/8
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return v4.octets()[0] == 127;
    }
    // IPv6 loopback: ::1, and IPv4-mapped loopback ::ffff:127.x.x.x (Rust's
    // `Ipv6Addr::is_loopback` is false for mapped addresses, so those packets
    // were still queued and produced Ask spam).
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        if v6.is_loopback() {
            return true;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            return v4.octets()[0] == 127;
        }
    }
    false
}

/// Parse a raw IP-layer payload (as delivered by NFQUEUE) into a `RawPacket`.
/// Returns `None` for unsupported/malformed packets — caller should drop those.
pub fn parse_raw_packet(payload: &[u8]) -> Option<RawPacket> {
    let sliced = SlicedPacket::from_ip(payload).ok()?;

    let (src_ip, dst_ip) = match sliced.net.as_ref()? {
        NetSlice::Ipv4(s) => {
            let h = s.header();
            (
                h.source_addr().to_string(),
                h.destination_addr().to_string(),
            )
        }
        NetSlice::Ipv6(s) => {
            let h = s.header();
            (
                h.source_addr().to_string(),
                h.destination_addr().to_string(),
            )
        }
    };

    let (
        src_port,
        dst_port,
        protocol,
        sni_hint,
        domain_hint_source,
        tcp_payload_empty,
        tcp_fin,
        tcp_rst,
        tcp_syn,
    ) = match sliced.transport.as_ref() {
        Some(TransportSlice::Tcp(t)) => {
            let payload = t.payload();
            let (domain_hint, hint_source) = if payload.is_empty() {
                (None, DomainSource::None)
            } else if is_tls_clienthello_packet(payload) {
                let extract_start = Instant::now();
                counter!("netkeep.sni.extraction.attempts", "kind" => "tls").increment(1);
                let hint = if let Some(sni) = extract_tls_sni(payload) {
                    counter!("netkeep.sni.extraction.success", "source" => "tls").increment(1);
                    Some(sni)
                } else {
                    counter!("netkeep.sni.extraction.missed", "kind" => "tls").increment(1);
                    None
                };
                histogram!("netkeep.sni.extraction.duration")
                    .record(extract_start.elapsed().as_secs_f64());
                let source = if hint.is_some() {
                    DomainSource::Sni
                } else {
                    DomainSource::None
                };
                (hint, source)
            } else if starts_with_http_method(payload) {
                let extract_start = Instant::now();
                counter!("netkeep.sni.extraction.attempts", "kind" => "http").increment(1);
                let hint = if let Some(host) = extract_http_host(payload) {
                    counter!("netkeep.sni.extraction.success", "source" => "http_host")
                        .increment(1);
                    Some(host)
                } else {
                    counter!("netkeep.sni.extraction.missed", "kind" => "http").increment(1);
                    None
                };
                histogram!("netkeep.sni.extraction.duration")
                    .record(extract_start.elapsed().as_secs_f64());
                let source = if hint.is_some() {
                    DomainSource::Host
                } else {
                    DomainSource::None
                };
                (hint, source)
            } else {
                // Encrypted TLS app data, ServerHello, SSH, etc. — not extractable.
                counter!("netkeep.sni.extraction.skipped").increment(1);
                (None, DomainSource::None)
            };
            (
                t.source_port(),
                t.destination_port(),
                TransportProtocol::Tcp,
                domain_hint,
                hint_source,
                payload.is_empty(),
                t.fin(),
                t.rst(),
                t.syn(),
            )
        }
        Some(TransportSlice::Udp(u)) => {
            let (sp, dp) = (u.source_port(), u.destination_port());
            // Best-effort QUIC detection: UDP to/from port 443.
            let proto = if dp == 443 || sp == 443 {
                TransportProtocol::Quic
            } else {
                TransportProtocol::Udp
            };
            (
                sp,
                dp,
                proto,
                None,
                DomainSource::None,
                false,
                false,
                false,
                false,
            )
        }
        _ => (
            0,
            0,
            TransportProtocol::Other,
            None,
            DomainSource::None,
            false,
            false,
            false,
            false,
        ),
    };

    Some(RawPacket {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        protocol,
        sni_hint,
        domain_hint_source,
        ingress_interface: None,
        tcp_payload_empty,
        tcp_fin,
        tcp_rst,
        tcp_syn,
        // Filled in by the caller from NFQUEUE metadata (uid/hook).
        sk_uid: None,
        forwarded: false,
    })
}

/// `NF_INET_FORWARD` from `<linux/netfilter.h>` — packets routed through
/// this host (containers, VMs, LAN clients) rather than generated by it.
const NF_INET_FORWARD: u8 = 2;

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{FlowContext, FlowDirection, RouteTarget};
    use etherparse::PacketBuilder;
    use flow_classifier::FakeClassifier;

    struct RouteRegistrar {
        target: RouteTarget,
        mark: Option<u32>,
        attempts: usize,
        revision: u64,
    }

    impl FlowRegistrar for RouteRegistrar {
        fn register(&mut self, _flow: FlowContext, _now_secs: u64) -> FlowDecision {
            FlowDecision::Immediate(RuleAction::Allow, Some(self.target.clone()))
        }

        fn route_mark(&mut self, target: &RouteTarget) -> Option<u32> {
            assert_eq!(target, &self.target);
            self.attempts += 1;
            self.mark
        }

        fn routing_revision(&mut self) -> u64 {
            self.revision
        }
    }

    /// Registrar returning a scripted sequence of decisions, for testing
    /// cache invalidation and failed-exit drops.
    struct ScriptRegistrar {
        decisions: std::collections::VecDeque<FlowDecision>,
        attempts: usize,
        revision: u64,
    }

    impl FlowRegistrar for ScriptRegistrar {
        fn register(&mut self, _flow: FlowContext, _now_secs: u64) -> FlowDecision {
            self.attempts += 1;
            self.decisions.pop_front().unwrap_or(FlowDecision::DeferSni)
        }

        fn route_mark(&mut self, _target: &RouteTarget) -> Option<u32> {
            Some(20000)
        }

        fn routing_revision(&mut self) -> u64 {
            self.revision
        }
    }

    fn syn_raw() -> RawPacket {
        RawPacket {
            src_ip: "192.0.2.1".into(),
            src_port: 12345,
            dst_ip: "198.51.100.1".into(),
            dst_port: 443,
            protocol: TransportProtocol::Tcp,
            sni_hint: None,
            domain_hint_source: DomainSource::None,
            ingress_interface: None,
            tcp_payload_empty: true,
            tcp_syn: true,
            tcp_fin: false,
            tcp_rst: false,
            sk_uid: None,
            forwarded: false,
        }
    }

    fn script_processor(
        decisions: Vec<FlowDecision>,
        revision: u64,
    ) -> NfqueueProcessor<FakeClassifier, ScriptRegistrar> {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("curl".into()),
            process_exe: None,
            app_name: None,
            source_ip: "192.0.2.1".into(),
            source_port: 12345,
            destination_ip: "198.51.100.1".into(),
            destination_port: 443,
            destination_domain: Some("example.com".into()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: ScriptRegistrar {
                decisions: decisions.into(),
                attempts: 0,
                revision,
            },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        }
    }

    /// A routing rule or rule-set edit bumps `routing_revision`; the next SYN
    /// re-resolves instead of reusing the cached verdict from the old rule.
    #[test]
    fn routing_revision_change_resolves_next_syn_again() {
        let raw = syn_raw();
        let mut processor = script_processor(
            vec![
                FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Tun("wg0".into()))),
                FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Tun("wg1".into()))),
            ],
            1,
        );
        assert_eq!(processor.decide(&raw, 1000), (Verdict::Accept, Some(20000)));
        // Same revision: cached, no new registration.
        assert_eq!(processor.decide(&raw, 1001), (Verdict::Accept, Some(20000)));
        assert_eq!(processor.registrar.attempts, 1);
        // A routing rule edit bumps the revision: the SYN re-resolves and the
        // cached verdict is replaced with the new route target's mark.
        processor.registrar.revision = 2;
        assert_eq!(processor.decide(&raw, 1002), (Verdict::Accept, Some(20000)));
        assert_eq!(processor.registrar.attempts, 2);
    }

    /// A failed-exit drop (missing egress or no available target) is never
    /// cached: the next SYN retries the decision.
    #[test]
    fn failed_exit_drops_are_not_cached() {
        let raw = syn_raw();
        let mut processor = script_processor(
            vec![
                FlowDecision::RouteEgressMissing,
                FlowDecision::NoAvailableTarget,
                FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Tun("wg0".into()))),
            ],
            1,
        );
        assert_eq!(processor.decide(&raw, 1000), (Verdict::Drop, None));
        assert_eq!(processor.decide(&raw, 1001), (Verdict::Drop, None));
        assert_eq!(processor.registrar.attempts, 2);
        assert_eq!(processor.decide(&raw, 1002), (Verdict::Accept, Some(20000)));
        assert_eq!(processor.registrar.attempts, 3);
    }

    /// Registrar that always allows, counting how often it was asked to decide.
    struct AllowRegistrar {
        attempts: usize,
    }

    impl FlowRegistrar for AllowRegistrar {
        fn register(&mut self, _flow: FlowContext, _now_secs: u64) -> FlowDecision {
            self.attempts += 1;
            FlowDecision::Immediate(RuleAction::Allow, None)
        }

        fn route_mark(&mut self, _target: &RouteTarget) -> Option<u32> {
            None
        }

        fn routing_revision(&mut self) -> u64 {
            0
        }
    }

    /// Registrar that always defers, counting how often it was asked.
    struct DeferRegistrar {
        attempts: usize,
    }

    impl FlowRegistrar for DeferRegistrar {
        fn register(&mut self, _flow: FlowContext, _now_secs: u64) -> FlowDecision {
            self.attempts += 1;
            FlowDecision::DeferSni
        }

        fn route_mark(&mut self, _target: &RouteTarget) -> Option<u32> {
            None
        }

        fn routing_revision(&mut self) -> u64 {
            0
        }
    }

    /// Registrar that records the flow it was asked to decide.
    struct CapturingRegistrar {
        flow: Option<FlowContext>,
    }

    impl FlowRegistrar for CapturingRegistrar {
        fn register(&mut self, flow: FlowContext, _now_secs: u64) -> FlowDecision {
            self.flow = Some(flow);
            FlowDecision::Immediate(RuleAction::Allow, None)
        }

        fn route_mark(&mut self, _target: &RouteTarget) -> Option<u32> {
            None
        }

        fn routing_revision(&mut self) -> u64 {
            0
        }
    }

    /// A container's TLS SYN is accepted while the daemon waits for the SNI.
    /// The server's SYN-ACK arrives first, in the reply direction, where no
    /// local socket exists — it used to look like a brand-new unattributed
    /// flow and raised a dialog for a connection the daemon had just accepted.
    #[test]
    fn deferred_handshake_reply_is_accepted_without_a_new_question() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("app_process64".into()),
            process_exe: None,
            app_name: None,
            source_ip: "192.168.240.112".into(),
            source_port: 55988,
            destination_ip: "172.217.118.4".into(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        let mut processor = NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: DeferRegistrar { attempts: 0 },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        };

        let syn = tcp_packet("192.168.240.112", 55988, "172.217.118.4", 443);
        assert_eq!(processor.decide(&syn, 1000), (Verdict::Accept, None));
        assert_eq!(processor.registrar.attempts, 1);

        let syn_ack = tcp_packet("172.217.118.4", 443, "192.168.240.112", 55988);
        assert_eq!(
            processor.decide(&syn_ack, 1001),
            (Verdict::Accept, None),
            "the reply to a handshake we accepted must not prompt"
        );
        assert_eq!(
            processor.registrar.attempts, 1,
            "the reply must not be classified again"
        );
    }

    /// The deferral window is bounded: once it lapses the reply is classified
    /// again, so an unanswered SYN cannot become a standing permit.
    #[test]
    fn deferred_reply_grace_expires() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("app_process64".into()),
            process_exe: None,
            app_name: None,
            source_ip: "192.168.240.112".into(),
            source_port: 55988,
            destination_ip: "172.217.118.4".into(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        let mut processor = NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: DeferRegistrar { attempts: 0 },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        };

        let syn = tcp_packet("192.168.240.112", 55988, "172.217.118.4", 443);
        assert_eq!(processor.decide(&syn, 1000), (Verdict::Accept, None));

        let syn_ack = tcp_packet("172.217.118.4", 443, "192.168.240.112", 55988);
        assert_eq!(
            processor.decide(&syn_ack, 1000 + DEFER_MIRROR_TTL_SECS + 1),
            (Verdict::Accept, None)
        );
        assert_eq!(
            processor.registrar.attempts, 2,
            "after the grace period the reply must be classified again"
        );
    }

    fn tcp_packet(src: &str, src_port: u16, dst: &str, dst_port: u16) -> RawPacket {
        RawPacket {
            src_ip: src.into(),
            src_port,
            dst_ip: dst.into(),
            dst_port,
            protocol: TransportProtocol::Tcp,
            sni_hint: None,
            domain_hint_source: DomainSource::None,
            ingress_interface: None,
            tcp_payload_empty: false,
            tcp_fin: false,
            tcp_rst: false,
            tcp_syn: true,
            sk_uid: None,
            forwarded: true,
        }
    }

    /// Container and VM traffic arrives in both directions. The reply packet's
    /// destination is the container, so it matches none of the rules written
    /// for the app; before this fix every reply with a new ephemeral port was
    /// classified as a fresh unknown flow and raised its own dialog. One
    /// container connecting to a CDN produced 20 queued dialogs in the same
    /// second (journal 21:27:22, pending-303 … pending-320).
    #[test]
    fn forwarded_reply_reuses_the_decided_connection() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("node".into()),
            process_exe: None,
            app_name: None,
            source_ip: "172.23.0.2".into(),
            source_port: 42372,
            destination_ip: "143.64.80.214".into(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        let mut processor = NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: AllowRegistrar { attempts: 0 },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        };

        let outbound = tcp_packet("172.23.0.2", 42372, "143.64.80.214", 443);
        assert_eq!(processor.decide(&outbound, 1000), (Verdict::Accept, None));
        assert_eq!(processor.registrar.attempts, 1);

        let reply = tcp_packet("143.64.80.214", 443, "172.23.0.2", 42372);
        assert_eq!(
            processor.decide(&reply, 1001),
            (Verdict::Accept, None),
            "the reply direction of an allowed connection must be accepted"
        );
        assert_eq!(
            processor.registrar.attempts, 1,
            "the reply must not be classified again, so it cannot prompt"
        );

        // The mirror is a cache entry, not a permanent permit: once it
        // expires the reply is classified again and a real decision is needed.
        let later_reply = tcp_packet("143.64.80.214", 443, "172.23.0.2", 42372);
        assert_eq!(
            processor.decide(&later_reply, 1000 + CACHE_TTL_SECS + 1),
            (Verdict::Accept, None)
        );
        assert_eq!(
            processor.registrar.attempts, 2,
            "the mirrored reply must expire with the verdict that created it"
        );
    }

    /// A `Route` decision marks the outbound socket so nftables sends it into
    /// the egress. The reply arrives *from* that egress; stamping the mark on
    /// it would reroute traffic that is already arriving.
    #[test]
    fn forwarded_reply_does_not_inherit_the_route_mark() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("node".into()),
            process_exe: None,
            app_name: None,
            source_ip: "172.23.0.2".into(),
            source_port: 42372,
            destination_ip: "143.64.80.214".into(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        let mut processor = NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: RouteRegistrar {
                target: RouteTarget::Tun("test-tun".into()),
                mark: Some(20000),
                attempts: 0,
                revision: 0,
            },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        };

        let outbound = tcp_packet("172.23.0.2", 42372, "143.64.80.214", 443);
        assert_eq!(
            processor.decide(&outbound, 1000),
            (Verdict::Accept, Some(20000))
        );

        let reply = tcp_packet("143.64.80.214", 443, "172.23.0.2", 42372);
        assert_eq!(
            processor.decide(&reply, 1001),
            (Verdict::Accept, None),
            "the reply must not carry the egress mark"
        );
    }

    /// Locally generated traffic never needs a mirror entry: its replies are
    /// delivered through INPUT, which is not queued.
    #[test]
    fn local_connections_do_not_cache_a_mirror() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("curl".into()),
            process_exe: None,
            app_name: None,
            source_ip: "192.0.2.1".into(),
            source_port: 12345,
            destination_ip: "198.51.100.1".into(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        let mut processor = NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: AllowRegistrar { attempts: 0 },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        };

        let mut local = tcp_packet("192.0.2.1", 12345, "198.51.100.1", 443);
        local.forwarded = false;
        assert_eq!(processor.decide(&local, 1000), (Verdict::Accept, None));
        assert_eq!(
            processor.decided.len(),
            1,
            "only the connection's own key is cached for local traffic"
        );
    }

    #[test]
    fn route_setup_retries_and_output_edits_refresh_new_connections() {
        for target in [
            RouteTarget::Tun("test-tun".into()),
            RouteTarget::Device("test-device".into()),
            RouteTarget::Proxy("test-proxy".into()),
        ] {
            let raw = RawPacket {
                src_ip: "192.0.2.1".into(),
                src_port: 12345,
                dst_ip: "198.51.100.1".into(),
                dst_port: 443,
                protocol: TransportProtocol::Tcp,
                sni_hint: None,
                domain_hint_source: DomainSource::None,
                ingress_interface: None,
                tcp_payload_empty: true,
                tcp_syn: true,
                tcp_fin: false,
                tcp_rst: false,
                sk_uid: None,
                forwarded: false,
            };
            let flow = FlowContext {
                reverse_dns: None,
                process_origin: core_types::ProcessOrigin::Unresolved,
                process_name: Some("curl".into()),
                process_exe: None,
                app_name: None,
                source_ip: raw.src_ip.clone(),
                source_port: raw.src_port,
                destination_ip: raw.dst_ip.clone(),
                destination_port: raw.dst_port,
                destination_domain: Some("example.com".into()),
                domain_source: DomainSource::Sni,
                protocol: raw.protocol,
                direction: FlowDirection::Outbound,
                device_label: None,
                tcp_syn: true,
            };
            let mut processor = NfqueueProcessor {
                // Open a netlink socket only; do not bind a kernel queue or send traffic.
                queue: Queue::open().expect("open netlink socket"),
                classifier: FakeClassifier { result: flow },
                registrar: RouteRegistrar {
                    target,
                    mark: None,
                    attempts: 0,
                    revision: 0,
                },
                dns_cache: SniDnsCache::new(),
                decided: HashMap::new(),
                attr_cache: AttrCache::new(),
            };

            assert_eq!(processor.decide(&raw, 1000), (Verdict::Drop, None));
            assert!(processor.decided.is_empty());
            assert_eq!(processor.decide(&raw, 1001), (Verdict::Drop, None));
            assert_eq!(processor.registrar.attempts, 2);

            // Once setup recovers, retransmit through the same target and cache its mark.
            processor.registrar.mark = Some(20000);
            assert_eq!(processor.decide(&raw, 1002), (Verdict::Accept, Some(20000)));
            assert_eq!(processor.registrar.attempts, 3);
            assert_eq!(processor.decided.len(), 1);
            assert_eq!(processor.decide(&raw, 1003), (Verdict::Accept, Some(20000)));
            assert_eq!(processor.registrar.attempts, 3);

            // An egress edit must take effect for a new SYN reusing this tuple.
            processor.registrar.target = RouteTarget::Proxy("replacement".into());
            processor.registrar.mark = None;
            processor.registrar.revision += 1;

            let mut established = raw.clone();
            established.tcp_syn = false;
            established.tcp_payload_empty = false;
            assert_eq!(
                processor.decide(&established, 1004),
                (Verdict::Accept, Some(20000))
            );
            assert_eq!(processor.registrar.attempts, 3);

            // Never reuse the old output when the replacement cannot be set up.
            assert_eq!(processor.decide(&raw, 1005), (Verdict::Drop, None));
            assert!(processor.decided.is_empty());
            assert_eq!(processor.registrar.attempts, 4);
            processor.registrar.mark = Some(19997);
            assert_eq!(processor.decide(&raw, 1006), (Verdict::Accept, Some(19997)));
            assert_eq!(processor.registrar.attempts, 5);
        }
    }

    // -------------------------------------------------------------------
    // Layer-0 destination-keyed attribution cache (AttrCache)
    // -------------------------------------------------------------------

    /// Test helper: build a ProcessInfo for AttrCache::record_success.
    fn proc_info(name: &str) -> flow_classifier::ProcessInfo {
        flow_classifier::ProcessInfo {
            name: name.to_string(),
            exe: None,
            pid: None,
            app_name: None,
        }
    }

    /// ProcessInfo with a pid and exe — the identity keys the cache compares.
    fn proc_info_full(name: &str, exe: &str, pid: u32) -> flow_classifier::ProcessInfo {
        flow_classifier::ProcessInfo {
            name: name.to_string(),
            exe: Some(exe.to_string()),
            pid: Some(pid),
            app_name: None,
        }
    }

    /// Baseline behavior: a single process's successful resolution is
    /// restored for a later packet whose live resolution failed (the
    /// CDN-rotation fix from Bug 24 — must keep working).
    #[test]
    fn layer0_restores_same_process_after_resolver_miss() {
        let mut cache = AttrCache::new();
        cache.record_success(
            "1.2.3.4",
            443,
            Some("cdn.example.com"),
            &proc_info("firefox"),
            1000,
        );

        let restored = cache.restore(
            core_types::ProcessOrigin::Unresolved,
            "1.2.3.4",
            443,
            None,
            false,
            1100,
        );
        assert_eq!(
            restored.map(|c| c.process_name),
            Some("firefox".to_string()),
            "same-process restore must keep working"
        );

        // Domain fallback for a rotated CDN IP.
        let restored = cache.restore(
            core_types::ProcessOrigin::Unresolved,
            "5.6.7.8",
            443,
            Some("cdn.example.com"),
            false,
            1200,
        );
        assert_eq!(
            restored.map(|c| c.process_name),
            Some("firefox".to_string()),
            "domain-cache restore must keep working"
        );
    }

    /// REGRESSION (misattribution): two DIFFERENT processes reaching the same
    /// `(dst_ip, dst_port)` make the key ambiguous. A third packet whose live
    /// resolution fails must NOT be attributed to either process — the cache
    /// cannot know which of the two it belongs to. Before the fix the cache
    /// happily returned whichever process resolved last, producing confident
    /// wrong process names (e.g. every local app sharing one DNS resolver,
    /// NTP server, or any anycast CDN endpoint).
    #[test]
    fn layer0_does_not_restore_when_second_process_shares_destination() {
        let mut cache = AttrCache::new();
        cache.record_success("8.8.8.8", 53, None, &proc_info("curl"), 1000);
        cache.record_success("8.8.8.8", 53, None, &proc_info("chrome"), 1100);

        let restored = cache.restore(
            core_types::ProcessOrigin::Unresolved,
            "8.8.8.8",
            53,
            None,
            false,
            1200,
        );
        assert_eq!(
            restored, None,
            "destination shared by two processes is ambiguous — must restore nothing"
        );
    }

    /// Same requirement for the domain-keyed cache.
    #[test]
    fn layer0_domain_cache_does_not_restore_when_shared() {
        let mut cache = AttrCache::new();
        cache.record_success(
            "1.1.1.1",
            443,
            Some("shared.example.com"),
            &proc_info("firefox"),
            1000,
        );
        cache.record_success(
            "2.2.2.2",
            443,
            Some("shared.example.com"),
            &proc_info("chromium"),
            1100,
        );

        // IP keys are distinct, so IP restore works — but the shared DOMAIN
        // key must not restore for a fresh unknown IP.
        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "3.3.3.3",
                443,
                Some("shared.example.com"),
                false,
                1200
            ),
            None,
            "domain shared by two processes is ambiguous — must restore nothing"
        );
        // The single-process IP keys still restore.
        assert_eq!(
            cache
                .restore(
                    core_types::ProcessOrigin::Unresolved,
                    "1.1.1.1",
                    443,
                    None,
                    false,
                    1200
                )
                .map(|c| c.process_name),
            Some("firefox".to_string())
        );
    }

    /// A different pid under the same program name is still a different
    /// owner (recycled ephemeral port). The key must poison, not accept the
    /// second process's name.
    #[test]
    fn layer0_poisons_on_different_pid_even_with_the_same_name() {
        let mut cache = AttrCache::new();
        cache.record_success(
            "1.2.3.4",
            443,
            Some("cdn.example.com"),
            &proc_info_full("worker", "/usr/bin/worker", 100),
            1000,
        );
        cache.record_success(
            "1.2.3.4",
            443,
            Some("cdn.example.com"),
            &proc_info_full("worker", "/usr/bin/worker", 200),
            1100,
        );

        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "1.2.3.4",
                443,
                None,
                false,
                1200
            ),
            None,
            "two pids on one destination must not restore either identity"
        );
    }

    /// The same name from a different executable is also ambiguous.
    #[test]
    fn layer0_poisons_on_different_exe() {
        let mut cache = AttrCache::new();
        cache.record_success(
            "1.2.3.4",
            443,
            None,
            &proc_info_full("python", "/usr/bin/python3.12", 100),
            1000,
        );
        cache.record_success(
            "1.2.3.4",
            443,
            None,
            &proc_info_full("python", "/opt/venv/bin/python", 200),
            1100,
        );

        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "1.2.3.4",
                443,
                None,
                false,
                1200
            ),
            None
        );
    }

    /// A poisoned key must stay poisoned for the rest of the TTL instead of
    /// being removed and refilled by the next successful resolution.
    #[test]
    fn layer0_poisoned_key_stays_poisoned_for_ttl() {
        let mut cache = AttrCache::new();
        cache.record_success("8.8.8.8", 53, None, &proc_info("curl"), 1000);
        cache.record_success("8.8.8.8", 53, None, &proc_info("chrome"), 1100);
        // A later success for either process must not re-arm the key.
        cache.record_success("8.8.8.8", 53, None, &proc_info("curl"), 1200);
        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "8.8.8.8",
                53,
                None,
                false,
                1300
            ),
            None,
            "poisoned key must survive the TTL window"
        );

        // The poison lasts until the last conflicting observation would have
        // expired — that one was recorded at 1100.
        let poison_ends = 1100 + PROC_ATTR_TTL_SECS;
        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "8.8.8.8",
                53,
                None,
                false,
                poison_ends - 1
            ),
            None,
            "still ambiguous one second before the window closes"
        );

        // After the TTL window the key re-arms normally.
        let rearm = poison_ends + 20;
        cache.record_success("8.8.8.8", 53, None, &proc_info("dig"), rearm);
        assert_eq!(
            cache
                .restore(
                    core_types::ProcessOrigin::Unresolved,
                    "8.8.8.8",
                    53,
                    None,
                    false,
                    rearm + 10
                )
                .map(|c| c.process_name),
            Some("dig".to_string())
        );
    }

    /// On an anycast address the in-band `(domain, port)` key is the stronger
    /// identity: prefer it over the IP key.
    #[test]
    fn layer0_restore_prefers_domain_key_when_in_band() {
        let mut cache = AttrCache::new();
        // Same IP served two names by two apps.
        cache.record_success(
            "203.0.113.7",
            443,
            Some("a.example"),
            &proc_info("app-a"),
            1000,
        );
        cache.record_success(
            "203.0.113.7",
            443,
            Some("b.example"),
            &proc_info("app-b"),
            1000,
        );

        let restored = cache.restore(
            core_types::ProcessOrigin::Unresolved,
            "203.0.113.7",
            443,
            Some("a.example"),
            true,
            1100,
        );
        assert_eq!(
            restored.map(|c| c.process_name),
            Some("app-a".to_string()),
            "in-band domain must select the binding that observed it"
        );
    }

    /// REGRESSION (misattribution): when the packet carries a name, only the
    /// binding observed for that `(domain, port)` may name its process. The
    /// IP key covers every app that ever reached the address, so falling back
    /// to it hands the flow another app's identity on a shared CDN IP.
    #[test]
    fn layer0_in_band_domain_never_falls_back_to_the_ip_key() {
        let mut cache = AttrCache::new();
        cache.record_success("203.0.113.7", 443, None, &proc_info("app-a"), 1000);
        cache.record_success(
            "203.0.113.7",
            443,
            Some("a.example"),
            &proc_info("app-a"),
            1000,
        );

        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "203.0.113.7",
                443,
                Some("other.example"),
                true,
                1100
            ),
            None,
            "an in-band name with no binding must not borrow the IP owner"
        );

        // Without a name there is nothing better than the IP key.
        assert_eq!(
            cache
                .restore(
                    core_types::ProcessOrigin::Unresolved,
                    "203.0.113.7",
                    443,
                    None,
                    true,
                    1100
                )
                .map(|c| c.process_name),
            Some("app-a".to_string())
        );
    }

    /// Ambiguity is a property of the live TTL window, not forever: after the
    /// entries expire the key can be re-armed by a new successful resolution.
    #[test]
    fn layer0_key_re_arms_after_expiry() {
        let mut cache = AttrCache::new();
        cache.record_success("8.8.8.8", 53, None, &proc_info("curl"), 1000);
        cache.record_success("8.8.8.8", 53, None, &proc_info("chrome"), 1100);
        // Both entries — and the poison covering them — expire 15 min after
        // the newest observation.
        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Unresolved,
                "8.8.8.8",
                53,
                None,
                false,
                1100 + PROC_ATTR_TTL_SECS + 10
            ),
            None
        );
        // A fresh single-process success re-arms the key.
        cache.record_success(
            "8.8.8.8",
            53,
            None,
            &proc_info("dig"),
            1100 + PROC_ATTR_TTL_SECS + 20,
        );
        assert_eq!(
            cache
                .restore(
                    core_types::ProcessOrigin::Unresolved,
                    "8.8.8.8",
                    53,
                    None,
                    false,
                    1100 + PROC_ATTR_TTL_SECS + 30
                )
                .map(|c| c.process_name),
            Some("dig".to_string())
        );
    }

    /// REGRESSION (misattribution): a kernel-owned flow has no user-space
    /// owner. Lending it an app identity from the destination cache would let
    /// kernel traffic (NFS on :2049, cifs on :445) match that app's
    /// Allow/Route/Deny rule before the kernel allowance runs.
    #[test]
    fn layer0_does_not_restore_onto_a_kernel_owned_flow() {
        let mut cache = AttrCache::new();
        cache.record_success("192.168.7.18", 2049, None, &proc_info("mount.nfs"), 1000);

        assert_eq!(
            cache.restore(
                core_types::ProcessOrigin::Kernel,
                "192.168.7.18",
                2049,
                None,
                false,
                1100
            ),
            None,
            "kernel-owned traffic must not borrow a user-space identity"
        );

        // The baseline is unchanged: an unresolved flow may still reuse the
        // last proven owner of the destination.
        assert_eq!(
            cache
                .restore(
                    core_types::ProcessOrigin::Unresolved,
                    "192.168.7.18",
                    2049,
                    None,
                    false,
                    1100
                )
                .map(|c| c.process_name),
            Some("mount.nfs".to_string())
        );
    }

    /// The guard must hold at the call site too, not only inside `AttrCache`:
    /// the classifier's origin is what reaches `decide`, and a seeded cache
    /// would otherwise rename the flow before the registrar sees it.
    #[test]
    fn kernel_owned_packet_does_not_borrow_a_cached_app_identity() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Kernel,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "192.168.240.112".into(),
            source_port: 55988,
            destination_ip: "192.168.7.18".into(),
            destination_port: 2049,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: true,
        };
        let mut processor = NfqueueProcessor {
            queue: Queue::open().expect("open netlink socket"),
            classifier: FakeClassifier { result: flow },
            registrar: CapturingRegistrar { flow: None },
            dns_cache: SniDnsCache::new(),
            decided: HashMap::new(),
            attr_cache: AttrCache::new(),
        };
        processor.attr_cache.record_success(
            "192.168.7.18",
            2049,
            None,
            &proc_info("mount.nfs"),
            900,
        );

        let mut pkt = tcp_packet("192.168.240.112", 55988, "192.168.7.18", 2049);
        pkt.forwarded = false;
        let _ = processor.decide(&pkt, 1000);

        let seen = processor
            .registrar
            .flow
            .as_ref()
            .expect("the flow must reach the registrar");
        assert_eq!(
            seen.process_name, None,
            "cached app identity must not be attached to kernel-owned traffic"
        );
        assert_eq!(seen.process_origin, core_types::ProcessOrigin::Kernel);
    }

    fn build_ipv4_tcp(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let payload = b"hello";
        let mut buf = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .tcp(src_port, dst_port, 0, 65535)
            .write(&mut buf, payload)
            .unwrap();
        // NFQUEUE delivers the IP layer, so strip Ethernet (there is none here).
        buf
    }

    fn build_ipv4_udp(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let payload = b"hi";
        let mut buf = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .udp(src_port, dst_port)
            .write(&mut buf, payload)
            .unwrap();
        buf
    }

    #[test]
    fn parses_ipv4_tcp_packet() {
        let raw = build_ipv4_tcp([10, 0, 0, 1], [1, 1, 1, 1], 54321, 443);
        let pkt = parse_raw_packet(&raw).expect("parsed");
        assert_eq!(pkt.src_ip, "10.0.0.1");
        assert_eq!(pkt.dst_ip, "1.1.1.1");
        assert_eq!(pkt.src_port, 54321);
        assert_eq!(pkt.dst_port, 443);
        assert_eq!(pkt.protocol, TransportProtocol::Tcp);
    }

    #[test]
    fn parses_ipv4_udp_non_quic() {
        let raw = build_ipv4_udp([192, 168, 1, 1], [8, 8, 8, 8], 12345, 53);
        let pkt = parse_raw_packet(&raw).expect("parsed");
        assert_eq!(pkt.protocol, TransportProtocol::Udp);
        assert_eq!(pkt.dst_port, 53);
    }

    #[test]
    fn udp_port_443_detected_as_quic() {
        let raw = build_ipv4_udp([10, 0, 0, 2], [1, 1, 1, 1], 55000, 443);
        let pkt = parse_raw_packet(&raw).expect("parsed");
        assert_eq!(pkt.protocol, TransportProtocol::Quic);
    }

    #[test]
    fn malformed_payload_returns_none() {
        assert!(parse_raw_packet(&[0xde, 0xad, 0xbe, 0xef]).is_none());
        assert!(parse_raw_packet(&[]).is_none());
    }

    /// Build a minimal TLS ClientHello TCP payload with the given SNI hostname.
    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let name_len = sni_bytes.len() as u16;
        // SNI extension data: list_len(u16) + entry_type(u8) + name_len(u16) + name
        let sni_ext_data_len = (2 + 1 + 2 + sni_bytes.len()) as u16;
        // Full extension wire size: type(2) + len(2) + data
        let sni_ext_total = 4 + sni_ext_data_len as usize;
        // Minimal ClientHello body: version(2) + random(32) + session_id_len(1) +
        // cipher_suites_len(2) + cipher_suite(2) + compression_len(1) + null(1) +
        // extensions_len(2) + SNI extension
        let hello_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + sni_ext_total;
        // TLS record length: handshake_type(1) + handshake_len(3) + body
        let record_len = (1 + 3 + hello_body_len) as u16;

        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x16, 0x03, 0x01]); // TLS record header
        buf.extend_from_slice(&record_len.to_be_bytes());
        buf.push(0x01); // handshake type: ClientHello
        buf.push(0x00);
        buf.extend_from_slice(&(hello_body_len as u16).to_be_bytes());
        buf.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        buf.extend_from_slice(&[0u8; 32]); // random
        buf.push(0x00); // session_id_len = 0
        buf.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // cipher_suites
        buf.extend_from_slice(&[0x01, 0x00]); // compression: null
        buf.extend_from_slice(&(sni_ext_total as u16).to_be_bytes()); // extensions_len
        buf.extend_from_slice(&[0x00, 0x00]); // SNI extension type
        buf.extend_from_slice(&sni_ext_data_len.to_be_bytes());
        buf.extend_from_slice(&(1 + 2 + name_len).to_be_bytes()); // SNI list_len
        buf.push(0x00); // entry type: host_name
        buf.extend_from_slice(&name_len.to_be_bytes());
        buf.extend_from_slice(sni_bytes);
        buf
    }

    #[test]
    fn sni_extracted_from_tls_client_hello() {
        let hello = build_tls_client_hello("example.com");
        assert_eq!(extract_tls_sni(&hello), Some("example.com".to_string()));
    }

    #[test]
    fn sni_not_present_in_non_tls_payload() {
        assert_eq!(extract_tls_sni(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(extract_tls_sni(&[]), None);
    }

    // ----- HTTP Host header extraction (the `curl google.com` fallback) -----

    #[test]
    fn http_host_extracted_from_get_request() {
        let payload = b"GET / HTTP/1.1\r\nHost: google.com\r\nUser-Agent: curl/8.0\r\n\r\n";
        assert_eq!(extract_http_host(payload), Some("google.com".to_string()));
    }

    #[test]
    fn http_host_extracted_case_insensitive() {
        // Header names are case-insensitive per RFC 7230 §3.2.
        let payload = b"GET / HTTP/1.1\r\nHOST: Example.COM\r\n\r\n";
        assert_eq!(extract_http_host(payload), Some("example.com".to_string()));
    }

    #[test]
    fn http_host_strips_port_suffix() {
        // Hosts with explicit port — what we want in the rule is the host,
        // not the host:port pair. Otherwise wildcard rules `*.example.com`
        // wouldn't match a flow with `Host: api.example.com:8080`.
        let payload = b"POST / HTTP/1.1\r\nHost: api.example.com:8080\r\n\r\n";
        assert_eq!(
            extract_http_host(payload),
            Some("api.example.com".to_string())
        );
    }

    #[test]
    fn http_host_strips_ipv6_bracket_port() {
        let payload = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n";
        assert_eq!(extract_http_host(payload), Some("2001:db8::1".to_string()));
    }

    #[test]
    fn http_host_returns_none_for_non_http_payload() {
        // Random TCP payload that happens to contain `\r\nHost:` bytes by
        // coincidence — must NOT be picked up as an HTTP host. The early
        // method-prefix check is what prevents the false positive.
        assert_eq!(
            extract_http_host(b"\x00\x01\x02\r\nHost: tricked.com\r\n\x05"),
            None
        );
    }

    #[test]
    fn http_host_returns_none_for_tls_payload() {
        // TLS ClientHello shouldn't accidentally match as HTTP.
        let hello = build_tls_client_hello("example.com");
        assert_eq!(extract_http_host(&hello), None);
    }

    #[test]
    fn http_host_returns_none_when_header_missing() {
        // Malformed HTTP/1.0 request with no Host header is still legal
        // for HTTP/1.0 — we just have no domain to report.
        let payload = b"GET / HTTP/1.0\r\nUser-Agent: weird\r\n\r\n";
        assert_eq!(extract_http_host(payload), None);
    }

    #[test]
    fn http_host_rejects_non_hostname_garbage() {
        // Defensive: if a malicious client sends `Host: <huge binary blob>`
        // we shouldn't treat that as a domain. The `looks_like_host_value`
        // guard rejects anything outside the host-character set.
        let mut payload = b"GET / HTTP/1.1\r\nHost: ".to_vec();
        payload.extend_from_slice(&[0xff; 16]);
        payload.extend_from_slice(b"\r\n\r\n");
        assert_eq!(extract_http_host(&payload), None);
    }

    #[test]
    fn http_host_handles_multiple_headers_before_host() {
        // Real curl puts `User-Agent` and `Accept` before `Host` only some
        // of the time, but we should find Host regardless of position.
        let payload =
            b"GET /path HTTP/1.1\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nHost: example.org\r\n\r\n";
        assert_eq!(extract_http_host(payload), Some("example.org".to_string()));
    }

    #[test]
    fn http_host_truncated_payload_returns_none_safely() {
        // Don't panic on a payload that ends mid-Host-header.
        let payload = b"GET / HTTP/1.1\r\nHost: example.com"; // no CRLF after value
                                                              // We accept the unfinished value — it's still useful information.
        assert_eq!(extract_http_host(payload), Some("example.com".to_string()));
    }

    #[test]
    fn http_connect_method_extracts_host() {
        // HTTPS proxies negotiate via CONNECT; the request line carries
        // `CONNECT host:port HTTP/1.1`. The Host header is still present
        // and that's what we extract (we don't need the request line).
        let payload = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        assert_eq!(extract_http_host(payload), Some("example.com".to_string()));
    }

    #[test]
    fn parsed_tcp_packet_with_http_request_populates_sni_hint_with_host() {
        // End-to-end: a parsed TCP packet whose payload is a plaintext
        // HTTP GET request should expose the Host as `sni_hint`.
        // (Field name `sni_hint` is historical — it now holds any extracted
        // domain hint, SNI *or* HTTP Host.)
        let body = b"GET / HTTP/1.1\r\nHost: google.com\r\nUser-Agent: curl/8\r\n\r\n";
        let mut buf = Vec::new();
        PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64)
            .tcp(54321, 80, 0, 65535)
            .write(&mut buf, body)
            .unwrap();
        let pkt = parse_raw_packet(&buf).expect("parsed");
        assert_eq!(pkt.sni_hint.as_deref(), Some("google.com"));
    }

    #[test]
    fn tcp_packet_with_tls_hello_populates_sni_hint() {
        let hello = build_tls_client_hello("secure.example.org");
        let mut buf = Vec::new();
        PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64)
            .tcp(54321, 443, 0, 65535)
            .write(&mut buf, &hello)
            .unwrap();
        let pkt = parse_raw_packet(&buf).expect("parsed");
        assert_eq!(pkt.sni_hint.as_deref(), Some("secure.example.org"));
    }

    #[test]
    fn tcp_packet_without_tls_has_no_sni_hint() {
        let raw = build_ipv4_tcp([10, 0, 0, 1], [1, 1, 1, 1], 54321, 443);
        let pkt = parse_raw_packet(&raw).expect("parsed");
        assert_eq!(pkt.sni_hint, None);
    }

    #[test]
    fn loopback_includes_ipv4_mapped_127() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("127.42.3.4"));
        assert!(is_loopback("::1"));
        assert!(is_loopback("::ffff:127.0.0.1"));
        assert!(is_loopback("::ffff:127.255.0.1"));
        assert!(!is_loopback("10.0.0.1"));
        assert!(!is_loopback("::ffff:8.8.8.8"));
        assert!(!is_loopback("2001:db8::1"));
    }

    #[test]
    fn transient_error_detection() {
        use std::io::ErrorKind;
        // ENOENT is NOT transient — it's a queue-invalidated error that
        // requires re-applying nftables and reopening the socket.
        assert!(!is_transient_netlink_error(
            &std::io::Error::from_raw_os_error(2)
        ));
        assert!(is_queue_invalidated_error(
            &std::io::Error::from_raw_os_error(2)
        ));
        // EINTR — signal interrupt (truly transient)
        assert!(is_transient_netlink_error(&std::io::Error::new(
            ErrorKind::Interrupted,
            "interrupted"
        )));
        // ENOBUFS — kernel queue overflow (truly transient)
        assert!(is_transient_netlink_error(
            &std::io::Error::from_raw_os_error(105)
        ));
        // EAGAIN / EWOULDBLOCK (truly transient)
        assert!(is_transient_netlink_error(&std::io::Error::new(
            ErrorKind::WouldBlock,
            "would block"
        )));
        // EBADF — fatal, should kill the loop
        assert!(!is_transient_netlink_error(
            &std::io::Error::from_raw_os_error(9)
        ));
        assert!(!is_queue_invalidated_error(
            &std::io::Error::from_raw_os_error(9)
        ));
        // ECONNREFUSED — fatal
        assert!(!is_transient_netlink_error(
            &std::io::Error::from_raw_os_error(111)
        ));
    }
}
