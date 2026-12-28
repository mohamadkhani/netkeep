use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use core_types::TransportProtocol;
use metrics::{counter, histogram};

use crate::diag;
use crate::sock_diag;
use crate::{ProcessInfo, ProcessLookup, ProcessResolver, SocketTracker};

/// Real ProcessResolver: (src_ip, src_port, protocol) → ProcessInfo.
///
/// Lookup pipeline:
///   0. eBPF socket tracker → PID + UID (instant, no /proc race at all).
///   1. Per-socket cache hit — successful resolutions are cached for 60 s.
///   2. SOCK_DIAG netlink → inode + uid (kernel socket table, no /proc race).
///   3. /proc/net/{tcp,tcp6,udp,udp6} → inode + uid (with retry delays).
///   4. /proc/*/fd/ scan → pid (UID-filtered first pass, full fallback).
///   5. `ss` fallback if inode lookup or fd scan fails.
///   6. /proc/<pid>/exe → full path + basename name.
///   7. Name fixup: shell wrappers → parent, electron/AppRun → cmdline/env.
///   8. `pacman -Qo <exe>` → app_name (Arch Linux, cached per exe path).
pub struct ProcProcessResolver {
    /// Per-socket ProcessInfo cache keyed by (src_ip, src_port, protocol).
    cache: Mutex<HashMap<SocketKey, CachedEntry>>,
    /// Pacman owner cache keyed by exe path. Stores `None` for paths not
    /// owned by any package to avoid repeated subprocess invocations.
    pacman_cache: Mutex<HashMap<String, Option<String>>>,
    /// Optional eBPF socket tracker for instant PID resolution.
    /// When available, checked before SOCK_DIAG — eliminates TOCTOU races.
    sock_tracker: Option<Arc<dyn SocketTracker>>,
}

#[derive(Hash, Eq, PartialEq, Clone, Copy)]
struct SocketKey {
    ip: IpAddr,
    port: u16,
    protocol: TransportProtocol,
}

#[derive(Clone)]
struct CachedEntry {
    name: String,
    exe: Option<String>,
    app_name: Option<String>,
    /// PID the entry was resolved for. Used to detect port reuse: when the
    /// eBPF tracker reports a different PID than the cached entry's, the
    /// entry is stale (the kernel recycled the ephemeral port to another
    /// process) and must not be served.
    pid: Option<u32>,
    inserted_at: Instant,
}

/// How long a resolved `(src_ip, src_port, protocol)` mapping stays in cache.
const CACHE_TTL: Duration = Duration::from_secs(60);
/// Cap on socket cache size.
const CACHE_MAX: usize = 4096;
/// Cap on pacman cache size (one entry per unique binary on the system).
const PACMAN_CACHE_MAX: usize = 1024;

impl ProcProcessResolver {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            pacman_cache: Mutex::new(HashMap::new()),
            sock_tracker: None,
        }
    }

    /// Create a resolver with an eBPF socket tracker for instant PID lookup.
    pub fn with_sock_tracker(tracker: Arc<dyn SocketTracker>) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            pacman_cache: Mutex::new(HashMap::new()),
            sock_tracker: Some(tracker),
        }
    }

    /// Find the PID that owns the socket:
    ///   0. eBPF socket tracker (instant, no /proc race at all).
    ///   1. SOCK_DIAG netlink (kernel socket table, no /proc race).
    ///   2. /proc/net + /proc/*/fd scan with retries.
    ///   3. `ss` command fallback if both paths miss the inode or fd scan.
    fn find_pid(&self, ip: IpAddr, port: u16, protocol: TransportProtocol) -> PidLookup {
        let proto_str = proto_label(protocol);
        // Step 0: eBPF socket tracker — instant PID lookup from BPF map.
        // The eBPF program captures the PID at socket creation time (TCP SYN_SENT)
        // or at send time (udp_sendmsg), BEFORE the packet reaches NFQUEUE.
        // This eliminates all TOCTOU races.
        if let Some(ref tracker) = self.sock_tracker {
            if let Some(tracked) = tracker.lookup_pid(ip, port, protocol) {
                counter!("netkeep.proc.resolver.ebpf.hits").increment(1);
                diag!(
                    "{proto_str} {ip}:{port} ebpf pid={} src={}",
                    tracked.pid,
                    tracked.source.label()
                );
                return PidLookup::Found(tracked.pid);
            }
            counter!("netkeep.proc.resolver.ebpf.misses").increment(1);
            diag!("{proto_str} {ip}:{port} ebpf miss");
        }

        let inode_uid = sock_diag::query_socket_inode(ip, port, protocol)
            .or_else(|| retry_find_socket(ip, port, protocol));
        if let Some((inode, uid)) = inode_uid {
            diag!("{proto_str} {ip}:{port} inode={inode} uid={uid} src=sockdiag|procnet");
            let (pid, scan_complete) = find_pid_for_inode(inode, Some(uid));
            if let Some(pid) = pid {
                diag!("{proto_str} {ip}:{port} fdpid={pid}");
                return PidLookup::Found(pid);
            }
            // No owner. This is only proof of a kernel socket when two things
            // hold, and guessing without them would label an ordinary app's
            // traffic as kernel: the scan actually reached every process (a
            // permission error produces the same "no owner" observation), and
            // the socket is in a state a kernel service holds.
            let state = socket_state(inode);
            if scan_complete && is_service_state(state) {
                counter!("netkeep.proc.resolver.kernel_socket", "result" => "claimed").increment(1);
                diag!(
                    "{proto_str} {ip}:{port} inode={inode} uid={uid} no /proc owner, \
                     complete scan, service state — kernel-owned socket"
                );
                return PidLookup::Kernel;
            }
            counter!(
                "netkeep.proc.resolver.kernel_socket",
                "result" => if scan_complete { "state" } else { "scan_incomplete" }
            )
            .increment(1);
            diag!(
                "{proto_str} {ip}:{port} inode={inode} uid={uid} no /proc/*/fd owner \
                 (scan_complete={scan_complete} state={state:?}) — trying ss fallback"
            );
        } else {
            diag!("{proto_str} {ip}:{port} no inode via sock-diag — checking the listener");
            // The first packets of an inbound connection arrive before the
            // kernel exposes the accepted socket in the diag table. The
            // listener owns the port already, so it names both the service
            // (a userland daemon) and the kernel-service case: if the listener
            // has no owner, everything it accepts is kernel-owned too.
            match listener_verdict(ip, port, protocol) {
                ListenerVerdict::None => {
                    diag!("{proto_str} {ip}:{port} no listener on this address");
                }
                ListenerVerdict::Unique(listener, listener_uid) => {
                    let (pid, complete) = find_pid_for_inode(listener, Some(listener_uid));
                    if let Some(pid) = pid {
                        diag!("{proto_str} {ip}:{port} fdpid={pid} via listener");
                        return PidLookup::Found(pid);
                    }
                    if complete && is_service_state(socket_state(listener)) {
                        counter!("netkeep.proc.resolver.kernel_socket", "result" => "claimed")
                            .increment(1);
                        diag!(
                            "{proto_str} {ip}:{port} listener inode={listener} has no owner — \
                             kernel-owned service"
                        );
                        return PidLookup::Kernel;
                    }
                }
                ListenerVerdict::Ambiguous(count) => {
                    // Two possible owners mean "not proven". Naming either one
                    // would write a durable rule for the wrong program, and the
                    // `ss` fallback below would be the same guess by another
                    // source. Stop here instead of letting the chain continue.
                    counter!("netkeep.proc.resolver.listener", "result" => "ambiguous")
                        .increment(1);
                    diag!(
                        "{proto_str} {ip}:{port} {count} listeners serve this address — \
                         ambiguous, not attributing"
                    );
                    return PidLookup::Missing;
                }
            }
            diag!("{proto_str} {ip}:{port} no owner via listener — trying ss fallback");
        }
        let ss_pid = try_ss_fallback(ip, port, protocol);
        match ss_pid {
            Some(pid) => {
                diag!("{proto_str} {ip}:{port} ss pid={pid}");
                PidLookup::Found(pid)
            }
            None => {
                diag!("{proto_str} {ip}:{port} UNRESOLVED — all sources missed");
                PidLookup::Missing
            }
        }
    }

    /// Look up the Arch Linux package that owns `exe_path` via `pacman -Qo`.
    /// Result is cached — including `None` for unowned paths.
    fn lookup_pacman(&self, exe_path: &str) -> Option<String> {
        if let Ok(c) = self.pacman_cache.lock() {
            if let Some(cached) = c.get(exe_path) {
                return cached.clone();
            }
        }
        let result = pacman_query_owner(exe_path);
        if let Ok(mut c) = self.pacman_cache.lock() {
            if c.len() >= PACMAN_CACHE_MAX {
                c.clear();
            }
            c.insert(exe_path.to_string(), result.clone());
        }
        result
    }
}

impl Default for ProcProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver for ProcProcessResolver {
    fn lookup(
        &self,
        src_ip: &str,
        src_port: u16,
        protocol: TransportProtocol,
        sk_uid: Option<u32>,
    ) -> ProcessLookup {
        let resolve_start = Instant::now();
        let Some(ip): Option<IpAddr> = src_ip.parse().ok() else {
            return ProcessLookup::Missing;
        };
        let key = SocketKey {
            ip,
            port: src_port,
            protocol,
        };
        let now = Instant::now();
        let proto_str = proto_label(protocol);

        // eBPF tracker first (when available): it is authoritative — it
        // captured the PID at socket-creation time. Consulting the cache
        // before it would hide port reuse (kernel recycling an ephemeral
        // port to a different process within the cache TTL).
        let tracked_pid = if let Some(ref tracker) = self.sock_tracker {
            let tracked = tracker.lookup_pid(ip, src_port, protocol);
            // Cross-check the kernel-reported packet UID against the UID the
            // eBPF hook captured for the socket. A mismatch proves the entry
            // belongs to a different process than the packet's socket —
            // typical for a recycled port reused across users.
            match (&tracked, sk_uid) {
                (Some(t), Some(uid)) if t.uid != uid => {
                    counter!("netkeep.proc.resolver.ebpf.uid_mismatch").increment(1);
                    diag!(
                        "{proto_str} {ip}:{src_port} ebpf uid-mismatch \
                         (entry uid={} vs packet uid={uid}) — entry rejected",
                        t.uid
                    );
                    None
                }
                _ => tracked,
            }
        } else {
            None
        };

        // Cache fast path. The cached mapping is only trustworthy while it
        // is corroborated:
        //   * the tracker reported the SAME pid (socket still alive, same
        //     owner), or
        //   * no tracker is configured at all (TTL-only mode).
        // When a tracker IS configured but has no entry for this socket,
        // the (ip, port) may have been recycled to another process whose
        // eBPF entry was evicted — the TTL cache cannot tell. Fall through
        // to a live lookup (SOCK_DIAG succeeds for still-alive sockets, so
        // this costs nothing in the common case).
        let tracker_configured = self.sock_tracker.is_some();
        if let Ok(cache) = self.cache.lock() {
            if let Some(entry) = cache.get(&key) {
                let pid_matches = match (tracked_pid.as_ref(), entry.pid) {
                    (Some(tracked), Some(cached)) => tracked.pid == cached,
                    (None, _) if tracker_configured => false,
                    _ => true,
                };
                if pid_matches && now.duration_since(entry.inserted_at) < CACHE_TTL {
                    counter!("netkeep.proc.resolver.cache.hits").increment(1);
                    diag!(
                        "{proto_str} {ip}:{src_port} cache-hit name={:?} pid={:?} \
                         ebpf_pid={:?} age_ms={}",
                        entry.name,
                        entry.pid,
                        tracked_pid.as_ref().map(|t| t.pid),
                        now.duration_since(entry.inserted_at).as_millis()
                    );
                    histogram!("netkeep.proc.resolver.resolve.duration")
                        .record(resolve_start.elapsed().as_secs_f64());
                    return ProcessLookup::Found(ProcessInfo {
                        name: entry.name.clone(),
                        exe: entry.exe.clone(),
                        pid: entry.pid,
                        app_name: entry.app_name.clone(),
                    });
                }
                counter!("netkeep.proc.resolver.cache.stale_pid").increment(1);
                diag!(
                    "{proto_str} {ip}:{src_port} cache-stale-pid cached={:?} \
                     ebpf_pid={:?} — bypassing cache",
                    entry.pid,
                    tracked_pid.as_ref().map(|t| t.pid)
                );
            }
        }

        counter!("netkeep.proc.resolver.cache.misses").increment(1);

        let pid = match tracked_pid {
            Some(ref tracked) => {
                counter!("netkeep.proc.resolver.ebpf.hits").increment(1);
                tracked.pid
            }
            None => match self.find_pid(ip, src_port, protocol) {
                PidLookup::Found(pid) => pid,
                PidLookup::Kernel => return ProcessLookup::KernelOwned,
                PidLookup::Missing => return ProcessLookup::Missing,
            },
        };

        // Read exe: full path first, fall back to comm. When the process
        // already exited (short-lived CLI raced the resolver), both /proc
        // reads fail — the eBPF hook-time comm is the only surviving name.
        let exe_path = read_exe_path(pid);
        let Some(raw_name) = exe_path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|n| n.to_string_lossy().to_string())
            .or_else(|| read_comm(pid))
            .or_else(|| {
                tracked_pid
                    .as_ref()
                    .map(|t| t.comm.clone())
                    .filter(|c| !c.is_empty())
            })
        else {
            return ProcessLookup::Missing;
        };

        // Name fixup: shell wrappers → parent, electron → cmdline / env.
        let name = if raw_name.len() <= 1
            || matches!(raw_name.as_str(), "sh" | "bash" | "dash" | "zsh" | "fish")
        {
            read_ppid(pid)
                .and_then(read_exe_basename)
                .unwrap_or(raw_name)
        } else if matches!(raw_name.as_str(), "electron" | "AppRun") {
            // Resolution order for generic Electron/AppImage names:
            //   1. Own cmdline — path before "resources/" gives the app dir name.
            //   2. Parent cmdline — utility subprocesses inherit parent's app path.
            //   3. APPIMAGE env var — set by AppImage runtime for all child procs.
            //   4. Parent exe basename — last resort, filtered for generic names.
            app_name_from_electron_cmdline(pid)
                .or_else(|| read_ppid(pid).and_then(app_name_from_electron_cmdline))
                .or_else(|| app_name_from_environ(pid))
                .or_else(|| {
                    read_ppid(pid).and_then(read_exe_basename).filter(|n| {
                        !matches!(
                            n.as_str(),
                            "electron" | "AppRun" | "sh" | "bash" | "dash" | "zsh" | "fish"
                        )
                    })
                })
                .unwrap_or(raw_name)
        } else {
            raw_name
        };

        // Pacman lookup (Arch Linux only; graceful no-op otherwise).
        let app_name = exe_path.as_deref().and_then(|p| self.lookup_pacman(p));
        // Suppress app_name when it equals name — no value in duplicating it.
        let app_name = app_name.filter(|a| a != &name);

        let info = ProcessInfo {
            name,
            exe: exe_path,
            pid: Some(pid),
            app_name,
        };

        diag!(
            "{proto_str} {ip}:{src_port} resolved pid={pid} name={:?} exe={:?} \
             via={:?}",
            info.name,
            info.exe,
            tracked_pid
                .as_ref()
                .map(|t| t.source.label())
                .unwrap_or("proc")
        );

        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= CACHE_MAX {
                cache.retain(|_, v| now.duration_since(v.inserted_at) < CACHE_TTL);
            }
            cache.insert(
                key,
                CachedEntry {
                    name: info.name.clone(),
                    exe: info.exe.clone(),
                    app_name: info.app_name.clone(),
                    pid: Some(pid),
                    inserted_at: now,
                },
            );
        }

        histogram!("netkeep.proc.resolver.resolve.duration")
            .record(resolve_start.elapsed().as_secs_f64());
        ProcessLookup::Found(info)
    }
}

/// Result of the "which PID owns this socket" search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidLookup {
    Found(u32),
    /// No process owns the socket and every process was scanned successfully.
    Kernel,
    /// No answer: the socket may not exist yet, or the scan could not see it.
    Missing,
}

// ---------------------------------------------------------------------------
// `ss` fallback (SOCK_DIAG via iproute2)
// ---------------------------------------------------------------------------

/// Short protocol label for diag lines.
fn proto_label(protocol: TransportProtocol) -> &'static str {
    match protocol {
        TransportProtocol::Tcp => "tcp",
        TransportProtocol::Udp => "udp",
        TransportProtocol::Quic => "quic",
        TransportProtocol::Other => "other",
    }
}

/// Try `ss -Hnp -{t|u} src :<port>` to find the pid owning the socket.
///
/// `ss` uses the kernel's SOCK_DIAG netlink interface internally, which can
/// produce results in cases where reading `/proc/net/tcp` races.  This is a
/// last-resort call only made after all `/proc/net` retries have failed, so
/// its ~1 ms subprocess latency is acceptable.  Returns `None` immediately if
/// `ss` is not installed or reports an error.
fn try_ss_fallback(ip: IpAddr, port: u16, protocol: TransportProtocol) -> Option<u32> {
    let proto_flag = if matches!(protocol, TransportProtocol::Udp | TransportProtocol::Quic) {
        "-u"
    } else {
        "-t"
    };
    let output = std::process::Command::new("ss")
        .args(["-Hnp", proto_flag, &format!("src :{port}")])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // ss -H columns: State Recv-Q Send-Q Local Peer [Process]
        if fields.len() < 6 {
            continue;
        }
        if !ss_local_matches(fields[3], ip, port) {
            continue;
        }
        if let Some(pid) = extract_pid_from_ss_line(line) {
            return Some(pid);
        }
    }
    None
}

/// Return true if `addr` (as printed by `ss`) matches the given IP and port.
/// Handles IPv4 (`1.2.3.4:port`), IPv6 (`[::1]:port`), and IPv4-mapped forms.
fn ss_local_matches(addr: &str, ip: IpAddr, port: u16) -> bool {
    let Some(colon) = addr.rfind(':') else {
        return false;
    };
    let port_str = port.to_string();
    if addr[colon + 1..] != port_str {
        return false;
    }
    let addr_part = addr[..colon].trim_matches('[').trim_matches(']');
    match (ip, addr_part.parse::<IpAddr>().ok()) {
        (IpAddr::V4(a), Some(IpAddr::V4(b))) => a == b,
        (IpAddr::V6(a), Some(IpAddr::V6(b))) => a == b,
        (IpAddr::V4(a), Some(IpAddr::V6(b))) => b.to_ipv4_mapped() == Some(a),
        (IpAddr::V6(a), Some(IpAddr::V4(b))) => a.to_ipv4_mapped() == Some(b),
        _ => addr_part == ip.to_string(),
    }
}

/// Extract `pid=N` from an `ss -p` users field like `users:(("curl",pid=1234,fd=3))`.
fn extract_pid_from_ss_line(line: &str) -> Option<u32> {
    let start = line.find("pid=")? + 4;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

// ---------------------------------------------------------------------------
// Pacman lookup (Arch Linux)
// ---------------------------------------------------------------------------

/// Ask pacman which package owns `exe_path`.
/// Returns `None` if pacman is not available, the path is unowned, or the
/// command fails for any reason.
fn pacman_query_owner(exe_path: &str) -> Option<String> {
    let output = std::process::Command::new("pacman")
        .args(["-Qo", "--", exe_path])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    // e.g. "/usr/bin/curl is owned by curl 8.7.1-1\n"
    let s = String::from_utf8_lossy(&output.stdout);
    let after_by = s.split(" owned by ").nth(1)?;
    Some(after_by.split_whitespace().next()?.to_string())
}

/// Try to find the socket (inode, uid) with up to 4 attempts and increasing delays.
///
/// Only the first SYN of each new connection reaches NFQUEUE (subsequent packets
/// are fast-pathed by `ct state established,related accept`), so blocking the
/// NFQUEUE thread here is acceptable — 60 ms worst-case latency on one new
/// connection is far better than showing "unknown" in the dialog.
/// Delays chosen to cover:
///   - 0 ms  : socket already in /proc/net (most apps)
///   - 5 ms  : slight kernel lag (typical for busy desktops)
///   - 15 ms : slower app startup (Electron, .NET, throne relay)
///   - 40 ms : worst-case race (JVM, sandbox wrappers)
fn retry_find_socket(ip: IpAddr, port: u16, protocol: TransportProtocol) -> Option<(u64, u32)> {
    const DELAYS_MS: [u64; 4] = [0, 5, 15, 40];
    for (attempt, &delay) in DELAYS_MS.iter().enumerate() {
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        if let Some(result) = find_socket_inode(ip, port, protocol) {
            if attempt > 0 {
                eprintln!(
                    "proc_resolver: found socket after {} retries (delay={}ms)",
                    attempt, delay
                );
            }
            return Some(result);
        }
    }
    None
}

/// Find (inode, uid) from /proc/net/{tcp,tcp6,udp,udp6}.
///
/// For UDP, also tries a port-only match as a fallback because UDP sockets
/// not explicitly bound to a specific interface appear as `0.0.0.0:PORT`
/// in /proc/net/udp even though the outgoing packet carries a real source IP.
///
/// Both the IPv4 and the IPv6 tables are checked for any source IP because
/// modern applications frequently use `AF_INET6` sockets with `IPV6_V6ONLY=0`.
/// When such a socket connects to an IPv4 address the kernel records the entry
/// in `/proc/net/tcp6` as `::ffff:a.b.c.d`, so an IPv4-only or IPv6-only
/// lookup would miss it.
fn find_socket_inode(
    src_ip: IpAddr,
    src_port: u16,
    protocol: TransportProtocol,
) -> Option<(u64, u32)> {
    let is_udp = matches!(protocol, TransportProtocol::Udp | TransportProtocol::Quic);

    // Always check both address families: many applications use AF_INET6
    // sockets even for IPv4 destinations (::ffff: mapped form in tcp6/udp6).
    let files: &[&str] = if is_udp {
        match src_ip {
            IpAddr::V4(_) => &["/proc/net/udp", "/proc/net/udp6"],
            IpAddr::V6(_) => &["/proc/net/udp6", "/proc/net/udp"],
        }
    } else {
        match src_ip {
            IpAddr::V4(_) => &["/proc/net/tcp", "/proc/net/tcp6"],
            IpAddr::V6(_) => &["/proc/net/tcp6", "/proc/net/tcp"],
        }
    };

    // Pass 1: exact (ip, port) match.
    for path in files {
        if let Ok(content) = fs::read_to_string(path) {
            if let Some(r) = parse_proc_net(&content, src_ip, src_port) {
                return Some(r);
            }
        }
    }

    // Pass 2 (UDP only): port-only match for wildcard-bound (0.0.0.0) sockets.
    if is_udp {
        for path in files {
            if let Ok(content) = fs::read_to_string(path) {
                if let Some(r) = parse_proc_net_port_only(&content, src_port) {
                    return Some(r);
                }
            }
        }
    }

    None
}

/// Parse /proc/net/tcp[6] or /proc/net/udp[6].
/// Returns (inode, uid) for the first row whose local address matches (src_ip, src_port).
///
/// Row format (whitespace-separated):
///   sl  local_addr  rem_addr  st  tx:rx  tr:tm  retrnsmt  uid  timeout  inode  ...
///   0   1           2         3   4      5      6         7    8        9
pub fn parse_proc_net(content: &str, src_ip: IpAddr, src_port: u16) -> Option<(u64, u32)> {
    let port_hex = format!("{:04X}", src_port);

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let local = cols[1];
        let Some(colon) = local.rfind(':') else {
            continue;
        };
        if local[colon + 1..] != port_hex {
            continue;
        }
        let addr_hex = &local[..colon];
        // Normalize the hex address to an IpAddr. A 32-char value comes from
        // a tcp6/udp6 entry; `to_ipv4_mapped()` collapses `::ffff:a.b.c.d`
        // back to an Ipv4Addr so cross-file lookups work (e.g. IPv4 src_ip
        // found in /proc/net/tcp6 as an IPv4-mapped address).
        let parsed_addr = parse_hex_addr(addr_hex);
        let matches = match (src_ip, parsed_addr) {
            (IpAddr::V4(a), Some(IpAddr::V4(b))) => a == b,
            (IpAddr::V6(a), Some(IpAddr::V6(b))) => a == b,
            // IPv6 src matched against an IPv4-mapped entry in tcp6 (or vice-versa).
            (IpAddr::V6(a), Some(IpAddr::V4(b))) => a.to_ipv4_mapped() == Some(b),
            (IpAddr::V4(a), Some(IpAddr::V6(b))) => b.to_ipv4_mapped() == Some(a),
            _ => false,
        };
        if matches {
            let inode: u64 = cols[9].parse().ok()?;
            // inode=0 means a TIME_WAIT or kernel-internal socket — no process
            // owns it, so find_pid_for_inode would always fail. Skip it so we
            // continue searching for the real socket entry.
            if inode == 0 {
                continue;
            }
            let uid: u32 = cols[7].parse().unwrap_or(u32::MAX);
            return Some((inode, uid));
        }
    }
    None
}

/// Port-only match: find the row whose local port equals src_port,
/// regardless of the bound address (handles 0.0.0.0 wildcard UDP sockets).
///
/// AMBIGUITY RULE: only returns a row when EXACTLY ONE candidate matches.
/// Two live sockets can share a local port (SO_REUSEADDR/SO_REUSEPORT UDP —
/// mDNS is the classic case, or connected UDP sockets bound to different
/// local IPs). Returning either one would attribute one process's packet to
/// another process; ambiguity must yield `None` and let the retry loop /
/// safety nets handle the miss.
fn parse_proc_net_port_only(content: &str, src_port: u16) -> Option<(u64, u32)> {
    let port_hex = format!("{:04X}", src_port);

    let mut found: Option<(u64, u32)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let local = cols[1];
        let Some(colon) = local.rfind(':') else {
            continue;
        };
        if local[colon + 1..] != port_hex {
            continue;
        }
        let inode: u64 = cols[9].parse().ok()?;
        if inode == 0 {
            continue;
        }
        let uid: u32 = cols[7].parse().unwrap_or(u32::MAX);
        if found.is_some() {
            // Second candidate — ambiguous, refuse to guess.
            return None;
        }
        found = Some((inode, uid));
    }
    found
}

/// Decode a /proc/net hex address — either 8-char IPv4 or 32-char IPv6 —
/// and normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to `IpAddr::V4`.
fn parse_hex_addr(hex: &str) -> Option<IpAddr> {
    match hex.len() {
        8 => parse_ipv4_hex(hex).map(IpAddr::V4),
        32 => parse_ipv6_hex(hex).map(|v6| {
            v6.to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6))
        }),
        _ => None,
    }
}

/// Decode a /proc/net/tcp IPv4 hex address (little-endian u32 → Ipv4Addr).
fn parse_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(n.to_be()))
}

/// Decode a /proc/net/tcp6 IPv6 hex address (four little-endian u32 words).
fn parse_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

/// Scan /proc/*/fd/* for a symlink pointing to socket:[inode].
///
/// `uid` (when known from /proc/net) is used to skip processes owned by a
/// different user, cutting the scan from O(all_processes × fds) to
/// O(user_processes × fds); pass `None` when the source table carries no uid
/// (`/proc/net/unix`). Falls back to a full scan if the UID-filtered pass
/// finds nothing (edge case: socket passed between processes or setuid
/// binaries).
///
/// A short retry loop covers multi-process applications (e.g. Electron) where
/// the network-service subprocess can have a brief window after fork/exec during
/// which its file descriptors are not yet visible under /proc/<pid>/fd/.
///
/// Returns `(pid, complete)`. `complete` is false when any `/proc/<pid>/fd`
/// could not be read (permission, hidepid, another user): a missing owner only
/// proves anything — such as "the kernel owns this socket" — when the search
/// actually reached every process.
fn find_pid_for_inode(inode: u64, uid: Option<u32>) -> (Option<u32>, bool) {
    let target = format!("socket:[{inode}]");

    // Retry delays: 0 ms covers the common case (fd already visible);
    // 3/8/20 ms cover the fork/exec visibility gap in multi-process apps
    // like Electron/Cursor where the network-service subprocess can briefly
    // not have its file descriptors visible under /proc/<pid>/fd/.
    // 20 ms is the extra slot for heavier runtimes (e.g. Cursor AppImage).
    const DELAYS_MS: [u64; 4] = [0, 3, 8, 20];
    let mut scan_complete = true;
    for &delay in &DELAYS_MS {
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        // UID-filtered pass first (fast path) when the source table has a uid.
        if let Some(uid) = uid {
            let (pid, complete) = scan_proc_for_inode(&target, Some(uid));
            scan_complete &= complete;
            if let Some(pid) = pid {
                return (Some(pid), scan_complete);
            }
        }
        // Full scan — catches setuid, capability-elevated, or socket-passed processes.
        let (pid, complete) = scan_proc_for_inode(&target, None);
        scan_complete &= complete;
        if let Some(pid) = pid {
            return (Some(pid), scan_complete);
        }
    }
    (None, scan_complete)
}

/// Returns `(pid, complete)`.
fn scan_proc_for_inode(target: &str, only_uid: Option<u32>) -> (Option<u32>, bool) {
    let Ok(proc) = fs::read_dir("/proc") else {
        return (None, false);
    };

    let mut complete = true;

    for entry in proc.flatten() {
        let pid_str = entry.file_name();
        let pid_str = pid_str.to_string_lossy();
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        // UID filter: read /proc/<pid>/status and skip wrong-owner processes.
        if let Some(uid) = only_uid {
            if !process_uid_matches(pid, uid) {
                continue;
            }
        }

        let fd_dir = entry.path().join("fd");
        let fds = match fs::read_dir(&fd_dir) {
            Ok(fds) => fds,
            Err(err) => {
                if fd_error_is_inconclusive(&err) {
                    // A process we could not inspect may be the owner. Remember
                    // that so a later "no owner" answer is not read as proof.
                    complete = false;
                }
                continue;
            }
        };

        for fd in fds.flatten() {
            match fs::read_link(fd.path()) {
                Ok(link) => {
                    if link.to_string_lossy() == target {
                        return (Some(pid), complete);
                    }
                }
                Err(err) => {
                    if fd_error_is_inconclusive(&err) {
                        complete = false;
                    }
                }
            }
        }
    }
    (None, complete)
}

/// inode → PID for every socket currently open in a visible `/proc/<pid>/fd`,
/// built in one pass.
///
/// Behind-resolver attribution has a handful of candidate inodes at once and
/// none of them is on a latency-sensitive path — the DNS query can wait a
/// few milliseconds. Scanning once beats `find_pid_for_inode`, which retries
/// with 3/8/20 ms sleeps and re-scans everything for each candidate. Measured
/// (release, 453 processes, 6 200 fds): one pass ≈ 15 ms; the retry loop for
/// one missing inode ≈ 31 ms of sleeps plus four full scans.
///
/// First entry wins: two processes can share one socket only through socket
/// passing, and the earlier PID is as good as any. Ambiguity across *different*
/// candidates is still decided by the caller's comm filter, not here.
pub fn socket_inode_pid_index() -> HashMap<u64, u32> {
    let mut index = HashMap::new();
    let Ok(proc) = fs::read_dir("/proc") else {
        return index;
    };
    for entry in proc.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            let Some(rest) = link.strip_prefix("socket:[") else {
                continue;
            };
            let Some(num) = rest.strip_suffix(']') else {
                continue;
            };
            if let Ok(inode) = num.parse::<u64>() {
                index.entry(inode).or_insert(pid);
            }
        }
    }
    index
}

/// The listener stage's answer. Exhaustive on purpose: `find_pid` must handle
/// ambiguity by stopping, not by falling through to a source that guesses.
enum ListenerVerdict {
    /// No listener serves this address and port.
    None,
    /// Exactly one listener owns the traffic.
    Unique(u64, u32),
    /// More than one listener could own it; the owner is not proven.
    Ambiguous(usize),
}

/// Read the listener tables and decide whether any listener can be named.
fn listener_verdict(ip: IpAddr, port: u16, protocol: TransportProtocol) -> ListenerVerdict {
    if protocol != TransportProtocol::Tcp {
        return ListenerVerdict::None;
    }
    let mut candidates = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        candidates.extend(parse_listening_sockets(&content, port));
    }
    listener_verdict_from(candidates, ip)
}

/// Pure decision behind [`listener_verdict`]: select the listeners that serve
/// `ip`, then report zero, one, or ambiguity.
fn listener_verdict_from(
    candidates: impl IntoIterator<Item = (IpAddr, u64, u32)>,
    ip: IpAddr,
) -> ListenerVerdict {
    match select_listeners(candidates, ip).as_slice() {
        [] => ListenerVerdict::None,
        [(inode, uid)] => ListenerVerdict::Unique(*inode, *uid),
        many => ListenerVerdict::Ambiguous(many.len()),
    }
}

/// Choose the listeners that can serve `ip`: an exact bind wins over a
/// wildcard, and both are returned in full so the caller can detect
/// ambiguity.
fn select_listeners(
    candidates: impl IntoIterator<Item = (IpAddr, u64, u32)>,
    ip: IpAddr,
) -> Vec<(u64, u32)> {
    let mut specific = Vec::new();
    let mut wildcard = Vec::new();
    for (addr, inode, uid) in candidates {
        if addr.is_unspecified() {
            wildcard.push((inode, uid));
        } else if same_host(addr, ip) {
            specific.push((inode, uid));
        }
    }
    if specific.is_empty() {
        wildcard
    } else {
        specific
    }
}

/// Whether two addresses name the same host, including an IPv4 address seen
/// through an IPv4-mapped IPv6 socket.
///
/// Two native IPv6 addresses are equal only when they are equal: they have no
/// IPv4 mapping, and treating "both unmapped" as a match would make one
/// listener serve every IPv6 destination.
fn same_host(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => match (a.to_ipv4_mapped(), b.to_ipv4_mapped()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => a == b,
            _ => false,
        },
        (IpAddr::V4(a), IpAddr::V6(b)) | (IpAddr::V6(b), IpAddr::V4(a)) => {
            b.to_ipv4_mapped() == Some(a)
        }
    }
}

/// Pure parser behind [`listener_verdict`]: every LISTEN entry on `port`,
/// with the address it is bound to.
fn parse_listening_sockets(content: &str, port: u16) -> Vec<(IpAddr, u64, u32)> {
    let port_hex = format!("{port:04X}");
    let mut found = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || cols[3] != "0A" {
            continue;
        }
        let Some(colon) = cols[1].rfind(':') else {
            continue;
        };
        if cols[1][colon + 1..] != port_hex {
            continue;
        }
        let Some(addr) = parse_hex_addr(&cols[1][..colon]) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let uid = cols[7].parse().unwrap_or(u32::MAX);
        found.push((addr, inode, uid));
    }
    found
}

/// Whether the socket with `inode` is in a state a kernel service holds:
/// ESTABLISHED (01) or LISTEN (0A).
///
/// A closing socket — FIN_WAIT, TIME_WAIT, CLOSE_WAIT — belongs to a process
/// that is going away, and its fd may already be gone from `/proc/<pid>/fd`.
/// Claiming "kernel" for those would relabel ordinary application traffic.
fn is_service_state(state: Option<u8>) -> bool {
    const STATE_ESTABLISHED: u8 = 0x01;
    const STATE_LISTEN: u8 = 0x0A;
    matches!(state, Some(STATE_ESTABLISHED) | Some(STATE_LISTEN))
}

/// A failed `/proc/<pid>/fd` read only makes the scan inconclusive when the
/// read could have hidden an owner: access was denied, or the error is one the
/// kernel did not classify (`Other` — an unexpected I/O or resource failure).
/// A process that exited between listing `/proc` and opening its fd directory
/// cannot own a live socket, so its `ENOENT` says nothing about the socket
/// being searched for.
fn fd_error_is_inconclusive(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Other
    )
}

/// Read the TCP/UDP state column for `inode` from /proc/net/{tcp,tcp6,udp,udp6}.
fn socket_state(inode: u64) -> Option<u8> {
    for path in [
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/udp",
        "/proc/net/udp6",
    ] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            if cols[9].parse::<u64>() != Ok(inode) {
                continue;
            }
            return u8::from_str_radix(cols[3], 16).ok();
        }
    }
    None
}

/// Check whether /proc/<pid>/status reports the given UID (Uid field, real uid).
fn process_uid_matches(pid: u32, uid: u32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    for line in status.lines() {
        if let Some(val) = line.strip_prefix("Uid:\t") {
            // Uid line: "real  effective  saved  filesystem"
            if let Some(real) = val.split_whitespace().next() {
                return real.parse::<u32>().ok() == Some(uid);
            }
        }
    }
    false
}

/// Extract a user-visible app name from a process's environment.
///
/// Checks two env vars in order:
/// - `APPIMAGE=/path/to/Cursor-0.45.5.AppImage` — set by the AppImage runtime
///   for every process in the tree (including utility subprocesses). File stem
///   is lowercased; a trailing `-<version>` suffix (first component starting
///   with a digit) is stripped so "Cursor-0.45.5" → "cursor".
/// - `ELECTRON_APP_NAME=cursor` — some Electron apps set this explicitly.
///
/// Returns `None` if neither var is present or the extracted name is too short
/// to be meaningful (≤ 2 chars).
pub(crate) fn parse_environ_for_app_name(environ: &str) -> Option<String> {
    for var in environ.split('\0') {
        if let Some(val) = var.strip_prefix("APPIMAGE=") {
            let stem = std::path::Path::new(val)
                .file_stem()?
                .to_string_lossy()
                .to_lowercase();
            // Strip trailing version: "cursor-0.45.5" → "cursor"
            let name: String = stem
                .split('-')
                .take_while(|part| !part.starts_with(|c: char| c.is_ascii_digit()))
                .collect::<Vec<_>>()
                .join("-");
            let name = if name.is_empty() { stem } else { name };
            if name.len() > 2 {
                return Some(name.to_string());
            }
        }
        if let Some(val) = var.strip_prefix("ELECTRON_APP_NAME=") {
            if val.len() > 2 {
                return Some(val.to_lowercase());
            }
        }
    }
    None
}

fn app_name_from_environ(pid: u32) -> Option<String> {
    let environ = fs::read_to_string(format!("/proc/{pid}/environ")).ok()?;
    parse_environ_for_app_name(&environ)
}

/// Extract an app name from an Electron process's command-line arguments.
///
/// Electron apps (including Cursor, VSCode, and others packaged as system
/// Arch/Debian packages with a shared `electronN` binary) are launched as:
///
///   /usr/lib/electron42/electron /usr/share/<app>/resources/app/<entry>.mjs
///
/// The directory component immediately before `"resources"` is the canonical
/// app name. Returns `None` when the process is a subprocess (its cmdline
/// starts directly with flags like `--type=utility`) — in that case the
/// caller should try the parent process's cmdline instead.
pub(crate) fn parse_cmdline_for_app_name(cmdline: &str) -> Option<String> {
    // Args are NUL-separated. Skip arg[0] (the electron binary path).
    let app_arg = cmdline
        .split('\0')
        .skip(1)
        .find(|a| !a.is_empty() && !a.starts_with('-'))?;

    let path = std::path::Path::new(app_arg);
    let components: Vec<_> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();

    let resources_idx = components.iter().position(|c| c == "resources")?;
    if resources_idx == 0 {
        return None;
    }
    let app_dir = &components[resources_idx - 1];
    if app_dir.len() > 2 {
        Some(app_dir.to_string())
    } else {
        None
    }
}

fn app_name_from_electron_cmdline(pid: u32) -> Option<String> {
    let cmdline = fs::read_to_string(format!("/proc/{pid}/cmdline")).ok()?;
    parse_cmdline_for_app_name(&cmdline)
}

/// Read /proc/<pid>/comm (process name, truncated to 15 chars by the kernel).
fn read_comm(pid: u32) -> Option<String> {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(comm.trim().to_string())
}

/// Read the full path of /proc/<pid>/exe.
fn read_exe_path(pid: u32) -> Option<String> {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    Some(
        exe.to_string_lossy()
            .trim_end_matches(" (deleted)")
            .to_string(),
    )
}

/// Read the basename of /proc/<pid>/exe (full path, not truncated).
fn read_exe_basename(pid: u32) -> Option<String> {
    let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let name = exe.file_name()?.to_string_lossy().to_string();
    Some(name.trim_end_matches(" (deleted)").to_string())
}

/// Read the parent PID from /proc/<pid>/status.
fn read_ppid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(val) = line.strip_prefix("PPid:\t") {
            return val.trim().parse().ok();
        }
    }
    None
}

/// inodes of processes holding a UDP socket whose **remote** endpoint is
/// loopback port 53 — i.e. apps currently resolving names behind a local
/// stub/caching resolver (systemd-resolved on `127.0.0.53`, dnsmasq, …).
///
/// glibc/musl resolvers `connect()` the UDP socket before sending, so an app
/// blocked in `getaddrinfo()` still shows the stub as the remote address in
/// `/proc/net/udp[6]`. This is the attribution path for queries that arrive
/// at the DNS forwarder from the resolver's own socket.
///
/// Returns candidate inodes, not PIDs: resolving them to an owner needs a
/// `/proc` pass, which the caller should skip when this list is empty. A
/// systemd-resolved query often has no stub client at all, and scanning
/// `/proc` for nothing is the cost issue #43 removed.
pub fn stub_resolver_client_inodes() -> Vec<u64> {
    let mut inodes = Vec::new();
    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for (inode, _uid) in parse_stub_resolver_clients(&content) {
            if !inodes.contains(&inode) {
                inodes.push(inode);
            }
        }
    }
    inodes
}

/// Parse `/proc/net/udp[6]` rows whose remote address is loopback port 53.
/// Returns `(inode, uid)` pairs.
fn parse_stub_resolver_clients(content: &str) -> Vec<(u64, u32)> {
    const DNS_PORT_HEX: &str = "0035";
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let remote = cols[2];
        let Some(colon) = remote.rfind(':') else {
            continue;
        };
        if &remote[colon + 1..] != DNS_PORT_HEX {
            continue;
        }
        let Some(IpAddr::V4(addr)) = parse_hex_addr(&remote[..colon]) else {
            continue;
        };
        // Loopback only: 127.0.0.0/8 (covers 127.0.0.53 and a direct
        // 127.0.0.1 resolver on the same host).
        if !addr.is_loopback() {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let uid = cols[7].parse().unwrap_or(u32::MAX);
        out.push((inode, uid));
    }
    out
}

// ---------------------------------------------------------------------------
// Varlink clients of systemd-resolved (modern nss `resolve` path)
// ---------------------------------------------------------------------------

/// Unix sockets on which apps ask systemd-resolved to resolve names.
///
/// With `hosts: ... resolve ...` in `nsswitch.conf`, glibc's libnss_resolve
/// does **not** send a UDP query anyone can observe: it opens a per-call
/// Varlink session to systemd-resolved and sends
/// `io.systemd.Resolve.ResolveHostname` over it. Resolved then queries the
/// DNS forwarder from its own socket, so the app is invisible to both the
/// eBPF DNS map (no app UDP dport-53 packet exists) and the stub-UDP `/proc`
/// scan (no app UDP socket exists). This is the attribution path for that
/// layout: while the request is in flight, resolved holds an accepted
/// session socket bound to one of these paths, and unix-diag's
/// `UNIX_DIAG_PEER` maps that session back to the app's socket (and pid).
///
/// The `.Hostname` path is the older varlink spelling of the same API;
/// listing both keeps attribution working across systemd versions.
pub const RESOLVED_VARI_LINK_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/systemd/resolve/io.systemd.Hostname",
];

/// inodes of processes with an in-flight Varlink name-resolution session to
/// systemd-resolved. Empty when nobody is resolving through the Varlink path.
///
/// Returns candidate inodes for the same reason as
/// [`stub_resolver_client_inodes`]: no candidates means no `/proc` pass.
pub fn resolved_varlink_client_inodes() -> Vec<u64> {
    let mut inodes = Vec::new();
    for socket_path in RESOLVED_VARI_LINK_SOCKETS {
        for inode in varlink_client_inodes(socket_path) {
            if !inodes.contains(&inode) {
                inodes.push(inode);
            }
        }
    }
    inodes
}

/// inodes of client sockets that peer with a server-side session bound to
/// `socket_path`.
///
/// `/proc/net/unix` shows the *server* side of each session (accepted
/// sockets keep the pathname; the listener is excluded via SO_ACCEPTCON),
/// so the client is recovered through the kernel's peer relation
/// (`SOCK_DIAG` `UNIX_DIAG_PEER`).
pub fn varlink_client_inodes(socket_path: &str) -> Vec<u64> {
    let Ok(content) = fs::read_to_string("/proc/net/unix") else {
        return Vec::new();
    };
    let sessions: Vec<u64> = parse_varlink_sessions(&content, socket_path);
    if sessions.is_empty() {
        return Vec::new();
    }
    // One unix-diag dump → (inode, peer) pairs; the session's peer is the
    // client's socket.
    let peers = sock_diag::unix_peer_map();
    let mut inodes = Vec::new();
    for session_inode in sessions {
        // Kernel's udiag_ino is u32: a session whose /proc inode does not fit
        // could never appear in the dump (or, if truncated, could collide with
        // an unrelated socket) — skip it rather than risk wrong attribution.
        let Ok(session_ino32) = u32::try_from(session_inode) else {
            continue;
        };
        let Some(&(_, client_inode)) = peers
            .iter()
            .find(|(ino, _)| *ino == u64::from(session_ino32))
        else {
            continue;
        };
        if !inodes.contains(&client_inode) {
            inodes.push(client_inode);
        }
    }
    inodes
}

/// Resolve behind-resolver candidate inodes to the PIDs that own them.
///
/// This is the only `/proc` pass behind-resolver attribution makes, and it
/// runs only when there is at least one candidate. The old shape asked
/// `find_pid_for_inode` per candidate: each miss cost 3 + 8 + 20 ms of
/// sleeps and four full scans, which is what made a systemd-resolved query
/// expensive (issue #43).
pub fn candidate_owner_pids(inodes: &[u64]) -> Vec<u32> {
    if inodes.is_empty() {
        return Vec::new();
    }
    let index = socket_inode_pid_index();
    let mut pids = Vec::new();
    for inode in inodes {
        if let Some(&pid) = index.get(inode) {
            if !pids.contains(&pid) {
                pids.push(pid);
            }
        }
    }
    pids
}

/// Parse `/proc/net/unix` for established **server-side sessions** bound to
/// `socket_path` (one per connected client). Returns session inodes.
///
/// Rows are `Num RefCount Protocol Flags Type St Inode [Path]` where `Num`
/// and `Inode` are hex. The listening socket carries `SO_ACCEPTCON` in
/// `Flags` and is skipped; an accepted session has the pathname, flags 0,
/// and state connected — exactly the rows that name the target socket while
/// a client is attached.
fn parse_varlink_sessions(content: &str, socket_path: &str) -> Vec<u64> {
    const SO_ACCEPTCON: u32 = 0x0001_0000;
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Num RefCount Protocol Flags Type St Inode Path
        if cols.len() < 8 {
            continue;
        }
        // Path may contain spaces; the remainder re-joined is the full path.
        if cols[7..].join(" ") != socket_path {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        if flags & SO_ACCEPTCON != 0 {
            continue; // the listener itself, not a session
        }
        // The Inode column is decimal (unlike the hex Num/Flags columns).
        let Ok(inode) = cols[6].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        out.push(inode);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a denied read leaves the scan inconclusive. A process that
    /// vanished mid-scan (ENOENT) cannot own a live socket, and treating that
    /// as inconclusive would block the kernel-socket proof on any busy
    /// machine.
    #[test]
    fn only_permission_errors_make_the_scan_inconclusive() {
        use std::io::{Error, ErrorKind};
        assert!(fd_error_is_inconclusive(&Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(!fd_error_is_inconclusive(&Error::from(ErrorKind::NotFound)));
    }

    /// A listener is found by port even when the accepted socket is not in
    /// the table yet, which is the case during a connection's handshake.
    #[test]
    fn listening_socket_is_found_by_port_and_state() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0801 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25664 1 0 100 0
   1: 0F02000A:0801 01010101:1F90 01 00000000:00000000 00:00000000 00000000     0        0 99001 1 0 100 0";
        let parsed = parse_listening_sockets(sample, 2049);
        assert_eq!(
            select_listeners(parsed, "10.0.2.15".parse().unwrap()),
            vec![(25664, 0)],
            "a wildcard listener serves any local address"
        );
        assert!(
            parse_listening_sockets(sample, 22).is_empty(),
            "an ESTABLISHED row is not a listener"
        );
    }

    /// The kernel prefers an address-specific bind over a wildcard, so the
    /// fallback must too. Before this it matched on port alone and returned
    /// whichever line appeared first.
    #[test]
    fn listener_selection_prefers_an_exact_bind() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0   111 1 0 100 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0   222 1 0 100 0";
        let parsed = parse_listening_sockets(sample, 8080);
        assert_eq!(
            select_listeners(parsed.clone(), "127.0.0.1".parse().unwrap()),
            vec![(222, 0)],
            "the 127.0.0.1 bind owns loopback traffic"
        );
        assert_eq!(
            select_listeners(parsed, "10.0.0.5".parse().unwrap()),
            vec![(111, 0)],
            "other addresses fall to the wildcard bind"
        );
    }

    /// Two listeners on the same address and port (SO_REUSEPORT, or a
    /// supervisor alongside the service) leave the owner unproven. The
    /// selection keeps both so the caller can refuse to guess.
    #[test]
    fn listener_selection_keeps_two_owners_visible() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0   333 1 0 100 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0   444 1 0 100 0";
        let selected = select_listeners(
            parse_listening_sockets(sample, 22),
            "10.0.0.5".parse().unwrap(),
        );
        assert_eq!(selected.len(), 2, "ambiguity must remain visible");
    }

    /// Two listeners on the same address and port (SO_REUSEPORT, or a
    /// supervisor alongside the service) leave the owner unproven. The
    /// verdict must say so; the caller must not fall through to `ss` and name
    /// one of them.
    #[test]
    fn listener_verdict_reports_ambiguity_instead_of_a_choice() {
        let candidates = vec![
            ("0.0.0.0".parse().unwrap(), 333u64, 0u32),
            ("0.0.0.0".parse().unwrap(), 444u64, 0u32),
        ];
        assert!(matches!(
            listener_verdict_from(candidates, "10.0.0.5".parse().unwrap()),
            ListenerVerdict::Ambiguous(2)
        ));
    }

    #[test]
    fn listener_verdict_names_a_single_owner_and_no_listener() {
        let one = vec![("10.0.0.5".parse().unwrap(), 555u64, 7u32)];
        assert!(matches!(
            listener_verdict_from(one, "10.0.0.5".parse().unwrap()),
            ListenerVerdict::Unique(555, 7)
        ));
        assert!(matches!(
            listener_verdict_from(Vec::new(), "10.0.0.5".parse().unwrap()),
            ListenerVerdict::None
        ));
    }

    /// Two native IPv6 addresses are not the same host just because neither
    /// maps to IPv4. Comparing the mappings alone made `None == None` true,
    /// so a listener on `::1` served every IPv6 destination.
    #[test]
    fn same_host_does_not_equate_unrelated_ipv6_hosts() {
        let loopback: IpAddr = "::1".parse().unwrap();
        let other: IpAddr = "2001:db8::5".parse().unwrap();
        assert!(!same_host(loopback, other));
        assert!(same_host(loopback, loopback));
        assert!(same_host(
            "::ffff:10.0.0.5".parse().unwrap(),
            "10.0.0.5".parse().unwrap()
        ));
    }

    /// An IPv4-mapped IPv6 bind (`::ffff:a.b.c.d`) is the same host as the
    /// IPv4 address the packet carries.
    #[test]
    fn listener_selection_matches_ipv4_mapped_binds() {
        let sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000500000A:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0   555 1 0 100 0";
        assert_eq!(
            select_listeners(
                parse_listening_sockets(sample, 22),
                "10.0.0.5".parse().unwrap()
            ),
            vec![(555, 0)]
        );
    }

    /// ESTABLISHED and LISTEN belong to long-lived service sockets; anything
    /// else may be an application socket on its way out.
    #[test]
    fn service_states_are_established_and_listen() {
        assert!(is_service_state(Some(0x01)));
        assert!(is_service_state(Some(0x0A)));
        assert!(!is_service_state(Some(0x06)), "TIME_WAIT");
        assert!(!is_service_state(Some(0x04)), "FIN_WAIT1");
        assert!(!is_service_state(None));
    }

    const TCP_SAMPLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0F02000A:1F90 0101010101:0000 01 00000000:00000000 00:00000000 00000000  1000        0 99001 1 0 100 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 100 0";

    const TCP6_SAMPLE: &str = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 99002 1 0 100 0";

    // UDP sample: socket bound to 0.0.0.0 (wildcard)
    const UDP_WILDCARD_SAMPLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0 100 0";

    #[test]
    fn parses_ipv4_local_address() {
        let ip: IpAddr = "10.0.2.15".parse().unwrap();
        let result = parse_proc_net(TCP_SAMPLE, ip, 8080);
        assert_eq!(result, Some((99001, 1000)));
    }

    #[test]
    fn returns_none_for_wrong_port() {
        let ip: IpAddr = "10.0.2.15".parse().unwrap();
        assert_eq!(parse_proc_net(TCP_SAMPLE, ip, 9999), None);
    }

    #[test]
    fn returns_none_for_wrong_ip() {
        let ip: IpAddr = "10.0.2.99".parse().unwrap();
        assert_eq!(parse_proc_net(TCP_SAMPLE, ip, 8080), None);
    }

    #[test]
    fn parses_ipv6_local_address() {
        let ip: IpAddr = "::1".parse().unwrap();
        let result = parse_proc_net(TCP6_SAMPLE, ip, 8080);
        assert_eq!(result, Some((99002, 1000)));
    }

    #[test]
    fn parse_ipv4_hex_roundtrip() {
        let addr = parse_ipv4_hex("0F02000A").unwrap();
        assert_eq!(addr, Ipv4Addr::new(10, 0, 2, 15));
    }

    #[test]
    fn parse_ipv6_hex_loopback() {
        let addr = parse_ipv6_hex("00000000000000000000000001000000").unwrap();
        assert_eq!(addr, Ipv6Addr::LOCALHOST);
    }

    #[test]
    fn port_only_match_finds_wildcard_udp_socket() {
        // 0xD431 = 54321
        let result = parse_proc_net_port_only(UDP_WILDCARD_SAMPLE, 54321);
        assert_eq!(result, Some((55555, 1000)));
    }

    #[test]
    fn port_only_returns_none_for_wrong_port() {
        assert_eq!(parse_proc_net_port_only(UDP_WILDCARD_SAMPLE, 9999), None);
    }

    #[test]
    fn cache_hit_returns_name_without_touching_proc() {
        // Pre-populate the cache; if resolve() reads /proc/net, it would
        // fail (no real socket on this port). A correct cache short-circuit
        // returns the cached name regardless.
        let resolver = ProcProcessResolver::new();
        let key = SocketKey {
            ip: "10.20.30.40".parse().unwrap(),
            port: 65000,
            protocol: TransportProtocol::Tcp,
        };
        resolver.cache.lock().unwrap().insert(
            key,
            CachedEntry {
                pid: None,
                name: "curl".to_string(),
                exe: None,
                app_name: None,
                inserted_at: Instant::now(),
            },
        );
        assert_eq!(
            resolver
                .resolve("10.20.30.40", 65000, TransportProtocol::Tcp, None)
                .map(|p| p.name)
                .as_deref(),
            Some("curl"),
        );
    }

    #[test]
    fn cache_misses_for_different_port_or_protocol() {
        let resolver = ProcProcessResolver::new();
        let key = SocketKey {
            ip: "10.20.30.40".parse().unwrap(),
            port: 65000,
            protocol: TransportProtocol::Tcp,
        };
        resolver.cache.lock().unwrap().insert(
            key,
            CachedEntry {
                name: "curl".to_string(),
                pid: None,
                exe: None,
                app_name: None,
                inserted_at: Instant::now(),
            },
        );
        // Different port → no hit (returns None because /proc has no entry).
        assert!(resolver
            .resolve("10.20.30.40", 65001, TransportProtocol::Tcp, None)
            .is_none());
        // Different protocol → no hit.
        assert!(resolver
            .resolve("10.20.30.40", 65000, TransportProtocol::Udp, None)
            .is_none());
    }

    /// Fake tracker simulating eBPF map contents: the caller mutates the
    /// reported PID between lookups to simulate port reuse by another process.
    struct PortReuseTracker {
        pid: std::sync::atomic::AtomicU32,
    }

    impl crate::SocketTracker for PortReuseTracker {
        fn lookup_pid(
            &self,
            _src_ip: IpAddr,
            _src_port: u16,
            _protocol: TransportProtocol,
        ) -> Option<crate::TrackedProcess> {
            Some(crate::TrackedProcess {
                pid: self.pid.load(std::sync::atomic::Ordering::SeqCst),
                uid: 0,
                comm: "portreuse-mock".to_string(),
                source: crate::TrackerSource::Unknown,
            })
        }
    }

    /// Reproduces the misattribution bug: the kernel recycles an ephemeral
    /// port across processes (old socket closed → new socket from another
    /// process binds the same port). The eBPF map correctly reports the NEW
    /// pid, but the userspace cache still holds the OLD process's name and is
    /// consulted first — so a YouTube request from chromium gets attributed
    /// to whatever process owned the port 60 s ago.
    #[test]
    fn port_reuse_does_not_serve_stale_cached_process() {
        use std::process::{Command, Stdio};

        // Two long-lived children with distinct exe basenames.
        let mut first = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let mut second = Command::new("tail")
            .args(["-f", "/dev/null"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tail");

        let tracker = PortReuseTracker {
            pid: std::sync::atomic::AtomicU32::new(first.id()),
        };
        let tracker: Arc<PortReuseTracker> = Arc::new(tracker);

        let ip = "10.20.30.40";

        // spawn() returns after fork but possibly before exec: in that window
        // /proc/<pid>/exe still points at THIS test binary, so the resolved
        // name is wrong. Poll with a fresh resolver per attempt (a miss would
        // otherwise be cached) until the child has exec'd.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let resolver = ProcProcessResolver::with_sock_tracker(
                Arc::clone(&tracker) as Arc<dyn crate::SocketTracker>
            );
            let name = resolver
                .resolve(ip, 54321, TransportProtocol::Tcp, None)
                .map(|p| p.name);
            if name.as_deref() == Some("sleep") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "sleep child never resolved as \"sleep\" (still in fork/exec gap?): {name:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let resolver = ProcProcessResolver::with_sock_tracker(
            Arc::clone(&tracker) as Arc<dyn crate::SocketTracker>
        );
        let first_name = resolver
            .resolve(ip, 54321, TransportProtocol::Tcp, None)
            .map(|p| p.name);
        assert_eq!(first_name.as_deref(), Some("sleep"));

        // Same (ip, port, protocol): the eBPF map now points at `tail`.
        tracker
            .pid
            .store(second.id(), std::sync::atomic::Ordering::SeqCst);
        let second_name = resolver
            .resolve(ip, 54321, TransportProtocol::Tcp, None)
            .map(|p| p.name);
        assert_eq!(
            second_name.as_deref(),
            Some("tail"),
            "port reused by another process must not be served from the stale cache"
        );

        let _ = first.kill();
        let _ = second.kill();
        let _ = first.wait();
        let _ = second.wait();
    }

    #[test]
    fn cache_entry_expires_after_ttl() {
        let resolver = ProcProcessResolver::new();
        let key = SocketKey {
            ip: "10.20.30.40".parse().unwrap(),
            port: 65000,
            protocol: TransportProtocol::Tcp,
        };
        let stale = Instant::now()
            .checked_sub(CACHE_TTL + Duration::from_secs(1))
            .expect("clock is too young for this test");
        resolver.cache.lock().unwrap().insert(
            key,
            CachedEntry {
                name: "curl".to_string(),
                exe: None,
                pid: None,
                app_name: None,
                inserted_at: stale,
            },
        );
        // Stale entry must not be served; fallback to /proc fails → None.
        assert!(resolver
            .resolve("10.20.30.40", 65000, TransportProtocol::Tcp, None)
            .is_none());
    }

    #[test]
    fn ipv4_address_matches_ipv4_mapped_entry_in_tcp6() {
        // An AF_INET6 socket connecting to an IPv4 address appears in
        // /proc/net/tcp6 as ::ffff:a.b.c.d (32-char hex, IPv4-mapped).
        // 10.0.2.15 in IPv4-mapped form = 0000…0000ffff0f02000a
        // Little-endian words: 00000000 00000000 0000ffff 0f02000a
        let tcp6_ipv4_mapped = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0000000000000000FFFF00000F02000A:1F90 00000000000000000000000000000000:0000 01 00000000:00000000 00:00000000 00000000  2000        0 77777 1 0 100 0";
        let ipv4: IpAddr = "10.0.2.15".parse().unwrap();
        let result = parse_proc_net(tcp6_ipv4_mapped, ipv4, 8080);
        assert_eq!(result, Some((77777, 2000)));
    }

    #[test]
    fn exact_match_misses_wildcard_udp_but_port_only_finds_it() {
        // Exact IP match fails (packet has real IP, socket is 0.0.0.0).
        let real_ip: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(parse_proc_net(UDP_WILDCARD_SAMPLE, real_ip, 54321), None);
        // Port-only fallback succeeds.
        assert_eq!(
            parse_proc_net_port_only(UDP_WILDCARD_SAMPLE, 54321),
            Some((55555, 1000))
        );
    }

    // TIME_WAIT sockets have inode=0 in /proc/net/tcp. A matching (ip, port)
    // row with inode=0 must be skipped so the retry loop can find the real entry.
    const TCP_WITH_ZERO_INODE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0F02000A:1F90 01020304:0050 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0 100 0
   1: 0F02000A:1F90 05060708:0050 01 00000000:00000000 00:00000000 00000000  1000        0 99001 1 0 100 0";

    #[test]
    fn inode_zero_row_is_skipped_and_real_entry_returned() {
        let ip: IpAddr = "10.0.2.15".parse().unwrap();
        // Must skip the inode=0 TIME_WAIT row and return the real ESTABLISHED entry.
        assert_eq!(
            parse_proc_net(TCP_WITH_ZERO_INODE, ip, 8080),
            Some((99001, 1000))
        );
    }

    #[test]
    fn inode_zero_only_row_returns_none() {
        // Only a TIME_WAIT (inode=0) row exists — should return None so the
        // caller's retry loop tries again rather than returning a useless inode.
        const ONLY_ZERO: &str = "\
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
    0: 0F02000A:1F90 01020304:0050 06 00000000:00000000 00:00000000 00000000  1000        0 0 1 0 100 0";
        let ip: IpAddr = "10.0.2.15".parse().unwrap();
        assert_eq!(parse_proc_net(ONLY_ZERO, ip, 8080), None);
    }

    /// REGRESSION (misattribution): the UDP port-only fallback must not pick
    /// arbitrarily among multiple sockets that share a local port. Two rows
    /// with the same local port (e.g. two SO_REUSEADDR mDNS sockets, or two
    /// connected UDP sockets bound to different local IPs) identify DIFFERENT
    /// processes; returning the first row's inode attributes one process's
    /// packet to another process. Ambiguity must yield `None`.
    #[test]
    fn port_only_match_with_two_candidates_returns_none() {
        const TWO_ROWS_SAME_PORT: &str = "\
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
    0: 00000000:D3B9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0 100 0
    1: 00000000:D3B9 0A00020F:0035 07 00000000:00000000 00:00000000 00000000  1001        0 22222 1 0 100 0";
        // 0xD3B9 = 54201
        assert_eq!(
            parse_proc_net_port_only(TWO_ROWS_SAME_PORT, 54201),
            None,
            "two candidate sockets share the port — picking either one risks \
             attributing the packet to the wrong process"
        );
    }

    /// Unambiguous port-only case still works: exactly one row matches.
    #[test]
    fn port_only_match_with_single_candidate_still_returns_it() {
        assert_eq!(
            parse_proc_net_port_only(UDP_WILDCARD_SAMPLE, 54321),
            Some((55555, 1000))
        );
    }

    /// Tracker that reports a PID once, then goes silent (simulates an eBPF
    /// map entry evicted under LRU pressure after port reuse).
    struct FlakyTracker {
        pid: std::sync::atomic::AtomicU32,
        silent: std::sync::atomic::AtomicBool,
    }

    impl crate::SocketTracker for FlakyTracker {
        fn lookup_pid(
            &self,
            _src_ip: IpAddr,
            _src_port: u16,
            _protocol: TransportProtocol,
        ) -> Option<crate::TrackedProcess> {
            if self.silent.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            Some(crate::TrackedProcess {
                pid: self.pid.load(std::sync::atomic::Ordering::SeqCst),
                uid: 0,
                comm: "flaky-mock".to_string(),
                source: crate::TrackerSource::FullKey,
            })
        }
    }

    /// REGRESSION (misattribution): the per-socket cache must not serve a
    /// stale mapping when the tracker that corroborated it has gone silent.
    ///
    /// Scenario: process A resolves via the tracker (pid cached). The kernel
    /// recycles the ephemeral port to process B. The tracker's entry for the
    /// old socket was evicted (LRU) so it reports nothing for B's packet. The
    /// stale cache entry (keyed only by `(ip, port, protocol)`) is then served
    /// for B's packet — attributing B's traffic to A. When the tracker is
    /// present but has NO entry for the socket, the cache cannot corroborate
    /// the mapping; it must fall through to a live lookup instead.
    #[test]
    fn stale_cache_not_served_when_tracker_goes_silent() {
        use std::process::{Command, Stdio};

        let mut first = Command::new("sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let mut second = Command::new("tail")
            .args(["-f", "/dev/null"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tail");

        let tracker: Arc<FlakyTracker> = Arc::new(FlakyTracker {
            pid: std::sync::atomic::AtomicU32::new(first.id()),
            silent: std::sync::atomic::AtomicBool::new(false),
        });
        let resolver = ProcProcessResolver::with_sock_tracker(
            Arc::clone(&tracker) as Arc<dyn crate::SocketTracker>
        );

        // First packet from (ip, port): attributed to `sleep` via tracker.
        assert_eq!(
            resolver
                .resolve("10.20.30.40", 55555, TransportProtocol::Tcp, None)
                .map(|p| p.name),
            Some("sleep".to_string())
        );

        // Port recycled to `tail`; tracker evicted the old entry and has no
        // new one. The stale cache entry for `sleep` must NOT be served.
        tracker
            .silent
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            resolver
                .resolve("10.20.30.40", 55555, TransportProtocol::Tcp, None)
                .map(|p| p.name),
            None,
            "tracker went silent — the cached mapping is uncorroborated and \
             the port may have been recycled to another process; a live \
             lookup (which finds nothing here) must win over the stale cache"
        );

        let _ = first.kill();
        let _ = second.kill();
        let _ = first.wait();
        let _ = second.wait();
    }

    #[test]
    fn parse_environ_extracts_appimage_cursor() {
        let environ = "HOME=/home/user\0APPIMAGE=/home/user/Cursor-0.45.5.AppImage\0TERM=xterm\0";
        assert_eq!(
            parse_environ_for_app_name(environ).as_deref(),
            Some("cursor")
        );
    }

    #[test]
    fn parse_environ_extracts_appimage_no_version_suffix() {
        let environ = "APPIMAGE=/opt/myapp.AppImage\0";
        assert_eq!(
            parse_environ_for_app_name(environ).as_deref(),
            Some("myapp")
        );
    }

    #[test]
    fn parse_environ_extracts_hyphenated_app_name() {
        let environ = "APPIMAGE=/downloads/my-editor-1.2.3.AppImage\0";
        assert_eq!(
            parse_environ_for_app_name(environ).as_deref(),
            Some("my-editor")
        );
    }

    #[test]
    fn parse_environ_uses_electron_app_name_var() {
        let environ = "ELECTRON_APP_NAME=cursor\0OTHER=val\0";
        assert_eq!(
            parse_environ_for_app_name(environ).as_deref(),
            Some("cursor")
        );
    }

    #[test]
    fn parse_environ_returns_none_when_no_relevant_vars() {
        let environ = "HOME=/home/user\0PATH=/usr/bin\0TERM=xterm\0";
        assert_eq!(parse_environ_for_app_name(environ), None);
    }

    #[test]
    fn parse_environ_rejects_short_names() {
        let environ = "APPIMAGE=/tmp/ok.AppImage\0";
        assert_eq!(parse_environ_for_app_name(environ), None);
    }

    // Cursor on Arch Linux: /usr/bin/cursor → /usr/share/cursor/cursor (script)
    // → exec /usr/lib/electron42/electron /usr/share/cursor/resources/app/cursor.mjs
    // The network subprocess inherits the same electron binary but has --type=utility
    // in its own cmdline. The parent (main process) has the real app path.
    #[test]
    fn parse_cmdline_cursor_main_process() {
        let cmdline = "/usr/lib/electron42/electron\0/usr/share/cursor/resources/app/cursor.mjs\0";
        assert_eq!(
            parse_cmdline_for_app_name(cmdline).as_deref(),
            Some("cursor")
        );
    }

    #[test]
    fn parse_cmdline_cursor_network_subprocess_returns_none() {
        // Subprocess cmdline has only flags — no app path. Caller must try parent.
        let cmdline = "/usr/lib/electron42/electron\0--type=utility\0--utility-sub-type=network.mojom.NetworkService\0";
        assert_eq!(parse_cmdline_for_app_name(cmdline), None);
    }

    #[test]
    fn parse_cmdline_vscode_arch_package() {
        // VSCode on Arch also uses a shared electron binary.
        let cmdline = "/usr/lib/electron32/electron\0/usr/share/code/resources/app/bootstrap/bootstrap-fork.js\0";
        assert_eq!(parse_cmdline_for_app_name(cmdline).as_deref(), Some("code"));
    }

    #[test]
    fn parse_cmdline_returns_none_when_no_resources_component() {
        // cmdline with an app path that doesn't follow the electron pattern.
        let cmdline = "/usr/bin/node\0/usr/share/myapp/index.js\0";
        assert_eq!(parse_cmdline_for_app_name(cmdline), None);
    }

    #[test]
    fn parse_cmdline_returns_none_for_bare_electron() {
        // electron called with no arguments — nothing to extract.
        let cmdline = "/usr/lib/electron42/electron\0";
        assert_eq!(parse_cmdline_for_app_name(cmdline), None);
    }

    #[test]
    fn parse_stub_resolver_clients_matches_loopback_dns_remotes() {
        // Header +: row1 rem=127.0.0.53:53 (match), row2 rem=0.0.0.0:0
        // (unconnected, skip), row3 rem=142.250.0.53... not loopback (skip).
        let content = concat!(
            "  sl local_address rem_address   st tx_rx tx_he retrnsmt uid  timeout inode\n",
            "   0: 0100007F:9A6C 3500007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1\n",
            "   1: 0100007F:9A6D 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 12346 1\n",
            "   2: 0100007F:9A6E 8EFA0035:0035 01 00000000:00000000 00:00000000 00000000  1000        0 12347 1\n"
        );
        let clients = parse_stub_resolver_clients(content);
        assert_eq!(clients, vec![(12345, 1000)]);
    }

    const UNIX_SAMPLE: &str = "\
Num               RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01  7844 /run/systemd/resolve/io.systemd.Resolve
0000000000000000: 00000002 00000000 00000000 0001 03  99001 /run/systemd/resolve/io.systemd.Resolve
0000000000000000: 00000002 00000000 00000000 0001 03  99002 /run/systemd/resolve/io.systemd.Resolve.Monitor
0000000000000000: 00000002 00000000 00000000 0005 03  99003 /tmp/other.sock
0000000000000000: 00000003 00000000 00000000 0005 01  99004";

    #[test]
    fn parse_varlink_sessions_keeps_sessions_skips_listener_and_others() {
        let sessions =
            parse_varlink_sessions(UNIX_SAMPLE, "/run/systemd/resolve/io.systemd.Resolve");
        // Only the accepted session: the listener (SO_ACCEPTCON), the
        // Monitor path, other sockets, and the unnamed row are excluded.
        assert_eq!(sessions, vec![99001]);
    }

    #[test]
    fn parse_varlink_sessions_empty_for_absent_path() {
        assert!(
            parse_varlink_sessions(UNIX_SAMPLE, "/run/systemd/resolve/io.systemd.Hostname")
                .is_empty()
        );
        assert!(parse_varlink_sessions("", "/run/systemd/resolve/io.systemd.Resolve").is_empty());
    }

    /// End-to-end: a real connected client of a pathname socket must be
    /// found through the session row → unix-diag peer → /proc/*/fd chain.
    /// This is the exact mechanism that recovers the app behind
    /// systemd-resolved's Varlink path (no root needed: SOCK_DIAG unix peer
    /// queries are unprivileged, like `ss -x`).
    #[test]
    fn varlink_client_pids_finds_connected_client() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let path = std::env::temp_dir().join(format!(
            "nk-varlink-session-{}-{:?}.sock",
            std::process::id(),
            std::thread::current().id()
        ));
        let path_str = path.to_string_lossy().to_string();
        let _ = fs::remove_file(&path);

        let listener = UnixListener::bind(&path).expect("bind listener");
        let client = UnixStream::connect(&path).expect("connect client");
        let _accepted = listener.accept().expect("accept session");

        // This test process owns the client socket → its pid must be found.
        let inodes = varlink_client_inodes(&path_str);
        assert!(!inodes.is_empty(), "no client inode recovered");
        let pids = candidate_owner_pids(&inodes);
        assert!(
            pids.contains(&std::process::id()),
            "client pid {} not among {pids:?}",
            std::process::id()
        );

        drop(client);
        drop(_accepted);
        drop(listener);
        let _ = fs::remove_file(&path);
    }

    /// The index is the whole point of issue #43: one `/proc` pass answers
    /// every candidate inode, instead of a retry-laden scan per candidate.
    /// A socket this process holds must be in it, next to its own PID.
    #[test]
    fn socket_inode_pid_index_maps_an_open_socket_to_its_owner() {
        use std::os::unix::io::AsRawFd;

        let (reader, _writer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        let inode = socket_inode_of_fd(reader.as_raw_fd()).expect("socket inode");
        let index = socket_inode_pid_index();
        assert_eq!(
            index.get(&inode).copied(),
            Some(std::process::id()),
            "index must map socket inode {inode} to this process"
        );
    }

    /// inode of the socket behind `fd`: `/proc/self/fd/N` renders
    /// `socket:[inode]` for socket descriptors.
    fn socket_inode_of_fd(fd: std::os::unix::io::RawFd) -> Option<u64> {
        let link = fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
        let link = link.to_string_lossy();
        let rest = link.strip_prefix("socket:[")?;
        rest.strip_suffix(']')?.parse().ok()
    }

    /// No candidates must mean no `/proc` pass at all. Before issue #43 this
    /// path scanned once per candidate plus four retries per miss; a
    /// systemd-resolved query with no stub client still paid for the scan.
    #[test]
    fn no_candidates_means_no_owner_lookup() {
        assert!(candidate_owner_pids(&[]).is_empty());
    }

    /// A candidate inode this process holds must resolve to this process,
    /// which is what the forwarder then turns into a comm.
    #[test]
    fn candidate_owner_pids_resolves_a_held_socket() {
        use std::os::unix::io::AsRawFd;

        let (reader, _writer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        let inode = socket_inode_of_fd(reader.as_raw_fd()).expect("socket inode");
        assert_eq!(candidate_owner_pids(&[inode]), vec![std::process::id()]);
    }
}
