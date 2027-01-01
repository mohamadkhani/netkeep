use std::collections::HashMap;
use std::fs;
use std::io::{copy, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod metrics;
mod proxy_routes;
mod target_health;

use dns_tracker::forwarder::{
    DefaultDns, DnsDefaults, DnsForwarder, DnsForwarderConfig, EgressDns, EgressDnsResolver,
    EgressResolver, FallbackDns, FallbackResolver, FwmarkResolver, InterceptionState, SystemDns,
};
use dns_tracker::{DnsTracker, DnsTrackerSlot, SockTracker};

use control_api::{ControlRequest, ControlResponse, PushNotification};
use control_service::{ControlService, HealthConfig, SharedService};
use core_types::{Egress, ProxyConfig, RouteTarget};
use decision_engine::{DecisionEngine, OverflowPolicy};
use enforcer::dns_snoop::DnsSnoopWorker;
use enforcer::nfqueue::NfqueueProcessor;
use enforcer::{
    NftablesBootstrap, RouteManager, SystemNftablesBootstrap, SystemRouteManager, ROUTE_MARK_BASE,
};
use flow_classifier::{
    proc_resolver::ProcProcessResolver, FakeDeviceLabelResolver, FlowClassifier, SniDnsCache,
};
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use hickory_resolver::Resolver;
use rusqlite::{params, Connection};
use state_store::{
    EgressRepository, PendingRepository, ProxyRepository, RouteRepository, RuleRepository,
    SqliteRuleRepository,
};
use tokio::sync::broadcast;

const DEFAULT_SOCKET_PATH: &str = "/run/netkeep/netkeep.sock";
const DEFAULT_DB_RELATIVE: &str = ".config/netkeep/netkeep.db";
const DEFAULT_TIMEOUT_SECS: u64 = 100;
const DEFAULT_PENDING_LIMIT: usize = 100;
const ROUTED_CONNECT_TIMEOUT_SECS: u64 = 8;
const DEVICE_ROUTE_FALLBACK_ENV: &str = "NETKEEP_DEVICE_ROUTE_FALLBACK";
const ROUTE_MARK_BASE_ENV: &str = "NETKEEP_ROUTE_MARK_BASE";

/// The daemon's shared control service handle.
type DaemonService = Arc<Mutex<ControlService<SqliteRuleRepository>>>;

/// A snapshot of the stored egresses with the daemon's computed per-target
/// state — the same view `ListEgresses` returns to the GUI and CLI.
fn egress_snapshot(service: &DaemonService) -> Vec<Egress> {
    let Ok(mut svc) = service.lock() else {
        return Vec::new();
    };
    match svc.handle(ControlRequest::ListEgresses) {
        ControlResponse::EgressList(rows) => rows,
        _ => Vec::new(),
    }
}

/// First usable target of an egress, in the user's chosen order. This is the
/// same rule the enforcer uses for routed traffic.
fn first_available_target(egress: &Egress) -> Option<RouteTarget> {
    egress
        .targets
        .iter()
        .zip(egress.target_states.iter())
        .find(|(_, state)| state.is_available())
        .map(|(target, _)| target.clone())
}

/// The machine-wide DNS settings as the forwarder should currently see them.
fn current_default_dns(service: &DaemonService) -> DnsDefaults {
    let default = egress_snapshot(service)
        .into_iter()
        .find(|egress| egress.is_system_default);
    DnsDefaults::from_egress(default.as_ref())
}

struct RoutePolicyState {
    next_mark: u32,
    marks_by_target: HashMap<RouteTarget, u32>,
    manager: SystemRouteManager,
}

/// Policy-routing tables are installed once per target and the kernel keeps
/// the `unreachable default` fail-closed entry (and the lookup rule) when the
/// underlying netdev is deleted, so a cached mark alone no longer means the
/// table has a usable route. These helpers reinstall the table with the same
/// mark after the health listener sees a link/route change.
///
/// The repair uses the target's own mark and runs without the route policy
/// lock: `SystemRouteManager` takes no lock of its own around `ip`, and the
/// shared `marks_by_target` map is only read under a short lock to copy out
/// the marks. Holding the lock across `ip` subprocesses would stall
/// `ensure_route_mark` on the packet path for the duration of the repair.
fn reinstall_route_for_target(manager: &impl RouteManager, target: &RouteTarget, mark: u32) {
    match manager.add_route(target, mark) {
        Ok(()) => eprintln!("routed policy reinstalled: target={target:?} fwmark={mark}"),
        Err(e) => eprintln!("routed policy reinstall failed: target={target:?} fwmark={mark}: {e}"),
    }
}

/// Which installed targets a health event requires repairing. Pure so the
/// event → repair decision is testable without netlink or root.
fn targets_to_repair(
    event: &target_health::HealthEvent,
    marks_by_target: &HashMap<RouteTarget, u32>,
    health: &control_service::SharedTargetHealth,
) -> Vec<(RouteTarget, u32)> {
    let mut targets: Vec<(&RouteTarget, u32)> = marks_by_target
        .iter()
        .map(|(target, mark)| (target, *mark))
        .collect();
    targets.sort_by_key(|(t, _)| format!("{t:?}"));
    let mut out = Vec::new();
    match event {
        target_health::HealthEvent::Link { name, state, .. } => {
            if !state.is_available() {
                return out;
            }
            for (target, mark) in targets {
                match target {
                    RouteTarget::Device(dev) | RouteTarget::Tun(dev) if dev == name => {
                        out.push((target.clone(), mark));
                    }
                    _ => {}
                }
            }
        }
        target_health::HealthEvent::DefaultRoute { .. } => {
            for (target, mark) in targets {
                if let RouteTarget::Device(dev) = target {
                    if health.read(|h| h.link_state(dev).is_available()) {
                        out.push((target.clone(), mark));
                    }
                }
            }
        }
        target_health::HealthEvent::Resync => {
            for (target, mark) in targets {
                let up = health.read(|h| match target {
                    RouteTarget::Device(dev) | RouteTarget::Tun(dev) => {
                        h.link_state(dev).is_available()
                    }
                    RouteTarget::Proxy(_) => false,
                });
                if up {
                    out.push((target.clone(), mark));
                }
            }
        }
    }
    out
}

impl RoutePolicyState {
    fn with_base(mark_base: u32) -> Self {
        Self {
            next_mark: mark_base,
            marks_by_target: HashMap::new(),
            manager: SystemRouteManager::new(),
        }
    }
}

fn route_policy_state() -> &'static Mutex<RoutePolicyState> {
    static STATE: OnceLock<Mutex<RoutePolicyState>> = OnceLock::new();
    // Initialised explicitly by init_route_policy before any relay thread runs.
    // Falls back to ROUTE_MARK_BASE if somehow called before init (shouldn't happen).
    STATE.get_or_init(|| Mutex::new(RoutePolicyState::with_base(ROUTE_MARK_BASE)))
}

/// Call once in main before any relay threads start.
/// Forces the singleton to use the runtime mark base instead of the compiled default.
fn init_route_policy(mark_base: u32) {
    if let Ok(mut s) = route_policy_state().lock() {
        s.next_mark = mark_base;
    }
}

fn ensure_route_mark(target: &RouteTarget) -> Result<u32, String> {
    let mut state = route_policy_state()
        .lock()
        .map_err(|_| "route policy state lock poisoned".to_string())?;
    if let Some(mark) = state.marks_by_target.get(target).copied() {
        return Ok(mark);
    }
    let mark = state.next_mark;
    let next = state
        .next_mark
        .checked_add(1)
        .ok_or_else(|| "device route mark overflow".to_string())?;
    // Install BEFORE committing the mark. If add_route fails, the mark is
    // unused and next_mark must not advance — otherwise a transient install
    // failure (e.g. interface briefly down) burns a mark on every retry and
    // eventually overflows the allocator. add_route is itself transactional
    // (see SystemRouteManager::add_route), so on failure the kernel is left
    // in the same state it was in before this call.
    state
        .manager
        .add_route(target, mark)
        .map_err(|e| format!("install route policy for {target:?} failed: {e}"))?;
    state.next_mark = next;
    state.marks_by_target.insert(target.clone(), mark);
    eprintln!("routed policy installed: target={target:?} fwmark={mark}");
    Ok(mark)
}

/// Live connectivity test for a single Device/Tun target (used by the
/// Settings "Targets" tab through `TestRouteTarget`). Opens a TCP connection
/// to `host:port` forced out of the target's interface — `SO_BINDTODEVICE`
/// for a Device, the target's policy-route fwmark for both Device and Tun —
/// and returns the round-trip time in milliseconds or the error text.
///
/// The caller has already validated `host` and `port`. Blocking up to the
/// routed-connect timeout (8s) plus DNS resolution; the connection handler
/// calls this outside the service lock so packet decisions are not stalled.
fn test_route_target(
    target: &RouteTarget,
    host: &str,
    port: u16,
    db_path: &str,
) -> Result<u64, String> {
    let mark = match target {
        RouteTarget::Device(iface) => ensure_route_mark(&RouteTarget::Device(iface.clone()))?,
        RouteTarget::Tun(iface) => ensure_route_mark(&RouteTarget::Tun(iface.clone()))?,
        RouteTarget::Proxy(_) => {
            return Err("proxy targets are tested through TestProxyHttp".into())
        }
    };
    let addrs = resolve_target_test_addrs(host, port, target, db_path)?;
    if addrs.is_empty() {
        return Err(format!("{host} resolved to no address"));
    }
    let started = std::time::Instant::now();
    let mut last_err: Option<String> = None;
    for addr in &addrs {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(*addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| format!("socket create failed: {e}"))?;
        if let RouteTarget::Device(iface) = target {
            linux_socket_bind_to_device(socket.as_raw_fd(), iface)
                .map_err(|e| format!("SO_BINDTODEVICE({iface}) failed: {e}"))?;
        }
        unsafe {
            let ret = libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const u32 as *const _,
                std::mem::size_of::<u32>() as u32,
            );
            if ret < 0 {
                return Err(format!(
                    "SO_MARK failed for {target:?} mark={mark}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        match socket.connect_timeout(
            &socket2::SockAddr::from(*addr),
            Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS),
        ) {
            Ok(()) => return Ok(started.elapsed().as_millis() as u64),
            Err(e) => last_err = Some(format!("connect via {target:?} to {addr} failed: {e}")),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("connect via {target:?} failed")))
}

/// How long a manual target test waits for DNS resolution.
const TARGET_TEST_DNS_TIMEOUT_SECS: u64 = 5;

/// Resolve `host` for a manual target test. The resolution runs on its own
/// thread with a bounded wait: with the daemon's DNS forwarder enabled, a
/// hostname query is answered by the daemon itself, and the connection
/// handler must not block on it indefinitely. With no egress DNS servers the
/// system resolver is used.
fn resolve_target_test_addrs(
    host: &str,
    port: u16,
    target: &RouteTarget,
    db_path: &str,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let host_owned = host.to_string();
    let target_owned = target.clone();
    let db_owned = db_path.to_string();
    std::thread::spawn(move || {
        let servers = load_dns_servers_for_target(&db_owned, &target_owned).unwrap_or_default();
        let result: Result<Vec<SocketAddr>, String> = if servers.is_empty() {
            std::net::ToSocketAddrs::to_socket_addrs(&(host_owned.as_str(), port))
                .map(|it| it.collect())
                .map_err(|e| format!("resolve {host_owned}: {e}"))
        } else {
            resolve_with_dns_servers(&host_owned, &servers).map(|ips| {
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()
            })
        };
        let _ = tx.send(result);
    });
    match rx.recv_timeout(Duration::from_secs(TARGET_TEST_DNS_TIMEOUT_SECS)) {
        Ok(result) => result,
        Err(_) => Err(format!(
            "resolve {host}: timed out after {TARGET_TEST_DNS_TIMEOUT_SECS}s"
        )),
    }
}

fn parse_env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Returns true if the process `peer_pid` has stdin on a physical console
/// (/dev/tty[0-9]* or /dev/console), not a pseudo-terminal (/dev/pts/*).
fn is_physical_console(peer_pid: i32) -> bool {
    match fs::read_link(format!("/proc/{}/fd/0", peer_pid)) {
        Ok(target) => {
            let s = target.to_string_lossy();
            (s.starts_with("/dev/tty") && !s.starts_with("/dev/pts")) || s == "/dev/console"
        }
        Err(_) => false,
    }
}

fn peer_pid(stream: &UnixStream) -> Option<i32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret == 0 {
        Some(cred.pid)
    } else {
        None
    }
}

fn relay_bidirectional(client: TcpStream, upstream: TcpStream) -> Result<(), String> {
    let mut c_read = client.try_clone().map_err(|e| e.to_string())?;
    let mut c_write = client;
    let mut u_read = upstream.try_clone().map_err(|e| e.to_string())?;
    let mut u_write = upstream;
    let t1 = std::thread::spawn(move || {
        let result = copy(&mut c_read, &mut u_write).map_err(|e| e.to_string());
        let _ = u_write.shutdown(Shutdown::Write);
        result
    });
    let t2 = std::thread::spawn(move || {
        let result = copy(&mut u_read, &mut c_write).map_err(|e| e.to_string());
        let _ = c_write.shutdown(Shutdown::Write);
        result
    });
    let _ = t1
        .join()
        .map_err(|_| "relay thread join failed".to_string())??;
    let _ = t2
        .join()
        .map_err(|_| "relay thread join failed".to_string())??;
    Ok(())
}

fn route_target_to_parts(target: &RouteTarget) -> (i64, &str) {
    match target {
        RouteTarget::Tun(v) => (1, v.as_str()),
        RouteTarget::Device(v) => (2, v.as_str()),
        RouteTarget::Proxy(v) => (3, v.as_str()),
    }
}

fn load_dns_servers_for_target(db_path: &str, target: &RouteTarget) -> Result<Vec<String>, String> {
    let conn =
        Connection::open(db_path).map_err(|e| format!("open db for egress dns failed: {e}"))?;
    let (target_kind, target_value) = route_target_to_parts(target);
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT d.dns_server
             FROM egress_targets t
             JOIN egress_dns_servers d ON d.egress_id = t.egress_id
             WHERE t.target_kind = ?1 AND t.target_value = ?2
             ORDER BY d.dns_server",
        )
        .map_err(|e| format!("prepare egress dns query failed: {e}"))?;
    let mapped = stmt
        .query_map(params![target_kind, target_value], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|e| format!("query egress dns failed: {e}"))?;
    Ok(mapped.filter_map(Result::ok).collect())
}

fn resolve_with_dns_servers(host: &str, dns_servers: &[String]) -> Result<Vec<IpAddr>, String> {
    let mut cfg = ResolverConfig::new();
    for dns in dns_servers {
        let ip: IpAddr = dns
            .parse()
            .map_err(|e| format!("invalid DNS server ip '{dns}': {e}"))?;
        cfg.add_name_server(NameServerConfig {
            socket_addr: SocketAddr::new(ip, 53),
            protocol: Protocol::Udp,
            tls_dns_name: None,
            trust_negative_responses: true,
            bind_addr: None,
        });
        cfg.add_name_server(NameServerConfig {
            socket_addr: SocketAddr::new(ip, 53),
            protocol: Protocol::Tcp,
            tls_dns_name: None,
            trust_negative_responses: true,
            bind_addr: None,
        });
    }
    let mut opts = ResolverOpts::default();
    // Routed connects and target tests use this; an unbounded DNS wait would
    // stall the caller when the configured servers are unreachable.
    opts.timeout = Duration::from_secs(TARGET_TEST_DNS_TIMEOUT_SECS);
    opts.attempts = 1;
    let resolver = Resolver::new(cfg, opts).map_err(|e| format!("create resolver failed: {e}"))?;
    let lookup = resolver
        .lookup_ip(host)
        .map_err(|e| format!("dns lookup for {host} failed: {e}"))?;
    let ips: Vec<IpAddr> = lookup.into_iter().collect();
    if ips.is_empty() {
        return Err(format!("dns lookup for {host} returned no addresses"));
    }
    Ok(ips)
}

fn resolve_socket_addrs(
    host: &str,
    port: u16,
    target: Option<&RouteTarget>,
    db_path: &str,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if let Some(target) = target {
        let dns_servers = load_dns_servers_for_target(db_path, target)?;
        if !dns_servers.is_empty() {
            let ips = resolve_with_dns_servers(host, &dns_servers)?;
            let addrs: Vec<SocketAddr> = ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            eprintln!(
                "routed dns: host={host} target={target:?} resolvers={dns_servers:?} addrs={addrs:?}"
            );
            return Ok(addrs);
        }
    }

    let addr = format!("{host}:{port}");
    let socket_addrs: Vec<SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&addr)
        .map_err(|e| format!("system DNS resolve failed for {addr}: {e}"))?
        .collect();
    if socket_addrs.is_empty() {
        return Err(format!("no address found for {addr}"));
    }
    eprintln!("routed dns: host={host} target={target:?} resolvers=system addrs={socket_addrs:?}");
    Ok(socket_addrs)
}

/// Load a `ProxyConfig` from the database by ID.
fn load_proxy_config(db_path: &str, proxy_id: &str) -> Result<ProxyConfig, String> {
    let repo = state_store::SqliteRuleRepository::open(db_path)
        .map_err(|e| format!("open repo for proxy config failed: {e}"))?;
    repo.get_proxy(proxy_id)
        .ok_or_else(|| format!("proxy '{proxy_id}' not found in database"))
}

/// Connect to `host:port` through a SOCKS5 or HTTP proxy.
/// For SOCKS5, the domain is sent directly to the proxy (proxy-side DNS resolution).
/// For HTTP CONNECT, the domain is included in the CONNECT line.
///
/// `daemon_mark` is stamped via `SO_MARK` on the proxy TCP socket **before**
/// connect so the SYN and the whole proxy handshake bypass NFQUEUE (marking
/// after connect is too late — conntrack judges the SYN).
fn connect_via_proxy_target(
    proxy: &ProxyConfig,
    host: &str,
    port: u16,
    daemon_mark: u32,
) -> Result<TcpStream, String> {
    eprintln!(
        "routed proxy connect: proxy={}:{} protocol={:?} target={host}:{port} daemon_mark={daemon_mark}",
        proxy.host, proxy.port, proxy.protocol
    );
    let stream = proxy_client::connect_via_proxy(
        proxy,
        host,
        port,
        std::time::Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS),
        daemon_mark,
    )
    .map_err(|e| format!("proxy connect to {}:{} failed: {e}", proxy.host, proxy.port))?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn linux_socket_bind_to_device(fd: i32, iface: &str) -> Result<(), std::io::Error> {
    let cname = std::ffi::CString::new(iface).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "interface name contains NUL",
        )
    })?;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            cname.as_ptr() as *const libc::c_void,
            cname.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn connect_via_device(addrs: &[SocketAddr], iface: &str) -> Result<TcpStream, String> {
    let src_ip = iface_primary_ipv4(iface)?;
    let mark = ensure_route_mark(&RouteTarget::Device(iface.to_string()))?;
    let mut last_err: Option<String> = None;
    eprintln!("routed device connect: iface={iface} src_ip={src_ip} fwmark={mark} addrs={addrs:?}");

    for sockaddr in addrs {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(*sockaddr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| format!("socket create failed: {e}"))?;
        #[cfg(target_os = "linux")]
        {
            if let Err(e) = linux_socket_bind_to_device(socket.as_raw_fd(), iface) {
                eprintln!(
                    "routed device connect: SO_BINDTODEVICE({iface}) failed ({e}); continuing with fwmark-only"
                );
            }
        }
        unsafe {
            let ret = libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const u32 as *const _,
                std::mem::size_of::<u32>() as u32,
            );
            if ret < 0 {
                return Err(format!(
                    "SO_MARK failed for device {iface} mark={mark}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        let local = SocketAddrV4::new(src_ip, 0);
        if let Err(e) = socket.bind(&socket2::SockAddr::from(local)) {
            eprintln!("routed device connect: source bind failed for {iface} ({src_ip}): {e}; continuing with mark-only routing");
        }
        let sock_addr: socket2::SockAddr = (*sockaddr).into();
        match socket.connect_timeout(&sock_addr, Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS)) {
            Ok(()) => return Ok(TcpStream::from(socket)),
            Err(e) => {
                last_err = Some(format!(
                    "connect via {iface} to {sockaddr} failed (timeout={}s): {e}",
                    ROUTED_CONNECT_TIMEOUT_SECS
                ));
            }
        }
    }
    let fallback_enabled = std::env::var(DEVICE_ROUTE_FALLBACK_ENV)
        .ok()
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false);
    if fallback_enabled {
        let current_default = default_route_iface();
        eprintln!(
            "routed device connect fallback: env {DEVICE_ROUTE_FALLBACK_ENV}=1, \
             iface={iface}, current_default={current_default:?}, retrying plain connect"
        );
        return connect_plain(addrs, enforcer::DAEMON_BYPASS_MARK);
    }
    Err(last_err.unwrap_or_else(|| "no candidate address to connect".to_string()))
}

fn iface_primary_ipv4(iface: &str) -> Result<Ipv4Addr, String> {
    let out = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface, "scope", "global"])
        .output()
        .map_err(|e| format!("failed to inspect interface {iface}: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        // Example:
        // 3: wlp0s20f3    inet 192.168.7.11/24 brd ...
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(idx) = parts.iter().position(|p| *p == "inet") {
            if let Some(cidr) = parts.get(idx + 1) {
                let ip = cidr.split('/').next().unwrap_or_default();
                if let Ok(parsed) = ip.parse::<Ipv4Addr>() {
                    return Ok(parsed);
                }
            }
        }
    }
    Err(format!("no global IPv4 found on interface {iface}"))
}

fn default_route_iface() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "get", "1.1.1.1"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(idx) = parts.iter().position(|p| *p == "dev") {
            if let Some(dev) = parts.get(idx + 1) {
                return Some((*dev).to_string());
            }
        }
    }
    None
}

fn route_probe_for(ip: &str) -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "get", ip])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or_default().trim().to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

/// Route lookup **with** SO_MARK — reflects policy routing for our routed connects (unmarked `ip route get` follows default route only).
fn route_probe_marked(ip: &str, mark: u32) -> Option<String> {
    let mark_arg = format!("0x{mark:x}");
    let out = std::process::Command::new("ip")
        .args(["route", "get", ip, "mark", &mark_arg])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or_default().trim().to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

fn fwmark_for_route_probe(target: &RouteTarget) -> Option<u32> {
    match target {
        RouteTarget::Tun(iface) => ensure_route_mark(&RouteTarget::Tun(iface.clone())).ok(),
        RouteTarget::Device(iface) => ensure_route_mark(&RouteTarget::Device(iface.clone())).ok(),
        RouteTarget::Proxy(_) => None, // Proxies don't use fwmark-based routing
    }
}

/// Connect to the first reachable address using a plain TCP socket.
///
/// `daemon_mark` is stamped via `SO_MARK` so nftables bypasses NFQUEUE for
/// the daemon's own relay connections. Without this, the daemon's outbound
/// packets are intercepted and attributed to "netkeep-daemon" instead of
/// the real application.
fn connect_plain(addrs: &[SocketAddr], daemon_mark: u32) -> Result<TcpStream, String> {
    let mut last_err: Option<String> = None;
    for sockaddr in addrs {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(*sockaddr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| format!("socket create failed: {e}"))?;

        // Stamp daemon fwmark so nftables output_early bypasses NFQUEUE.
        if daemon_mark != 0 {
            unsafe {
                let ret = libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &daemon_mark as *const u32 as *const _,
                    std::mem::size_of::<u32>() as u32,
                );
                if ret < 0 {
                    eprintln!(
                        "connect_plain: SO_MARK({daemon_mark}) failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
        }

        let sock_addr: socket2::SockAddr = (*sockaddr).into();
        match socket.connect_timeout(&sock_addr, Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS)) {
            Ok(()) => return Ok(TcpStream::from(socket)),
            Err(e) => {
                last_err = Some(format!(
                    "plain connect to {sockaddr} failed (timeout={}s): {e}",
                    ROUTED_CONNECT_TIMEOUT_SECS
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "no candidate address to connect".to_string()))
}

fn connect_via_tun(addrs: &[SocketAddr], iface: &str) -> Result<TcpStream, String> {
    // Do not reuse fwmarks discovered from `ip rule` (e.g. WireGuard's 0xca6c). That mark often means
    // "split-tunnel / bypass VPN" — SO_MARK then sends traffic out LAN (`main`), not the tunnel.
    let mark = ensure_route_mark(&RouteTarget::Tun(iface.to_string()))?;
    let mut last_err: Option<String> = None;
    eprintln!("routed tun connect: iface={iface} fwmark={mark} addrs={addrs:?}");
    for sockaddr in addrs {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(*sockaddr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| format!("socket create failed: {e}"))?;
        unsafe {
            let ret = libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &mark as *const u32 as *const _,
                std::mem::size_of::<u32>() as u32,
            );
            if ret < 0 {
                return Err(format!(
                    "SO_MARK failed for tun {iface} mark={mark}: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        let sock_addr: socket2::SockAddr = (*sockaddr).into();
        match socket.connect_timeout(&sock_addr, Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS)) {
            Ok(()) => return Ok(TcpStream::from(socket)),
            Err(e) => {
                last_err = Some(format!(
                    "connect via tun {iface} to {sockaddr} failed (timeout={}s): {e}",
                    ROUTED_CONNECT_TIMEOUT_SECS
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "no candidate address to connect".to_string()))
}

/// Seed useful egresses on first run: one LAN egress for the default-route
/// interface, plus one TUN egress per TUN/WireGuard interface found on the
/// system. Only called when no user-defined egresses exist yet.
fn seed_initial_egresses(repo: &mut SqliteRuleRepository) {
    // LAN — primary default-route interface.
    if let Some(iface) = detect_default_iface() {
        let id = format!("eg-lan-{iface}");
        if repo.get_egress(&id).is_none() {
            eprintln!("seed: creating LAN egress for default interface {iface}");
            repo.upsert_egress(&Egress {
                id,
                name: format!("LAN ({iface})"),
                color: "#3b82f6".to_string(),
                targets: vec![RouteTarget::Device(iface)],
                dns_servers: vec![],
                dns_target: None,
                dns_egress_id: None,
                fake_ip_ranges: Vec::new(),
                is_system_default: false,
                is_available: true,
                target_states: Vec::new(),
            });
        }
    } else {
        eprintln!("seed: could not detect default route interface, skipping LAN egress");
    }

    // TUN interfaces — WireGuard, throne, OpenVPN, etc.
    for iface in detect_tun_ifaces() {
        let id = format!("eg-tun-{iface}");
        if repo.get_egress(&id).is_none() {
            eprintln!("seed: creating TUN egress for {iface}");
            repo.upsert_egress(&Egress {
                id,
                name: format!("TUN ({iface})"),
                color: "#8b5cf6".to_string(),
                targets: vec![RouteTarget::Tun(iface)],
                dns_servers: vec![],
                dns_target: None,
                dns_egress_id: None,
                fake_ip_ranges: Vec::new(),
                is_system_default: false,
                is_available: true,
                target_states: Vec::new(),
            });
        }
    }
}

/// Run `ip route get 8.8.8.8` and extract the `dev <iface>` field.
fn detect_default_iface() -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "get", "8.8.8.8"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // Output: "8.8.8.8 via 192.168.1.1 dev enp3s0 src 192.168.1.5 …"
    let mut iter = text.split_whitespace();
    while let Some(tok) = iter.next() {
        if tok == "dev" {
            return iter.next().map(str::to_string);
        }
    }
    None
}

/// Return all TUN-type interfaces on the system (type=65534 in sysfs).
/// Excludes loopback. Used for initial egress seeding.
fn detect_tun_ifaces() -> Vec<String> {
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return vec![];
    };
    let mut ifaces = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let type_path = format!("/sys/class/net/{name}/type");
        if let Ok(t) = fs::read_to_string(&type_path) {
            // type 65534 = TUN/TAP; WireGuard reports as type 65534 (wireguard interfaces
            // also appear here as they are tun devices at the kernel level).
            if t.trim() == "65534" {
                ifaces.push(name);
            }
        }
    }
    ifaces.sort();
    ifaces
}

fn open_routed_tcp(
    host: String,
    port: u16,
    target: RouteTarget,
    db_path: String,
) -> Result<String, String> {
    // Resolve and connect upstream synchronously so any failure is reported
    // to the emulator as a ControlResponse::Error *before* RoutedTcpReady is
    // sent.  Previously the connect happened inside the relay thread, so the
    // emulator received RoutedTcpReady immediately and curl was left stuck for
    // up to ROUTED_CONNECT_TIMEOUT_SECS before getting an abrupt TCP close.
    let upstream = match &target {
        RouteTarget::Proxy(id) => {
            // Proxy connections skip local DNS resolution — SOCKS5 and HTTP
            // CONNECT send the domain to the proxy, which resolves it on the
            // far side.  This also avoids leaking DNS through the local resolver.
            let proxy = load_proxy_config(&db_path, id)?;
            connect_via_proxy_target(&proxy, &host, port, enforcer::DAEMON_BYPASS_MARK)
        }
        _ => {
            // Tun/Device paths need local DNS resolution and route probes.
            let addrs = resolve_socket_addrs(&host, port, Some(&target), &db_path)?;
            if let Some(first) = addrs.first() {
                if let Some(route_line) = route_probe_for(&first.ip().to_string()) {
                    eprintln!(
                        "routed route-probe (default/unmarked): target={target:?} first_addr={first} ip_route_get=\"{route_line}\""
                    );
                }
                if let Some(mark) = fwmark_for_route_probe(&target) {
                    if let Some(mline) = route_probe_marked(&first.ip().to_string(), mark) {
                        eprintln!(
                            "routed route-probe (fwmark={mark}): target={target:?} first_addr={first} ip_route_get=\"{mline}\""
                        );
                    }
                }
            }
            match &target {
                RouteTarget::Tun(iface) => connect_via_tun(&addrs, iface),
                RouteTarget::Device(iface) => connect_via_device(&addrs, iface),
                RouteTarget::Proxy(_) => unreachable!(),
            }
        }
    }?;

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();
    std::thread::spawn(move || {
        let (client, _) = match listener.accept() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("routed relay accept failed: {e}");
                return;
            }
        };
        let _ = relay_bidirectional(client, upstream);
    });
    Ok(listen_addr)
}

/// Runtime knobs that `handle_client` needs to actually carry out side-effecting
/// requests like `SetNfqueueEnabled` (which rewrites nftables) and `Unlock`.
///
/// Kept as a small struct rather than free-floating parameters so the
/// `handle_client` signature stays readable as more knobs land.
#[derive(Clone)]
struct DaemonRuntime {
    /// nftables bootstrap, `None` only when nft setup failed at boot (in which
    /// case there's nothing to toggle).
    bootstrap: Option<Arc<dyn NftablesBootstrap>>,
    /// Queue number to use when interception is *enabled*. When `None`, the
    /// daemon was started without `NETKEEP_NFQUEUE` and the tray toggle
    /// can't bring interception up on its own — there is no userspace
    /// `NfqueueProcessor` running to drain the queue, so installing
    /// `queue num N` rules would just drop every packet.
    nfqueue_num: Option<u16>,
    route_mark_base: u32,
    /// Live proxy redirects, including outputs selected after startup.
    proxy_routes: Arc<Mutex<proxy_routes::ProxyRoutes>>,
    /// User-configured fallback resolvers, shared with the DNS forwarder.
    default_dns: DefaultDns,
}

/// Decision returned by [`plan_nfqueue_toggle`]. Splitting the gate logic from
/// the side-effecting call keeps the toggle behavior unit-testable.
#[derive(Debug, PartialEq, Eq)]
enum NfqueueToggleAction {
    /// Re-apply nftables with `queue` (`Some(n)` adds `queue num n` rules,
    /// `None` removes them), then commit the cached flag.
    Apply { queue: Option<u16> },
    /// Reject the toggle with this error message; the cached flag stays where
    /// it was so `Health` keeps reporting the actual kernel state.
    Reject(String),
}

/// Decide what to do for a `SetNfqueueEnabled { enabled }` request given the
/// daemon's current runtime config. Pure function so the table of (bootstrap
/// present, queue configured, enabled requested) is exhaustive and testable.
fn plan_nfqueue_toggle(
    bootstrap_present: bool,
    nfqueue_num: Option<u16>,
    enabled: bool,
) -> NfqueueToggleAction {
    if !bootstrap_present {
        return NfqueueToggleAction::Reject(
            "cannot toggle interception: nftables not active (daemon failed to install rules at boot — re-check root permissions and `nft list ruleset`)".to_string(),
        );
    }
    if enabled && nfqueue_num.is_none() {
        return NfqueueToggleAction::Reject(
            "cannot enable interception: daemon was started without NETKEEP_NFQUEUE — without a queue number there is no NfqueueProcessor draining packets, so adding `queue num N` rules would drop every flow. Set NETKEEP_NFQUEUE (e.g. 0) in the systemd unit and restart netkeepd.".to_string(),
        );
    }
    NfqueueToggleAction::Apply {
        queue: if enabled { nfqueue_num } else { None },
    }
}

/// Run a manual connectivity test for a settings "Targets" tab request.
/// Called on the daemon connection thread *without* the service lock: the
/// HTTP probe or TCP connect (and any DNS it needs) can take seconds, and the
/// packet path needs the service lock for every new flow decision. The lock
/// is taken only to read the proxy record and to record the result.
fn run_target_test(
    target: &RouteTarget,
    host: &str,
    port: u16,
    service: &Arc<Mutex<ControlService<SqliteRuleRepository>>>,
    db_path: &str,
) -> ControlResponse {
    let (success, latency_ms, error) = match target {
        RouteTarget::Proxy(proxy_id) => match load_proxy_config(db_path, proxy_id) {
            Ok(proxy) => {
                let url = format!("http://{host}:{port}/");
                let timeout = std::time::Duration::from_secs(10);
                match proxy_client::test_http_connectivity(
                    &proxy,
                    &url,
                    timeout,
                    enforcer::DAEMON_BYPASS_MARK,
                ) {
                    Ok(ms) => (true, ms, None),
                    Err(e) => (false, 0, Some(e.to_string())),
                }
            }
            Err(_) => {
                return ControlResponse::ProxyTestResult {
                    success: false,
                    latency_ms: 0,
                    error: Some(format!("proxy '{proxy_id}' not found")),
                }
            }
        },
        RouteTarget::Device(_) | RouteTarget::Tun(_) => {
            match test_route_target(target, host, port, db_path) {
                Ok(ms) => (true, ms, None),
                Err(e) => (false, 0, Some(e)),
            }
        }
    };
    if let RouteTarget::Proxy(proxy_id) = target {
        // The proxy test updates its health state: a pass makes the proxy
        // usable again, a failure makes the egress skip it on the next
        // decision. Device/Tun state is owned by the kernel listener; a
        // manual test there only reports the result.
        match service.lock() {
            Ok(mut svc) => {
                svc.record_proxy_test(proxy_id, success);
            }
            Err(_) => eprintln!("target test: service lock poisoned, proxy state not recorded"),
        }
    }
    ControlResponse::ProxyTestResult {
        success,
        latency_ms,
        error,
    }
}

fn handle_client(
    stream: UnixStream,
    service: &Arc<Mutex<ControlService<SqliteRuleRepository>>>,
    runtime: &DaemonRuntime,
    notification_tx: &broadcast::Sender<PushNotification>,
    db_path: &str,
) -> Result<(), String> {
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if bytes == 0 {
        return Err("empty request".to_string());
    }
    let requests = match control_api::decode_request(line.trim_end()) {
        Ok(requests) => requests,
        Err(err) => {
            // Reply with the reason instead of closing silently: the client
            // would otherwise try to parse an empty line and report only
            // `EOF while parsing a value`.
            let payload = serde_json::to_string(&ControlResponse::Error(err.clone()))
                .map_err(|e| e.to_string())?;
            (&stream)
                .write_all(format!("{payload}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            return Err(err);
        }
    };
    let request = requests
        .first()
        .cloned()
        .ok_or_else(|| "empty request".to_string())?;

    let is_subscribe = matches!(request, ControlRequest::SubscribeToPending);
    let deleted_egress = match &request {
        ControlRequest::DeleteEgress { id } => Some(id.clone()),
        _ => None,
    };
    // The system-default egress is where the settings UI stores the fallback
    // DNS. Pick the new settings out before the request is consumed, and apply
    // them to the shared forwarder cell only after the service accepts the
    // write.
    let default_dns_update = match &request {
        ControlRequest::UpsertEgress(egress)
            if egress.is_system_default || egress.id == "eg-default" =>
        {
            Some(DnsDefaults::from_egress(Some(egress)))
        }
        _ => None,
    };

    let response = if matches!(request, ControlRequest::Unlock) {
        let on_console = peer_pid(&stream).map(is_physical_console).unwrap_or(false);
        if !on_console {
            ControlResponse::Error(
                "unlock rejected: must be run from a physical console (not SSH or pty)".to_string(),
            )
        } else if let Some(bs) = runtime.bootstrap.as_deref() {
            match bs.teardown() {
                Ok(()) => ControlResponse::Unlocked,
                Err(e) => ControlResponse::Error(format!("nftables teardown failed: {e}")),
            }
        } else {
            // No nftables active — nothing to tear down.
            ControlResponse::Unlocked
        }
    } else if let ControlRequest::SetNfqueueEnabled { enabled } = request {
        // Previously this just flipped a status bit in the service and never
        // touched the kernel — which is exactly why the tray toggle felt
        // "unreliable" (it was a no-op the user couldn't observe). Now the
        // handler actually re-applies the nftables protection chains with
        // `queue num N` rules added or omitted, and only on success does it
        // record the flag in the service so `Health` reflects truth.
        match plan_nfqueue_toggle(runtime.bootstrap.is_some(), runtime.nfqueue_num, enabled) {
            NfqueueToggleAction::Reject(msg) => ControlResponse::Error(msg),
            NfqueueToggleAction::Apply { queue } => {
                // `bootstrap.is_some()` already checked by the planner.
                let bs = runtime.bootstrap.as_deref().expect("bootstrap present");
                let result = {
                    let routes = runtime.proxy_routes.lock().map_err(|e| e.to_string())?;
                    bs.setup(queue, runtime.route_mark_base, &routes.redirects())
                };
                match result {
                    Ok(()) => {
                        // Only commit the flag after nftables actually applied,
                        // so a kernel failure can't leave the UI claiming
                        // interception is on when no rules exist.
                        let mut svc = service
                            .lock()
                            .map_err(|_| "service lock poisoned".to_string())?;
                        svc.handle(ControlRequest::SetNfqueueEnabled { enabled })
                    }
                    Err(e) => ControlResponse::Error(format!(
                        "nftables update failed: {e} (interception state unchanged)"
                    )),
                }
            }
        }
    } else if let ControlRequest::OpenRoutedTcp { host, port, target } = request {
        match open_routed_tcp(host, port, target, db_path.to_string()) {
            Ok(listen_addr) => ControlResponse::RoutedTcpReady { listen_addr },
            Err(e) => ControlResponse::Error(e),
        }
    } else if let ControlRequest::TestRouteTarget { target, host, port } = request {
        run_target_test(&target, &host, port, service, db_path)
    } else {
        let mut svc = service
            .lock()
            .map_err(|_| "service lock poisoned".to_string())?;
        let mut response = svc.handle(request);
        for extra in requests.iter().skip(1) {
            if matches!(response, ControlResponse::Ok) {
                response = svc.handle(extra.clone());
            }
        }
        response
    };

    if matches!(&response, ControlResponse::Ok) {
        if let Some(defaults) = default_dns_update {
            if let Ok(mut current) = runtime.default_dns.lock() {
                *current = defaults;
            }
        }
        // The service clears a deleted egress from every default-DNS
        // reference; the shared forwarder cell must follow, or the daemon
        // keeps asking a path that no longer exists.
        if deleted_egress.is_some() {
            let defaults = current_default_dns(service);
            if let Ok(mut current) = runtime.default_dns.lock() {
                *current = defaults;
            }
        }
    }

    let mut writer = &stream;
    let payload = serde_json::to_string(&response).map_err(|e| e.to_string())?;
    writer
        .write_all(format!("{payload}\n").as_bytes())
        .map_err(|e| e.to_string())?;

    // If client requested subscription, spawn a thread to push notifications.
    if is_subscribe {
        let stream_clone = stream.try_clone().map_err(|e| e.to_string())?;
        let mut rx = notification_tx.subscribe();
        std::thread::spawn(move || {
            let mut writer = &stream_clone;
            loop {
                match rx.blocking_recv() {
                    Ok(notif) => {
                        if let Ok(payload) = serde_json::to_string(&notif) {
                            if writer.write_all(format!("{payload}\n").as_bytes()).is_err() {
                                break; // subscriber disconnected
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Buffer full, skip ahead to the newest messages.
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    Ok(())
}

fn main() {
    metrics::start_metrics_server();

    let socket_path =
        std::env::var("NETKEEP_SOCKET_PATH").unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());
    let db_path = std::env::var("NETKEEP_DB_PATH").unwrap_or_else(|_| {
        std::env::var("HOME")
            .map(|h| format!("{h}/{DEFAULT_DB_RELATIVE}"))
            .unwrap_or_else(|_| format!("/root/{DEFAULT_DB_RELATIVE}"))
    });
    // Ensure the parent directory exists before SQLite tries to open the file.
    if let Some(parent) = std::path::Path::new(&db_path).parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            eprintln!(
                "warning: could not create db directory {}: {e}",
                parent.display()
            );
        }
    }
    let default_timeout_secs = parse_env_u64("NETKEEP_DEFAULT_TIMEOUT_SECS", DEFAULT_TIMEOUT_SECS);
    let tcp_timeout_secs = parse_env_u64("NETKEEP_TCP_TIMEOUT_SECS", default_timeout_secs);
    let udp_timeout_secs = parse_env_u64("NETKEEP_UDP_TIMEOUT_SECS", default_timeout_secs);
    let quic_timeout_secs = parse_env_u64("NETKEEP_QUIC_TIMEOUT_SECS", default_timeout_secs);
    let other_timeout_secs = parse_env_u64("NETKEEP_OTHER_TIMEOUT_SECS", default_timeout_secs);
    let route_mark_base: u32 = std::env::var(ROUTE_MARK_BASE_ENV)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(ROUTE_MARK_BASE);
    init_route_policy(route_mark_base);
    println!(
        "route mark base: {route_mark_base} (table base: {})",
        10000 + route_mark_base
    );

    // The tray and the CLI default to the packaged runtime directory; a
    // manually started daemon must land on the same socket or the two never
    // meet. Create it first, because `/run/netkeep` does not exist without
    // the systemd unit (`RuntimeDirectory=netkeep`).
    if let Some(parent) = std::path::Path::new(&socket_path).parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            eprintln!(
                "warning: could not create socket directory {}: {e}",
                parent.display()
            );
        }
    }
    let _ = fs::remove_file(&socket_path);
    let listener = match UnixListener::bind(&socket_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("failed to bind socket at {socket_path}: {err}");
            std::process::exit(1);
        }
    };
    // Ensure non-root clients (GPUI/CLI) can connect even when daemon runs as root.
    // This avoids recurring "Permission denied (os error 13)" for non-root clients.
    if let Err(err) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666)) {
        eprintln!("failed to set socket permissions on {socket_path}: {err}");
        std::process::exit(1);
    }

    let mut repo = match SqliteRuleRepository::open(&db_path) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!("failed to open sqlite db at {db_path}: {err}");
            std::process::exit(1);
        }
    };

    // Bug 2: delete all UntilRestart rules on every startup.
    repo.purge_session_rules();
    repo.purge_session_route_rules();

    // Ensure the system default egress exists; do not auto-seed per-interface egresses.
    // Interface availability is checked at routing time by first_available_target().
    if repo.get_egress("eg-default").is_none() {
        repo.upsert_egress(&Egress {
            id: "eg-default".to_string(),
            name: "Default Route".to_string(),
            color: "#6b7280".to_string(),
            targets: vec![],
            dns_servers: vec![],
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: Vec::new(),
            is_system_default: true,
            is_available: true,
            target_states: Vec::new(),
        });
    }

    // On first run (no user-defined egresses exist yet), seed useful egresses:
    // one LAN egress for the default-route interface, plus one egress per TUN
    // interface found on the system (WireGuard, throne, etc.).
    let user_egresses: Vec<_> = repo
        .list_egresses()
        .into_iter()
        .filter(|e| !e.is_system_default)
        .collect();
    if user_egresses.is_empty() {
        seed_initial_egresses(&mut repo);
    }

    let startup_now = now_secs();

    // Bug 5: restore pending decisions that haven't expired.
    let live_pending = repo.list_live_pending(startup_now);

    // The system-default egress carries the user-configured fallback DNS,
    // how to reach it, and the machine's fake-IP ranges. Read it before the
    // repository moves into the service; the forwarder shares the cell so a
    // settings change applies without a restart.
    let default_dns: DefaultDns = Arc::new(Mutex::new(DnsDefaults::from_egress(
        repo.get_default_egress().as_ref(),
    )));

    let decision_engine = DecisionEngine::new(
        DEFAULT_PENDING_LIMIT,
        default_timeout_secs,
        OverflowPolicy::DenyNew,
    )
    .with_protocol_timeouts(
        tcp_timeout_secs,
        udp_timeout_secs,
        quic_timeout_secs,
        other_timeout_secs,
    );

    // NEW: Create broadcast channel for push notifications (buffer 500 messages)
    let (notification_tx, _) = tokio::sync::broadcast::channel(500);

    let service = Arc::new(Mutex::new(ControlService::with_decision_engine_and_health(
        repo,
        decision_engine,
        HealthConfig {
            pending_limit: DEFAULT_PENDING_LIMIT,
            default_timeout_secs,
            tcp_timeout_secs,
            udp_timeout_secs,
            quic_timeout_secs,
            other_timeout_secs,
        },
        notification_tx.clone(), // Pass sender to service
    )));

    // Target health: the listener fills the map from netlink link/route
    // events. On every change it repairs the affected policy-route tables and
    // bumps the routing revision so NFQUEUE re-resolves cached verdicts on
    // the next SYN. Started before the socket serves requests so the first
    // decision already sees the snapshot.
    let listener_health = target_health::new_health_map();
    let service_for_events = Arc::clone(&service);
    let health_for_events = Arc::clone(&listener_health);
    // Repairs spawn `ip` subprocesses; they run on a dedicated worker so the
    // netlink reader keeps draining events and the socket buffer does not
    // overflow while a table is being reinstalled.
    let (repair_tx, repair_rx) = std::sync::mpsc::channel::<target_health::HealthEvent>();
    std::thread::spawn(move || {
        let manager = SystemRouteManager::new();
        for event in repair_rx {
            eprintln!("target-health event: {event:?}");
            let targets = match route_policy_state().lock() {
                Ok(state) => targets_to_repair(&event, &state.marks_by_target, &health_for_events),
                Err(_) => Vec::new(),
            };
            for (target, mark) in targets {
                reinstall_route_for_target(&manager, &target, mark);
            }
            // A state change in an egress target must invalidate verdicts
            // cached for the old target. The bump is cheap; the worker takes
            // the service lock briefly.
            if let Ok(mut svc) = service_for_events.lock() {
                svc.bump_routing_revision();
            }
        }
    });
    let repair_tx_for_listener = repair_tx.clone();
    let listener_ok = target_health::spawn_listener(
        Arc::clone(&listener_health),
        Arc::new(move |event| {
            let _ = repair_tx_for_listener.send(event);
        }),
    );
    if let Err(e) = &listener_ok {
        // Without the listener the map would be a startup snapshot that never
        // updates: worse than the pre-listener live check. Leave the service
        // on the fallback (operstate read per decision) instead.
        eprintln!("target-health listener unavailable (falling back to live checks): {e}");
    }

    {
        let mut svc = service.lock().expect("service lock");
        svc.restore_pending(live_pending);
        if listener_ok.is_ok() {
            svc.set_target_health(Arc::clone(&listener_health));
        }
        // Imported rule sets are copied next to the database
        // (`<db dir>/rule-sets/`), so the data dir follows NETKEEP_DB_PATH.
        if let Some(dir) = std::path::Path::new(&db_path).parent() {
            svc.set_rule_set_data_dir(dir);
        }
        // route_mark_fn is set after proxy_marks is built below.
    }

    let health = {
        let mut svc = service.lock().expect("service lock");
        svc.handle(ControlRequest::Health)
    };
    println!(
        "daemon listening on {socket_path}, db={db_path}, \
         timeouts(default={default_timeout_secs}, tcp={tcp_timeout_secs}, \
         udp={udp_timeout_secs}, quic={quic_timeout_secs}, \
         other={other_timeout_secs}) {health:?}"
    );

    // Bug 1: tick every second so expired pending decisions are cleaned up.
    let service_for_timer = Arc::clone(&service);
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        if let Ok(mut svc) = service_for_timer.lock() {
            svc.tick(now_secs());
        }
    });

    // Data-path failures (proxy unreachable, egress DNS failed, egress with no
    // resolvers) must reach the UI. The proxy and forwarder threads call this
    // closure; the control service aggregates and publishes them.
    let alert_sink: core_types::EgressAlertSink = {
        let svc = Arc::clone(&service);
        Arc::new(move |alert: core_types::EgressAlert| {
            if let Ok(mut svc) = svc.lock() {
                svc.record_egress_alert(alert, now_secs());
            }
        })
    };

    // Parse optional NFQUEUE config (set NETKEEP_NFQUEUE=<queue_num>).
    let nfqueue_num: Option<u16> = std::env::var("NETKEEP_NFQUEUE")
        .ok()
        .and_then(|s| s.trim().parse().ok());

    // Shared DNS cache for NFQUEUE classifier, DNS snoop, and DNS forwarder.
    // Created unconditionally so all subsystems share the same IP→domain mappings.
    let dns_cache = SniDnsCache::new();

    // The forwarder is on the DNS path whether or not interception is live:
    // it always owns 127.0.0.1:53, so with interception off it must keep
    // answering without attributing or applying rules. Hand it the same
    // flag the tray toggle flips.
    let interception: InterceptionState = match service.lock() {
        Ok(svc) => svc.interception_state(),
        Err(_) => {
            eprintln!("service lock poisoned; DNS forwarder will treat interception as off");
            Arc::new(std::sync::atomic::AtomicBool::new(false))
        }
    };

    // Start eBPF DNS tracker + DNS forwarder if enabled.
    // Set NETKEEP_DNS_FORWARDER=1 to enable (requires root + CAP_BPF).
    if std::env::var("NETKEEP_DNS_FORWARDER")
        .ok()
        .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
    {
        // Load the eBPF DNS tracker on a worker thread, not here.
        //
        // `DnsTracker::load()` sends a large program through the kernel
        // verifier and took 9 s on this machine (journal: "daemon listening"
        // at 08:25:34, "eBPF load failed" + "nftables rules applied" at
        // 08:25:43). Doing it inline left the daemon enforcing nothing — no
        // nftables table, no NFQUEUE, no socket tracker — for that whole
        // window, so every restart silently let traffic through unfiltered.
        // The forwarder starts immediately and picks the tracker up when the
        // slot is filled.
        let dns_tracker_slot = DnsTrackerSlot::new();
        {
            let slot = Arc::clone(&dns_tracker_slot);
            std::thread::spawn(move || match DnsTracker::load() {
                Ok(t) => slot.install(Some(Arc::new(t))),
                Err(e) => {
                    // `{e:#}` renders the whole context chain. With `{e}` the
                    // kernel's rejection reason was dropped, leaving only
                    // "failed to load kprobe into kernel".
                    eprintln!("dns-tracker: eBPF load failed: {e:#}");
                    eprintln!("dns-tracker: will use SOCK_DIAG fallback only");
                    slot.install(None);
                }
            });
        }

        // Capture system DNS before we bind port 53.
        let system_dns = SystemDns::from_resolv_conf();
        eprintln!(
            "dns-tracker: system DNS fallback: {:?}",
            system_dns.as_ref().map(|s| s.addr)
        );

        // Build egress resolver closure: (process_name, process_exe, domain) →
        // (target, dns_servers). DNS consults the routing list directly (no
        // access rule) with a domain-only flow context; see
        // `ControlService::lookup_dns_egress` and docs/dns-forwarder.md.
        let service_for_dns = Arc::clone(&service);
        let egress_resolver: EgressResolver = Arc::new(move |process_name, process_exe, domain| {
            let mut svc = service_for_dns.lock().ok()?;
            // Build a minimal FlowContext for policy matching. The exe comes
            // from the resolver when /proc supplied it: a route rule that pins
            // an exe path cannot match without it, and dropping it sent the
            // query to system DNS instead of the egress's resolvers.
            let flow = core_types::FlowContext {
                reverse_dns: None,
                process_origin: core_types::ProcessOrigin::Unresolved,
                process_name: Some(process_name.to_string()),
                process_exe: process_exe.map(str::to_string),
                app_name: None,
                source_ip: String::new(),
                source_port: 0,
                destination_ip: String::new(),
                destination_port: 53,
                destination_domain: Some(domain.to_string()),
                domain_source: core_types::DomainSource::Dns,
                protocol: core_types::TransportProtocol::Udp,
                direction: core_types::FlowDirection::Outbound,
                device_label: None,
                tcp_syn: false,
            };
            svc.lookup_dns_egress(&flow)
        });

        // Build fwmark resolver: RouteTarget → fwmark for policy routing (Tun egress DNS).
        let fwmark_resolver: FwmarkResolver =
            Arc::new(|target: &RouteTarget| ensure_route_mark(target).ok());

        // The egress the default DNS is asked through, resolved to its
        // current first available target. Storing the egress id instead of a
        // target keeps the choice valid when a tunnel comes up or a proxy is
        // replaced.
        let egress_dns: EgressDnsResolver = {
            let service_for_egress_dns = Arc::clone(&service);
            Arc::new(move |egress_id: &str| {
                let egress = egress_snapshot(&service_for_egress_dns)
                    .into_iter()
                    .find(|egress| egress.id == egress_id && !egress.is_system_default)?;
                let target = first_available_target(&egress)?;
                Some(EgressDns {
                    label: egress.name,
                    target,
                    servers: egress.dns_servers,
                })
            })
        };

        // Retry path for a forged answer: the first available egress that
        // leaves the local network. Proxy first, then tun, then a device —
        // a second physical NIC is the same poisoned resolver upstream. The
        // target that produced the forged answer is excluded.
        let fallback_dns: FallbackDns = {
            let service_for_fallback = Arc::clone(&service);
            Arc::new(move |exclude: Option<&RouteTarget>| {
                egress_snapshot(&service_for_fallback)
                    .into_iter()
                    .filter(|egress| !egress.is_system_default && !egress.dns_servers.is_empty())
                    .filter_map(|egress| {
                        let target = first_available_target(&egress)?;
                        if exclude == Some(&target) {
                            return None;
                        }
                        let priority = match target {
                            RouteTarget::Proxy(_) => 0u8,
                            RouteTarget::Tun(_) => 1,
                            RouteTarget::Device(_) => 2,
                        };
                        let label = if egress.name.trim().is_empty() {
                            egress.id
                        } else {
                            egress.name
                        };
                        Some((
                            priority,
                            FallbackResolver {
                                label,
                                target,
                                servers: egress.dns_servers,
                            },
                        ))
                    })
                    .min_by_key(|(priority, _)| *priority)
                    .map(|(_, resolver)| resolver)
            })
        };

        match DnsForwarder::bind(DnsForwarderConfig {
            tracker: dns_tracker_slot,
            egress_resolver,
            fwmark_resolver,
            system_dns,
            default_dns: default_dns.clone(),
            fallback_dns: Some(fallback_dns),
            egress_dns: Some(egress_dns),
            dns_cache: dns_cache.clone(),
            daemon_mark: enforcer::DAEMON_BYPASS_MARK,
            alerts: Some(Arc::clone(&alert_sink)),
            interception,
        }) {
            Ok(forwarder) => {
                std::thread::spawn(move || forwarder.run());
                eprintln!("dns-forwarder: started on 127.0.0.1:53");
            }
            Err(e) => {
                eprintln!("dns-forwarder: failed to bind port 53: {e}");
                eprintln!("dns-forwarder: hint: set /etc/resolv.conf nameserver to 127.0.0.1 and ensure nothing else is using port 53");
            }
        }
    }

    // Start one transparent proxy per enabled proxy, each on a different port.
    // Build a map: proxy_id → (fwmark, local_port).
    // fwmarks are allocated below DAEMON_BYPASS_MARK (which is PROXY_REDIRECT_MARK - 1)
    // so proxy marks never collide with the daemon bypass mark (19998) or the
    // legacy PROXY_REDIRECT_MARK (19999) — a collision would make nftables
    // redirect the daemon's own marked sockets into a proxy tunnel.
    // PROXY_REDIRECT_MARK = ROUTE_MARK_BASE - 1; we allocate downward from DAEMON_BYPASS_MARK - 1.
    let proxy_marks: std::collections::HashMap<String, (u32, u16)> = {
        let proxies: Vec<ProxyConfig> = {
            let mut svc = service.lock().expect("service lock");
            match svc.handle(control_api::ControlRequest::ListProxies) {
                control_api::ControlResponse::ProxyList(p) => p,
                _ => vec![],
            }
        };
        let enabled_proxies: Vec<_> = proxies.into_iter().filter(|p| p.enabled).collect();
        let mut map = std::collections::HashMap::new();
        for (i, proxy) in enabled_proxies.into_iter().enumerate() {
            // Allocate a mark below DAEMON_BYPASS_MARK: 19997, 19996, ...
            let mark = enforcer::DAEMON_BYPASS_MARK - 1 - i as u32;
            let tp = match proxy_client::transparent::TransparentProxy::bind(
                "127.0.0.1:0",
                proxy.clone(),
                std::time::Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS),
                enforcer::DAEMON_BYPASS_MARK,
                dns_cache.clone(),
                Some(Arc::clone(&alert_sink)),
            ) {
                Ok(tp) => tp,
                Err(e) => {
                    eprintln!("transparent proxy bind failed for proxy {}: {e}", proxy.id);
                    continue;
                }
            };
            let port = tp
                .local_addr()
                .expect("transparent proxy local_addr failed")
                .port();
            let tp = Arc::new(tp);
            std::thread::spawn(move || tp.run());
            eprintln!(
                "transparent proxy for proxy {} listening on 127.0.0.1:{port} (fwmark={mark})",
                proxy.id
            );
            map.insert(proxy.id, (mark, port));
        }
        map
    };
    // Build the list of (mark, port) pairs for nftables setup.
    let proxy_routes = Arc::new(Mutex::new(proxy_routes::ProxyRoutes::new(proxy_marks)));
    let proxy_redirects = proxy_routes.lock().expect("proxy routes lock").redirects();

    // Now that proxy_marks is ready, set the fwmark lookup function on the service.
    {
        let mut svc = service.lock().expect("service lock");
        let routes_for_fn = Arc::clone(&proxy_routes);
        let db_for_proxy = db_path.clone();
        let dns_for_proxy = dns_cache.clone();
        let alerts_for_proxy = Arc::clone(&alert_sink);
        svc.set_route_mark_fn(move |target| match target {
            RouteTarget::Proxy(id) => {
                let result =
                    routes_for_fn
                        .lock()
                        .map_err(|e| e.to_string())
                        .and_then(|mut routes| {
                            routes.ensure(
                                id,
                                || {
                                    let proxy = load_proxy_config(&db_for_proxy, id)?;
                                    if !proxy.enabled {
                                        return Err(format!("proxy '{id}' is disabled"));
                                    }
                                    let listener =
                                        proxy_client::transparent::TransparentProxy::bind(
                                            "127.0.0.1:0",
                                            proxy,
                                            Duration::from_secs(ROUTED_CONNECT_TIMEOUT_SECS),
                                            enforcer::DAEMON_BYPASS_MARK,
                                            dns_for_proxy.clone(),
                                            Some(Arc::clone(&alerts_for_proxy)),
                                        )
                                        .map_err(|e| e.to_string())?;
                                    let port =
                                        listener.local_addr().map_err(|e| e.to_string())?.port();
                                    Ok((port, Arc::new(listener)))
                                },
                                |mark, port| SystemNftablesBootstrap.add_proxy_redirect(mark, port),
                            )
                        });
                match result {
                    Ok((mark, listener)) => {
                        if let Some(listener) = listener {
                            std::thread::spawn(move || listener.run());
                        }
                        Some(mark)
                    }
                    Err(e) => {
                        eprintln!("proxy routing setup failed for '{id}': {e}");
                        None
                    }
                }
            }
            _ => ensure_route_mark(target).ok(),
        });
    }

    // Always install the nftables protection chains — they preserve our route
    // mark across other tools' marking chains (e.g. throne, sing-box) so that
    // device-routed relay connections actually leave via the requested NIC.
    // NFQUEUE rules are only added when NETKEEP_NFQUEUE is set.
    let bs: Arc<dyn NftablesBootstrap> = Arc::new(SystemNftablesBootstrap);
    if !proxy_redirects.is_empty() && nfqueue_num.is_none() {
        eprintln!(
            "warning: transparent proxy is listening but NETKEEP_NFQUEUE is unset — \
             outbound traffic will not be marked for proxy redirect (set NETKEEP_NFQUEUE, e.g. 0)"
        );
    }

    let nftables_ready = match bs.setup(nfqueue_num, route_mark_base, &proxy_redirects) {
        Ok(()) => {
            println!(
                "nftables rules applied (route_mark_base={route_mark_base}, nfqueue={nfqueue_num:?})"
            );
            true
        }
        Err(e) => {
            eprintln!("nftables setup failed (are you root?): {e}");
            false
        }
    };

    // Load eBPF socket tracker for instant PID resolution.
    // This hooks inet_sock_set_state (TCP) and udp_sendmsg (UDP) in the kernel
    // to capture PIDs at socket creation time — before NFQUEUE delivers packets.
    // Falls back gracefully if eBPF is unavailable (no CAP_BPF, old kernel).
    let sock_tracker: Option<Arc<SockTracker>> = match SockTracker::load() {
        Ok(t) => {
            eprintln!("sock-tracker: eBPF socket tracker loaded successfully");
            Some(Arc::new(t))
        }
        Err(e) => {
            // Print the FULL error chain — the kernel/verifier reason is nested
            // in the anyhow source and "{e}" only shows the outermost context.
            eprintln!(
                "sock-tracker: eBPF load failed; will use SOCK_DIAG + /proc fallback only. \
                 Full error chain: {e:#}"
            );
            None
        }
    };

    // Start the NFQUEUE processor if enabled and nftables came up.
    let proxy_routes_for_recovery = Arc::clone(&proxy_routes);
    let bootstrap: Option<Arc<dyn NftablesBootstrap>> = if nftables_ready {
        if let Some(queue_num) = nfqueue_num {
            let resolver: ProcProcessResolver = match sock_tracker {
                Some(ref tracker) => ProcProcessResolver::with_sock_tracker(
                    Arc::clone(tracker) as Arc<dyn flow_classifier::SocketTracker>
                ),
                None => ProcProcessResolver::new(),
            };
            let classifier = FlowClassifier::new(
                resolver,
                dns_cache.clone(),
                FakeDeviceLabelResolver { result: None },
            )
            // Reverse-DNS names are display hints for destinations that carry
            // no name of their own (an SSH connection to an IP). The lookup
            // runs on a worker thread; classification only reads its cache.
            .with_reverse_ptr(flow_classifier::ptr::PtrCache::spawn());
            let registrar = SharedService(Arc::clone(&service));
            match NfqueueProcessor::open(queue_num, classifier, registrar, dns_cache.clone()) {
                Err(e) => {
                    eprintln!("nfqueue open failed (are you root?): {e}");
                    Some(Arc::clone(&bs))
                }
                Ok(mut processor) => {
                    println!("nfqueue processor running on queue {queue_num}");
                    // Interception is live: reflect it in Health so clients
                    // (e.g. the tray's startup sync) see the enabled state.
                    if let Ok(mut svc) = service.lock() {
                        svc.set_nfqueue_state(true, Some(queue_num));
                    }
                    let bs_for_nfqueue = Arc::clone(&bs);
                    let route_mark_base_for_nfqueue = route_mark_base;
                    let pr_for_nfqueue = Arc::clone(&proxy_routes_for_recovery);
                    std::thread::spawn(move || {
                        let recover = |q: u16| -> Result<(), String> {
                            eprintln!("nfqueue recovery: re-applying nftables for queue {q}");
                            let routes = pr_for_nfqueue.lock().map_err(|e| e.to_string())?;
                            bs_for_nfqueue.setup(
                                Some(q),
                                route_mark_base_for_nfqueue,
                                &routes.redirects(),
                            )
                        };
                        if let Err(e) = processor.run_loop(queue_num, recover) {
                            eprintln!("nfqueue processor stopped: {e}");
                        }
                    });

                    // DNS snoop: second queue (queue_num + 1) on the INPUT hook
                    // captures DNS responses and populates the shared dns_cache so
                    // subsequent connections to the same IP are attributed a domain
                    // even when no SNI or HTTP Host header is available.
                    if let Some(dns_q) = queue_num.checked_add(1) {
                        match DnsSnoopWorker::open(dns_q, dns_cache.clone()) {
                            Ok(mut worker) => {
                                println!("dns snoop running on queue {dns_q}");
                                let bs_for_dns = Arc::clone(&bs);
                                let rmb_for_dns = route_mark_base;
                                let pr_for_dns = Arc::clone(&proxy_routes_for_recovery);
                                std::thread::spawn(move || {
                                    let recover = |q: u16| -> Result<(), String> {
                                        eprintln!("dns snoop recovery: re-applying nftables for queue {q}");
                                        let routes =
                                            pr_for_dns.lock().map_err(|e| e.to_string())?;
                                        bs_for_dns.setup(Some(q), rmb_for_dns, &routes.redirects())
                                    };
                                    if let Err(e) = worker.run_loop(dns_q, recover) {
                                        eprintln!("dns snoop stopped: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                eprintln!("dns snoop open failed: {e}");
                            }
                        }
                    }

                    Some(Arc::clone(&bs))
                }
            }
        } else {
            Some(Arc::clone(&bs))
        }
    } else {
        None
    };

    let runtime = DaemonRuntime {
        bootstrap: bootstrap.clone(),
        nfqueue_num,
        route_mark_base,
        proxy_routes,
        default_dns,
    };

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(err) =
                    handle_client(stream, &service, &runtime, &notification_tx, &db_path)
                {
                    eprintln!("request handling error: {err}");
                }
            }
            Err(err) => {
                eprintln!("incoming socket error: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_rejected_when_bootstrap_missing() {
        // Daemon failed to install nftables at boot (e.g. not root). The
        // tray toggle must return a real error rather than silently flip
        // the flag, otherwise `Health` would lie about whether interception
        // is on.
        let action = plan_nfqueue_toggle(false, Some(0), true);
        assert!(matches!(action, NfqueueToggleAction::Reject(_)));
        let action = plan_nfqueue_toggle(false, None, false);
        assert!(matches!(action, NfqueueToggleAction::Reject(_)));
    }

    #[test]
    fn enable_rejected_when_no_queue_configured() {
        // No NETKEEP_NFQUEUE → no NfqueueProcessor draining the queue.
        // Adding `queue num N` rules now would drop every packet, so we
        // refuse with an actionable error message and leave nftables alone.
        let action = plan_nfqueue_toggle(true, None, true);
        match action {
            NfqueueToggleAction::Reject(msg) => {
                assert!(
                    msg.contains("NETKEEP_NFQUEUE"),
                    "error message must point operators at the env var, got: {msg}"
                );
            }
            other => panic!("expected reject, got {other:?}"),
        }
    }

    #[test]
    fn disable_always_applies_with_no_queue() {
        // Disabling interception is always safe — even with no queue
        // configured we just re-apply nftables without `queue num` rules,
        // which is the same as the configured-off state.
        assert_eq!(
            plan_nfqueue_toggle(true, None, false),
            NfqueueToggleAction::Apply { queue: None }
        );
        assert_eq!(
            plan_nfqueue_toggle(true, Some(0), false),
            NfqueueToggleAction::Apply { queue: None }
        );
    }

    fn health_snapshot(
        links: &[(&str, u32, core_types::TargetState)],
    ) -> control_service::SharedTargetHealth {
        let mut map = core_types::TargetHealth::new();
        for (name, ifindex, state) in links {
            map.apply_link(name, *ifindex, *state);
        }
        control_service::SharedTargetHealth::new(map)
    }

    #[test]
    fn repair_targets_follow_the_event_kind_and_link_state() {
        use core_types::{RouteTarget, TargetState};
        use target_health::HealthEvent;
        let marks = HashMap::from([
            (RouteTarget::Device("wlan0".into()), 20000u32),
            (RouteTarget::Device("eth0".into()), 20001),
            (RouteTarget::Tun("wg0".into()), 20002),
            (RouteTarget::Proxy("px".into()), 20003),
        ]);
        let health = health_snapshot(&[
            ("wlan0", 55, TargetState::Up),
            ("eth0", 2, TargetState::Down),
            ("wg0", 7, TargetState::Up),
        ]);
        // Link Up: only targets on that interface.
        let repaired = targets_to_repair(
            &HealthEvent::Link {
                name: "wlan0".into(),
                ifindex: Some(55),
                state: TargetState::Up,
            },
            &marks,
            &health,
        );
        assert_eq!(repaired, vec![(RouteTarget::Device("wlan0".into()), 20000)]);
        // Link Down / Absent: nothing to reinstall.
        assert!(targets_to_repair(
            &HealthEvent::Link {
                name: "wlan0".into(),
                ifindex: None,
                state: TargetState::Absent,
            },
            &marks,
            &health,
        )
        .is_empty());
        // DefaultRoute: every installed Device whose link is Up; not Tun, not
        // Proxy, not a device that is Down.
        let repaired = targets_to_repair(
            &HealthEvent::DefaultRoute {
                device: Some("wlan0".into()),
                gateway: None,
            },
            &marks,
            &health,
        );
        assert_eq!(repaired, vec![(RouteTarget::Device("wlan0".into()), 20000)]);
        // Resync: every available Device/Tun, never a Proxy.
        let repaired = targets_to_repair(&HealthEvent::Resync, &marks, &health);
        assert_eq!(
            repaired,
            vec![
                (RouteTarget::Device("wlan0".into()), 20000),
                (RouteTarget::Tun("wg0".into()), 20002),
            ],
            "Resync reinstalls Device/Tun that are up and skips proxies"
        );
    }

    struct CountingManager(std::sync::atomic::AtomicUsize);
    impl RouteManager for CountingManager {
        fn add_route(&self, _target: &RouteTarget, _fwmark: u32) -> Result<(), String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn remove_route(&self, _target: &RouteTarget, _fwmark: u32) -> Result<(), String> {
            Ok(())
        }
        fn remove_all(&self) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn repair_reinstalls_with_the_same_mark() {
        let manager = CountingManager(std::sync::atomic::AtomicUsize::new(0));
        let target = RouteTarget::Device("wlan0".into());
        reinstall_route_for_target(&manager, &target, 20000);
        reinstall_route_for_target(&manager, &target, 20000);
        assert_eq!(
            manager.0.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "each repair reinstalls the table, it is not skipped by a cache"
        );
    }

    #[test]
    fn target_test_for_missing_proxy_reports_not_found() {
        // The handler resolves the proxy from the database itself, outside the
        // service lock. An unknown id must produce an error result, not a pass.
        let db_path =
            std::env::temp_dir().join(format!("netkeep-target-test-{}.db", std::process::id()));
        let db_path = db_path.to_string_lossy().to_string();
        let repo = SqliteRuleRepository::open(&db_path).expect("open temp db");
        let service = Arc::new(Mutex::new(ControlService::new(repo)));
        let response = run_target_test(
            &RouteTarget::Proxy("missing-proxy".into()),
            "example.com",
            80,
            &service,
            &db_path,
        );
        match response {
            ControlResponse::ProxyTestResult { success, error, .. } => {
                assert!(!success);
                assert!(error.unwrap_or_default().contains("not found"));
            }
            other => panic!("unexpected response: {other:?}"),
        }
        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn target_test_resolves_ip_literals_and_ipv6_without_dns() {
        // An IPv6 literal must not be formatted as "host:port" without
        // brackets; parsing it directly sidesteps that.
        let target = RouteTarget::Tun("wg0".into());
        let v4 = resolve_target_test_addrs("1.1.1.1", 443, &target, "/nonexistent").unwrap();
        assert_eq!(v4, vec!["1.1.1.1:443".parse::<SocketAddr>().unwrap()]);
        let v6 = resolve_target_test_addrs("::1", 443, &target, "/nonexistent").unwrap();
        assert_eq!(v6, vec!["[::1]:443".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn enable_applies_with_configured_queue() {
        // The happy path: production systemd unit sets NETKEEP_NFQUEUE=0.
        // Enabling re-applies nftables WITH `queue num 0` rules so the
        // already-running processor starts receiving packets again.
        assert_eq!(
            plan_nfqueue_toggle(true, Some(0), true),
            NfqueueToggleAction::Apply { queue: Some(0) }
        );
        assert_eq!(
            plan_nfqueue_toggle(true, Some(42), true),
            NfqueueToggleAction::Apply { queue: Some(42) }
        );
    }
}
