# DNS Forwarder Architecture

Read this before modifying any DNS-related code.

> **Related:** the forwarder's answers feed `SniDnsCache`, whose IP-only keying was a proven source of wrong destination attribution. See [`docs/investigations/2026-11-misattribution.md`](investigations/2026-11-misattribution.md).

## Problem

When an app resolves a domain, the system DNS resolver is used — regardless of any routing rule that says the domain should go through a specific egress (proxy, tun, or device). The app therefore gets an IP that was resolved through the wrong path, and any subsequent TCP connection to that IP may fail or go through the wrong interface.

The correct behaviour is: **DNS for a domain must be resolved through the same egress target that the matching rule assigns to it.** If a rule says `youtube.com → proxy`, then the DNS query for `youtube.com` must be forwarded through that proxy's DNS servers.

## Solution Overview

A DNS forwarder on `127.0.0.1:53` intercepts all DNS queries from the system, identifies the source process via eBPF, matches the `(process, domain)` pair against the rule engine, and resolves through the egress's configured DNS servers.

If no rule matches, the query goes to the configured default DNS; when no
default is configured, it is forwarded to the system default DNS. A matched
egress with no `dns_servers` uses the same default before falling back to the
system resolver.

## Components

### 1. eBPF DNS Tracker

**Crates:** `crates/dns-tracker-ebpf/` (BPF bytecode) + `crates/dns-tracker/` (userspace)

**How it works:**

A kprobe on `udp_sendmsg` fires every time any process sends a UDP packet. The BPF program filters for `dport == 53` and captures:

- `pid` — via `bpf_get_current_pid_tgid()`
- `comm` — process name (16 bytes) via `bpf_get_current_comm()`
- `domain` — QNAME parsed from the DNS query payload

This is written into a BPF HashMap keyed by `(src_ip, src_port)`.

**Important:** The BPF program reads `skc_rcv_saddr` (the socket's **bound** address) as `src_ip`. For auto-bound UDP sockets, this is `0.0.0.0` — not the actual packet source IP. The userspace `lookup()` handles this by trying the specific IP first, then falling back to `0.0.0.0` (INADDR_ANY).

The userspace loader (`DnsTracker`) attaches the kprobe via `aya`, and exposes:

```rust
fn lookup(&self, src_ip: Ipv4Addr, src_port: u16) -> Option<DnsQueryInfo>
// DnsQueryInfo { pid: u32, comm: String, domain: String }
```

**Lookup strategy:** Tries `(src_ip, src_port)` first. If not found, retries with `(0.0.0.0, src_port)` to match auto-bound sockets.

**Fallback:** If the eBPF map entry has been evicted (rare), the forwarder falls back to `ProcProcessResolver` (SOCK_DIAG + `/proc` scan). The app's UDP socket is still open while blocked on `getaddrinfo()`, so SOCK_DIAG succeeds.

**Process name notes:** `bpf_get_current_comm()` gives the same 15-char kernel `task_comm_name` that `/proc/<pid>/comm` exposes. Shell wrappers, electron apps, etc. have the same name fixup requirements as the existing NFQUEUE path. The domain is parsed from the raw DNS wire format at probe time.

### 2. DNS Forwarder

**Crate:** `crates/dns-tracker/src/forwarder.rs` (part of the userspace dns-tracker crate)

**Per-query flow:**

```
1. recvfrom() — receive DNS query, note src_ip:src_port
2. eBPF lookup → (process_name, domain)
3. Routing match — the routing list is consulted directly (no access rule on the DNS path) with a domain-only context (`destination_ip` empty, `domain_source = Dns`). A domain-set route rule steers DNS; an IP-set route rule cannot match an empty IP. The winning egress uses `first_available_target` so DNS and packets pick the same target; a missing egress or one with no available target returns `None` and the query follows the default path below.
4. Resolve through egress's DNS servers:
     - Proxy   → SOCKS5 CONNECT to dns_server:53, send raw query, relay response
     - Tun     → UDP socket with SO_MARK, hickory-resolver to egress DNS servers
     - Device  → UDP socket with SO_BINDTODEVICE, hickory-resolver to egress DNS servers
5. No match  → resolve through the configured default DNS; if none is set, forward the raw query to system default DNS (read from /etc/resolv.conf before we overwrite it)
6. sendto()  → response back to app
7. Populate SniDnsCache: ip → domain (helps transparent proxy use hostnames for SOCKS CONNECT)
```

### Interception off: answer only

The forwarder owns `127.0.0.1:53` whether or not interception is live, so with
interception off it is still on every app's DNS path. In that state the daemon
makes no policy decisions, so the forwarder skips the whole per-query flow
above — no process attribution, no rule match, no `SniDnsCache` write — and
answers through the configured default DNS, else system DNS. It reads the same
`Arc<AtomicBool>` the tray toggle flips, so turning interception on takes
effect on the next query without a restart.

Skipping attribution matters for more than speed: a misattributed answer kept
in `SniDnsCache` would outlive the toggle and could hand one app's rule to
another. Answering without recording removes that window entirely.

### Fail-closed behavior (no silent leak through a broken egress)

If an egress-matched query cannot be resolved **through its egress** — proxy
unreachable, DNS-over-SOCKS failed, tun/device DNS timed out — the forwarder
answers **SERVFAIL** (RCODE 2, via `build_dns_error_response`) and logs the
failure. A transport failure never falls back to system DNS.

Rationale: a rule that routes a domain through a private egress means the caller
does not want the local network's resolver to see that domain. Falling back to
system DNS on failure would hand every routed domain to exactly the path the rule
steers traffic away from — a DNS leak. A broken egress degrades to "no
resolution", not "resolution via the wrong network".

**One case is not a transport failure: an egress with no `dns_servers`
configured.** Answering SERVFAIL there is permanent, not transient, and it used
to take every domain that egress covers offline once exe-pinned `Route` rules
started matching DNS queries (1 205 SERVFAIL lines on 2026-11-15, 9 972 on
2026-11-16). For that case the forwarder uses the configured default DNS; when
none is configured it resolves through system DNS, logs

```
egress <target> matched for '<domain>' but has no DNS servers configured;
resolving through system DNS instead (configure DNS servers on this egress, or
a default DNS in settings, to keep the query on its path)
```

and emits an `EgressAlertKind::NoResolver` alert, so the tray and the activity
log show it. The leak is deliberate and visible, not silent; configure
`dns_servers` on the egress or a default DNS to keep its domains on a chosen
path. The decision is recorded in
[`docs/investigations/2026-11-misattribution.md`](investigations/2026-11-misattribution.md)
§10.

### Default DNS

The system-default egress (`eg-default`, the "Default Route" row in Settings →
Egress) carries an optional `dns_servers` list. That list is the machine-wide
default resolver; it is stored in the same `egress_dns_servers` table as every
other egress and can be edited from the egress form (the form hides the output
picker for this row because the default route has no output).

Precedence:

1. A matched egress with `dns_servers` → those servers.
2. A matched egress with no `dns_servers`, or no matching rule → the default
   DNS list.
3. No default configured → system DNS.

The default is sent as plain UDP (with the daemon bypass mark), not through a
proxy. To keep a domain on a proxy path, configure resolvers on that egress or
add a `Route` rule; the default is the fallback for everything else. A failing
default is logged, emits an `EgressAlertKind::DnsFailed` alert with target
`default-dns`, and falls back to system DNS so a temporarily unreachable
default does not leave the machine unresolvable.

CLI:

```bash
netkeep-cli egress upsert --id eg-default "Default Route" --default --dns 1.1.1.1
```

### 3. Daemon Integration

The daemon (`apps/daemon/src/main.rs`) starts both components at boot:

1. Load and attach eBPF kprobe → `DnsTracker`
2. Record original system DNS from `/etc/resolv.conf` (fallback upstream)
3. Bind `DnsForwarder` on `127.0.0.1:53`
4. Spawn both in background threads
5. Optionally rewrite `/etc/resolv.conf` to `nameserver 127.0.0.1` (or instruct user to do this)

## Build Infrastructure

The BPF crate **must** compile separately with nightly + `bpfel-unknown-none` target:

```bash
# One-time developer setup
rustup toolchain install nightly --component rust-src
rustup target add bpfel-unknown-none --toolchain nightly
cargo install bpf-linker

# Build order
cargo xtask build-ebpf    # compiles dns-tracker-ebpf → ELF object
cargo build --workspace    # compiles everything else; dns-tracker includes the object via include_bytes!
```

New workspace members:
- `crates/dns-tracker-ebpf/` — BPF bytecode; `#![no_std]`, nightly, `aya-ebpf` crate
- `crates/dns-tracker/` — userspace: eBPF loader + DNS forwarder + DNS-over-SOCKS5 resolver
- `xtask/` — build script (`cargo xtask build-ebpf`)

## Rule Matching for DNS

DNS rule matching uses the same `policy_engine::resolve_action` function used by NFQUEUE:

| Rule | DNS query | Result |
|---|---|---|
| `process=brave, domain=*.foo.com → Route → Proxy` | brave sends query for `sub.foo.com` | Resolve via proxy DNS |
| `process=brave, domain=None → Route → Proxy` | brave sends any query | Resolve via proxy DNS |
| `process=None, domain=*.foo.com → Route → Tun` | any process queries `sub.foo.com` | Resolve via tun DNS |
| No matching rule | anything | Default DNS, else system DNS |
| Matched egress with no `dns_servers` | anything | Default DNS, else system DNS |

Process-only rules (no domain filter) match all DNS queries from that process. Domain-only rules match regardless of process. Both/neither follow the same specificity rules as NFQUEUE.

## DNS-over-SOCKS5

For proxy egresses, DNS resolution tunnels through SOCKS5:

```
SOCKS5 CONNECT to <egress_dns_server>:53
→ send raw DNS query bytes
→ read raw DNS response bytes
→ close tunnel
→ return response to app
```

This uses the existing `proxy_client::connect_via_proxy()`. The DNS server IP itself (e.g. `8.8.8.8`) is sent to the SOCKS5 proxy as a destination, so the proxy resolves the DNS query on the far side using its own network path.

The exchange is bounded: the socket carries `DAEMON_BYPASS_MARK` **before** connect (SYN + SOCKS handshake bypass NFQUEUE), and read/write timeouts of `DNS_TIMEOUT` (5 s) are re-armed after the proxy handshake, so a silent proxy or DNS server fails the query instead of wedging a forwarder worker thread forever.

### Stub-resolver attribution (systemd-resolved, dnsmasq, …)

When a local resolver sits between apps and the forwarder, the socket-level
lookup names **the resolver**, not the app — so per-app DNS rules never match.
The forwarder looks behind the resolver in two layers:

1. **eBPF domain scan** (when the DNS tracker kprobe loaded): the app's UDP
   query to a *UDP* stub has dport 53 too, so the map holds an
   `(app socket → domain)` entry; the candidate's socket owner is re-verified
   via SOCK_DIAG before use. Domain-exact — no guessing.

2. **Userspace client scan** (also the fallback when eBPF is unavailable):
   candidates are pooled from both resolver styles, and attribution succeeds
   only when exactly **one** distinct non-resolver app is mid-resolution —
   several concurrent resolvers are ambiguous and the forwarder refuses to
   guess (keeps the resolver identity):

   - **Varlink sessions** — the modern systemd path. With
     `hosts: ... resolve ...` in `nsswitch.conf`, glibc's libnss_resolve does
     not send any UDP query: it opens a per-call Varlink session to
     systemd-resolved (`/run/systemd/resolve/io.systemd.Resolve`, method
     `io.systemd.Resolve.ResolveHostname`) and resolved then queries *us* from
     its own socket. While the request is in flight, resolved holds an
     accepted session socket bound to that path; the client (the app) is
     recovered through the kernel's peer relation — one unix-diag
     `NLM_F_DUMP` (`UNIX_DIAG_PEER`) maps session inode → client inode, then
     `/proc/*/fd` maps inode → pid. Neither the eBPF DNS map nor the stub-UDP
     scan can ever see these apps (no app-side UDP socket exists), which made
     this layer necessary: without it every query on this path attributed to
     `systemd-resolved`, no process-scoped rule matched, and **all DNS fell
     through to system DNS (wrong egress + leak)**.
   - **Stub-UDP clients** — `/proc` sockets whose *remote* is loopback:53
     (dnsmasq/unbound setups); the app blocked in `getaddrinfo()` holds the
     stub as remote.

   Resolver/daemon comms (`systemd-resolve`, `dnsmasq`, `unbound`,
   `netkeep*`, systemd components) are always excluded from candidate
   attribution, and the daemon's own queries keep the daemon's identity (it
   never resolves on an app's behalf).

**Cost, and why the order of operations matters (issue #43).** The two layers
above produce candidate *inodes*; only then is one `/proc` pass made, through
`socket_inode_pid_index`, and skipped entirely when there is no candidate.
Doing it the other way round — asking `find_pid_for_inode` per candidate —
is what made a systemd-resolved query expensive: a miss there sleeps
3 + 8 + 20 ms and re-scans every process four times.

Measured on this machine (release build, 20 connected loopback:53 candidate
sockets, the load systemd-resolved produces while it has upstream queries in
flight):

| per behind-resolver query | median |
|---|---|
| per-candidate scan + retries (old) | 850 ms |
| one candidate pass (new) | 34 ms |

With no candidate sockets the same path costs ~2 ms either way, so the win
only shows up under load — which is exactly when the daemon was burning cores.

If attribution still lands on a local resolver and no rule matches, the
forwarder logs `no app attribution … process-scoped rules NOT evaluated,
using system DNS` before the system-DNS fall-through — the fall-through is
never silent.

## Relation to Transparent Proxy

The DNS forwarder and the transparent proxy complement each other:

- DNS forwarder: app gets a **real IP** from the correct egress DNS → NFQUEUE routes TCP to transparent proxy using hostname from SniDnsCache
- Transparent proxy: the original destination IP is translated back to the domain via `SniDnsCache` (`host_for_connect`), so the SOCKS5 CONNECT carries the **domain** and the proxy resolves it on the far side. This is what keeps proxy-routed traffic working on networks with poisoned DNS: the sinkhole IP the app received never reaches the proxy as a destination. If the cache has no entry, the IP is passed through unchanged.

## UDP Retry Behavior

`forward_udp()` retries DNS queries on timeout (EAGAIN / WouldBlock):

- **Per-attempt timeout:** 3 seconds
- **Max retries:** 2 (3 total attempts: initial + 2 retries)
- **Total max wait:** ~9 seconds
- **Behavior:** On timeout, the query is resent to the upstream DNS server. On any other error (network unreachable, etc.), it fails immediately without retrying.
- **Logging:** Each retry logs `dns-forwarder: retry N/2 to <upstream>`.

This is standard DNS client behavior — UDP is unreliable, and resending is the correct recovery strategy.

## Notes for Future Work

- TCP DNS (length-prefixed) for DNS-over-TCP clients
- Response caching in the forwarder to reduce upstream round-trips
- GPUI settings to configure DNS servers per egress (currently DB-only)
- Auto-configure `/etc/resolv.conf` or NetworkManager on start
- IPv6 DNS forwarder: add debug log for dropped queries (eBPF probe filters `AF_INET` only)
- eBPF BTF: runtime validation of hardcoded `struct sock_common` offsets
- EDNS0: bump `DNS_BUF` from 512 to 4096 bytes
- Socket pooling in `forward_udp()` to reduce per-query syscall overhead
