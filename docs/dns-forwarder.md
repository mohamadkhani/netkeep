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
system resolver. The default resolver list can be reached over the direct system
route or through a chosen target, and an answer whose addresses all sit in a
configured fake-IP range is treated as forged and retried off the local
resolver — both described under [Default DNS](#default-dns) and
[Forged-answer detection](#forged-answer-detection-fake-ips).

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
5. No match  → resolve through the configured default DNS (direct, or through
               its `dns_target`); if none is set, forward the raw query to system
               default DNS (read from /etc/resolv.conf before we overwrite it)
6. Forged-answer guard → when every answer address is inside a configured
               fake-IP range, retry off the local resolver (unmatched queries
               only) and report both answers; see below
7. sendto()  → response back to app
8. Populate SniDnsCache: ip → domain (helps transparent proxy use hostnames for SOCKS CONNECT)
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
Egress) carries the machine-wide default resolver: its `dns_servers` list, plus
two fields that only this row uses:

| Field | Stored as | Meaning |
|---|---|---|
| `dns_servers` | `egress_dns_servers` | Resolvers for a query with no matching rule, or a matched egress without resolvers of its own |
| `dns_egress_id` | `egresses.dns_egress_id` | Egress the resolvers are asked through. Its first available target and its own `dns_servers` are resolved at query time; wins over `dns_target` |
| `dns_target` | `egresses.dns_target_kind/-_value` | A raw target pinned outside the form (CLI). Used only when no egress is chosen |
| `fake_ip_ranges` | `egress_fake_ip_ranges` | Ranges whose answers count as forged (see [Forged-answer detection](#forged-answer-detection-fake-ips)) |

All four travel in one `UpsertEgress` request, so the Settings dialog saves the
default row atomically and the daemon updates the forwarder's shared cell only
after the write is accepted. `dns_egress_id` must name an existing egress other
than the default row; deleting that egress clears the reference
(`EgressRepository::clear_dns_egress_reference`) so no row keeps pointing at a
path that is gone.

**Why an egress and not a target.** A stored target is a snapshot: the proxy it
names can be deleted, or the tunnel's first choice can move to another target,
and the default DNS would keep using a path the user can no longer see. The
egress reference is resolved per query with the same "first available target"
rule the enforcer uses, so changing a tunnel needs no settings edit. When the
egress has no `dns_servers` of its own, the default list above is used; when it
has no target up, the forwarder reports
`EgressAlertKind::NoAvailableTarget` with target `egress:<id>` and falls back to
the pinned target or the system path instead of failing every lookup.

Precedence:

1. A matched egress with `dns_servers` → those servers, through the egress's own
   target (or its `dns_target` when set).
2. A matched egress with no `dns_servers`, or no matching rule → the default
   DNS list, through `dns_egress_id`'s current target when chosen, else
   `dns_target`, else directly.
3. No default configured → system DNS.

**Why the default needs a path.** A resolver list is only as honest as the
network it is asked over. `1.1.1.1` queried directly on a censored link returns
the ISP's block page; the same query through a tunnel returns the real address.
The path is chosen as an **egress** ("VPN"), and the form prints what that
resolves to right now:

```
RESOLVE DEFAULT DNS THROUGH   [ Direct (system path) ] [ VPN ] [ Wifi ]
VPN → proxy: Wireproxy → 1.1.1.1
```

With a failing path the default still falls back to system DNS — the default is
a preference, not a rule-pinned egress — and the failure is reported as
`EgressAlertKind::DnsFailed` with target `default-dns`. The Egress table prints
`1.1.1.1 via egress VPN`.

CLI:

```bash
# Default DNS through an egress, with the fake-IP range of the local ISP.
netkeep-cli egress upsert --id eg-default "Default Route" --default \
  --dns 1.1.1.1 --dns-egress eg-vpn --fake-ip-ranges 10.10.34.0/24

# A raw target is still accepted for a path with no egress row.
netkeep-cli egress upsert --id eg-default "Default Route" --default \
  --dns 1.1.1.1 --dns-target proxy:px-vpn

# Back to the direct path.
netkeep-cli egress upsert --id eg-default "Default Route" --default --dns 1.1.1.1
```

### Forged-answer detection (fake IPs)

A censored or hijacked resolver does not fail; it answers with an address from a
fixed block (a block page or a proxy's synthetic pool). The app then connects to
a server that never speaks the protocol, and the failure looks like "the domain
does not work" rather than "DNS lied". Netkeep detects that shape and, for a
query no rule pins, retries it on a path the local network does not poison.

```mermaid
flowchart TD
    Q["App asks for a domain"] --> R{"Matched rule?"}
    R -->|yes| E["Resolve via the egress's resolvers"]
    R -->|no| D["Resolve via the default DNS<br/>(direct or via dns_target)"]
    D --> F{"Every A/AAAA record inside<br/>a configured fake-IP range?"}
    E --> F
    F -->|no| OK["Answer the app and cache the IP→domain binding"]
    F -->|yes| P{"Rule-pinned egress?"}
    P -->|yes| W["Report in the activity log<br/>keep the answer (the rule owns the path)"]
    P -->|no| T{"Retry path available?"}
    T -->|"default dns_target not used yet"| G["Ask the same resolvers through dns_target"]
    T -->|"otherwise"| H["Ask the first available proxy/tun egress<br/>that has its own resolvers"]
    G --> V{"Clean answer?"}
    H --> V
    V -->|yes| OK2["Replace the answer<br/>report source and recovery"]
    V -->|no| W2["Keep the original answer<br/>report the failed retry"]
```

```mermaid
sequenceDiagram
    participant App
    participant Fwd as DNS forwarder
    participant ISP as Default DNS (ISP link)
    participant VPN as Tunnel egress DNS
    App->>Fwd: A? i.ytimg.com
    Fwd->>ISP: same query (direct)
    ISP-->>Fwd: 10.10.34.35 — every address in 10.10.34.0/24
    Note over Fwd: forged, and no rule pins this query
    Fwd->>VPN: same query through proxy/tun
    VPN-->>Fwd: 142.251.145.6
    Note over Fwd: cache IP→domain<br/>activity log: fake + recovered
    Fwd-->>App: 142.251.145.6
```

Rules, in order:

1. **"Every address", not "any".** An answer is forged only when all its A/AAAA
   records lie inside a configured range. A mixed answer keeps its real address
   and is used unchanged.
2. **Ranges are opt-in.** Nothing is enabled out of the box: a private range is
   also a real LAN, and `198.18.0.0/15` is used by some virtual networks. The
   Settings form offers research-backed presets as one-click chips:

   | Preset | CIDR | Where it comes from |
   |---|---|---|
   | Iran block page | `10.10.34.0/24` | The `10.10.34.34/35/36` answers reported by OONI-style measurements and network-research write-ups |
   | Proxy fake-IP | `198.18.0.0/15` | The benchmark range Clash/Mihomo and sing-box hand out as fake-IP by default |
   | Sinkhole | `0.0.0.0/32`, `127.0.0.1/32` | Forged/sinkhole answers used instead of a block page |

   IPv6 is accepted too (`2001:4188:2:600:10:10:34:0/112` is the observed
   block-page answer family). One range per entry, comma-separated.
3. **Retry only where the query may go.** An unmatched query may leave the local
   resolver, so it is retried: first through the configured default `dns_target`
   when the direct path answered, otherwise through an egress that has its own
   resolvers and an available target (proxy preferred over tun, tun over a
   second NIC — a second physical NIC is the same poisoned resolver upstream).
   A rule-pinned query is reported and kept exactly as the rule asked: retrying
   it elsewhere would send the domain past the rule.
4. **Never worse than today.** When the retry fails or is forged too, the
   original answer is returned. A visible block page beats a DNS outage, and the
   activity row says which retry failed. A failed retry is not repeated for 30 s
   (`FORGED_RETRY_BACKOFF`), so one page load cannot queue every lookup on a
   dead tunnel; the first failure is already the one in the log.

**Two-stage behaviour when no range is configured.** Rather than guess, the
forwarder logs a hint — once per domain — and emits one `EgressAlertKind::FakeDns`
row when an answer looks like a block page: every address in a range where a
*public* dotted name cannot legitimately land (`0.0.0.0/8`, `127.0.0.0/8`,
`100.64.0.0/10`, `198.18.0.0/15`, `10.10.34.0/24`), and the name is not a local
one (no dot, or `.local`, `.lan`, `.home`, `.internal`, …). The row names the
range to add:

```
i.ytimg.com → 10.10.34.35 from the system resolver looks like a block page, not
the real host. No fake-IP range is configured; if your provider answers blocked
domains with this range, add 10.10.34.0/24 in Settings → Egress → Default Route
(Fake-IP ranges) and Netkeep will retry through a tunnel.
```

With a range configured, the same alert kind reports the recovery:

```
i.ytimg.com → 10.10.34.35 from the default DNS (fake range); retried via
eg-vpn → 142.251.145.6
```

Both lines appear in the journal and in the GUI activity log (the
`PushNotification::EgressAlert` path). The control service aggregates them per
`(kind, target)` with an emit interval, so a name resolved in a loop cannot bury
other rows; the hint set is bounded the same way in the forwarder
(`HINT_CACHE_MAX`).

The precedence and the guard apply whether interception is on or off: a forged
answer is a DNS problem, not a policy problem.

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
- Auto-configure `/etc/resolv.conf` or NetworkManager on start
- IPv6 DNS forwarder: add debug log for dropped queries (eBPF probe filters `AF_INET` only)
- eBPF BTF: runtime validation of hardcoded `struct sock_common` offsets
- EDNS0: bump `DNS_BUF` from 512 to 4096 bytes
- Socket pooling in `forward_udp()` to reduce per-query syscall overhead
