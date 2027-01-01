# Netkeep Architecture

Network flow authorization system for Linux: intercept unknown flows, prompt user, enforce rules.

**Repository:** https://github.com/mohamadkhani/netkeep
**Language:** Rust
**Platforms:** Linux desktop first
**Status:** Phase 4+ (GPUI UI + settings window with Table/Dialog + proxy support)

## System Overview

```
┌──────────────────────────────────────────────────────────────┐
│                    User Desktop                              │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ netkeep-gpui (GPUI app)                              │  │
│  │  - Displays pending decisions                          │  │
│  │  - Countdown timer with auto-deny                     │  │
│  │  - Allow/Deny buttons with scope toggle               │  │
│  │  - Segmented pill: THIS SESSION / PERMANENTLY         │  │
│  └────────────────────────────────────────────────────────┘  │
│             ▲                                                 │
│             │ Unix socket JSON RPC                           │
│             │ /run/netkeep/netkeep.sock                            │
│             ▼                                                 │
│  ┌────────────────────────────────────────────────────────┐  │
│  │ netkeep-cli (terminal CLI)                           │  │
│  │  - add-rule, list-rules, delete-rule                  │  │
│  │  - list-pendings, resolve-pending                     │  │
│  │  - health, unlock (console-only)                      │  │
│  └────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
             ▲
             │ systemd user/system daemon
             │
┌────────────────────────────────────────────────────────────────┐
│ Root Context (netkeepd daemon)                               │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ ControlService                                           │ │
│  │  - Unix socket server                                   │ │
│  │  - Request routing (AddRule, ListPending, etc.)        │ │
│  │  - Response formatting                                 │ │
│  │  - Health/config endpoint                              │ │
│  │  - Routed TCP relay endpoint (OpenRoutedTcp)           │ │
│  └──────────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ PacketProcessor (NFQUEUE)                               │ │
│  │  - Receives packets from nftables                       │ │
│  │  - Classifies flows (process, domain, IP)              │ │
│  │  - Queries decision engine                             │ │
│  │  - Issues verdicts (allow/deny/pending)                │ │
│  └──────────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ DecisionEngine                                           │ │
│  │  - Rule matching & precedence                          │ │
│  │  - Pending queue management                            │ │
│  │  - Timeout state machine                               │ │
│  │  - Pending decision creation                           │ │
│  └──────────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ StateStore (SQLite)                                     │ │
│  │  - Rules persistence                                   │ │
│  │  - Flow history                                        │ │
│  │  - Pending decisions                                   │ │
│  │  - Migrations & journaling                             │ │
│  └──────────────────────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────────────────────┐ │
│  │ nftables integration                                     │ │
│  │  - Kernel policy programming (QUEUE target)           │ │
│  │  - Verdict feedback to kernel                          │ │
│  │  - Fail-close gate (block on daemon unhealthy)        │ │
│  └──────────────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────┘
```

## Workspace Structure

```
netkeep/
├── crates/
│   ├── core-types/            # Shared types (Rule, Flow, etc.)
│   ├── policy-engine/         # Rule matching & precedence
│   ├── rule-set/              # v2ray geoip/geosite .dat parser, ranges & domain search
│   ├── decision-engine/       # Pending queue + timeout state
│   ├── flow-classifier/       # Process & domain attribution
│   ├── enforcer/              # nftables + NFQUEUE integration
│   ├── state-store/           # SQLite repositories
│   ├── control-api/           # Unix socket protocol schema
│   ├── proxy-client/          # SOCKS5/HTTP CONNECT proxy client
│   ├── dns-tracker-ebpf/      # eBPF kprobe for DNS query process attribution (BPF bytecode)
│   ├── dns-tracker-common/    # Shared structs between BPF and userspace
│   └── dns-tracker/           # Userspace eBPF loader + map reader + DNS forwarder
├── apps/
│   ├── daemon/                # netkeepd (root systemd service)
│   ├── cli/                   # netkeep-cli (operator interface)
│   └── gpui/                  # netkeep-gpui (GPUI decision UI)
├── design/                    # HTML design reference files
├── docs/                      # Architecture and API documentation
├── Cargo.toml                 # Workspace root
├── rust-toolchain.toml        # Pinned Rust version + components
├── justfile                   # Task runner
└── develop.md                 # This implementation guide
```

## Core Crates

### `core-types`

Shared data models, no dependencies on other crates.

**Key Types:**
- `Rule` — policy rule with action, scope, duration, and `priority: f64` (evaluation order; daemon-assigned, see [`policy-engine`](#policy-engine))
- `FlowContext` — network flow metadata (process, IPs, domain, protocol, direction, port)
- `PendingDecision` — user decision queue item
- `FlowEvent` — audit log entry
- `RuleAction` — {Allow, Deny, Ask} (routing is separate; `Route` was removed in the access/routing split)
- `RouteTarget` — {Tun(name), Device(name), Proxy(id)} — concrete routing target resolved from an Egress at enforcement time
- `ProxyConfig` — proxy endpoint (SOCKS5/HTTP/Shadowsocks) with host, port, auth
- `ProxyProtocol` — {Socks5, Http, Shadowsocks}
- `ProxyAuth` — {None, Basic{username, password}, Shadowsocks{method, password}}
- `Egress` — named route entity with an ordered list of `RouteTarget`s; the first available target is used at enforcement time. Bound to a `RouteRule` via `RouteRule.egress_id`.
- `RouteRule` — routing-list entry {id, enabled, process_name, process_exe, destination, egress_id, duration, priority}; consulted only after access resolves to Allow, first match wins.
- `RuleDuration` — {UntilRestart, Permanent}
- `DestinationMatcher` — {IpExact, Cidr, DomainExact, DomainWildcard, Any, RuleSet{set_id}} — `Any` matches every destination and is only meaningful alongside a process constraint; `RuleSet` matches destinations belonging to an imported geoip/geosite set (stored as `destination_kind = 5`)
- `RuleSetFormat` — {Geoip, Geosite} — the two v2ray `.dat` formats phase 1 supports
- `RuleSetMeta` — one `rule_sets` row: id (`geoip:ir`), format, source path, SHA-256 digest, entry count, updated_at_secs
- `SetMatch` — {set_id, set_type, entry_count} — a loaded set a flow belongs to (display only on the pending path)
- `ProcessPriority` — {High, Low} — creation-time ladder slot for `process + Any` rules (bases 7 / 2); defaults to `High`
- `TransportProtocol` — {Tcp, Udp, Quic, Other}

**Serialization:** All types derive `Serialize`/`Deserialize` for JSON RPC.

### `policy-engine`

Rule matching and precedence logic.

**Key Functions:**
- `resolve_action(rules: &[Rule], flow: &FlowContext) -> Option<ResolvedRule>` — pick best matching enabled rule
- `priority_base(rule, process_priority) -> f64` — built-in restriction ladder base for a rule's combo class
- `seed_priority(rule, creation_seq, process_priority) -> f64` — `base + recency fraction` for a new rule
- Precedence: **`rule.priority` descending** is the primary key. Ties break on action rank (Deny > Allow/Route > Ask), then lexicographically greater `rule.id`.
- Wildcard matching: `*.example.com` matches subdomains, not apex

**Priority ladder:** every rule carries a single `priority: f64`. New rules are seeded from a built-in ladder keyed on `(destination matcher, has process)` — more restricted combos sit higher:

| Base | Combo | Base | Combo |
|-----:|-------|-----:|-------|
| 12 | process + exact IP | 6 | exact IP |
| 11 | process + exact domain | 5 | exact domain |
| 10 | process + wildcard | 4 | wildcard |
| 9 | process + CIDR | 3 | CIDR |
| 8 | process + RuleSet | 2 | process + Any (`Low`) |
| 7 | process + Any (`High`) | 1 | Any (global) |

Deliberate orderings: **wildcard > CIDR** on both axes (a domain wildcard constrains intent more tightly than an IP range), and **IP > domain** (IP match is deterministic; domain match depends on resolution).

`process + Any` has no destination specificity to rank by, so it splits into two creator-chosen slots — `High` (7) or `Low` (2) — via `ProcessPriority`. Plain `AddRule` seeds `High`.

`RuleSet` requires a process constraint (a whole set spans thousands of destinations, so a process-less set rule would match every app) and sits in its own with-process slot below `CIDR` at base 8. `control-api::validate_request` rejects a process-less `RuleSet` rule; `priority_base` still answers 0.0 for such a row so a hand-written one can never outrank a real rule. The tier-change check in `ControlService::add_rule_with_seeded_priority` compares the stored priority against `priority_base` (the old `>= 7.0` heuristic assumed a fixed ladder and mis-classified the new slot).

**Rule-set destinations (`policy-engine::SetIndex`):** `resolve_action`, `rule_matches` and `matching_sets` take `sets: &dyn SetIndex` (`available`, `contains_ip`, `contains_domain`, each fallible with `SetError { Missing, Corrupt, WrongKind }`). `NoSets` is the empty implementation for callers without sets. Fail-closed semantics differ by list:

- **Access rule** whose set is missing or corrupt matches **as Deny**: the flow is dropped (`FlowDecision::RuleSetUnavailable`, counter `netkeep.packets.dropped{reason="rule_set_unavailable"}`, `netkeep.control.immediate_verdicts{action="rule_set_unavailable"}`) and a `RuleSetUnavailable` alert is raised. A Deny over a set never stops denying, and an Allow over a set never silently falls through to the default row.
- **Routing rule** whose set fails to load is skipped and evaluation falls through to the next rule or the default exit (the access decision already resolved to Allow). `resolve_route` is the routing-list resolver (highest `priority`, then greater `id`).
- A geoip set matches `destination_ip` only and never fabricates a domain; a geosite set matches only an **in-band** domain (`Sni` / `Host`), so a DNS-only name can never decide a TLS SYN or match a domain set.
- `matching_sets(sets, loaded, ip, domain, domain_source)` returns the loaded sets a flow belongs to for the decision dialog (`PendingDecision::matched_sets`, `ControlRequest::PendingSets`). Display only: computed after the verdict, never fed back into `resolve_action`.

**Recency fraction:** `seed_priority` adds a fraction derived from a monotonic `creation_seq` (SQLite `rowid`), kept strictly inside `(base, base + 1)` so it can never leak into a neighboring combo's range. Newer rules in the same combo class outrank older ones — newest intent wins. The `% 999` wrap reorders after 999 same-combo rules (accepted tradeoff).

**Manual reordering:** the float priority allows near-unlimited midpoint insertion, so `MoveRule` can place a rule between any two neighbors without renumbering. See [`control-api`](#control-api) and the reorder rules under *Key Design Decisions*.

**Traits:**
- `RuleRepository` — mock-friendly interface for rule lookups
- `SetIndex` — loaded rule-set lookups (`available`, `contains_ip`, `contains_domain`); faked in `policy-engine` tests, implemented by `control-service::rule_sets::SetCache` over the repository in the daemon

**Tests:** Exact match, CIDR, domain, wildcard, precedence, deny vs allow, overlapping Route tie-break, disabled rules, ladder base per combo, seed-fraction containment, priority-descending resolution, and the strict process rule below.

**Process matching is strict:** a rule matches only when every field it pins matches the flow. When the rule pins `process_name=Some(P)` and the live flow has `process_name=None` (proc attribution lost the `/proc` race), the rule does **not** match, whatever the destination is — not even `IpExact` or `DomainExact`. The old forgiving fallback for exact destinations was removed because a destination does not prove a process (two apps can share one anycast address); the flow prompts instead, and the dialog says the resulting rule applies to every app. Rationale and tests in [`docs/process-attribution-races.md`](process-attribution-races.md).

### `rule-set`

Parses v2ray `geoip.dat` / `geosite.dat` protobuf files with a hand-rolled varint
walker (no `prost`). Depends on `core-types`, `regex`, `sha2`, `serde`,
`thiserror`; no I/O and no networking. Top-level lists (`GeoIPList`, `GeoSiteList`)
are repeated field 1; unknown fields are skipped by wire type (verified against
v2ray-core `routercommon/common.proto`, 2027-01-01).

- `parse_geoip(bytes) -> GeoIpSet` — entries keyed by lowercase code; each CIDR is
  folded into merged, sorted `IpRanges` (`Ipv4`/`Ipv6`, binary search, IPv4-mapped
  IPv6 folded into the v4 table).
- `parse_geosite(bytes) -> GeoSiteSet` — entries keyed by lowercase code; domains
  are stored label-reversed (`com.example`) and sorted. `RootDomain` matches the
  apex and any subdomain depth (`notexample.com` does not match `example.com`);
  `Full` is exact equality; `Regex` matches the lowercased host.
- `detect_format(bytes, hint)` checks the parsed shape against an explicit
  `--kind`; `digest_hex` is SHA-256.
- `encode` is a fixture encoder used by tests only.

**Import rejections and caps** (constants in `rule-set`): any entry whose
`inverse_match` / `invert` flag is set fails the whole import (an inverted set
must never silently match "everything else"); `Plain` domain entries are rejected
(0 exist in the measured `dlc.dat`, so the semantics are not guessed); regex
entries are capped at 1024 per set and 512 bytes per pattern (measured: 378
regexes in `dlc.dat`); `MAX_FILE_BYTES` is 128 MB (measured `geoip.dat` 23.4 MB).

**Rule-set catalog (Settings → Rule sets, `apps/gpui/src/rule_set_catalog.rs`):** the Settings process — never the daemon — downloads the two upstream files into the user cache (`$XDG_CACHE_HOME/netkeep/rule-set-catalog/`, or `~/.cache/netkeep/rule-set-catalog/`, override `NETKEEP_RULE_SET_CATALOG`): `geoip.dat` from `v2fly/geoip` and `dlc.dat` (geosite) from `v2fly/domain-list-community`, both `releases/latest/download/`. Each file is checked against the release's published `.sha256sum` before its sets are listed; a mismatch or parse failure rejects the file and shows no sets. Cached files are reused for 24 h (`CACHE_TTL_SECS`) and re-verified on read by digest. Import sends the existing `ControlRequest::UpdateRuleSet` with the cached local path, so the daemon's contract is unchanged: it reads a local file, copies it under `<db dir>/rule-sets/`, records digest and entry count, bumps `routing_revision`. A failed download only leaves the catalog empty; rules keep matching whatever sets the daemon already has. Measured 2027-01-02 through this path: `geoip.dat` 23,429,025 bytes / 253 sets, `dlc.dat` 2,470,400 bytes / 1,572 sets, both digests matching the release `.sha256sum`. HTTPS is a shared client in `apps/gpui/src/https.rs` (also used by the RDAP lookup): rustls with system roots, https-only, redirects capped at 6, body capped at `MAX_DAT_BYTES` (128 MB).

**Measured parse/load time** (2027-01-01, v2fly `geoip.dat` 22.3 MB / 253 entries
and `dlc.dat` 2.4 MB / 1,572 entries from the `release` branches via the jsdelivr
mirror — the plan §2 table used a slightly older snapshot with 1,393,556 CIDRs;
full parse + merge in `--release` with `crates/rule-set/examples/bench`):
`geoip.dat` 84–87 ms (all 253 entries merged; `ir` 2,429 ranges, `cn` 9,986, `us`
99,179), `dlc.dat` 74–79 ms (all 1,572 categories parsed). Lookups after load:
10k IPv4 `contains` on `us` = 188 µs (≈19 ns each); 10k domain `contains` on `cn`
(6,987 entries) = 2.6 ms (≈260 ns each). The measured `ir` geosite category is
empty in this snapshot (0 domain entries); `cn` is the large-domain case.

### `decision-engine`

Pending queue and timeout state machine.

**Key Behaviors:**
- Unknown flow (no rule match) → create `PendingDecision`
- Pending decision lifetime: created → user resolves (Allow/Deny) OR timeout expires → auto-deny
- Queue cap: 100 items (configurable)
- Timeout: default 100s (configurable per protocol: TCP/UDP/QUIC/Other)
- UntilRestart rules: expire on daemon startup
- **Flow deduplication:** `register_unknown_flow` keeps a `FlowKey → pending_id` reverse index. Subsequent packets for an already-pending flow (retransmits, post-SYN data) return the existing `PendingDecision` instead of creating a new one. The index is cleaned up on resolve and on timeout expiry.
- **Symmetric `(dst_ip, dst_port, protocol)` fallback** for cases where two packets of the *same* connection disagree on the process name (the `/proc` race in `ProcProcessResolver`). The fallback triggers when at least one side has `process_name = None`:
  - new packet has a name, existing pending was "unknown" → **upgrade** the pending in place (rewrite the index key, patch the stored flow's name + any newly-learned domain/device label), return the (upgraded) pending;
  - new packet is None, existing pending has a name → return the existing pending verbatim.
  Two pendings with *distinct, known* process names stay separate (e.g. chrome and firefox simultaneously connecting to the same host:port). See [`docs/process-attribution-races.md`](process-attribution-races.md) for why this exists and how it interacts with the resolver cache and the policy engine.

**FlowKey** (dedup identity): `(process_name, destination_ip, destination_port, protocol)` — stable across retransmits and domain-inference variance (SNI only present on ClientHello, not on subsequent packets).

**Traits:**
- `Clock` — deterministic time (system clock in prod, fake in tests)
- `PendingRepository` — persistence interface

**Functions:**
- `register_unknown_flow()` → existing or new pending ID
- `resolve_pending(id, action, egress_id)` → apply user decision, stores `(action, egress_id)` for later polling, clears flow index entry
- `take_resolved(id)` → `Option<(RuleAction, Option<egress_id>)>` — consumed once; callers use `egress_id` to call `resolve_route_target()` before returning `PendingResolved`
- `expire_timeouts()` → auto-deny expired pendings, clears flow index entries
- `purge_session_rules()` → delete UntilRestart rules

**Tests:** Unknown flow, dedup returns existing pending, separate port = new pending, resolve clears index, expire clears index, timeout, queue overflow, user resolve, protocol-specific behavior.

### `flow-classifier`

Process and domain attribution.

**Key Functions:**
- Determine source process (via SOCK_DIAG netlink → `/proc/net` fallback → inode → `/proc/*/fd/` scan)
- Determine destination domain (via DNS or SNI hints)
- Handle domain resolution: SNI/Host is authoritative; DNS cache is fallback
- QUIC best-effort domain inference

**Traits:**
- `ProcessResolver` — lookup process by src IP:port
- `DnsResolver` — lookup domain by IP (from DNS cache)
- `SniResolver` — lookup domain from SNI
- `DeviceLabelResolver` — attach device labels (e.g., "vpn-work")

**Implementation:**
- `ProcProcessResolver` queries the kernel's `SOCK_DIAG` netlink interface for `(inode, uid)` synchronously, then falls back to `/proc/net/{tcp,tcp6,udp,udp6}` when netlink is unavailable. The inode is mapped to a pid via `/proc/*/fd/*` → `/proc/<pid>/exe`/`comm`, with a UID-filtered first pass and a parent-exe fallback for known shell wrappers (`sh/bash/dash/zsh/fish`). Successful resolutions are cached by `(src_ip, src_port, protocol)` (60 s TTL, 4096-entry cap) so retransmits do not re-race the kernel.
  - **SOCK_DIAG primary:** `sock_diag::query_socket_inode` sends `InetRequest` via `NETLINK_SOCK_DIAG`, returning `(inode, uid)` from the kernel's internal socket structures without reading `/proc/net`. No TOCTOU race.
  - **Dual-file /proc fallback:** both the IPv4 and IPv6 `/proc/net` files are checked for any src_ip. Modern apps using `AF_INET6` sockets with `IPV6_V6ONLY=0` appear only in `/proc/net/tcp6` even for IPv4 destinations (as `::ffff:a.b.c.d`). `parse_hex_addr()` normalises 8-char and 32-char hex, collapsing IPv4-mapped addresses to `IpAddr::V4`. `parse_proc_net` performs cross-family comparison (V4↔V4, V6↔V6, V4↔V6 via `to_ipv4_mapped()`).
  - **Retry policy:** 4 attempts at `[0, 5, 15, 40]ms` (60 ms worst case) for the `/proc/net` fallback path. SOCK_DIAG needs no retry — it is synchronous. Only the first SYN of each connection reaches NFQUEUE, so this latency is paid at most once per connection.
  - See [`docs/process-resolver.md`](process-resolver.md) and [`docs/process-attribution-races.md`](process-attribution-races.md).
- TLS SNI extraction is in `enforcer::nfqueue::extract_tls_sni`; domains discovered from SNI populate the shared `SniDnsCache` consumed by `FlowClassifier`. QUIC SNI is not yet parsed.

### `enforcer`

nftables programming and NFQUEUE packet handling.

**Key Components:**
- `NftablesBootstrap` trait — program nftables rules (SystemNftablesBootstrap shells to `nft`)
- `PacketProcessor` — parse NFQUEUE packets, classify flows, query decision engine
- `parse_raw_packet()` — IPv4/IPv6, TCP/UDP, QUIC detection from raw bytes
- `NfqueueProcessor` — accepts packets from `nfq` crate, feeds to PacketProcessor
- Loopback bypass (defense-in-depth): localhost traffic is accepted without prompting in both nftables and userspace (`127.0.0.0/8`, `::1`, and IPv4-mapped `::ffff:127.0.0.0/104`)

**Data Flow:**
1. nftables kernel module sends packet to NFQUEUE
2. `NfqueueProcessor` reads from queue
3. `PacketProcessor` parses, classifies, queries decision engine
4. `VerdictSink` writes verdict back to kernel (accept/drop)

**Tests:** Packet parsing, verdict paths, nftables programming (with FakeBootstrap).

### `state-store`

SQLite-backed persistence.

**Key Repositories:**
- `RuleRepository` — CRUD rules, `purge_session_rules()` on startup, plus priority support: `next_creation_seq()` for ladder seeding, `set_rule_priority()` for midpoint reorder, `rebalance_priorities()` to rewrite all priorities to evenly spaced values when float precision runs out
- `FlowRepository` — append flow events, list with limit
- `PendingRepository` — create/delete pending decisions, restore on startup
- `EgressRepository` — CRUD egresses, targets, and per-egress DNS servers

**Rule ordering:** `list_rules()` returns `ORDER BY priority DESC, rowid ASC` — evaluation order, already sorted. Callers must **not** re-sort (an earlier `ListRules` bug re-sorted by `id` and discarded this ordering; see the regression test in `control-service`).

**Rule sets (`rule_sets` table, `RuleSetRepository`):** additive table `(id, name, format, source_path, digest, entry_count, updated_at_secs)`, no `rules` schema change — `DestinationMatcher::RuleSet` is stored as `destination_kind = 5` / `destination_value = <set_id>`. `upsert_rule_set` / `get_rule_set` / `list_rule_sets` / `delete_rule_set`, mirrored by `InMemoryRuleRepository`. Deleting the set row removes only the row; rules that reference it stay and start failing closed on Access rules.

**Schema:**

- `rules` table — id, enabled, action, duration, process_name, destination, egress_id, **priority**, created_at, updated_at
- `flow_events` table — id, process_name, device_label, destination_ip, destination_domain, protocol, state, timestamp_secs
- `pending_decisions` table — id, flow_id, created_at, deadline_at, default_action
- `egresses` table — id, name, color, is_system_default, **dns_egress_id** (default DNS path, resolved per query), **dns_target_kind / dns_target_value** (raw pinned target; NULL = the egress's own path)
- `egress_targets` table — target kind/value, **position** per egress (the routing order: `first_available_target()` walks it front to back)
- `egress_dns_servers` table — DNS resolver IPs per egress
- `egress_fake_ip_ranges` table — CIDR ranges whose DNS answers count as forged; read from the system-default egress only
- `proxies` table — id, name, protocol, host, port, auth_type, auth_data (JSON), enabled
- `rule_sets` table — id (`geoip:ir`), name, format (1 geoip / 2 geosite), source_path, digest (SHA-256 hex), entry_count, updated_at_secs

**Migrations:** Auto-run on startup via schema versioning. New tables use additive `CREATE TABLE IF NOT EXISTS` and need no version bump.

### `control-api`

Unix socket protocol schema (JSON-RPC style).

**Requests:**
```
AddRule(Rule)
AddRuleWithProcessPriority { rule, process_priority }  ← explicit High/Low slot for process+Any
ListRules
DeleteRule { id }
MoveRule { id, before_id, after_id }                   ← reorder via midpoint insertion
ListPending
EgressAlertStatus                                      ← recent data-path failures per (kind, target)
ListFlows { limit }
RegisterUnknownFlow { flow, now_secs }
AwaitPendingDecision { pending_id }
ResolvePending { pending_id, action }
ResolvePendingWithRule { pending_id, action, rule }   ← atomic: installs rule before resolving
Health
Unlock
SubscribeToPending                                     ← start the push-notification stream
OpenRoutedTcp { host, port, target }
UpsertEgress(Egress)
DeleteEgress { id }
ListEgresses
MoveEgressTargetToFront { egress_id, target }     ← intent, not a rewritten Egress
AddEgressTarget { egress_id, target }             ← append as last fallback; rejected for eg-default
RemoveEgressTarget { egress_id, target }          ← refused when it would leave the egress empty
UpsertProxy(ProxyConfig)
DeleteProxy { id }
ListProxies
SetNfqueueEnabled { enabled }
TestProxyHttp { proxy_id, url }
TestProxyDns { proxy_id, domain }
UpdateRuleSet { name, kind, source_path }          ← import a .dat; daemon copies, parses, digests, bumps routing_revision
ListRuleSets
RuleSetStatus { name }
ReloadRuleSet { name }
DeleteRuleSet { name }
PendingSets { pending_id }                         ← recompute display-only set membership for a pending
```

**Responses:**
```
Ok
RuleList(Vec<Rule>)
PendingList(Vec<PendingDecision>)
FlowList(Vec<FlowEvent>)
EgressAlertList(Vec<EgressAlertRecord>)
PendingCreated { pending_id, created_at, deadline_at, protocol, matched_sets }   ← matched_sets serde-defaulted
ImmediateVerdict { action, route_target: Option<RouteTarget> }
PendingStillWaiting { pending_id }
PendingResolved { action, route_target: Option<RouteTarget> }
Health { ready, fail_close_active, timeout_secs, ... }
Unlocked
SubscriptionAck
RoutedTcpReady { listen_addr }
EgressList(Vec<Egress>)
ProxyList(Vec<ProxyConfig>)
ProxyTestResult { success, latency_ms, error }
RuleSetList(Vec<RuleSetStatusRecord>)              ← meta + status (loaded | missing | corrupt | unloaded)
RuleSetStatus(RuleSetStatusRecord)
PendingSets { pending_id, matched_sets }
NfqueueStatus { enabled, queue_num: Option<u16> }
Error(String)
```

**Push notifications** (after `SubscribeToPending`):
```
PendingCreated { decision }
PendingResolved { pending_id, action, egress_id, egress_name }
PendingExpired { pending_id }
PolicyMatch { process_name, destination_ip, destination_port,
              destination_domain, rule_id, action, egress_id, egress_name }
KernelAllowed { source_port, destination_ip, destination_port,
                destination_domain, protocol }
EgressAlert { kind, target_id, detail, count, at_secs }
```

**Transport:** JSON lines (newline-delimited JSON) over Unix socket.

**Priority is daemon-owned.** Clients never supply a meaningful `rule.priority` — they send `0.0` and the daemon assigns it:

- **New rule** → seeded from the restriction ladder via `seed_priority`.
- **Existing rule, same tier** → stored priority is **carried over**, so editing an unrelated field (a process name typo) never disturbs a manual reorder position.
- **Existing rule, `ProcessPriority` flipped** → re-seeded at the new tier's base with a fresh recency fraction. This intentionally discards a prior manual position, since the user explicitly asked for a different slot.
- **`MoveRule`** → midpoint between the two named neighbors; `before_id: None` means top, `after_id: None` means bottom.

Because clients send `0.0`, the carry-over on edit must be explicit in `ControlService` — a plain pass-through would write `0.0` and drop the rule below every other rule.

## Data Flow

### Rule Creation (User → Daemon)

```
User (CLI/GPUI)
  │ add-rule / AddRule request
  ├─→ ControlService (Unix socket)
        │ validate request
        ├─→ RuleRepository::insert()
              │ write to SQLite
              └─ return Ok
        └─→ send ControlResponse::Ok
  └─ return result
```

### Unknown Flow Decision

```
Kernel packet → nftables QUEUE
    │ (to userspace)
    ├─→ NfqueueProcessor
          │ parse packet bytes
          ├─→ PacketProcessor::process()
                │ classify (flow context)
                ├─→ Classifier::classify() (DnsResolver, ProcessResolver)
                ├─→ DecisionEngine::decide()
                      │ lookup rule match (RuleRepository)
                      ├─→ RuleAction::Allow → VerdictSink::accept()
                      ├─→ RuleAction::Deny → VerdictSink::drop()
                      └─→ RuleAction::Ask → PendingRepository::insert()
                                             FlowRepository::append()
                └─→ VerdictSink (send verdict back to kernel)
```

### Pending Decision Resolution

```
GPUI polls ListPending every 1s
  │
  └─→ ControlService::list_pending()
        │ query PendingRepository
        ├─→ DecisionEngine::expire_timeouts() (auto-deny expired)
        └─→ return PendingList
            │
            └─→ GPUI renders decision cards with countdown
                  │ User clicks Allow or Deny
                  └─→ ControlRequest::ResolvePendingWithRule { pending_id, action, rule }
                        │  (single atomic request — rule installed first to close race window)
                        └─→ ControlService::handle()
                              │ upsert_rule(rule)         ← rule active immediately
                              │ resolve_pending(id)       ← pending removed
                              │ delete_pending(repo)
                              └─→ return PendingResolved { action }
```

## Testing Strategy

**Non-negotiable principle:** All logic testable without OS dependencies.

### Trait-Based Abstraction

Every system effect behind a trait:

- `RuleRepository` — mock with Vec<Rule>
- `FlowRepository` — mock with Vec<FlowEvent>
- `PendingRepository` — mock with HashMap<id, PendingDecision>
- `Clock` — mock with FakeClock (step time manually)
- `ProcessResolver` — mock with FakeProcessResolver
- `DnsResolver` — mock with fake lookups
- `NftablesBootstrap` — FakeBootstrap (with success/failure modes)
- `VerdictSink` — FakeVerdictSink (capture verdicts for assertions)

### Unit Test Coverage

**policy-engine:** 10+ tests (matching, precedence, disabled)  
**decision-engine:** 8+ tests (pending lifecycle, timeout, queue overflow)  
**flow-classifier:** 7+ tests (process attribution, domain inference, conflicts)  
**enforcer:** 8+ tests (packet parsing, verdict paths, nftables programming)  
**state-store:** 8+ tests (CRUD, persistence, migrations)  
**control-api:** 13+ tests (request validation, serialization, proxy test validation)

**Current:** 77 tests passing.

### Integration Tests

Planned (Phase 2 onward):
- Flow with allow rule → passes
- Flow with deny rule → blocked
- Unknown flow → pending, user approves → passes
- Unknown flow → timeout → denied
- TCP pending flow before deadline → passes
- UDP pending flow timeout → denied
- Rule creation from decision → persists
- Restart with permanent rule → rule survives
- Boot gate → blocks traffic until daemon ready
- Queue overflow → default denies

## Key Design Decisions

1. **Fail-close:** Default deny on any decision engine error. Traffic blocked until daemon recovers.

2. **Wildcard semantics:** `*.example.com` does NOT match `example.com`. Apex requires explicit rule.

3. **SNI is authoritative over DNS cache:** SNI (and HTTP Host) come directly from the packet being classified and always take precedence. The DNS cache is a 1:1 `IP → domain` map that cannot represent CDN multi-tenancy (multiple domains sharing one IP). When the cache is stale due to a different domain overwriting it, the per-packet SNI is the correct source. DNS cache is only used as a fallback when no SNI/Host is present in the packet (SYNs, pure ACKs, UDP).

4. **Protocol-specific timeouts:** Different defaults for TCP (may retry) vs UDP (fire-and-forget).

5. **UntilRestart expiry:** Automatic cleanup on daemon startup. Prevents leaking session rules across boots.

6. **Permanent rule on scope toggle:** User decision + "PERMANENTLY" scope → new Permanent rule with inferred destination. Applies to both Allow and Deny.

7. **SQLite for state:** ACID transactions, journaling, simple schema. No external DB dependency.

8. **Unix socket + JSON:** Local IPC, no network exposure. Simple text protocol for debugging.

9. **Daemon-owned routed connect:** Emulator stays unprivileged; daemon accepts `OpenRoutedTcp`, installs **managed** policy-routing (`ip rule fwmark … table …`) via `SystemRouteManager`, sets **`SO_MARK`** on the outbound socket to hit that table, and relays bytes. **Tun:** `default dev <tun>` in the managed table only—do **not** reuse WireGuard’s existing fwmark when that mark means split-tunnel bypass (traffic would leave via `main`/LAN). **Device:** optional Linux **`SO_BINDTODEVICE`** on the iface plus source-IP bind + same fwmark pattern. Diagnostics log both unmarked `ip route get` (follows default route) and **`ip route get … mark …`** (shows the marked policy path). The managed table also installs an in-table `unreachable default metric 1000` fallback so that if the primary route is missing or its interface goes down the kernel returns `EHOSTUNREACH` instead of silently falling through to `main` (where a VPN-tun proxy app's poisoned scope-link routes would otherwise re-route via the wrong interface). `SystemRouteManager::add_route` is transactional: on failure both the lookup rule and any partial route installs are rolled back, and `ensure_route_mark` only advances `next_mark` after success — transient install failures don't burn marks.

10. **Per-egress DNS resolution:** Daemon resolves hostnames with egress-specific DNS servers when configured, with fallback to system resolver.
11. **NFQUEUE-stamped routing marks — three-chain reroute + POSTROUTING masquerade:** A direct application connection (e.g. `curl`, no `SO_MARK` set on its socket) needs the kernel to (a) reroute the SYN to the egress interface the policy rule chose, and (b) rewrite the source IP to match that interface, before conntrack-NAT freezes the no-NAT decision at the conntrack-NEW packet. The naïve approach — putting the NFQUEUE rule in a `type route` chain — does not work: the kernel's route-chain hook only runs its mark-change check on the *return path* of `nft_do_chain`, and `NF_QUEUE` exits there. After `nf_reinject()` the iterator resumes at the *next* hook entry, so the chain that queued the packet never sees the verdict-mark. The actual layout (lib.rs):
    - `output_nat` (nat, -199): saves SO_MARK relay marks to `ct mark` before throne's redirect at priority 0; sets throne's `0x2024` bypass cookie. Does nothing for NFQUEUE traffic (mark is 0 at this priority).
    - `output_early` (route, -150): NFQUEUE rule. Userspace stamps `meta mark = X`. Chain exits via `NF_QUEUE` → reinject; no reroute fires here.
    - `output_save_mark` (filter, -125): for packets with `meta mark >= base`, copy to `ct mark` and **clear** `meta mark`. After this chain `meta mark = 0`.
    - `output_reroute` (route, -100): restore `meta mark` from `ct mark`. The chain captures pre-mark `0`, sets post-mark `X` inside its own `nft_do_chain` — kernel sees the change and calls `ip_route_me_harder()`, which finally consults the fwmark rule and lands the packet on the right egress interface.
    - `postrouting` (nat, srcnat=100): `meta mark >= base oifname != "lo" masquerade` (plus a `ct mark >= base` twin for relay-path traffic where `output_nat` overwrote `meta mark` with `0x2024`). Rewrites source IP to the actual egress interface's primary IP — necessary because `ip_route_me_harder` updates the route but does NOT redo source-address selection. Conntrack records the SNAT once at conntrack-NEW and reverses it on the inbound path, transparent to the application.
    - **SYNs are classified, not short-circuited.** `nfqueue.rs:decide()` short-circuits on `tcp_payload_empty && !tcp_syn` — pure ACKs mid-connection consult the verdict cache and fall through to Accept, but SYNs run full classification. The reason is the conntrack-NAT lifecycle: NAT decisions are made once, at the conntrack-NEW packet (the SYN). If the SYN exits unmarked, conntrack records "no NAT" and a later data-packet's mark cannot change that — the connection is permanently nailed to the wrong source IP. Trade-off: flows without a matching Allow rule have their SYN dropped while `Pending` is open; the application retransmits at ~1s intervals and resumes once the user decides. Matches OpenSnitch / Little Snitch interactive-firewall behavior.
    - Configurable `ROUTE_MARK_BASE` (default: 20000) via `NETKEEP_ROUTE_MARK_BASE` env var.
    - See [`docs/nfqueue-packet-interception.md`](nfqueue-packet-interception.md) "Why three OUTPUT chains for one routing decision" and "End-to-end Route Action Flow" for the full path.
12. **Single-decision window gating in monitor mode:** Tray monitor allows only one decision dialog at a time and clears the open-window gate after the spawned `--pending-id` child exits (parent waits on child). Deferred pendings are retried on subsequent polls.

13. **Egress-bound rules; target resolved at enforcement time:** `Rule.egress_id` references a named `Egress` entity rather than embedding a concrete `RouteTarget`. At enforcement time `control-service::first_available_target()` walks the egress's ordered target list and returns the first usable one — Device/Tun checked via `/sys/class/net/<name>/operstate`, Proxy checked via `ProxyRepository.enabled`. This enables failover (e.g. primary VPN down → backup proxy) without touching the rule. `ImmediateVerdict` and `PendingResolved` carry the resolved `route_target: Option<RouteTarget>` so the enforcer still gets a concrete target even though `RuleAction::Route` no longer embeds one. **`AwaitPendingDecision` also resolves the target** — `DecisionEngine.resolved` stores `(action, egress_id)` so any poller (emulator, CLI) receives the same concrete target that the UI received via `ResolvePendingWithRule`. Without this, the first request after a dialog resolution would route to the wrong interface; subsequent requests (which hit the persisted rule directly) would route correctly.

14. **Daemon does not auto-seed per-interface egresses:** On startup the daemon only ensures the `eg-default` system egress exists. It does not create one Egress per local network interface. Interface availability is checked at routing time by `first_available_target()`, not stored in the DB. Since decision 18, that check reads the daemon's target-health map rather than `/sys/class/net` directly; the resolution still happens at enforcement time. The "Route via" selector in the decision dialog therefore shows only user-defined named egresses plus the default route.

15. **First-run egress seeding (LAN + TUN):** On the very first startup against a fresh DB (i.e. no user-defined egresses beyond `eg-default`), the daemon runs `seed_initial_egresses()` to provide a usable set of routing options out of the box:
    - **LAN egress** — detected via `ip route get 8.8.8.8`; the `dev <iface>` field identifies the default-route interface. Creates one `RouteTarget::Device(iface)` egress (blue `#3b82f6`).
    - **TUN egresses** — scanned from `/sys/class/net/*/type`; any interface whose `type` file reads `65534` (the kernel TUN/TAP constant, shared with WireGuard) gets its own egress named after the interface (purple `#8b5cf6`).
    Seeding is skipped entirely once any user egress is present, so it never overwrites user configuration. The DB path defaults to `~/.config/netkeep/netkeep.db`, resolved from `$HOME` at runtime (Rust does not expand shell tildes); the parent directory is created automatically.

    **Gotcha:** if the daemon is first started while a VPN is up, `ip route get 8.8.8.8` returns the VPN tun device, so the seeded "LAN" egress ends up pointing at the VPN interface, not the actual physical NIC. The user then picks "Route via LAN" and gets the VPN. Fix is the user's: delete and recreate the egress (or edit its targets via the per-target list editor in Settings) once the VPN is down. A future enhancement could prefer `/sys/class/net/<iface>/type == 1` (ethernet) over `65534` (tun) when seeding the LAN row.

16. **Choosing an egress's active target:** The egress's target list *is* the preference: `MoveEgressTargetToFront { egress_id, target }` moves a target to position 0, and `first_available_target()` then uses it while it stays up, falling through to the next available target when it does not. There is no separate "preferred target" field, because that would be a second routing rule whose interaction with availability would need its own definition. `AddEgressTarget` appends instead of prepending: the user is adding a fallback, and a target that happens to be up must not silently take over from the one traffic is using. `RemoveEgressTarget` deletes one target and closes the gap in `position`; it refuses to remove the last target because an egress with an empty list is written as "system routing" by the UI, so that would silently change what the egress does. The user deletes the egress instead. The request is an intent, not a rewritten `Egress`, for the same reason `MoveRule` is: a tray menu is a snapshot, and a client that resent the whole entity would clobber fields another window changed in the meantime. Unknown egress or target is rejected before any write.

    Order is persisted in `egress_targets.position`; `load_targets()` reads `ORDER BY position, rowid`. Before this column existed the order was whatever SQLite returned, so "first" in the failover rule had no stable meaning across restarts. The tray submenus and `netkeep-cli egress move-target` are the two front-ends; a move bumps `routing_revision` so NFQUEUE re-resolves on the next SYN.

    The tray marks the first *available* target with a `✓` and appends "— unavailable" to the rest, mirroring the daemon rather than applying its own policy. Each target is its own submenu, not a clickable radio row: clicking the target used to switch the route on the spot, so a misclick reordered routing. Inside the submenu the options are "Move to top" (disabled when the target is down or already in use), which sends `MoveEgressTargetToFront`, and "Remove …", which sends `RemoveEgressTarget` and is disabled when only one target remains. DBusMenu delivers `clicked` for a disabled item anyway (verified over `gdbus`), so the handlers and the daemon both reject it.

17. **Rule priority: built-in ladder + fractional reorder:** Evaluation order is a single `priority: f64` per rule, not a computed specificity score. New rules are seeded from a built-in 13-slot restriction ladder (see [`policy-engine`](#policy-engine)) plus a recency fraction, so a more restricted rule outranks a broader one and — within the same combo class — the newer rule wins.

    The ladder is deliberately fixed and not user-tunable: it is tuned, and exposing 13 adjustable bases would complicate the UI for a knob almost no user would understand or want. Users reorder by dragging individual rules instead, which is the concrete operation they actually mean.

    A float (rather than an integer rank) makes manual reordering cheap: `MoveRule` inserts at the **midpoint** between the two neighbors, touching one row instead of renumbering the table. Precision is finite, so `rebalance_priorities()` rewrites all priorities to evenly spaced values when midpoints get too tight.

    **Client contract:** clients never compute priority — they send `0.0`. The daemon seeds new rules, carries priority over on edit, and re-seeds only when a `process + Any` rule's `ProcessPriority` tier is flipped. See the [`control-api`](#control-api) notes.

18. **Target health comes from a netlink listener, and a state change repairs policy routes:** A per-target policy table (`ip rule fwmark N lookup 10000+N`) is installed once per `(RouteTarget, fwmark)` and the mark is cached. Deleting a netdev makes the kernel drop the device-bound routes in that table, including the primary `default via <gw> dev <iface>` route, while the `unreachable default metric 1000` fail-closed route and the lookup rule stay behind. The cached mark reused to be returned without any check, so traffic to that egress was dropped in the kernel (`EHOSTUNREACH`) until a daemon restart reinstalled the table (incident 2026-12-25, issue #37). A DHCP gateway change has the same effect.
    - `core_types::TargetHealth` is a shared map of `RouteTarget → TargetState` (`Up`, `Down`, `Absent`, `Disabled`, `Unreachable`), snapshotted from `/sys/class/net` at startup and updated by a `NETLINK_ROUTE` listener (link, IPv4 route and IPv6 route multicast groups; IPv6 routes are ignored because the default-route record is IPv4) in `apps/daemon/src/target_health.rs`. A full receive buffer surfaces as `ENOBUFS` from `recv`, treated as a resync (snapshot + reinstall), and a `NewLink` without an `IFLA_OPERSTATE` attribute is ignored: the wireless-extension event path (`wireless_send_event` → `rtnetlink_ifinfo_prep`, used by wifi scans) sends `RTM_NEWLINK` with only `IFLA_IFNAME` and `IFLA_WIRELESS`, and reading those as `Down` marked a connected wifi interface down on each scan (2026-12-26). A `NewLink` with a new ifindex or a `DelLink` is a change even when the name and state look the same, because the kernel dropped that interface's routes; deleting, renaming or recreating the interface also forgets its recorded default route, so the DHCP route that arrives afterwards is a `DefaultRoute` change even when it has the same gateway. Proxy state comes from `ProxyConfig.enabled` and the last manual test; a failed `TestRouteTarget` marks the proxy `Unreachable` and the next decision skips it.
    - On an event a repair worker thread (fed through a channel so the netlink reader never blocks on `ip` subprocesses) reinstalls the affected target's table with **the same fwmark** (`targets_to_repair`): the mark is not reallocated, so in-flight connections and cached verdicts keep pointing at the same table and the recreated interface is repaired in place. The repair does not hold the route-policy lock, and `add_route` adds the lookup rule only when it is missing, so a repair never opens a window where marked packets fall through to table `main`. `routing_revision` is bumped so NFQUEUE re-resolves cached verdicts on the next SYN. `first_available_target()` reads the map as the single source of availability; GUI and tray show `Egress.target_states` from `ListEgresses` instead of a local scan.
    - An egress with targets but no available one records `EgressAlertKind::NoAvailableTarget` (alongside the `no_target` drop counter); the tray and activity log show it.
    - Rejected alternative: re-checking the table on every `route_mark` call. It adds a probe to the per-connection slow path and still cannot see a deleted interface between two checks. The listener reacts at the event and costs nothing on the packet path.
    - Settings gains a **Targets** tab listing every target with its state and a `TestRouteTarget` button (TCP connect bound to the device / marked for the Tun; HTTP test for a proxy).

## Systemd Integration

**Daemon unit file (packaged / reference):** `resources/linux/systemd/netkeepd.service`  
Installs as `/usr/lib/systemd/system/netkeepd.service` with `ExecStart=/usr/bin/netkeepd`, `RuntimeDirectory=netkeep` (socket under `/run/netkeep/`), and `StateDirectory=netkeep` (SQLite under `/var/lib/netkeep/`). Override or drop-in to set `NETKEEP_NFQUEUE` when using kernel interception.

**Boot Gate:** nftables rules block all traffic until daemon signals readiness (health check).

**Arch Linux:** see `packaging/archlinux/README.md` and `packaging/archlinux/PKGBUILD`.

## Environment Variables

- `NETKEEP_SOCKET_PATH` — Unix control socket (daemon default: `/run/netkeep/netkeep.sock`)
- `NETKEEP_ROUTE_MARK_BASE` — Base value for routing fwmark allocation (default: 20000). Used to avoid conflicts with other tools (sing-box, xray, throne).
- `NETKEEP_DB_PATH` — SQLite database file (daemon default: `~/.config/netkeep/netkeep.db`; directory is created automatically)
- `NETKEEP_DEVICE_ROUTE_FALLBACK` — if `1`/`true`/`yes`, routed **device** connect may fall back to unmarked `connect` after failures (escape hatch; not fail-close strict)
- `NETKEEP_NFQUEUE` — NFQUEUE number to listen on (default: 0)
- `NETKEEP_DEFAULT_TIMEOUT_SECS` — default pending timeout in seconds (default: 100)
- `NETKEEP_TCP_TIMEOUT_SECS` — TCP-specific pending timeout (falls back to default when unset)
- `NETKEEP_UDP_TIMEOUT_SECS` — UDP-specific pending timeout
- `NETKEEP_QUIC_TIMEOUT_SECS` — QUIC-specific pending timeout
- `NETKEEP_OTHER_TIMEOUT_SECS` — other protocols pending timeout

## Recovery

**Fail-close boot gate:** nftables rule blocks all traffic until daemon health endpoint returns ready=true.

**Physical console unlock:** `netkeep unlock` command checks:
1. Peer credential (SO_PEERCRED)
2. Peer process stdin is /dev/console (from /proc/<pid>/fd/0)
3. If both check, tear down nftables policy

Prevents remote unlock attempts.

## Performance Characteristics

- **Rule matching:** O(n) linear scan (n=rules). For <100 rules, acceptable.
- **Pending queue:** O(1) insert/lookup (HashMap-backed). Cap at 100 to bound memory.
- **Timeout expiry:** O(m) scan (m=pending). Called every 1s, max 100 pendings = fast.
- **Packet processing:** O(n) rule lookup per packet. Expect <100 µs per verdict.
- **SQLite writes:** Async journaling. Should not block packet processing.

## Desktop Compatibility

The GPUI tray icon uses a **vendored, patched `ksni`** (pure-Rust, at `crates/ksni/`), which implements the freedesktop **StatusNotifierItem** (SNI) / **DBusMenu** protocol over D-Bus (via `zbus`). This is the same standard used by KDE Plasma's system tray.

| Desktop Environment | Status | Notes |
|---|---|---|
| **KDE Plasma** | Works out of the box | Native SNI support |
| **GNOME** | Requires extension | Install "AppIndicator and KStatusNotifierItem Support" (or KStatusNotifierItem) from extensions.gnome.org |
| **XFCE** | Works out of the box | Uses `xfce4-statusnotifier-plugin` |
| **Cinnamon** | Works out of the box | Built-in AppIndicator support |
| **Sway / Hyprland** | Partial | Requires a tray bar like `waybar` with SNI support |

**Why ksni (vendored+patched):** the stock crate does not implement the SNI `ProvideXdgActivationToken` D-Bus method. On GNOME/Wayland the AppIndicator shell extension mints an xdg-activation token **inside the compositor** and delivers it to the app via that method immediately before `Activate`; without it the app cannot authoritatively raise its own (non-focused) window, and Mutter falls back to a demand-attention notification. Our fork adds the method and surfaces the token via `Tray::on_activation_token`; the tray stashes it and feeds it to GPUI's `Window::activate_with_token` (GitHub GPUI fork `mohamadkhani/zed`, rev `c612da65`) on "Settings…". See [docs/tray-window-focus-wayland.md](tray-window-focus-wayland.md).

**No GTK dependency:** the tray no longer links GTK/libappindicator. ksni's service runs on a dedicated current-thread `tokio` runtime in its own thread; menu actions are sent over a std::mpsc channel to the GPUI main loop.

**Egress routes submenu:** the tray menu has an "Egress routes" submenu with one submenu per egress, listing that egress's targets in routing order. Each target is itself a submenu; its label carries a `✓` when it is the first target that is up (what `first_available_target()` will pick) and "— unavailable" when it is down. Clicking the target's own label does nothing — the actions live one level deeper so a misclick cannot reorder routing. Inside a target's submenu: **Move to top**, enabled only when the target is up and not already in use, sends `MoveEgressTargetToFront`; **Remove <label>**, enabled only when the egress has more than one target, sends `RemoveEgressTarget`. Both then refetch, so the tray never reorders its own copy first and the menu only ever shows what the daemon will actually do. DBusMenu delivers `clicked` for disabled items too, so the daemon rejects those requests on its own. `eg-default` (no targets) shows a single disabled "System routing — no targets" and no Add target entry — its empty list *is* the system routing table, and the daemon rejects adding to it. Every other egress, including one with no targets at all, gets **Add target…**, listing the TUN/device interfaces and proxies it does not already have; choosing one appends it as the last fallback, so adding never changes the route in use — `MoveEgressTargetToFront` is what switches. The egress list is refreshed every 5 s from the existing alert-poll thread (`TrayUpdate::Egresses`); ksni diffs the rebuilt menu, so an unchanged list emits no D-Bus traffic.

**Alert indication:** the tray monitor marks a target as broken when it fails at least three times in five minutes. A new broken episode starts a ten-second amber blink (500 ms half-period); after that the icon returns to its normal colour even while the failures continue, and the tooltip keeps listing the newest three. The icon must not stay amber forever because one flaky proxy would otherwise leave it permanently yellow.

## Settings Window Architecture

The settings window runs **in the same GPUI process** as the tray (the earlier `--settings` subprocess was removed). It uses gpui-component's `Table` and `Dialog` components for data management.

### Process Model

```
Tray icon (main GPUI process)
  │ ksni tray service (separate thread, tokio runtime)
  │    └→ menu actions → std::mpsc → GPUI main loop
  └→ SettingsApp window (opened in-process on first "Settings…"; raised on subsequent clicks)
       │ gpui_component::init()
       │ Root::new(view, window, cx)  // Required for Dialog support
       └→ SettingsApp (Render)
            ├── TabBar (Rules / Egress / Proxies)
            ├── Table<RulesDelegate>
            ├── Table<EgressDelegate>
            └── Table<ProxiesDelegate>
```

### Table + Delegate Pattern

Each tab uses a `TableDelegate` implementation:

| Delegate | Columns | Actions |
|----------|---------|---------|
| `RulesDelegate` | ID, Action, Destination, Route, Controls | Toggle enabled, Delete |
| `EgressDelegate` | Name, Type, Targets, DNS, Status, Controls | Delete |
| `ProxiesDelegate` | Name, Protocol, Address, Auth, Status, Controls | Toggle enabled, Delete |

**Data flow:**
1. `SettingsState` entity holds raw data (rules, egresses, proxies)
2. `SettingsApp::sync_tables()` copies data into each delegate on state change
3. `cx.observe(&state, ...)` triggers sync on state updates
4. `fetch_and_apply()` async task loads data from daemon via Unix socket

### Dialog Pattern

Double-clicking a table row opens a detail dialog:

```rust
cx.subscribe_in(&egress_table, window, |this, _table, event, window, cx| {
    if let TableEvent::DoubleClickedRow(row_ix) = event {
        // Open dialog with egress details
        window.open_dialog(cx, |dialog, _, _| {
            dialog.title("Egress: ...").w(px(500.)).child(...)
        });
    }
});
```

**Key constraint:** Dialog closure is `Fn` (not `FnOnce`). Use `.clone()` for non-Copy types consumed in conditional branches.

### File Structure

```
apps/gpui/src/settings/
├── mod.rs           # SettingsApp, SettingsState, tab switching, dialog handlers
├── rules_tab.rs     # RulesDelegate (TableDelegate)
├── egress_tab.rs    # EgressDelegate (TableDelegate)
├── proxies_tab.rs   # ProxiesDelegate (TableDelegate)
└── helpers.rs       # fetch_and_apply, parse_dns_csv, route_summary
```

### Window Configuration

- Size: 960×720 pixels
- TitleBar: gpui-component TitleBar with drag support
- Root wrapper: Required for Dialog support
- Single-instance guard: `Arc<AtomicBool>` prevents duplicate windows

## Future Enhancements (Out of MVP Scope)

- Real ProcessResolver (netstat, /proc/net integration)
- SNI extraction from QUIC Initial packets
- DNS query interception (collect domain hints)
- Route rule conflict warnings in UI when multiple rules match the same flow
- Rule templates and groups
- Web UI (phase 5)
- Integration with systemd user services
- Config file support (TOML/YAML)
- Rate limiting / anomaly detection
- Audit logging (syslog integration)


## Decision 19: routing is separate from access (PR B, 2027-01-01)

Policy is two independent ordered lists, each with one pinned default row. **Access rules** (`rules` table) answer "is this connection allowed?" with Allow / Deny / Ask; **routing rules** (`route_rules` table) answer "where does an allowed connection go?" with a condition and an egress. Routing is consulted only after access resolves to Allow; Deny and Ask never consult it. First match wins (`priority` descending, then greater `id`). The pinned default exit lives in `routing_default` (`egress_id NULL` = system route).

Existing `RuleAction::Route` rows migrate eagerly at DB open via `PRAGMA user_version = 3`: each becomes an Allow rule plus a `RouteRule` with the same process, destination, duration and egress; the route rule keeps its original priority and the Allow rule is re-seeded from the ladder. Wire compatibility: `ControlRequest` no longer carries `Route`; `control_api::decode_request` translates a legacy `AddRule` / `ResolvePendingWithRule` carrying Route + `egress_id` into Allow + `RouteRule`, and rejects legacy `ResolvePending` with Route.

Fail-closed routing: a winning route rule (or default exit) naming a missing egress drops the flow (`FlowDecision::RouteEgressMissing`, counter `netkeep.packets.dropped{reason="route_egress_missing"}`, `RouteEgressUnavailable` alert); an egress with no available target drops under `no_target`. Both drops are never cached by NFQUEUE, and `routing_revision` bumps on routing-rule, default-exit, rule-set and egress changes so a cached SYN verdict re-resolves. Policy logs gain `route_rule=<id|default>` and `egress=<id>` (system route prints `egress=system`). `ControlService::explain_flow` is the single pure explanation used by `netkeep-cli explain`, the Settings Explain tab and (with the same inputs) `register`.
