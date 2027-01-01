# Netkeep Testing Strategy

## Principle

Every unit is testable in isolation. All OS/system effects behind traits. No rule logic coupled to netfilter code.

## Testability Traits (Dependency Injection)

| Trait | Purpose | Fake impl |
|---|---|---|
| `PacketSource` | NFQUEUE packet ingestion | in-memory channel |
| `VerdictSink` | Kernel verdict write | `FakeVerdictSink` |
| `RuleRepository` | Rule CRUD | Vec<Rule> |
| `FlowRepository` | Flow event append/list | Vec<FlowEvent> |
| `PendingRepository` | Pending decisions | HashMap<id, PendingDecision> |
| `Clock` | Time source | `FakeClock` (step manually) |
| `Notifier` | UI notification push | no-op |
| `ProcessResolver` | Process lookup via /proc | `FakeProcessResolver` |
| `DnsSniResolver` | Domain inference | fake lookups |
| `NftablesBootstrap` | nftables programming | `FakeBootstrap` (success/fail modes) |
| `SetIndex` | loaded rule-set lookups (`policy-engine`) | `NoSets`, `FakeSetIndex` (policy-engine tests), `SetCache` over a counting `SetFileLoader` (control-service tests) |
| `RuleSetRepository` | `rule_sets` rows | in-memory `HashMap` (`InMemoryRuleRepository`) |

## Unit Test Matrix

### `policy-engine`
- [x] exact IP match
- [x] CIDR match positive/negative cases
- [x] exact domain match
- [x] wildcard subdomain match
- [x] wildcard does not match apex
- [x] **wildcard matcher accepts production storage form** (`DomainWildcard("foo.com")` with no `*.` prefix — the form actually written by the GPUI decision dialog and the CLI)
- [x] **wildcard matcher accepts both storage forms identically** (`"foo.com"` and `"*.foo.com"` resolve the same)
- [x] **wildcard empty / `"*."` pattern matches nothing** (defensive guard against malformed imports)
- [x] process + destination combined match
- [x] precedence: specific beats general
- [x] action precedence: deny beats allow for same specificity
- [x] tie-break: equal specificity + equal action rank → greater `rule.id` wins
- [x] disabled rule ignored
- [x] invalid rule rejected by validator
- [x] **unknown-process + any destination** → no process-pinned rule matches (`unknown_process_never_matches_a_process_rule`)
- [x] **unknown-process safety negatives:** wildcard / `Any` / CIDR / exact rules do **not** apply when the flow's process is unknown
- [x] known-process *mismatch* (different name) still does not match a specific rule

### `rule-set` (crate)
- [x] geoip: two-country fixture; IPv4 and IPv6 lookups; IPv4-mapped IPv6 folds into v4 (`ipv6_and_mapped_lookups`, `range_boundaries_and_mapped_v4`)
- [x] geosite: RootDomain (apex, one-level, multi-level, `notexample.com` negative), Full (exact only), Regex (`geosite_one_of_each_type`, `domains_case_insensitive_and_full_vs_suffix`)
- [x] truncated buffer is an error with no partial set (`truncated_buffer_is_an_error_with_no_partial_set`)
- [x] unknown fields are skipped by wire type (`unknown_fields_are_skipped`); bad wire type rejected (`bad_wire_type_is_rejected`)
- [x] inverted geoip entry rejected with the entry name (`inverted_geoip_is_rejected`)
- [x] regex count cap: at cap accepted, over cap rejected (`regex_over_cap_...`)
- [x] regex length cap: over length rejected, exactly at cap reaches compilation (`regex_over_length_is_rejected`)
- [x] Plain domain entries rejected (`plain_domain_is_rejected`)
- [x] adjacent range merging (`adjacent_ranges_merge`)

### `policy-engine` — rule sets
- [x] RuleSet IP and domain match / non-match against a `FakeSetIndex` (`ruleset_ip_match_and_non_match`, `ruleset_domain_match_and_non_match`)
- [x] missing or corrupt set on an Access rule matches **as Deny** for Allow, Deny and Ask (`missing_or_corrupt_set_on_access_rule_matches_as_deny`)
- [x] missing set on a Routing rule is skipped and evaluation falls through (`missing_set_on_routing_rule_falls_through`)
- [x] DNS-only domain never matches a geosite on a TLS SYN (`dns_only_domain_never_matches_geosite_on_tls_syn`)
- [x] geoip match never fabricates a domain (`geoip_match_never_fabricates_domain`)
- [x] ladder base 8 for process + RuleSet, `seed_priority` containment (`ruleset_ladder_base_and_seed_containment`)
- [x] process-required helper (`ruleset_without_process_is_rejected_by_helper`)
- [x] `matching_sets` display-only semantics; loaded sets only (`matching_sets_display_only_semantics`)

### `decision-engine`
- [x] unknown flow creates pending decision
- [x] duplicate flow (retransmit / domain-inference variance) returns existing pending
- [x] different destination port creates separate pending
- [x] resolve cleans up flow dedup index (same flow can be re-prompted after resolve)
- [x] expire cleans up flow dedup index (same flow can be re-prompted after timeout)
- [x] **unknown → named** retransmit upgrades the existing pending (one dialog with the real process name, not two)
- [x] **named → unknown** retransmit reuses the existing pending (no new dialog)
- [x] distinct *known* process names to the same destination create separate pendings (chrome vs firefox)
- [x] pending decision resolved by user allow
- [x] pending decision resolved by user deny
- [x] pending timeout → auto-deny at 100s default
- [x] custom timeout respected
- [x] queue cap at 100 enforced
- [x] queue overflow default → deny new flow
- [x] overflow policy configurable
- [x] until-restart decision expires on restart
- [ ] permanent decision persists
- [x] protocol-specific pending behavior (TCP vs UDP/QUIC) follows configured policy
- [x] pending countdown/deadline metadata surfaced for UI/CLI

### `flow-classifier`
- [x] host process attribution success
- [x] host process attribution missing fallback behavior
- [x] DNS-derived domain association positive
- [x] SNI-derived domain association positive
- [x] DNS/SNI conflict → IP-only classification
- [x] QUIC best-effort domain inference fallback to IP/CIDR
- [x] gateway flow device label attachment
- [x] `/proc/net/tcp` IPv4/IPv6 parsing, port-only UDP wildcard fallback, IPv6 word byte order
- [x] **`ProcProcessResolver` cache:** cache hit short-circuits `/proc` reads; cache misses on different port or protocol; expired entries are not served

### `enforcer` — HTTP Host fallback (session 22)
- [x] **HTTP `Host:` header populates `sni_hint`** for plaintext HTTP/1.x — closes the `curl example.com` (port 80) domain-detection gap.
- [x] HTTP Host extraction is case-insensitive (`HOST:`, `host:`, `Host:` all work).
- [x] HTTP Host extraction strips trailing `:port` (IPv4) and bracketed IPv6 literals (`[2001:db8::1]:8443`).
- [x] HTTP Host extraction rejects non-HTTP TCP payloads that happen to contain `\r\nHost:` byte sequences (early method-prefix check).
- [x] HTTP Host extraction explicitly returns `None` for TLS ClientHello payloads (SNI path wins).
- [x] HTTP CONNECT-method proxies expose the host via the Host header.
- [x] Truncated HTTP requests (no CRLF after value) still produce the partial host — no panic.
- [x] Garbage byte sequences after `Host:` are rejected by the `looks_like_host_value` charset guard.
- [x] End-to-end: a parsed TCP packet whose payload is a plaintext HTTP `GET` populates `RawPacket.sni_hint`.

### `enforcer`
- [x] nftables programming success path (SystemNftablesBootstrap + FakeBootstrap)
- [x] nftables apply failure handled fail-close (FakeBootstrap fail=true)
- [x] NFQUEUE message parsing valid packet (parse_raw_packet IPv4/TCP/UDP)
- [x] invalid queue packet safely denied (malformed payload returns None → Drop)
- [x] verdict commit allow path (PacketProcessor allow test)
- [x] verdict commit deny path (PacketProcessor deny test)
- [x] SNI extraction from TLS ClientHello
- [x] non-TLS payload ignored gracefully
- [x] loopback detection including IPv4-mapped `::ffff:127.x.x.x`
- [ ] daemon-not-ready blocks traffic (boot gate)

### `state-store`
- [x] `RuleSet` destination round-trip through SQLite (`rule_set_destination_round_trips_through_sqlite`); kind 5 and unknown kind → `None`
- [x] `rule_sets` round-trip, update replaces digest/date, delete keeps referencing rules (`rule_sets_round_trip_update_and_delete`)
- [ ] migration bootstrap on empty DB
- [x] rule insert/read/update/delete
- [x] flow event append/read
- [x] pending decision persistence
- [ ] transaction rollback on failure
- [ ] concurrent access behavior

### `control-api` and `cli`
- [x] geoip:/geosite: parse and round-trip; rule list renders the set id (`apps/cli` tests); RuleSet JSON round-trip; process-required and prefix validation; `matched_sets` serde default
- [ ] local socket auth/permission checks
- [x] add/list/delete rules command flow
- [x] resolve pending decision command flow
- [x] health status command output contract
- [ ] malformed request handling

### `control-service` — rule sets (entry point `FlowRegistrar::register`)
- [x] referenced set loads once; unreferenced set never parsed (`referenced_set_loads_once_and_unreferenced_is_never_parsed`)
- [x] corrupt set → Access rule denies (RuleSetUnavailable) + alert, both register and `RegisterUnknownFlow` (`corrupt_set_denies_flow_and_raises_alert_instead_of_falling_through`)
- [x] missing set row → deny + alert
- [x] update bumps `routing_revision`; delete makes the rule fail closed (`update_bumps_routing_revision_and_reload_switches_verdict`)
- [x] import copies the file under `<db dir>/rule-sets/`, records digest and entry count; kind mismatch rejected
- [x] process-less RuleSet rule rejected; unknown prefix rejected
- [x] pending carries `matched_sets` (display only); verdict unchanged with and without loaded sets; DNS-only name yields no geosite match; `dns_only_domain_defers_syn_even_with_a_geosite_rule`
- [x] `SetCache` lookup semantics (Missing / WrongKind)
- [x] Settings catalog (`apps/gpui/src/rule_set_catalog.rs`, `rule_sets_tab.rs`): `.sha256sum` line parsing, digest mismatch rejected, wrong-format file rejected, set list with range/domain counts, cache reuse / staleness / tamper re-download / explicit refresh, UTC date and byte formatting, rule-usage count; live fetch is `#[ignore]` (`rule_set_catalog_fetches_from_v2fly -- --ignored`)

Measured parse/load (2027-01-01, `cargo run --release -p rule-set --example bench`,
v2fly `geoip.dat` 22.3 MB and `dlc.dat` 2.4 MB from the `release` branches via
jsdelivr): `geoip.dat` full parse + merge 84–87 ms (`ir` 2,429 ranges, `cn` 9,986,
`us` 99,179); `dlc.dat` full parse 74–79 ms (`cn` 6,987 domain entries; `ir` is
empty in this snapshot). 10k lookups: IPv4 `us` 188 µs, domains `cn` 2.6 ms. The
packet path never parses a file: the cache is filled on first reference, then
only `IpRanges`/`Domains` lookups run.

### Recovery / fail-close
- [ ] boot blocks network until daemon healthy
- [ ] daemon crash keeps fail-close policy
- [x] physical-console unlock command path
- [x] unlock denied from non-console context

## Integration Test Matrix

- [ ] flow with matching allow rule passes
- [ ] flow with matching deny rule blocked
- [ ] unknown flow prompts and pauses
- [ ] unknown flow timeout denies
- [ ] TCP pending flow accepted before deadline continues successfully
- [ ] UDP/QUIC pending flow behavior follows best-effort policy and timeout fallback
- [ ] rule creation from decision path works
- [ ] restart preserves permanent rules only
- [ ] conflict domain/IP behavior follows IP-only policy
- [ ] queue overflow scenario follows configured policy
- [ ] fail-close boot gate enforced in startup race

## CI Quality Gates

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] Coverage threshold:
  - policy and decision crates: ≥ 95%
  - rest of workspace: ≥ 85%


## Routing split (PR B) tests

- `legacy_route_rows_migrate_to_allow_and_route_rule_once` — user_version 3 migration.
- `resolve_route_first_match_disabled_and_default`, `domain_set_route_rule_does_not_match_dns_only_name_on_syn` — routing resolver.
- `allow_plus_matching_route_rule_routes`, `allow_with_no_route_rule_uses_the_default_exit`, `deny_never_consults_routing_rules`, `ask_never_consults_routing_and_does_not_defer_to_route`, `missing_route_egress_egress_fails_closed`, `route_egress_with_all_targets_down_fails_closed` — `FlowRegistrar::register` entry point.
- `routing_rule_change_bumps_the_routing_revision`, `routing_revision_change_resolves_next_syn_again`, `failed_exit_drops_are_not_cached` — cache invalidation and drop counters.
- `dns_egress_uses_routing_list_and_only_domain_sets_match`, `domain_set_route_rule_steers_dns_and_ip_set_cannot` — DNS egress resolver.
- `explain_matches_register_for_access_routing_and_egress`, `explain_ask_previews_routing_and_lists_checked_rules`, `explain_action_reports_each_rule_in_order_and_marks_the_winner`, `explain_route_skips_missing_set_and_marks_the_winner`, `policy_line_names_route_rule_and_egress` — explainability.
- `summary_reads_rules_then_default_exit`, `summary_caps_long_rule_lists`, `missing_set_is_reported_on_the_row`, `rank_uses_full_list_not_filtered_row_index`, `neighbors_come_from_the_full_evaluation_order`, `search_matches_app_destination_id_and_exit_name`, `facets_by_exit_status_and_duration`, `no_terms_keep_every_rule`, `counts_rules_that_use_a_set_case_insensitively`, `rule_set_catalog` tests, `build_explain_flow` tests (`ip_destination_becomes_ip_flow_with_no_domain`, `domain_destination_is_in_band_sni`, `empty_app_is_unresolved_process`) — Settings Routing tab (with its filter), Rule sets tab and Explain view helpers.
- `legacy_add_rule_with_route_translates_to_allow_plus_route_rule`, `route_rule_requests_validate_and_round_trip` — control-api wire compatibility.
- `build_dest_matcher_returns_rule_set_for_a_set_chip`, `is_too_broad_blocks_processless_whole_set_allow` — decision dialog purity.
- e2e (`#[ignore]`, needs a live daemon): `allow_plus_route_rule_steers_traffic`, `route_rule_alone_never_allows`.
