# Implementation plan: split routing from access, and rule-set destinations

## 1. Status and gate

- **Status:** draft, 2027-01-01. No implementation has started.
- **Gate:** implementation does not start until the user approves the design
  mockups in `design/` (being produced in parallel). Those mockups cover the
  decision dialog (exit selector, preview line), the Settings Routing tab, the
  rule-set panel, and the Explain view. If approval changes a behaviour, update
  §2 and the affected step before branching.
- Baseline: `main` at `ec56dc6`. Two PRs (A, B), each branched from `main` as
  `feat/<n>-slug`, both ending with `Fixes #<n>`. Draft issues are in §8.
- `just ci` must be green on each PR.

## 2. Approved decisions (2027-01-01)

- Policy is two independent ordered lists, each with one explicit default row at
  the bottom:
  1. **Access rules** — existing `Rule`, access actions only (`Allow`, `Deny`,
     `Ask`). `RuleAction::Route` is removed from access; routing no longer
     implies permission. Default row: `Ask` (open: §6 Q1).
  2. **Routing rules** — new rule shape: condition + exit egress. First match
     wins. Default row: a chosen default exit (system route or a named egress).
     Routing rules never allow traffic; they are consulted only when access
     resolves to `Allow`.
- **No `not` operator.** Exclusion is expressed by ordering, e.g.
  `geoip:ir → Direct` above the default `→ VPN`.
- **Conditions** in both lists: optional process (name or exe) + destination
  matcher (`IpExact`, `Cidr`, `DomainExact`, `DomainWildcard`, and new
  `RuleSet`, e.g. `geoip:ir`, `geosite:ir`), ranked by the existing specificity
  ladder and `priority` (with one open slot question, §6 Q5).
- **Decision dialog:** keeps the scope toggles. The exit selector offers
  "Automatic (follow routing rules)" and "pin to specific egress". A preview
  line shows predicted Access and Exit. Pinning is applied atomically with the
  pending resolution (`ResolvePendingWithRule`). Clicking Allow creates an
  Allow rule, plus a routing rule with the same scope and duration when the
  user pins an egress. The dialog also shows which loaded sets the flow
  belongs to (display only; the daemon supplies the list on the pending path),
  and the destination scope offers a set chip per matched set that stores
  `DestinationMatcher::RuleSet { set_id }` on the created Access rule
  (Allow/Deny/Ask). A whole-set Allow is broad: the summary names the set and
  entry count and a warning is shown; Deny over a set is the common case.
- **Settings:** Rules tab becomes Access rules (no Route). New Routing tab with
  the route-rule list, a pinned default row, and a route-rule editor. Rule-set
  import/list/status lives in Settings. New Explain view.
- **Rule sets:** `DestinationMatcher::RuleSet { set_id }`, stored as
  `destination_kind = 5` in the existing `rules.destination_kind` /
  `destination_value` columns (no `rules` schema change). New `rule_sets` table
  `(id, name, format, source_path, digest, entry_count, updated_at_secs)`. New
  crate `crates/rule-set` (no netkeep-crate dependency other than
  `core-types`; `regex` as the one external dependency, already in
  `Cargo.lock` at 1.12.3). `policy-engine` reads sets through a `SetIndex`
  trait with fakes in tests. Phase-1 format: v2ray `geosite.dat` / `geoip.dat`
  protobuf wire format with a hand-rolled varint walker (no `prost`). Sets are
  loaded lazily, only when a rule references them. IP sets are merged into
  sorted ranges; domain sets are stored reversed for suffix binary search, with
  apex + subdomains semantics (same as `wildcard_matches`). `inverse_match` /
  invert flags are rejected; regex count and size are capped.
- **Out of scope phase 1:** sing-box `.srs`, JSON rule sets, mihomo `mrs`,
  daemon-side downloads. The daemon never downloads: `netkeep-cli ruleset
  update` writes the file and records its digest and date.
- **Migration:** existing `RuleAction::Route` rules must keep working, as an
  Allow rule plus a routing rule (eager or lazy, §6 Q3; general SQLite schema
  migrations are open issue #4).
- **Daemon behaviour:** bump `routing_revision` when routing rules or rule sets
  change (NFQUEUE verdict cache TTL is 600 s, `CACHE_TTL_SECS`). A winning
  routing rule whose egress is missing or unavailable fails closed: drop, a
  reason counter, and a new `EgressAlertKind`. The `policy:` line gains
  `route_rule=` and `egress=`. One Explain function powers the CLI and the
  Settings Explain view.

### Feasibility data (measured 2027-01-01, v2fly releases)

| File | Size | Entries | Contents |
|---|---|---|---|
| `geoip.dat` | 23.4 MB | 253 | 1,393,556 CIDRs |
| `dlc.dat` (geosite) | 2.4 MB | 1,572 categories | 116,466 domains: 109,385 suffix, 6,703 Full, 378 Regex, 0 Plain |

Merged IP ranges: CN 5,258 v4 + 4,728 v6 (~193 KB); IR 1,748 + 681 (~36 KB);
US 65,422 + 33,757 (~1.5 MB); all sets together ~14 MB. `Cargo.lock` already
contains `regex` 1.12.3, `ipnet` 2.12.0, `flate2` 1.1.9, `sha2` 0.10.9.
Practical consequence: load and merge on import, keep only referenced sets in
memory (a set is tens of KB to ~1.5 MB), and never hold a `geoip.dat` parse in
the packet path.

## 3. Work breakdown

Each step is one commit with the test named. Steps are ordered so each commit
builds on green main-of-branch. `sema` is not installed in this environment; the
file references were verified by reading at `ec56dc6`.

### PR A — rule-set destinations

**A1. `RuleSet` matcher type and storage.**
- Add `DestinationMatcher::RuleSet { set_id: String }` in
  `crates/core-types/src/lib.rs` (next to `DestinationMatcher`, line ~55).
  Exhaustive matches will force updates in `policy-engine`, `state-store`,
  `apps/cli` and `apps/gpui` (`ds::dest_text`, `ds::dest_kind_label`).
- `crates/state-store/src/lib.rs`: `destination_to_parts` / `parts_to_destination`
  map kind `5` ↔ `RuleSet`; no `rules` schema change.
- Test: SQLite round-trip of a `RuleSet` rule (`set_id = "geoip:ir"`), plus
  unknown kind still returns `None` from `parts_to_destination`.

**A2. New crate `crates/rule-set`.**
- Workspace member in `Cargo.toml`; depends on `core-types` and `regex` only.
- Public shape (names are a suggestion): `parse_geoip(bytes) -> GeoIpSet`,
  `parse_geosite(bytes) -> GeoSiteSet`, `IpRanges` (merged v4 and v6 ranges,
  binary search), `Domains` (suffix list, exact list, compiled regex list).
- Top-level list messages (`GeoIPList`, `GeoSiteList`) are repeated field `1`;
  unknown fields are skipped by wire type, not rejected. Record the exact field
  numbers against the v2fly `.proto` before coding and pin them with fixtures.
- Tests: hand-encoded fixtures for a two-country geoip file and a geosite file
  with one entry per domain type; truncated buffer returns an error and no
  partial set; unknown field is skipped.

**A3. Loader rejections and caps.**
- Reject any entry whose `reverse_match` / `invert` flag is set: the whole
  import fails with the entry name, so an inverted set can never silently match
  "everything else". Cap regex entries per set and regex pattern length (pick
  the numbers from the measured 378 regexes; record them in the doc as the
  constant). Plain entries: count them and fail or skip explicitly — 0 exist in
  the measured data, so reject with a clear error rather than guess.
- Tests: inverted set rejected; regex over cap rejected; regex over length
  rejected; exactly-at-cap accepted.

**A4. Match semantics.**
- IP: parse `destination_ip`, map IPv4-mapped IPv6 consistently, binary search
  the v4 or v6 range list. Do not reuse `cidr_contains` (it is IPv4-only and
  accepts legacy dotted prefixes).
- Domains: store reversed; suffix match reproduces `wildcard_matches`
  (apex + any depth of subdomain, `notexample.com` does not match
  `example.com`); Full is exact equality; Regex is matched against the
  lowercased host.
- Tests: apex, one-level and multi-level subdomain match; `notexample.com`
  negative; case-insensitivity; Full vs suffix distinction; IPv6 and
  IPv4-mapped lookups; range boundary start/end included, end+1 excluded.

**A5. `SetIndex` trait and engine wiring (`crates/policy-engine`).**
- Trait `SetIndex` with fallible lookups (`contains_ip(set_id, ip)`,
  `contains_domain(set_id, host) -> Result<bool, SetError>`); an empty
  `NoSets` implementation for callers without sets (tests, old code paths).
  `destination_matches` calls it for `RuleSet`.
- **Fail-closed semantics differ by list.** An Access rule whose referenced set
  is missing, corrupt, or fails to load matches **as Deny**: the flow is
  dropped with a reason counter (`rule_set_unavailable`) and an alert, never
  "no match" — a Deny rule that cannot be evaluated must not stop denying, and
  an Allow rule must not stop allowing by falling to the default row. A Routing
  rule whose set fails to load is skipped and evaluation falls through to the
  next rule or the default exit (the access decision already resolved to
  Allow). Both behaviours are pinned by tests.
- Thread the index through `resolve_action` / `rule_matches` (and the new
  routing resolver in PR B). Callers to update: `control-service` (`register`,
  `handle`, `sweep_pending`, `lookup_rule_only`, `allow_kernel_owned`).
- The ladder needs a slot for `RuleSet`; per §6 Q5 the default implementation
  requires a process constraint and uses a dedicated base. This also touches
  `add_rule_with_seeded_priority`, whose `was_high = prior.priority >= 7.0`
  tier inference is ladder-position dependent — replace that heuristic with a
  `priority_base` comparison in the same commit.
- Tests with a `FakeSetIndex`: match and non-match for IP and domain sets;
  missing or corrupt set on an Access rule → Deny (drop + counter), on a
  Routing rule → falls through to the next rule/default; ladder base and
  `seed_priority` containment for the new combo; process-required constraint.

**A6. `rule_sets` table and repository.**
- Add `rule_sets` to the schema in `SqliteRuleRepository::open` (additive
  `CREATE TABLE IF NOT EXISTS`, no version bump needed). Repository methods:
  upsert, get, list, delete. `InMemoryRuleRepository` mirrors them.
- Test: round-trip, update replaces digest and `updated_at_secs`, delete
  removes only the row (rules referencing it stay and now fail to match).

**A7. Import command and lazy loading in the daemon.**
- `crates/rule-set` (or a small function in `state-store`) reads the local
  `.dat` file, distinguishes geoip from geosite (explicit `--kind` flag on the
  CLI, checked against the parsed shape), merges ranges, computes the digest (`sha2`), and returns a record for the
  `rule_sets` row. No network access in the daemon or the CLI.
- `control-service` implements `SetIndex` over the repository: cache loaded
  sets by `set_id` + digest; load on first reference; a load failure yields a
  `SetError` plus an alert and a counter (for example
  `netkeep.rule_set.load_failed`). The caller decides what the error means:
  Access rule → Deny (drop), Routing rule → skip and fall through (A5).
- Updating or deleting a set bumps `routing_revision` (the verdict cache can
  hold allows decided under the old index).
- Test: referenced set loads once, unreferenced set is never parsed (counting
  fake loader); corrupt file → `SetError` and alert, Access rule denies the
  flow rather than letting it fall through; update bumps `routing_revision`.

**A8. CLI.**
- `netkeep-cli ruleset update <geoip|geosite> --name <id> --file <path>`,
  `ruleset list`, `ruleset status`. Sends a request to the daemon that stores
  the row and copies the file under the netkeep data dir (digest, date
  recorded); or writes directly if the data dir is shared — pick the path that
  matches the existing egress/proxy CLI (through the control API).
- `apps/cli/src/cmd/args.rs`: `TargetType::RuleSet`, plus auto-detection of
  `geoip:` / `geosite:` prefixes in `parse_destination`; `render.rs` prints
  `geoip:ir` / `geosite:ir`.
- Tests: parse and round-trip of `geoip:ir`, rendering in rule list.

**A9. GPUI minimum for rule sets (mockup-dependent).**
- `ds::dest_text` returns `set_id`; `dest_kind_label` returns `SET`.
- Rule form dialog accepts a rule-set target chosen from imported sets; the
  Rule sets panel lists id, format, entry count, digest prefix, date, and offers
  import-from-path guidance (the file is written by the CLI).
- Rules tab shows a RuleSet destination without breaking the existing columns.
- Verify in the running app (`--settings`), per AGENTS.md; no screenshot from
  the main conversation.

**A10. Docs.** `docs/architecture.md`: `DestinationMatcher`, `rule_sets`
table, `SetIndex` seam, the fail-closed rules (Access set unavailable → Deny;
Routing set unavailable → fall through) and the import caps.
`docs/testing.md`: rule-set matrix rows. Record measured parse and load
times next to the numbers in §2.

**A11. Set membership for the decision dialog (display-only).**
- `policy-engine` helper `matching_sets(sets: &dyn SetIndex, loaded: &[SetMeta],
  destination_ip, destination_domain, domain_source) -> Vec<SetMatch>` with
  `SetMatch { set_id, set_type (Geoip | Geosite), entry_count }`. It iterates
  the loaded sets only (no lazy load on the dialog path), runs the same
  IP/domain match as `destination_matches`, and returns nothing for a name
  whose `domain_source` is not in-band (DNS-only names never match a geosite,
  so a TLS SYN shows no domain set).
- On the `FlowRegistrar::register` and `RegisterUnknownFlow` path, the pending
  created in `ControlService::register` / `handle` carries `matched_sets:
  Vec<SetMatch>` (serde-defaulted in `PendingDecision` and
  `ControlResponse::PendingCreated`). A read-only
  `ControlRequest::ExplainFlow` / `PendingSets { pending_id }` re-computes it
  on demand without touching the verdict. **Display-only:** the value is
  computed after the verdict and must never feed `resolve_action`; a test
  asserts that registering the same flow with and without loaded sets yields
  the same verdict.
- Tests with a `FakeSetIndex` + fake set metadata: IP matches `geoip:ir`
  only; in-band domain matches `geosite:ir`; DNS-only domain yields none;
  entry_count and set type present; verdict unchanged (`register` and
  `handle`).

### PR B — split routing from access

**B1. Types.**
- `crates/core-types`: new `RouteRule { id, enabled, process_name,
  process_exe, destination, egress_id, duration, priority }` (no `action`
  field). Remove `Route` from `RuleAction` (see §6 Q4 for the wire
  compatibility answer); `Rule.egress_id` goes with it. Add
  `EgressAlertKind::RouteEgressUnavailable` (or reuse `NoAvailableTarget` for
  "no target up" and add a separate kind for "egress missing" — the two need
  different fixes, so two kinds are clearer).
- Update every `RuleAction::Route` match site; the verified list is
  `crates/policy-engine`, `crates/state-store`, `crates/decision-engine`
  (label string), `crates/control-service`, `crates/enforcer` (`lib.rs`,
  `nfqueue.rs`), `apps/cli` (`cmd/mod.rs`, `render.rs`), `apps/daemon`
  (`main.rs`, `proxy_routes.rs`), `apps/emulator`, and GPUI
  (`action_footer.rs`, `log_viewer.rs`, `settings/mod.rs`, `rules_filter.rs`,
  `rules_tab.rs`).
- Test: compile-forced updates plus a serde test for the chosen wire form.

**B2. Storage and migration.**
- `route_rules` table in `state-store`, same column conventions as `rules`
  (`destination_kind` / `destination_value`, `process_exe`, `priority`),
  ordered by `priority DESC, rowid ASC`. A singleton `routing_default` row
  (`egress_id NULL` = system route). Repository trait and in-memory impl.
- Migration per §6 Q3 (eager, mirroring the existing `PRAGMA user_version`
  pattern that `backfill_priorities` uses at version 2, is the recommended
  answer): every `action = 4` row becomes an Allow rule plus a `RouteRule`
  with the same process, destination, duration, and `egress_id`. Keep the
  original priority for the route rule and re-seed the Allow rule.
- Tests: old DB fixture with a Route row loads as Allow + RouteRule; a
  migration runs once; a Route row referencing a now-missing egress still loads
  and fails closed at match time.

**B3. Routing resolution (`crates/policy-engine`).**
- `resolve_route(rules: &[RouteRule], default_egress: Option<&str>, flow,
  sets) -> RouteOutcome` with `Matched { rule_id, egress_id }` or
  `Default { egress_id }`. First match wins: highest `priority`, then greater
  `id` (no action rank — there is one outcome). Same strict process rule and
  same `SetIndex` seam as access.
- Tests: first match wins; disabled skipped; default applies when none match;
  `RouteRule` with a domain set does not match a DNS-only name on a SYN (the
  provenance deferral happens before routing in the register path, but the
  resolver itself must also treat it as unknown — pin it).

**B4. Control service: decision path and logging.**
- `ControlService::register` (line ~1401) and the `RegisterUnknownFlow` handler
  (~641): access resolves → `Allow` → `resolve_route` → concrete target via
  the existing `resolve_route_target` / `first_available_target`. Routing runs
  only after access is Allow; `Deny` and `Ask` never consult routing rules.
  Missing egress or no available target → `FlowDecision` that the enforcer
  maps to Drop, with a reason counter and the new alert.
- `policy:` line (`log_policy_match`, ~522) gains `route_rule=<id|default>`
  and `egress=<id>`. Update the `PolicyMatch` push notification with
  `route_rule_id` and `egress_id` (serde-defaulted for old clients).
- `lookup_rule_only` / the pending sweep / `AwaitPendingDecision` /
  `ResolvePendingWithRule` follow the same path, so a swept pending uses the
  same routing decision as a live packet.
- Tests (entry point `register`, per AGENTS.md): Allow + matching route rule
  routes; Allow + no route rule uses the default; Deny with a matching route
  rule never routes; Ask never routes; pinned allowance from the dialog
  (`ResolvePendingWithRule` with an added route rule) routes on the next
  `register`; missing egress → drop; egress with all targets down → drop;
  `policy:` line pinned by a unit test with `route_rule=` and `egress=`.

**B5. Enforcer.**
- `FlowDecision` (and `process_next` / `nfqueue.rs` decide) express "access
  allowed, route target here" without a `Route` action. Drop reasons get
  distinct counters; keep `route_setup_failed` (mark install failed) separate
  from "route egress missing" and "no available target", matching the
  AGENTS.md rule that each drop reason is distinguishable.
- Test: cache invalidated when `routing_revision` changes after a routing rule
  or rule-set edit (SYN re-resolves); the failed-egress drop is not cached.

**B6. Control API.**
- Requests (serde): `ListRouteRules`, `AddRouteRule(RouteRule)`,
  `DeleteRouteRule { id }`, `MoveRouteRule { id, before_id, after_id }`,
  `SetDefaultRoute { egress_id }`, `Explain { flow }` (and the read-only
  `PendingSets { pending_id }` from A11). Extend
  `ResolvePendingWithRule` with `route_rule: Option<RouteRule>`
  (`#[serde(default)]`), installed atomically with the Allow rule. A RuleSet
  Access rule created from the dialog needs no new request: the `Rule` already
  carries `DestinationMatcher::RuleSet { set_id }`. Setters bump
  `routing_revision`; access-rule edits still do not (only routing rules and
  rule sets, per the decision).
- `validate_request`: reject empty ids, a route rule with no egress, and a
  rule-set id with an unknown prefix.
- Tests in `control-api` for validation and JSON compatibility.

**B7. Explain.**
- One pure function (in `policy-engine` or `control-service`) returning the
  access outcome (rule id, action, which fields matched), the route outcome
  (rule id or default, egress, resolved target, availability), and the domain
  provenance. Used by `netkeep-cli explain <process> <destination>` and the
  Settings Explain view.
- Test: same inputs as `register` produce the same rule ids and egress
  (explain must not diverge from the packet path).

**B8. DNS forwarder egress resolver (`apps/daemon/src/main.rs`, ~1446–1482).**
- Today it builds a `FlowContext` with `destination_ip: ""` and
  `domain_source: Dns`, calls `lookup_rule_only`, and takes
  `egress.targets.into_iter().next()` — the first target, not the first
  available one.
- After the split it must consult the routing list (there is no access rule on
  this path). Decide and test deliberately: a `RuleSet` routing rule on a
  domain set matches; an IP set cannot match an empty IP; use
  `first_available_target` so DNS and packets pick the same target; when the
  winning routing rule's egress is unavailable, return `None` so the forwarder
  falls to its documented behaviour (SERVFAIL / default DNS per
  `docs/dns-forwarder.md`). Extract the resolver lookup into a testable
  function.
- Tests: domain-set route rule steers DNS; IP-set route rule does not; route
  rule on a missing egress returns `None`.

**B9. CLI.**
- `route` shortcut creates an Allow rule plus a routing rule in one request.
  `route list|delete|move`, `route default <egress|system>`, `explain`.
  Rule filters lose `route` as an action.
- Tests for arg parsing and request mapping.

**B10. Emulator and e2e.**
- `apps/emulator/src/lib.rs` matches the new immediate verdict carrying a
  route target; update the two `route_target: None` literals in
  `apps/emulator/tests/socks_allow_relay.rs` if the variant changes shape.
- Add e2e coverage under `e2e/tests/` for: allow + route rule steers traffic;
  route rule alone never allows; rule-set deny (needs an imported set).

**B11. GPUI decision dialog (mockup-dependent).**
- `apps/gpui/src/state.rs`: selected exit becomes an enum, "Automatic (follow
  routing rules)" or pinned egress. `action_footer.rs::allow_button` sends
  `ResolvePendingWithRule { action: Allow, rule, route_rule: pinned }`; no
  `RuleAction::Route`. Preview line computed from the same Explain function
  where possible so the dialog and the daemon agree.
- **Matched sets (from A11):** the dialog shows `In set: geoip:ir` (with entry
  count and set type) from the pending's `matched_sets`.
- **Set chips:** `DestScope` gains `RuleSet(String)`; the destination scope
  shows one chip per matched set. Selecting a chip stores
  `DestinationMatcher::RuleSet { set_id }` on the created Access rule
  (Allow, Deny, or Ask) through the existing `ResolvePendingWithRule`.
- **Broad-set guard:** the rule summary must name the set and its entry count
  (e.g. "any process → set geoip:ir (1,748 ranges)"). An Allow over a set
  without a process constraint is too broad and is blocked or warned per the
  ladder rule (§6 Q5) — Deny over a set is the common case and is allowed.
  With the recommended ladder rule a RuleSet Access rule without a process
  constraint is not offered at all; the chip stays disabled and the summary
  says why.
- Tests: `build_dest_matcher` returns `RuleSet { set_id }` for a set chip;
  `is_too_broad` blocks a process-less Allow over a set; the summary text
  contains the set id and entry count; Deny over a set passes.
- `is_too_broad` and the preview construction are pure and unit-tested.

**B12. GPUI settings.**
- `SettingsTab` (currently Rules, Egress, Targets, Proxies, General): Rules
  becomes Access rules without Route; new Routing tab with the list, the
  pinned default row, and the route-rule editor; Explain view. `rules_tab.rs`,
  `rules_filter.rs`, `rules_toolbar.rs`, and `open_rule_form_dialog` drop
  Route and the egress selector.
- Verify in the running app.

**B13. Docs in the same PRs.** `docs/architecture.md` (Key Design Decisions
19: routing is separate from access; overview of the ladder), rewrite
`docs/decision-dialog-ux.md` §6/§9 for the exit selector and preview,
`docs/dns-forwarder.md` rule-matching table, `docs/testing.md`. Root-only
checks recorded dated in `docs/investigations/` (see §5).

## 4. Migration and compatibility

- **Rules schema:** `rules` gains no column in either PR; `destination_kind = 5`
  is new data in an existing column. Old rows load unchanged.
- **Route rules:** existing rows with `action = 4` are converted to an Allow
  rule + a `RouteRule` (§6 Q3). Conversion must preserve: process name/exe,
  destination (including kind 5), duration, egress id, and the ordering
  position. `Route` with `egress_id = None` should not exist; if it does,
  convert it to an Allow rule and drop the route part, recording the count.
- **UntilRestart:** session rules in the new table need the same purge on
  daemon start as `purge_session_rules` does for `rules`.
- **Wire compatibility:** `ControlRequest` is JSON over the Unix socket. When
  the `Route` variant disappears, an older CLI/UI sending `action: "Route"` or
  a `rule.egress_id` must get a clear error or be translated to Allow +
  RouteRule (§6 Q4). New optional fields are `#[serde(default)]`.
- **Rollback:** a DB migrated eagerly cannot be read by an older daemon (route
  rules are ignored by it, and converted Allow rules allow without routing).
  Name that consequence in the PR; it is the main argument for lazy vs eager
  in §6 Q3.

## 5. Verification

- Offline and unprivileged: `just ci` (`fmt-check`, `clippy -D warnings`,
  `cargo test --workspace`). All new behaviour must be testable through
  `FlowRegistrar::register` and `resolve_route` with fakes (`InMemoryRuleRepository`,
  `FakeSetIndex`, `FakeProcessResolver`).
- Required offline tests (beyond each step's tests):
  - **Register path:** every routing outcome tested at `register`, not only on
    the helper.
  - **Cache invalidation:** changing a routing rule or a rule set changes
    `routing_revision`; a cached verdict from the previous revision is
    re-resolved on the next SYN. Note the current cache key check runs only on
    SYNs and non-TCP packets (`nfqueue.rs` ~529); that limit is unchanged.
  - **Fail-close:** winning route rule with missing egress → drop + counter +
    alert; egress with no available target → drop + counter + alert; a
    failed-egress verdict is not cached. An Access rule whose `RuleSet` is
    missing or corrupt → Deny (drop + `rule_set_unavailable` counter); a
    Routing rule whose set is missing or corrupt → falls through to the next
    rule / default exit.
  - **Provenance:** `dns_only_domain_defers_syn` still passes; a domain
    `RuleSet` (access or route) must not decide a TLS SYN from a DNS-only
    name; a `geoip` match never writes or fabricates `destination_domain`.
  - **Display-only sets:** the set list returned on the pending path
    (`matched_sets` / `PendingSets`) never changes the verdict; the same flow
    with and without loaded sets gets the same decision at `register`.
  - **Explainability:** `policy:` line grammar pinned by a unit test;
    Explain output and register use the same rule ids and egress.
- Root-only paths (nftables marks, NFQUEUE verdict, real proxy) are verified on
  the installed daemon per AGENTS.md, with the journal excerpt or counter
  values recorded dated in `docs/investigations/`, never claimed from unit
  tests. At minimum: one `policy:` line with `route_rule=` and `egress=`, one
  drop counter for an unavailable route egress, and `netkeep-cli ruleset`
  import → Explain match against a real `geoip.dat`.
- Measure rule-set parse and load time on the real `geoip.dat` and `dlc.dat`
  and record the numbers; the packet path must not parse files.
- e2e (`just e2e`) needs the daemon running; report what was run and what was
  skipped.

## 6. Open questions needing user decision

1. **Default access row: Ask, Block, or Allow.** Recommended: Keep `Ask`
   (the current behaviour for an unmatched flow: prompt, auto-deny on
   timeout). `Allow` would open every unmatched flow before a decision, which
   contradicts the fail-close posture.
2. **May `RuleSet` appear on an Allow access rule?** Recommended: allow it
   everywhere for symmetry, because the permission is still the user's explicit
   Allow and Explain names the set. Restricting to Deny and routing only would
   be stricter but breaks "conditions in both lists".
3. **Migration: eager at DB open vs lazy on read.** Recommended: eager via
   `PRAGMA user_version` (the pattern already used). Lazy keeps the old DB
   readable by older daemons but spreads conversion across every read path.
   Both need a decision, and eager needs a note that an older daemon ignores
   route rules.
4. **`ControlRequest` compatibility with `RuleAction::Route`.** Recommended:
   remove `Route` from the enum; the daemon translates a legacy `AddRule` /
   `ResolvePendingWithRule` carrying `Route` plus `egress_id` into Allow +
   RouteRule for a deprecation window, and rejects legacy `ResolvePending`
   with `Route`. Alternative: keep the variant as a serde-only alias.
5. **Rule-set slot in the priority ladder.** The current bases are: with
   process 12, 11, 10, 9, 7/2; without process 6, 5, 4, 3, 1. There is no free
   slot. Recommended: require a process constraint for `RuleSet` and add a
   with-process base, or respace the ladder evenly to make room on both axes.
   Respacing changes every seeded priority and the `>= 7.0` tier heuristic.
   This also decides the dialog: with the process constraint required, a
   process-less Allow over a whole set cannot be created from the dialog
   (B11); without it, the set chips work for every process and the summary
   must carry the broad-set warning. Also confirm `RuleSet` may be used with
   `Ask` (the plan assumes all three access actions).
6. **DNS egress choice after the split.** Recommended: DNS uses the routing
   list directly (no access rule), with the domain-only flow context, and uses
   `first_available_target`. Confirm that a domain-set route rule should steer
   DNS, and an IP-set route rule cannot.
7. **Does an unavailable pinned egress fail closed or fall back to
   Automatic?** Recommended: fail closed (drop), consistent with the routing
   rule decision, so the user sees a broken pin rather than silent fallback.

## 7. Out of scope / later phases

- sing-box `.srs` succinct-trie rule sets, JSON rule sets, mihomo `mrs`.
- Daemon-initiated downloads or scheduled set refresh; only the CLI writes
  files.
- `not` / exclusion operators (exclusion is ordering).
- General SQLite migration framework (issue #4).
- Updating the DNS forwarder to use access rules (it has none today by
  design; only the egress choice is reconsidered here).
- Rewriting the egress/proxy config model; routing rules reference existing
  `Egress` ids, and the default row is an egress id or the system route.

## 8. Draft GitHub issues

**Issue A: Add rule-set destinations (geoip / geosite) to policy rules**
Body:
> Policy rules can only name one IP, CIDR or domain. Users need to match whole
> provider-maintained sets such as `geoip:ir` or `geosite:ir` (measured
> 2027-01-01: geoip.dat 23.4 MB / 253 sets / 1,393,556 CIDRs; geosite 2.4 MB /
> 1,572 categories / 116,466 domains).
>
> Add `DestinationMatcher::RuleSet { set_id }` (stored as destination_kind 5),
> a `rule_sets` table, a `crates/rule-set` crate that parses v2ray geosite/geoip
> files with a hand-rolled varint reader, a `SetIndex` trait in policy-engine
> with fakes, lazy loading of referenced sets only, merged IP ranges and
> reversed domain suffix search, rejection of inverted sets, regex caps, and
> `netkeep-cli ruleset update/list/status`. The daemon never downloads. A
> missing or corrupt set fails closed on an Access rule (Deny) and is skipped
> on a Routing rule. The pending carries the loaded sets that match the flow
> (display only), and the decision dialog offers set chips for them. Settings
> lists imported sets.
>
> Out of scope: .srs, JSON, mrs, downloads.
>
> Blocked on approval of the design mockups in `design/`.
>
> Fixes #<n>

**Issue B: Separate routing rules from access rules**
Body:
> Today `RuleAction::Route` both grants access and chooses an egress, so
> routing cannot be expressed independently and "route everything except X"
> needs negated rules. Split policy into an access list (Allow / Deny / Ask,
> one default row) and an ordered routing list (condition + exit, first match
> wins, one pinned default exit). Routing is consulted only when access
> resolves to Allow; a missing or unavailable route egress fails closed with a
> reason counter and an alert. The decision dialog gains an
> "Automatic (follow routing rules)" vs pinned egress selector and a preview;
> Settings gains a Routing tab and an Explain view; the CLI gains route-rule
> commands and `explain`. Existing Route rules migrate to Allow + routing rule.
> `policy:` logs gain `route_rule=` and `egress=`.
>
> Depends on issue A for rule-set conditions.
>
> Blocked on approval of the design mockups in `design/`.
>
> Fixes #<n>
