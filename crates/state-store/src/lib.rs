use std::collections::HashMap;

use core_types::{
    DestinationMatcher, Egress, FlowEvent, FlowState, PendingDecision, ProxyAuth, ProxyConfig,
    ProxyProtocol, RouteRule, RouteTarget, Rule, RuleAction, RuleDuration, RuleSetFormat,
    RuleSetMeta, TransportProtocol,
};
use rusqlite::{params, Connection};

// ---------------------------------------------------------------------------
// RuleRepository
// ---------------------------------------------------------------------------

pub trait RuleRepository {
    fn upsert_rule(&mut self, rule: Rule);
    fn get_rule(&self, id: &str) -> Option<Rule>;
    fn list_rules(&self) -> Vec<Rule>;
    fn delete_rule(&mut self, id: &str) -> bool;
    /// Monotonic creation sequence for ladder seeding.
    fn next_creation_seq(&self) -> i64;
    /// Directly set a rule's fractional priority (midpoint reorder).
    fn set_rule_priority(&mut self, id: &str, priority: f64) -> bool;
    /// Rewrite all priorities to evenly spaced values, preserving order.
    fn rebalance_priorities(&mut self) -> Option<usize>;
    /// Remove all rules with `duration == UntilRestart`. Called at daemon startup.
    fn purge_session_rules(&mut self);
}

// ---------------------------------------------------------------------------
// FlowRepository
// ---------------------------------------------------------------------------

pub trait FlowRepository {
    fn append_event(&mut self, event: FlowEvent);
    /// Return the most-recent `limit` events, newest-first.
    fn list_events(&self, limit: usize) -> Vec<FlowEvent>;
}

// ---------------------------------------------------------------------------
// PendingRepository
// ---------------------------------------------------------------------------

pub trait PendingRepository {
    fn upsert_pending(&mut self, decision: &PendingDecision);
    fn delete_pending(&mut self, id: &str);
    /// Return all pending decisions whose deadline has not yet passed.
    fn list_live_pending(&self, now_secs: u64) -> Vec<PendingDecision>;
}

// ---------------------------------------------------------------------------
// EgressRepository
// ---------------------------------------------------------------------------

pub trait EgressRepository {
    fn upsert_egress(&mut self, egress: &Egress);
    fn list_egresses(&self) -> Vec<Egress>;
    fn delete_egress(&mut self, id: &str) -> bool;
    fn get_egress(&self, id: &str) -> Option<Egress>;
    /// Return the system-default egress (empty targets, standard routing).
    fn get_default_egress(&self) -> Option<Egress>;
    /// Clear every row's default-DNS egress reference to `egress_id`.
    ///
    /// Called when that egress is deleted: a dangling id would leave the
    /// default DNS pointing at a path the user can no longer see, and the
    /// settings form would show nothing selected while the daemon kept the
    /// stale reference. Returns `true` when a row changed.
    fn clear_dns_egress_reference(&mut self, egress_id: &str) -> bool;
    /// Move `target` to the front of the egress's target list, preserving the
    /// relative order of the others. Returns `false` when the egress or the
    /// target is unknown, so a stale tray menu cannot invent a target.
    fn move_target_to_front(&mut self, egress_id: &str, target: &RouteTarget) -> bool;
    /// Append `target` to the end of the egress's target list.
    ///
    /// Appending, not inserting at the front: a new fallback that is down
    /// would otherwise be skipped, but one that is up would silently take over
    /// from the target the user had chosen. Returns `false` when the egress is
    /// unknown or already lists the target, so a stale menu cannot add a
    /// duplicate.
    fn add_target_to_back(&mut self, egress_id: &str, target: &RouteTarget) -> bool;
    /// Remove `target` from the egress's list, preserving the order of the
    /// rest. Returns `false` when the egress or the target is unknown.
    ///
    /// The "an ordinary egress keeps at least one target" rule lives in
    /// `control-service`, next to the other rules about what a valid egress
    /// looks like, so every front-end gets the same rejection text.
    fn remove_target(&mut self, egress_id: &str, target: &RouteTarget) -> bool;
}

// ---------------------------------------------------------------------------
// ProxyRepository
// ---------------------------------------------------------------------------

pub trait ProxyRepository {
    fn upsert_proxy(&mut self, proxy: &ProxyConfig);
    fn list_proxies(&self) -> Vec<ProxyConfig>;
    fn delete_proxy(&mut self, id: &str) -> bool;
    fn get_proxy(&self, id: &str) -> Option<ProxyConfig>;
}

// ---------------------------------------------------------------------------
// RuleSetRepository
// ---------------------------------------------------------------------------

/// Persistence for imported rule sets (`rule_sets` rows). The file bytes
/// live at `RuleSetMeta::source_path`; the row records the digest and the
/// entry count so the daemon can show status without reading the file.
pub trait RuleSetRepository {
    /// Insert or replace a set row. Returns `true` when a new row was added.
    fn upsert_rule_set(&mut self, meta: &RuleSetMeta) -> bool;
    fn get_rule_set(&self, id: &str) -> Option<RuleSetMeta>;
    /// All sets, ordered by id.
    fn list_rule_sets(&self) -> Vec<RuleSetMeta>;
    fn delete_rule_set(&mut self, id: &str) -> bool;
}

// ---------------------------------------------------------------------------
// RouteRepository — routing rules and the pinned default exit
// ---------------------------------------------------------------------------

pub trait RouteRepository {
    fn upsert_route_rule(&mut self, rule: RouteRule);
    fn get_route_rule(&self, id: &str) -> Option<RouteRule>;
    /// Routing rules in evaluation order: `priority DESC`, ties by
    /// lexicographically greater id.
    fn list_route_rules(&self) -> Vec<RouteRule>;
    fn delete_route_rule(&mut self, id: &str) -> bool;
    fn set_route_rule_priority(&mut self, id: &str, priority: f64) -> bool;
    /// Rewrite all routing-rule priorities evenly, preserving order.
    fn rebalance_route_priorities(&mut self) -> Option<usize>;
    /// Remove routing rules with `duration == UntilRestart`.
    fn purge_session_route_rules(&mut self);
    /// Pinned default exit (`None` = system route).
    fn get_default_route(&self) -> Option<String>;
    fn set_default_route(&mut self, egress_id: Option<String>);
}

// ---------------------------------------------------------------------------
// Combined supertrait used by ControlService
// ---------------------------------------------------------------------------

pub trait Repository:
    RuleRepository
    + FlowRepository
    + PendingRepository
    + EgressRepository
    + ProxyRepository
    + RuleSetRepository
    + RouteRepository
{
}
impl<
        T: RuleRepository
            + FlowRepository
            + PendingRepository
            + EgressRepository
            + ProxyRepository
            + RuleSetRepository
            + RouteRepository,
    > Repository for T
{
}

// ---------------------------------------------------------------------------
// In-memory implementation (used in tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct InMemoryRuleRepository {
    rules: HashMap<String, Rule>,
    events: Vec<FlowEvent>,
    pending: HashMap<String, PendingDecision>,
    egresses: HashMap<String, Egress>,
    proxies: HashMap<String, ProxyConfig>,
    rule_sets: HashMap<String, RuleSetMeta>,
    route_rules: HashMap<String, RouteRule>,
    default_route: Option<String>,
    /// Mirrors SQLite's rowid: monotonic across inserts, never decremented.
    creation_seq: i64,
}

impl RuleRepository for InMemoryRuleRepository {
    fn upsert_rule(&mut self, rule: Rule) {
        if !self.rules.contains_key(&rule.id) {
            self.creation_seq += 1;
        }
        self.rules.insert(rule.id.clone(), rule);
    }

    fn get_rule(&self, id: &str) -> Option<Rule> {
        self.rules.get(id).cloned()
    }

    fn list_rules(&self) -> Vec<Rule> {
        // Evaluation order: highest priority first. Ties broken by
        // id so the order is deterministic — HashMap iteration is not.
        let mut rules: Vec<Rule> = self.rules.values().cloned().collect();
        rules.sort_by(|a, b| {
            b.priority
                .partial_cmp(&a.priority)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.id.cmp(&b.id))
        });
        rules
    }

    fn delete_rule(&mut self, id: &str) -> bool {
        self.rules.remove(id).is_some()
    }

    fn next_creation_seq(&self) -> i64 {
        self.creation_seq + 1
    }

    fn set_rule_priority(&mut self, id: &str, priority: f64) -> bool {
        match self.rules.get_mut(id) {
            Some(rule) => {
                rule.priority = priority;
                true
            }
            None => false,
        }
    }

    fn rebalance_priorities(&mut self) -> Option<usize> {
        let ordered: Vec<String> = self.list_rules().into_iter().map(|r| r.id).collect();
        for (i, id) in ordered.iter().enumerate() {
            if let Some(rule) = self.rules.get_mut(id) {
                rule.priority = 1000.0 - i as f64;
            }
        }
        Some(ordered.len())
    }

    fn purge_session_rules(&mut self) {
        self.rules
            .retain(|_, v| v.duration == RuleDuration::Permanent);
    }
}

impl FlowRepository for InMemoryRuleRepository {
    fn append_event(&mut self, event: FlowEvent) {
        self.events.push(event);
    }

    fn list_events(&self, limit: usize) -> Vec<FlowEvent> {
        self.events.iter().rev().take(limit).cloned().collect()
    }
}

impl PendingRepository for InMemoryRuleRepository {
    fn upsert_pending(&mut self, decision: &PendingDecision) {
        self.pending.insert(decision.id.clone(), decision.clone());
    }

    fn delete_pending(&mut self, id: &str) {
        self.pending.remove(id);
    }

    fn list_live_pending(&self, now_secs: u64) -> Vec<PendingDecision> {
        self.pending
            .values()
            .filter(|p| p.deadline_at_secs > now_secs)
            .cloned()
            .collect()
    }
}

impl EgressRepository for InMemoryRuleRepository {
    fn upsert_egress(&mut self, egress: &Egress) {
        self.egresses.insert(egress.id.clone(), egress.clone());
    }

    fn list_egresses(&self) -> Vec<Egress> {
        self.egresses.values().cloned().collect()
    }

    fn delete_egress(&mut self, id: &str) -> bool {
        self.egresses.remove(id).is_some()
    }

    fn get_egress(&self, id: &str) -> Option<Egress> {
        self.egresses.get(id).cloned()
    }

    fn get_default_egress(&self) -> Option<Egress> {
        self.egresses
            .values()
            .find(|e| e.is_system_default)
            .cloned()
    }

    fn clear_dns_egress_reference(&mut self, egress_id: &str) -> bool {
        let mut changed = false;
        for egress in self.egresses.values_mut() {
            if egress.dns_egress_id.as_deref() == Some(egress_id) {
                egress.dns_egress_id = None;
                changed = true;
            }
        }
        changed
    }

    fn move_target_to_front(&mut self, egress_id: &str, target: &RouteTarget) -> bool {
        let Some(egress) = self.egresses.get_mut(egress_id) else {
            return false;
        };
        let Some(index) = egress.targets.iter().position(|t| t == target) else {
            return false;
        };
        let target = egress.targets.remove(index);
        egress.targets.insert(0, target);
        true
    }

    fn add_target_to_back(&mut self, egress_id: &str, target: &RouteTarget) -> bool {
        let Some(egress) = self.egresses.get_mut(egress_id) else {
            return false;
        };
        if egress.targets.contains(target) {
            return false;
        }
        egress.targets.push(target.clone());
        true
    }

    fn remove_target(&mut self, egress_id: &str, target: &RouteTarget) -> bool {
        let Some(egress) = self.egresses.get_mut(egress_id) else {
            return false;
        };
        let Some(index) = egress.targets.iter().position(|t| t == target) else {
            return false;
        };
        egress.targets.remove(index);
        true
    }
}

impl RuleSetRepository for InMemoryRuleRepository {
    fn upsert_rule_set(&mut self, meta: &RuleSetMeta) -> bool {
        self.rule_sets
            .insert(meta.id.clone(), meta.clone())
            .is_none()
    }

    fn get_rule_set(&self, id: &str) -> Option<RuleSetMeta> {
        self.rule_sets.get(id).cloned()
    }

    fn list_rule_sets(&self) -> Vec<RuleSetMeta> {
        let mut out: Vec<RuleSetMeta> = self.rule_sets.values().cloned().collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    fn delete_rule_set(&mut self, id: &str) -> bool {
        self.rule_sets.remove(id).is_some()
    }
}

impl RouteRepository for InMemoryRuleRepository {
    fn upsert_route_rule(&mut self, rule: RouteRule) {
        self.route_rules.insert(rule.id.clone(), rule);
    }

    fn get_route_rule(&self, id: &str) -> Option<RouteRule> {
        self.route_rules.get(id).cloned()
    }

    fn list_route_rules(&self) -> Vec<RouteRule> {
        let mut rules: Vec<RouteRule> = self.route_rules.values().cloned().collect();
        rules.sort_by(|a, b| {
            b.priority
                .partial_cmp(&a.priority)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.id.cmp(&a.id))
        });
        rules
    }

    fn delete_route_rule(&mut self, id: &str) -> bool {
        self.route_rules.remove(id).is_some()
    }

    fn set_route_rule_priority(&mut self, id: &str, priority: f64) -> bool {
        match self.route_rules.get_mut(id) {
            Some(rule) => {
                rule.priority = priority;
                true
            }
            None => false,
        }
    }

    fn rebalance_route_priorities(&mut self) -> Option<usize> {
        let ordered: Vec<String> = self.list_route_rules().into_iter().map(|r| r.id).collect();
        for (i, id) in ordered.iter().enumerate() {
            if let Some(rule) = self.route_rules.get_mut(id) {
                rule.priority = 1000.0 - i as f64;
            }
        }
        Some(ordered.len())
    }

    fn purge_session_route_rules(&mut self) {
        self.route_rules
            .retain(|_, v| v.duration == RuleDuration::Permanent);
    }

    fn get_default_route(&self) -> Option<String> {
        self.default_route.clone()
    }

    fn set_default_route(&mut self, egress_id: Option<String>) {
        self.default_route = egress_id;
    }
}

impl ProxyRepository for InMemoryRuleRepository {
    fn upsert_proxy(&mut self, proxy: &ProxyConfig) {
        self.proxies.insert(proxy.id.clone(), proxy.clone());
    }

    fn list_proxies(&self) -> Vec<ProxyConfig> {
        self.proxies.values().cloned().collect()
    }

    fn delete_proxy(&mut self, id: &str) -> bool {
        self.proxies.remove(id).is_some()
    }

    fn get_proxy(&self, id: &str) -> Option<ProxyConfig> {
        self.proxies.get(id).cloned()
    }
}

// ---------------------------------------------------------------------------
// SQLite implementation
// ---------------------------------------------------------------------------

pub struct SqliteRuleRepository {
    conn: Connection,
}

impl SqliteRuleRepository {
    pub fn open(path: &str) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS rules (
                 id TEXT PRIMARY KEY,
                 enabled INTEGER NOT NULL,
                 action INTEGER NOT NULL,
                 duration INTEGER NOT NULL,
                 process_name TEXT NULL,
                 destination_kind INTEGER NOT NULL,
                 destination_value TEXT NOT NULL,
                 egress_id TEXT NULL,
                 process_exe TEXT NULL,
                 priority REAL NOT NULL DEFAULT 1.0
             );
             CREATE TABLE IF NOT EXISTS flow_events (
                 id TEXT PRIMARY KEY,
                 process_name TEXT NULL,
                 device_label TEXT NULL,
                 destination_ip TEXT NOT NULL,
                 destination_domain TEXT NULL,
                 protocol INTEGER NOT NULL,
                 state INTEGER NOT NULL,
                 timestamp_secs INTEGER NOT NULL,
                 source_port INTEGER NOT NULL DEFAULT 0,
                 destination_port INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS pending_decisions (
                 id TEXT PRIMARY KEY,
                 created_at_secs INTEGER NOT NULL,
                 deadline_at_secs INTEGER NOT NULL,
                 flow_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS egresses (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 color TEXT NOT NULL,
                 is_system_default INTEGER NOT NULL DEFAULT 0,
                 dns_target_kind INTEGER NULL,
                 dns_target_value TEXT NULL,
                 dns_egress_id TEXT NULL
             );
             CREATE TABLE IF NOT EXISTS egress_targets (
                 egress_id TEXT NOT NULL,
                 target_kind INTEGER NOT NULL,
                 target_value TEXT NOT NULL,
                 position INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (egress_id, target_kind, target_value),
                 FOREIGN KEY (egress_id) REFERENCES egresses(id) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS egress_dns_servers (
                 egress_id TEXT NOT NULL,
                 dns_server TEXT NOT NULL,
                 PRIMARY KEY (egress_id, dns_server),
                 FOREIGN KEY (egress_id) REFERENCES egresses(id) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS egress_fake_ip_ranges (
                 egress_id TEXT NOT NULL,
                 cidr TEXT NOT NULL,
                 PRIMARY KEY (egress_id, cidr),
                 FOREIGN KEY (egress_id) REFERENCES egresses(id) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS proxies (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 protocol INTEGER NOT NULL,
                 host TEXT NOT NULL,
                 port INTEGER NOT NULL,
                 auth_kind INTEGER NOT NULL DEFAULT 0,
                 auth_username TEXT NOT NULL DEFAULT '',
                 auth_password TEXT NOT NULL DEFAULT '',
                 auth_method TEXT NOT NULL DEFAULT '',
                 enabled INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE IF NOT EXISTS rule_sets (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 format INTEGER NOT NULL,
                 source_path TEXT NOT NULL,
                 digest TEXT NOT NULL,
                 entry_count INTEGER NOT NULL DEFAULT 0,
                 updated_at_secs INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS route_rules (
                 id TEXT PRIMARY KEY,
                 enabled INTEGER NOT NULL,
                 duration INTEGER NOT NULL,
                 process_name TEXT NULL,
                 process_exe TEXT NULL,
                 destination_kind INTEGER NOT NULL,
                 destination_value TEXT NOT NULL,
                 egress_id TEXT NOT NULL,
                 priority REAL NOT NULL DEFAULT 1.0
             );
             CREATE TABLE IF NOT EXISTS routing_default (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 egress_id TEXT NULL
             );",
        )
        .map_err(|e| e.to_string())?;
        // Migrations: add columns to existing DBs (ignore error if they already exist).
        let _ = conn.execute_batch("ALTER TABLE rules ADD COLUMN egress_id TEXT NULL;");
        let _ = conn.execute_batch("ALTER TABLE rules ADD COLUMN process_exe TEXT NULL;");
        let _ =
            conn.execute_batch("ALTER TABLE rules ADD COLUMN priority REAL NOT NULL DEFAULT 1.0;");
        let _ = conn.execute_batch(
            "ALTER TABLE flow_events ADD COLUMN source_port INTEGER NOT NULL DEFAULT 0;",
        );
        let _ = conn.execute_batch(
            "ALTER TABLE flow_events ADD COLUMN destination_port INTEGER NOT NULL DEFAULT 0;",
        );
        // `egress_targets.position` records the order the user chose. Old rows
        // all default to 0, and 0 is also the position of the first target in
        // a fresh egress, so the tie is broken by rowid — the insertion order
        // of the rows written before this column existed.
        let _ = conn.execute_batch(
            "ALTER TABLE egress_targets ADD COLUMN position INTEGER NOT NULL DEFAULT 0;",
        );
        // `dns_target` (how to reach an egress's resolvers) and the fake-IP
        // ranges are later additions: old rows have no opinion, which is the
        // same as "through the egress's own target" and "no ranges".
        let _ = conn.execute_batch("ALTER TABLE egresses ADD COLUMN dns_target_kind INTEGER NULL;");
        let _ = conn.execute_batch("ALTER TABLE egresses ADD COLUMN dns_target_value TEXT NULL;");
        // The default DNS path as an egress reference (resolved at query
        // time), which replaced the raw-target-only field as the UI's choice.
        let _ = conn.execute_batch("ALTER TABLE egresses ADD COLUMN dns_egress_id TEXT NULL;");
        // One-time backfill: rules from pre-priority DBs carry the
        // column default 1.0; re-seed them from the hardcoded restriction
        // ladder. Guarded by PRAGMA user_version so it runs exactly once —
        // not on every open (a legitimately seeded first catch-all rule is
        // also exactly 1.0, so the value alone can't be the marker).
        const PRIORITY_MIGRATION_VERSION: i64 = 2;
        const ROUTING_SPLIT_MIGRATION_VERSION: i64 = 3;
        let current_version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap_or(0);
        let repo = Self { conn };
        if current_version < PRIORITY_MIGRATION_VERSION {
            repo.backfill_priorities();
            let _ = repo
                .conn
                .pragma_update(None, "user_version", PRIORITY_MIGRATION_VERSION);
        }
        if current_version < ROUTING_SPLIT_MIGRATION_VERSION {
            repo.migrate_route_rules();
            let _ = repo
                .conn
                .pragma_update(None, "user_version", ROUTING_SPLIT_MIGRATION_VERSION);
        }
        Ok(repo)
    }
}

// --- encoding helpers ---

fn action_to_i64(action: &RuleAction) -> i64 {
    match action {
        RuleAction::Allow => 1,
        RuleAction::Deny => 2,
        RuleAction::Ask => 3,
    }
}

/// Legacy `action = 4` is `Route`, which the routing-split migration removes
/// from the `rules` table. It is never written again; rows that still carry
/// it (pre-migration DBs) are rewritten by `migrate_route_rules`.
fn i64_to_action(v: i64) -> Option<RuleAction> {
    match v {
        1 => Some(RuleAction::Allow),
        2 => Some(RuleAction::Deny),
        3 => Some(RuleAction::Ask),
        _ => None,
    }
}

fn route_target_to_parts(target: &RouteTarget) -> (i64, &str) {
    match target {
        RouteTarget::Tun(v) => (1, v.as_str()),
        RouteTarget::Device(v) => (2, v.as_str()),
        RouteTarget::Proxy(v) => (3, v.as_str()),
    }
}

fn parts_to_route_target(kind: i64, value: String) -> Option<RouteTarget> {
    match kind {
        1 => Some(RouteTarget::Tun(value)),
        2 => Some(RouteTarget::Device(value)),
        3 => Some(RouteTarget::Proxy(value)),
        _ => None,
    }
}

fn duration_to_i64(duration: RuleDuration) -> i64 {
    match duration {
        RuleDuration::UntilRestart => 1,
        RuleDuration::Permanent => 2,
    }
}

fn i64_to_duration(v: i64) -> Option<RuleDuration> {
    match v {
        1 => Some(RuleDuration::UntilRestart),
        2 => Some(RuleDuration::Permanent),
        _ => None,
    }
}

fn destination_to_parts(destination: &DestinationMatcher) -> (i64, &str) {
    match destination {
        DestinationMatcher::Any => (0, ""),
        DestinationMatcher::IpExact(v) => (1, v.as_str()),
        DestinationMatcher::Cidr(v) => (2, v.as_str()),
        DestinationMatcher::DomainExact(v) => (3, v.as_str()),
        DestinationMatcher::DomainWildcard(v) => (4, v.as_str()),
        DestinationMatcher::RuleSet { set_id } => (5, set_id.as_str()),
    }
}

fn parts_to_destination(kind: i64, value: String) -> Option<DestinationMatcher> {
    match kind {
        0 => Some(DestinationMatcher::Any),
        1 => Some(DestinationMatcher::IpExact(value)),
        2 => Some(DestinationMatcher::Cidr(value)),
        3 => Some(DestinationMatcher::DomainExact(value)),
        4 => Some(DestinationMatcher::DomainWildcard(value)),
        5 => Some(DestinationMatcher::RuleSet { set_id: value }),
        _ => None,
    }
}

fn ruleset_format_to_i64(f: RuleSetFormat) -> i64 {
    match f {
        RuleSetFormat::Geoip => 1,
        RuleSetFormat::Geosite => 2,
    }
}

fn i64_to_ruleset_format(v: i64) -> Option<RuleSetFormat> {
    match v {
        1 => Some(RuleSetFormat::Geoip),
        2 => Some(RuleSetFormat::Geosite),
        _ => None,
    }
}

fn protocol_to_i64(p: TransportProtocol) -> i64 {
    match p {
        TransportProtocol::Tcp => 1,
        TransportProtocol::Udp => 2,
        TransportProtocol::Quic => 3,
        TransportProtocol::Other => 4,
    }
}

fn i64_to_protocol(v: i64) -> Option<TransportProtocol> {
    match v {
        1 => Some(TransportProtocol::Tcp),
        2 => Some(TransportProtocol::Udp),
        3 => Some(TransportProtocol::Quic),
        4 => Some(TransportProtocol::Other),
        _ => None,
    }
}

fn state_to_i64(s: FlowState) -> i64 {
    match s {
        FlowState::Pending => 1,
        FlowState::Allowed => 2,
        FlowState::Denied => 3,
        FlowState::Expired => 4,
    }
}

fn i64_to_state(v: i64) -> Option<FlowState> {
    match v {
        1 => Some(FlowState::Pending),
        2 => Some(FlowState::Allowed),
        3 => Some(FlowState::Denied),
        4 => Some(FlowState::Expired),
        _ => None,
    }
}

// --- RuleRepository impl ---

impl SqliteRuleRepository {
    /// One-time migration: re-seed every existing rule's priority
    /// from the hardcoded restriction ladder. Recency fractions come from the
    /// row's `rowid` so creation order is preserved within a combo class.
    fn backfill_priorities(&self) {
        let rules = self.list_rules_internal();
        for rule in rules {
            let rowid: i64 = match self.conn.query_row(
                "SELECT rowid FROM rules WHERE id = ?1",
                params![rule.id],
                |row| row.get(0),
            ) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let priority =
                policy_engine::seed_priority(&rule, rowid, core_types::ProcessPriority::High);
            let _ = self.conn.execute(
                "UPDATE rules SET priority = ?1 WHERE id = ?2",
                params![priority, rule.id],
            );
        }
    }

    /// Monotonic creation sequence for `seed_priority` recency fractions.
    /// SQLite rowids are monotonically assigned for INSERTs (reused ids after
    /// deletes are not decremented here because we take the current max).
    fn max_rowid(&self) -> i64 {
        self.conn
            .query_row("SELECT COALESCE(MAX(rowid), 0) FROM rules", [], |row| {
                row.get(0)
            })
            .unwrap_or(0)
    }

    /// All rules ordered by descending priority (evaluation order).
    pub fn list_rules_by_priority(&self) -> Vec<Rule> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, enabled, action, duration, process_name, destination_kind, destination_value, egress_id, process_exe, priority
             FROM rules ORDER BY priority DESC, rowid ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = stmt.query_map([], map_rule_row);
        match mapped {
            Ok(m) => m.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    fn list_rules_internal(&self) -> Vec<Rule> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, enabled, action, duration, process_name, destination_kind, destination_value, egress_id, process_exe, priority
             FROM rules ORDER BY rowid ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = stmt.query_map([], map_rule_row);
        match mapped {
            Ok(m) => m.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }
}

fn map_rule_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Rule> {
    let action = i64_to_action(row.get::<_, i64>(2)?).ok_or(rusqlite::Error::InvalidColumnType(
        2,
        "action".to_string(),
        rusqlite::types::Type::Integer,
    ))?;
    let duration =
        i64_to_duration(row.get::<_, i64>(3)?).ok_or(rusqlite::Error::InvalidColumnType(
            3,
            "duration".to_string(),
            rusqlite::types::Type::Integer,
        ))?;
    let destination = parts_to_destination(row.get::<_, i64>(5)?, row.get::<_, String>(6)?).ok_or(
        rusqlite::Error::InvalidColumnType(
            5,
            "destination_kind".to_string(),
            rusqlite::types::Type::Integer,
        ),
    )?;
    Ok(Rule {
        id: row.get(0)?,
        enabled: row.get::<_, i64>(1)? != 0,
        action,
        duration,
        process_name: row.get(4)?,
        process_exe: row.get(8)?,
        destination,
        priority: row.get::<_, f64>(9)?,
    })
}

impl RuleRepository for SqliteRuleRepository {
    fn upsert_rule(&mut self, rule: Rule) {
        let (destination_kind, destination_value) = destination_to_parts(&rule.destination);
        let _ = self.conn.execute(
            "INSERT INTO rules (id, enabled, action, duration, process_name, destination_kind, destination_value, egress_id, process_exe, priority)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                 enabled=excluded.enabled,
                 action=excluded.action,
                 duration=excluded.duration,
                 process_name=excluded.process_name,
                 destination_kind=excluded.destination_kind,
                 destination_value=excluded.destination_value,
                 egress_id=excluded.egress_id,
                 process_exe=excluded.process_exe,
                 priority=excluded.priority;",
            params![
                rule.id,
                if rule.enabled { 1i64 } else { 0i64 },
                action_to_i64(&rule.action),
                duration_to_i64(rule.duration),
                rule.process_name,
                destination_kind,
                destination_value,
                Option::<String>::None,
                rule.process_exe,
                rule.priority,
            ],
        );
    }

    fn get_rule(&self, id: &str) -> Option<Rule> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, enabled, action, duration, process_name, destination_kind, destination_value, egress_id, process_exe, priority
                 FROM rules WHERE id = ?1",
            )
            .ok()?;
        let mut rows = stmt.query(params![id]).ok()?;
        let row = rows.next().ok()??;
        let action = i64_to_action(row.get::<_, i64>(2).ok()?)?;
        let duration = i64_to_duration(row.get::<_, i64>(3).ok()?)?;
        let destination =
            parts_to_destination(row.get::<_, i64>(5).ok()?, row.get::<_, String>(6).ok()?)?;
        Some(Rule {
            id: row.get(0).ok()?,
            enabled: row.get::<_, i64>(1).ok()? != 0,
            action,
            duration,
            process_name: row.get(4).ok()?,
            process_exe: row.get(8).ok()?,
            destination,
            priority: row.get(9).ok()?,
        })
    }

    fn list_rules(&self) -> Vec<Rule> {
        // Evaluation order: highest priority first.
        self.list_rules_by_priority()
    }

    fn delete_rule(&mut self, id: &str) -> bool {
        self.conn
            .execute("DELETE FROM rules WHERE id = ?1", params![id])
            .map(|count| count > 0)
            .unwrap_or(false)
    }

    fn next_creation_seq(&self) -> i64 {
        self.max_rowid() + 1
    }

    fn set_rule_priority(&mut self, id: &str, priority: f64) -> bool {
        self.conn
            .execute(
                "UPDATE rules SET priority = ?1 WHERE id = ?2",
                params![priority, id],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    /// Rewrite all priorities to evenly spaced values preserving current
    /// order (the priority ladder precision-exhaustion recovery). Single transaction.
    /// Returns the number of rules rebalanced, or None on failure.
    fn rebalance_priorities(&mut self) -> Option<usize> {
        let ordered = self.list_rules_by_priority();
        let n = ordered.len();
        if n == 0 {
            return Some(0);
        }
        let tx = self.conn.transaction().ok()?;
        for (i, rule) in ordered.iter().enumerate() {
            // Top rule gets 1000.0, stepping down by 1.0 — plenty of room
            // above the ladder's 12.x for future midpoint inserts.
            let priority = 1000.0 - i as f64;
            tx.execute(
                "UPDATE rules SET priority = ?1 WHERE id = ?2",
                params![priority, rule.id],
            )
            .ok()?;
        }
        tx.commit().ok()?;
        Some(n)
    }

    fn purge_session_rules(&mut self) {
        let _ = self.conn.execute(
            "DELETE FROM rules WHERE duration = ?1",
            params![duration_to_i64(RuleDuration::UntilRestart)],
        );
    }
}

// --- FlowRepository impl ---

impl FlowRepository for SqliteRuleRepository {
    fn append_event(&mut self, event: FlowEvent) {
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO flow_events
             (id, process_name, device_label, destination_ip, destination_domain, protocol, state, timestamp_secs, source_port, destination_port)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.id,
                event.process_name,
                event.device_label,
                event.destination_ip,
                event.destination_domain,
                protocol_to_i64(event.protocol),
                state_to_i64(event.state),
                event.timestamp_secs as i64,
                event.source_port as i64,
                event.destination_port as i64,
            ],
        );
    }

    fn list_events(&self, limit: usize) -> Vec<FlowEvent> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, process_name, device_label, destination_ip, destination_domain,
                    protocol, state, timestamp_secs,
                    COALESCE(source_port, 0), COALESCE(destination_port, 0)
             FROM flow_events ORDER BY timestamp_secs DESC LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map(params![limit as i64], |row| {
            let protocol = i64_to_protocol(row.get::<_, i64>(5)?).ok_or(
                rusqlite::Error::InvalidColumnType(
                    5,
                    "protocol".to_string(),
                    rusqlite::types::Type::Integer,
                ),
            )?;
            let state =
                i64_to_state(row.get::<_, i64>(6)?).ok_or(rusqlite::Error::InvalidColumnType(
                    6,
                    "state".to_string(),
                    rusqlite::types::Type::Integer,
                ))?;
            Ok(FlowEvent {
                id: row.get(0)?,
                process_name: row.get(1)?,
                device_label: row.get(2)?,
                destination_ip: row.get(3)?,
                destination_domain: row.get(4)?,
                protocol,
                state,
                timestamp_secs: row.get::<_, i64>(7)? as u64,
                source_port: row.get::<_, i64>(8)? as u16,
                destination_port: row.get::<_, i64>(9)? as u16,
            })
        }) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped.filter_map(Result::ok).collect()
    }
}

// --- PendingRepository impl ---

impl PendingRepository for SqliteRuleRepository {
    fn upsert_pending(&mut self, decision: &PendingDecision) {
        let flow_json = serde_json::to_string(&decision.flow).unwrap_or_default();
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO pending_decisions (id, created_at_secs, deadline_at_secs, flow_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                decision.id,
                decision.created_at_secs as i64,
                decision.deadline_at_secs as i64,
                flow_json,
            ],
        );
    }

    fn delete_pending(&mut self, id: &str) {
        let _ = self
            .conn
            .execute("DELETE FROM pending_decisions WHERE id = ?1", params![id]);
    }

    fn list_live_pending(&self, now_secs: u64) -> Vec<PendingDecision> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, created_at_secs, deadline_at_secs, flow_json
             FROM pending_decisions WHERE deadline_at_secs > ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map(params![now_secs as i64], |row| {
            let flow_json: String = row.get(3)?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, i64>(2)? as u64,
                flow_json,
            ))
        }) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped
            .filter_map(|r| r.ok())
            .filter_map(|(id, created, deadline, flow_json)| {
                let flow = serde_json::from_str(&flow_json).ok()?;
                Some(PendingDecision {
                    id,
                    flow,
                    created_at_secs: created,
                    deadline_at_secs: deadline,
                    // Stored pendings predate rule sets; the dialog recomputes
                    // membership on demand (`PendingSets`).
                    matched_sets: Vec::new(),
                })
            })
            .collect()
    }
}

// --- EgressRepository impl ---

impl SqliteRuleRepository {
    /// Eager migration for the access/routing split (PRAGMA user_version 3).
    ///
    /// Every legacy `action = 4` (Route) row becomes an Allow rule plus a
    /// `RouteRule` with the same process, destination, duration and egress.
    /// The route rule keeps the original priority; the Allow rule is
    /// re-seeded from the ladder so it does not sit above access rules it
    /// used to outrank only because of its route slot. A Route row with no
    /// egress converts to the Allow rule alone (there is nothing to route
    /// through); the count is returned for the caller's log line.
    pub fn migrate_route_rules(&self) -> usize {
        let mut stmt = match self.conn.prepare(
            "SELECT id, enabled, duration, process_name, process_exe, destination_kind, destination_value, egress_id, priority
             FROM rules WHERE action = 4 ORDER BY rowid ASC",
        ) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        struct LegacyRoute {
            id: String,
            enabled: bool,
            duration: RuleDuration,
            process_name: Option<String>,
            process_exe: Option<String>,
            destination: DestinationMatcher,
            egress_id: Option<String>,
            priority: f64,
        }
        let rows: Vec<LegacyRoute> = match stmt.query_map([], |row| {
            let duration = i64_to_duration(row.get::<_, i64>(2)?).ok_or(
                rusqlite::Error::InvalidColumnType(
                    2,
                    "duration".to_string(),
                    rusqlite::types::Type::Integer,
                ),
            )?;
            let destination = parts_to_destination(row.get::<_, i64>(5)?, row.get::<_, String>(6)?)
                .ok_or(rusqlite::Error::InvalidColumnType(
                    5,
                    "destination_kind".to_string(),
                    rusqlite::types::Type::Integer,
                ))?;
            Ok(LegacyRoute {
                id: row.get(0)?,
                enabled: row.get::<_, i64>(1)? != 0,
                duration,
                process_name: row.get(3)?,
                process_exe: row.get(4)?,
                destination,
                egress_id: row.get(7)?,
                priority: row.get(8)?,
            })
        }) {
            Ok(m) => m.filter_map(Result::ok).collect(),
            Err(_) => return 0,
        };
        let mut converted = 0usize;
        for legacy in rows {
            let allow = Rule {
                id: legacy.id.clone(),
                enabled: legacy.enabled,
                action: RuleAction::Allow,
                duration: legacy.duration,
                process_name: legacy.process_name.clone(),
                process_exe: legacy.process_exe.clone(),
                destination: legacy.destination.clone(),
                priority: legacy.priority,
            };
            let seq: i64 = self
                .conn
                .query_row(
                    "SELECT rowid FROM rules WHERE id = ?1",
                    params![legacy.id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let seeded =
                policy_engine::seed_priority(&allow, seq, core_types::ProcessPriority::High);
            let (dk, dv) = destination_to_parts(&legacy.destination);
            let _ = self.conn.execute(
                "UPDATE rules SET action = 1, priority = ?1 WHERE id = ?2",
                params![seeded, legacy.id],
            );
            if let Some(egress_id) = legacy.egress_id.filter(|e| !e.trim().is_empty()) {
                let route = RouteRule {
                    id: legacy.id.clone(),
                    enabled: legacy.enabled,
                    process_name: legacy.process_name,
                    process_exe: legacy.process_exe,
                    destination: legacy.destination,
                    egress_id,
                    duration: legacy.duration,
                    priority: legacy.priority,
                };
                let (_, route_dv) = destination_to_parts(&route.destination);
                let _ = self.conn.execute(
                    "INSERT OR REPLACE INTO route_rules (id, enabled, duration, process_name, process_exe, destination_kind, destination_value, egress_id, priority)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        route.id,
                        if route.enabled { 1i64 } else { 0i64 },
                        duration_to_i64(route.duration),
                        route.process_name,
                        route.process_exe,
                        dk,
                        route_dv,
                        route.egress_id,
                        route.priority,
                    ],
                );
            } else {
                let _ = &dv;
            }
            converted += 1;
        }
        converted
    }
}

fn map_route_rule_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RouteRule> {
    let duration =
        i64_to_duration(row.get::<_, i64>(2)?).ok_or(rusqlite::Error::InvalidColumnType(
            2,
            "duration".to_string(),
            rusqlite::types::Type::Integer,
        ))?;
    let destination = parts_to_destination(row.get::<_, i64>(5)?, row.get::<_, String>(6)?).ok_or(
        rusqlite::Error::InvalidColumnType(
            5,
            "destination_kind".to_string(),
            rusqlite::types::Type::Integer,
        ),
    )?;
    Ok(RouteRule {
        id: row.get(0)?,
        enabled: row.get::<_, i64>(1)? != 0,
        process_name: row.get(3)?,
        process_exe: row.get(4)?,
        destination,
        egress_id: row.get(7)?,
        duration,
        priority: row.get(8)?,
    })
}

impl RouteRepository for SqliteRuleRepository {
    fn upsert_route_rule(&mut self, rule: RouteRule) {
        let (dk, dv) = destination_to_parts(&rule.destination);
        let _ = self.conn.execute(
            "INSERT INTO route_rules (id, enabled, duration, process_name, process_exe, destination_kind, destination_value, egress_id, priority)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                 enabled=excluded.enabled,
                 duration=excluded.duration,
                 process_name=excluded.process_name,
                 process_exe=excluded.process_exe,
                 destination_kind=excluded.destination_kind,
                 destination_value=excluded.destination_value,
                 egress_id=excluded.egress_id,
                 priority=excluded.priority;",
            params![
                rule.id,
                if rule.enabled { 1i64 } else { 0i64 },
                duration_to_i64(rule.duration),
                rule.process_name,
                rule.process_exe,
                dk,
                dv,
                rule.egress_id,
                rule.priority,
            ],
        );
    }

    fn get_route_rule(&self, id: &str) -> Option<RouteRule> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, enabled, duration, process_name, process_exe, destination_kind, destination_value, egress_id, priority
                 FROM route_rules WHERE id = ?1",
            )
            .ok()?;
        let mut rows = stmt.query(params![id]).ok()?;
        let row = rows.next().ok()??;
        map_route_rule_row(row).ok()
    }

    fn list_route_rules(&self) -> Vec<RouteRule> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, enabled, duration, process_name, process_exe, destination_kind, destination_value, egress_id, priority
             FROM route_rules ORDER BY priority DESC, id DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows: Vec<RouteRule> = match stmt.query_map([], map_route_rule_row) {
            Ok(m) => m.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        };
        rows
    }

    fn delete_route_rule(&mut self, id: &str) -> bool {
        self.conn
            .execute("DELETE FROM route_rules WHERE id = ?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    fn set_route_rule_priority(&mut self, id: &str, priority: f64) -> bool {
        self.conn
            .execute(
                "UPDATE route_rules SET priority = ?1 WHERE id = ?2",
                params![priority, id],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    fn rebalance_route_priorities(&mut self) -> Option<usize> {
        let ordered = self.list_route_rules();
        let n = ordered.len();
        let tx = self.conn.transaction().ok()?;
        for (i, rule) in ordered.iter().enumerate() {
            tx.execute(
                "UPDATE route_rules SET priority = ?1 WHERE id = ?2",
                params![1000.0 - i as f64, rule.id],
            )
            .ok()?;
        }
        tx.commit().ok()?;
        Some(n)
    }

    fn purge_session_route_rules(&mut self) {
        let _ = self.conn.execute(
            "DELETE FROM route_rules WHERE duration = ?1",
            params![duration_to_i64(RuleDuration::UntilRestart)],
        );
    }

    fn get_default_route(&self) -> Option<String> {
        self.conn
            .query_row(
                "SELECT egress_id FROM routing_default WHERE id = 1",
                [],
                |row| row.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
    }

    fn set_default_route(&mut self, egress_id: Option<String>) {
        let _ = self.conn.execute(
            "INSERT INTO routing_default (id, egress_id) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET egress_id = excluded.egress_id",
            params![egress_id],
        );
    }
}

impl EgressRepository for SqliteRuleRepository {
    fn upsert_egress(&mut self, egress: &Egress) {
        let (dns_target_kind, dns_target_value) = match &egress.dns_target {
            Some(target) => {
                let (kind, value) = route_target_to_parts(target);
                (Some(kind), Some(value))
            }
            None => (None, None),
        };
        let _ = self.conn.execute(
            "INSERT OR REPLACE INTO egresses
                 (id, name, color, is_system_default, dns_target_kind, dns_target_value,
                  dns_egress_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                egress.id,
                egress.name,
                egress.color,
                egress.is_system_default as i64,
                dns_target_kind,
                dns_target_value,
                egress.dns_egress_id,
            ],
        );
        // Delete old targets and re-insert
        let _ = self.conn.execute(
            "DELETE FROM egress_targets WHERE egress_id = ?1",
            params![egress.id],
        );
        let _ = self.conn.execute(
            "DELETE FROM egress_dns_servers WHERE egress_id = ?1",
            params![egress.id],
        );
        let _ = self.conn.execute(
            "DELETE FROM egress_fake_ip_ranges WHERE egress_id = ?1",
            params![egress.id],
        );
        for (position, target) in egress.targets.iter().enumerate() {
            let (kind, value) = route_target_to_parts(target);
            let _ = self.conn.execute(
                "INSERT INTO egress_targets (egress_id, target_kind, target_value, position)
                 VALUES (?1, ?2, ?3, ?4)",
                params![egress.id, kind, value, position as i64],
            );
        }
        for dns in &egress.dns_servers {
            let _ = self.conn.execute(
                "INSERT INTO egress_dns_servers (egress_id, dns_server)
                 VALUES (?1, ?2)",
                params![egress.id, dns],
            );
        }
        for cidr in &egress.fake_ip_ranges {
            let _ = self.conn.execute(
                "INSERT OR IGNORE INTO egress_fake_ip_ranges (egress_id, cidr)
                 VALUES (?1, ?2)",
                params![egress.id, cidr],
            );
        }
    }

    fn list_egresses(&self) -> Vec<Egress> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, name, color, is_system_default, dns_target_kind, dns_target_value,
                    dns_egress_id
             FROM egresses",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map([], |row| {
            let dns_target = match (
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<String>>(5)?,
            ) {
                (Some(kind), Some(value)) => parts_to_route_target(kind, value),
                _ => None,
            };
            Ok(Egress {
                id: row.get(0)?,
                name: row.get(1)?,
                color: row.get(2)?,
                is_system_default: row.get::<_, i64>(3)? != 0,
                targets: Vec::new(),
                dns_servers: Vec::new(),
                dns_target,
                dns_egress_id: row.get(6)?,
                fake_ip_ranges: Vec::new(),
                is_available: true,
                target_states: Vec::new(),
            })
        }) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        let mut egresses: Vec<Egress> = mapped.filter_map(Result::ok).collect();
        // Populate targets, resolvers and fake-IP ranges for each egress
        for egress in &mut egresses {
            egress.targets = self.load_targets(&egress.id);
            egress.dns_servers = self.load_dns_servers(&egress.id);
            egress.fake_ip_ranges = self.load_fake_ip_ranges(&egress.id);
        }
        egresses
    }

    fn delete_egress(&mut self, id: &str) -> bool {
        let _ = self.conn.execute(
            "DELETE FROM egress_targets WHERE egress_id = ?1",
            params![id],
        );
        self.conn
            .execute("DELETE FROM egresses WHERE id = ?1", params![id])
            .map(|count| count > 0)
            .unwrap_or(false)
    }

    fn get_egress(&self, id: &str) -> Option<Egress> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, color, is_system_default, dns_target_kind, dns_target_value,
                        dns_egress_id
             FROM egresses WHERE id = ?1",
            )
            .ok()?;
        let mut rows = stmt.query(params![id]).ok()?;
        let row = rows.next().ok()??;
        let dns_target = match (
            row.get::<_, Option<i64>>(4).ok()?,
            row.get::<_, Option<String>>(5).ok()?,
        ) {
            (Some(kind), Some(value)) => parts_to_route_target(kind, value),
            _ => None,
        };
        Some(Egress {
            id: row.get(0).ok()?,
            name: row.get(1).ok()?,
            color: row.get(2).ok()?,
            is_system_default: row.get::<_, i64>(3).ok()? != 0,
            targets: self.load_targets(id),
            dns_servers: self.load_dns_servers(id),
            dns_target,
            dns_egress_id: row.get::<_, Option<String>>(6).ok()?,
            fake_ip_ranges: self.load_fake_ip_ranges(id),
            is_available: true,
            target_states: Vec::new(),
        })
    }

    fn get_default_egress(&self) -> Option<Egress> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM egresses WHERE is_system_default = 1")
            .ok()?;
        let mut rows = stmt.query([]).ok()?;
        let row = rows.next().ok()??;
        let id: String = row.get(0).ok()?;
        self.get_egress(&id)
    }

    fn clear_dns_egress_reference(&mut self, egress_id: &str) -> bool {
        self.conn
            .execute(
                "UPDATE egresses SET dns_egress_id = NULL WHERE dns_egress_id = ?1",
                params![egress_id],
            )
            .map(|count| count > 0)
            .unwrap_or(false)
    }

    fn move_target_to_front(&mut self, egress_id: &str, target: &RouteTarget) -> bool {
        let Some(mut egress) = self.get_egress(egress_id) else {
            return false;
        };
        let Some(index) = egress.targets.iter().position(|t| t == target) else {
            return false;
        };
        if index == 0 {
            // Already first — nothing to write, but the request is valid.
            return true;
        }
        let target = egress.targets.remove(index);
        egress.targets.insert(0, target);
        self.upsert_egress(&egress);
        true
    }

    fn add_target_to_back(&mut self, egress_id: &str, target: &RouteTarget) -> bool {
        let Some(mut egress) = self.get_egress(egress_id) else {
            return false;
        };
        // The table's primary key is (egress, kind, value); refusing here
        // turns a duplicate click into a clear rejection instead of a silent
        // no-op that leaves the form looking saved.
        if egress.targets.contains(target) {
            return false;
        }
        egress.targets.push(target.clone());
        self.upsert_egress(&egress);
        true
    }

    fn remove_target(&mut self, egress_id: &str, target: &RouteTarget) -> bool {
        let Some(mut egress) = self.get_egress(egress_id) else {
            return false;
        };
        let Some(index) = egress.targets.iter().position(|t| t == target) else {
            return false;
        };
        egress.targets.remove(index);
        // `upsert_egress` rewrites the whole target list with fresh positions,
        // so the rows after the removed one close the gap.
        self.upsert_egress(&egress);
        true
    }
}

impl SqliteRuleRepository {
    fn load_targets(&self, egress_id: &str) -> Vec<RouteTarget> {
        let mut stmt = match self.conn.prepare(
            "SELECT target_kind, target_value FROM egress_targets
             WHERE egress_id = ?1 ORDER BY position, rowid",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map(params![egress_id], |row| {
            let kind: i64 = row.get(0)?;
            let value: String = row.get(1)?;
            Ok(parts_to_route_target(kind, value))
        }) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped.filter_map(Result::ok).flatten().collect()
    }

    fn load_dns_servers(&self, egress_id: &str) -> Vec<String> {
        let mut stmt = match self.conn.prepare(
            "SELECT dns_server FROM egress_dns_servers WHERE egress_id = ?1 ORDER BY dns_server",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map(params![egress_id], |row| row.get::<_, String>(0)) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped.filter_map(Result::ok).collect()
    }

    fn load_fake_ip_ranges(&self, egress_id: &str) -> Vec<String> {
        let mut stmt = match self
            .conn
            .prepare("SELECT cidr FROM egress_fake_ip_ranges WHERE egress_id = ?1 ORDER BY cidr")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map(params![egress_id], |row| row.get::<_, String>(0)) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped.filter_map(Result::ok).collect()
    }
}

// --- proxy encoding helpers ---

fn proxy_protocol_to_i64(p: &ProxyProtocol) -> i64 {
    match p {
        ProxyProtocol::Socks5 => 1,
        ProxyProtocol::Http => 2,
        ProxyProtocol::Shadowsocks => 3,
    }
}

fn i64_to_proxy_protocol(v: i64) -> Option<ProxyProtocol> {
    match v {
        1 => Some(ProxyProtocol::Socks5),
        2 => Some(ProxyProtocol::Http),
        3 => Some(ProxyProtocol::Shadowsocks),
        _ => None,
    }
}

/// Encode ProxyAuth into (kind, username, password, method).
fn auth_to_parts(auth: &ProxyAuth) -> (i64, &str, &str, &str) {
    match auth {
        ProxyAuth::None => (0, "", "", ""),
        ProxyAuth::Basic { username, password } => (1, username.as_str(), password.as_str(), ""),
        ProxyAuth::Shadowsocks { method, password } => (2, "", password.as_str(), method.as_str()),
    }
}

fn parts_to_auth(kind: i64, username: String, password: String, method: String) -> ProxyAuth {
    match kind {
        1 => ProxyAuth::Basic { username, password },
        2 => ProxyAuth::Shadowsocks { method, password },
        _ => ProxyAuth::None,
    }
}

impl ProxyRepository for SqliteRuleRepository {
    fn upsert_proxy(&mut self, proxy: &ProxyConfig) {
        let (auth_kind, auth_user, auth_pass, auth_method) = auth_to_parts(&proxy.auth);
        self.conn
            .execute(
                "INSERT OR REPLACE INTO proxies (id, name, protocol, host, port, auth_kind, auth_username, auth_password, auth_method, enabled)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    proxy.id,
                    proxy.name,
                    proxy_protocol_to_i64(&proxy.protocol),
                    proxy.host,
                    proxy.port as i64,
                    auth_kind,
                    auth_user,
                    auth_pass,
                    auth_method,
                    proxy.enabled as i64,
                ],
            )
            .ok();
    }

    fn list_proxies(&self) -> Vec<ProxyConfig> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, name, protocol, host, port, auth_kind, auth_username, auth_password, auth_method, enabled FROM proxies ORDER BY id",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map([], |row| {
            let protocol =
                i64_to_proxy_protocol(row.get::<_, i64>(2)?).unwrap_or(ProxyProtocol::Socks5);
            let auth = parts_to_auth(
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            );
            Ok(ProxyConfig {
                id: row.get::<_, String>(0)?,
                name: row.get::<_, String>(1)?,
                protocol,
                host: row.get::<_, String>(3)?,
                port: row.get::<_, i64>(4)? as u16,
                auth,
                enabled: row.get::<_, i64>(9)? != 0,
            })
        }) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped.filter_map(Result::ok).collect()
    }

    fn delete_proxy(&mut self, id: &str) -> bool {
        self.conn
            .execute("DELETE FROM proxies WHERE id = ?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    fn get_proxy(&self, id: &str) -> Option<ProxyConfig> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, protocol, host, port, auth_kind, auth_username, auth_password, auth_method, enabled FROM proxies WHERE id = ?1",
            )
            .ok()?;
        let mut rows = stmt.query(params![id]).ok()?;
        let row = rows.next().ok()??;
        let protocol =
            i64_to_proxy_protocol(row.get::<_, i64>(2).ok()?).unwrap_or(ProxyProtocol::Socks5);
        let auth = parts_to_auth(
            row.get::<_, i64>(5).ok()?,
            row.get::<_, String>(6).ok()?,
            row.get::<_, String>(7).ok()?,
            row.get::<_, String>(8).ok()?,
        );
        Some(ProxyConfig {
            id: row.get::<_, String>(0).ok()?,
            name: row.get::<_, String>(1).ok()?,
            protocol,
            host: row.get::<_, String>(3).ok()?,
            port: row.get::<_, i64>(4).ok()? as u16,
            auth,
            enabled: row.get::<_, i64>(9).ok()? != 0,
        })
    }
}

// --- RuleSetRepository impl ---

impl RuleSetRepository for SqliteRuleRepository {
    fn upsert_rule_set(&mut self, meta: &RuleSetMeta) -> bool {
        let existed = self
            .conn
            .query_row(
                "SELECT 1 FROM rule_sets WHERE id = ?1",
                params![meta.id],
                |_| Ok(()),
            )
            .is_ok();
        let _ = self.conn.execute(
            "INSERT INTO rule_sets (id, name, format, source_path, digest, entry_count, updated_at_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 format = excluded.format,
                 source_path = excluded.source_path,
                 digest = excluded.digest,
                 entry_count = excluded.entry_count,
                 updated_at_secs = excluded.updated_at_secs;",
            params![
                meta.id,
                meta.name,
                ruleset_format_to_i64(meta.format),
                meta.source_path,
                meta.digest,
                meta.entry_count as i64,
                meta.updated_at_secs as i64,
            ],
        );
        !existed
    }

    fn get_rule_set(&self, id: &str) -> Option<RuleSetMeta> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, format, source_path, digest, entry_count, updated_at_secs
                 FROM rule_sets WHERE id = ?1",
            )
            .ok()?;
        let mut rows = stmt.query(params![id]).ok()?;
        let row = rows.next().ok()??;
        let format = i64_to_ruleset_format(row.get::<_, i64>(2).ok()?)?;
        Some(RuleSetMeta {
            id: row.get(0).ok()?,
            name: row.get(1).ok()?,
            format,
            source_path: row.get(3).ok()?,
            digest: row.get(4).ok()?,
            entry_count: row.get::<_, i64>(5).ok()?.max(0) as u64,
            updated_at_secs: row.get::<_, i64>(6).ok()?.max(0) as u64,
        })
    }

    fn list_rule_sets(&self) -> Vec<RuleSetMeta> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, name, format, source_path, digest, entry_count, updated_at_secs
             FROM rule_sets ORDER BY id ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mapped = match stmt.query_map([], |row| {
            let format = i64_to_ruleset_format(row.get::<_, i64>(2)?).ok_or(
                rusqlite::Error::InvalidColumnType(
                    2,
                    "format".to_string(),
                    rusqlite::types::Type::Integer,
                ),
            )?;
            Ok(RuleSetMeta {
                id: row.get(0)?,
                name: row.get(1)?,
                format,
                source_path: row.get(3)?,
                digest: row.get(4)?,
                entry_count: row.get::<_, i64>(5)?.max(0) as u64,
                updated_at_secs: row.get::<_, i64>(6)?.max(0) as u64,
            })
        }) {
            Ok(m) => m,
            Err(_) => return Vec::new(),
        };
        mapped.filter_map(Result::ok).collect()
    }

    fn delete_rule_set(&mut self, id: &str) -> bool {
        self.conn
            .execute("DELETE FROM rule_sets WHERE id = ?1", params![id])
            .map(|count| count > 0)
            .unwrap_or(false)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{
        DestinationMatcher, DomainSource, Egress, FlowContext, FlowDirection, FlowState,
        RouteTarget, RuleAction, RuleDuration, TransportProtocol,
    };
    use tempfile::NamedTempFile;

    fn mk_rule(id: &str) -> Rule {
        Rule {
            id: id.to_string(),
            enabled: true,
            action: RuleAction::Allow,
            duration: RuleDuration::UntilRestart,
            process_name: Some("curl".to_string()),
            process_exe: None,
            destination: DestinationMatcher::DomainExact("example.com".to_string()),
            priority: 5.0,
        }
    }

    fn mk_flow_event(id: &str) -> FlowEvent {
        FlowEvent {
            id: id.to_string(),
            process_name: Some("curl".to_string()),
            device_label: None,
            destination_ip: "1.1.1.1".to_string(),
            destination_domain: Some("example.com".to_string()),
            protocol: TransportProtocol::Tcp,
            state: FlowState::Allowed,
            timestamp_secs: 1000,
            source_port: 54321,
            destination_port: 443,
        }
    }

    fn mk_pending(id: &str) -> PendingDecision {
        PendingDecision {
            id: id.to_string(),
            flow: FlowContext {
                reverse_dns: None,
                process_origin: core_types::ProcessOrigin::Unresolved,
                process_name: Some("curl".to_string()),
                process_exe: None,
                app_name: None,
                source_ip: "10.0.0.1".to_string(),
                source_port: 54321,
                destination_ip: "1.1.1.1".to_string(),
                destination_port: 443,
                destination_domain: Some("example.com".to_string()),
                domain_source: DomainSource::Sni,
                protocol: TransportProtocol::Tcp,
                direction: FlowDirection::Outbound,
                device_label: None,
                tcp_syn: false,
            },
            created_at_secs: 100,
            deadline_at_secs: 200,
            matched_sets: Vec::new(),
        }
    }

    // --- InMemory ---

    #[test]
    fn insert_and_get_rule() {
        let mut repo = InMemoryRuleRepository::default();
        let rule = mk_rule("r1");
        repo.upsert_rule(rule.clone());
        assert_eq!(repo.get_rule("r1"), Some(rule));
    }

    #[test]
    fn update_existing_rule() {
        let mut repo = InMemoryRuleRepository::default();
        let mut rule = mk_rule("r1");
        repo.upsert_rule(rule.clone());
        rule.enabled = false;
        repo.upsert_rule(rule.clone());
        assert_eq!(repo.get_rule("r1"), Some(rule));
    }

    #[test]
    fn delete_rule_returns_expected_status() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_rule(mk_rule("r1"));
        assert!(repo.delete_rule("r1"));
        assert!(!repo.delete_rule("r1"));
    }

    #[test]
    fn purge_session_rules_removes_until_restart_only() {
        let mut repo = InMemoryRuleRepository::default();
        let mut permanent = mk_rule("perm");
        permanent.duration = RuleDuration::Permanent;
        repo.upsert_rule(mk_rule("temp"));
        repo.upsert_rule(permanent);
        repo.purge_session_rules();
        assert_eq!(repo.list_rules().len(), 1);
        assert_eq!(repo.list_rules()[0].id, "perm");
    }

    #[test]
    fn flow_events_append_and_list() {
        let mut repo = InMemoryRuleRepository::default();
        repo.append_event(mk_flow_event("e1"));
        repo.append_event(mk_flow_event("e2"));
        let events = repo.list_events(10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, "e2");
    }

    #[test]
    fn pending_upsert_delete_and_list_live() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_pending(&mk_pending("p1"));
        assert_eq!(repo.list_live_pending(150).len(), 1);
        assert_eq!(repo.list_live_pending(200).len(), 0);
        repo.delete_pending("p1");
        assert_eq!(repo.list_live_pending(150).len(), 0);
    }

    // --- SQLite ---

    #[test]
    fn sqlite_insert_get_and_delete() {
        let file = NamedTempFile::new().expect("must create temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let rule = mk_rule("r1");
        repo.upsert_rule(rule.clone());
        assert_eq!(repo.get_rule("r1"), Some(rule));
        assert!(repo.delete_rule("r1"));
        assert_eq!(repo.get_rule("r1"), None);
    }

    #[test]
    fn sqlite_persists_between_reopens() {
        let file = NamedTempFile::new().expect("must create temp file");
        let path = file.path().to_string_lossy().to_string();
        {
            let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
            repo.upsert_rule(mk_rule("persisted"));
        }
        let repo = SqliteRuleRepository::open(&path).expect("sqlite reopen");
        let rules = repo.list_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "persisted");
    }

    #[test]
    fn sqlite_purge_session_rules() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let mut perm = mk_rule("perm");
        perm.duration = RuleDuration::Permanent;
        repo.upsert_rule(mk_rule("temp"));
        repo.upsert_rule(perm);
        repo.purge_session_rules();
        let rules = repo.list_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "perm");
    }

    #[test]
    fn sqlite_flow_events_persist() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.append_event(mk_flow_event("e1"));
        repo.append_event(mk_flow_event("e2"));
        let events = repo.list_events(10);
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn sqlite_pending_decisions_persist_and_expire() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_pending(&mk_pending("p1"));
        assert_eq!(repo.list_live_pending(150).len(), 1);
        assert_eq!(repo.list_live_pending(200).len(), 0);
        repo.delete_pending("p1");
        assert_eq!(repo.list_live_pending(150).len(), 0);
    }

    // --- Egress tests ---

    fn mk_egress(
        id: &str,
        name: &str,
        color: &str,
        targets: Vec<RouteTarget>,
        is_default: bool,
    ) -> Egress {
        Egress {
            id: id.to_string(),
            name: name.to_string(),
            color: color.to_string(),
            targets,
            dns_servers: vec![],
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: Vec::new(),
            is_system_default: is_default,
            is_available: true,
            target_states: Vec::new(),
        }
    }

    #[test]
    fn in_memory_egress_crud() {
        let mut repo = InMemoryRuleRepository::default();
        let eg = mk_egress(
            "eg-vpn",
            "VPN",
            "#22c55e",
            vec![RouteTarget::Tun("tun0".into())],
            false,
        );
        repo.upsert_egress(&eg);
        assert_eq!(repo.list_egresses().len(), 1);
        assert_eq!(repo.get_egress("eg-vpn").unwrap().name, "VPN");
        assert!(repo.delete_egress("eg-vpn"));
        assert_eq!(repo.list_egresses().len(), 0);
    }

    #[test]
    fn in_memory_default_egress() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_egress(&mk_egress(
            "eg-def",
            "Default Route",
            "#6b7280",
            vec![],
            true,
        ));
        repo.upsert_egress(&mk_egress("eg-vpn", "VPN", "#22c55e", vec![], false));
        let default = repo.get_default_egress().expect("should exist");
        assert_eq!(default.id, "eg-def");
        assert!(default.is_system_default);
    }

    #[test]
    fn sqlite_egress_crud() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let eg = mk_egress(
            "eg-wlan",
            "Wi-Fi",
            "#3b82f6",
            vec![RouteTarget::Device("wlan0".into())],
            false,
        );
        repo.upsert_egress(&eg);
        let loaded = repo.get_egress("eg-wlan").expect("should exist");
        assert_eq!(loaded.name, "Wi-Fi");
        assert_eq!(loaded.targets.len(), 1);
        assert_eq!(loaded.targets[0], RouteTarget::Device("wlan0".into()));
        assert_eq!(repo.list_egresses().len(), 1);
        assert!(repo.delete_egress("eg-wlan"));
        assert!(repo.get_egress("eg-wlan").is_none());
    }

    #[test]
    fn sqlite_egress_with_multiple_targets() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let eg = mk_egress(
            "eg-multi",
            "Bonded",
            "#f59e0b",
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Device("eth1".into()),
            ],
            false,
        );
        repo.upsert_egress(&eg);
        let loaded = repo.get_egress("eg-multi").expect("should exist");
        assert_eq!(loaded.targets.len(), 2);
    }

    #[test]
    fn sqlite_egress_dns_servers_roundtrip() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let mut eg = mk_egress(
            "eg-dns",
            "DNS Egress",
            "#22c55e",
            vec![RouteTarget::Device("wlp0s20f3".into())],
            false,
        );
        eg.dns_servers = vec!["1.1.1.1".into(), "8.8.8.8".into()];
        repo.upsert_egress(&eg);
        let loaded = repo.get_egress("eg-dns").expect("should exist");
        assert_eq!(
            loaded.dns_servers,
            vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
        );
    }

    #[test]
    fn sqlite_egress_dns_path_and_fake_ip_ranges_roundtrip() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let mut eg = mk_egress("eg-default", "Default Route", "#6b7280", vec![], true);
        eg.dns_servers = vec!["1.1.1.1".into()];
        eg.dns_target = Some(RouteTarget::Proxy("px-vpn".into()));
        eg.dns_egress_id = Some("eg-vpn".into());
        eg.fake_ip_ranges = vec!["10.10.34.0/24".into(), "198.18.0.0/15".into()];
        repo.upsert_egress(&eg);
        drop(repo);

        let repo = SqliteRuleRepository::open(&path).expect("sqlite reopen");
        let loaded = repo.get_default_egress().expect("should exist");
        assert_eq!(loaded.dns_target, Some(RouteTarget::Proxy("px-vpn".into())));
        assert_eq!(loaded.dns_egress_id.as_deref(), Some("eg-vpn"));
        assert_eq!(
            loaded.fake_ip_ranges,
            vec!["10.10.34.0/24".to_string(), "198.18.0.0/15".to_string()]
        );
        // Clearing the path and ranges must persist too: an egress with no
        // stored opinion reads back as `None`/empty, not as the old values.
        let mut cleared = loaded.clone();
        cleared.dns_target = None;
        cleared.dns_egress_id = None;
        cleared.fake_ip_ranges = Vec::new();
        let mut repo = repo;
        repo.upsert_egress(&cleared);
        let loaded = repo.get_default_egress().expect("should exist");
        assert_eq!(loaded.dns_target, None);
        assert_eq!(loaded.dns_egress_id, None);
        assert!(loaded.fake_ip_ranges.is_empty());
    }

    #[test]
    fn sqlite_default_egress() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-def",
            "Default Route",
            "#6b7280",
            vec![],
            true,
        ));
        repo.upsert_egress(&mk_egress("eg-vpn", "VPN", "#22c55e", vec![], false));
        let default = repo.get_default_egress().expect("should exist");
        assert_eq!(default.id, "eg-def");
    }

    #[test]
    fn sqlite_target_order_survives_reopen() {
        // The order is what `first_available_target()` walks, so a reordered
        // egress must come back in the same order after the daemon restarts.
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-multi",
            "Bonded",
            "#f59e0b",
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Device("eth1".into()),
                RouteTarget::Proxy("px1".into()),
            ],
            false,
        ));
        assert!(repo.move_target_to_front("eg-multi", &RouteTarget::Proxy("px1".into())));

        let reopened = SqliteRuleRepository::open(&path).expect("sqlite reopen");
        assert_eq!(
            reopened.get_egress("eg-multi").expect("exists").targets,
            vec![
                RouteTarget::Proxy("px1".into()),
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Device("eth1".into()),
            ]
        );
    }

    #[test]
    fn move_target_to_front_rejects_unknown_target() {
        // A stale tray menu must not invent a target or write a partial row.
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-vpn",
            "VPN",
            "#22c55e",
            vec![RouteTarget::Tun("tun0".into())],
            false,
        ));
        assert!(!repo.move_target_to_front("eg-missing", &RouteTarget::Tun("tun0".into())));
        assert!(!repo.move_target_to_front("eg-vpn", &RouteTarget::Device("eth9".into())));
        assert_eq!(
            repo.get_egress("eg-vpn").expect("exists").targets,
            vec![RouteTarget::Tun("tun0".into())]
        );
    }

    #[test]
    fn in_memory_move_target_to_front_keeps_other_order() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_egress(&mk_egress(
            "eg-multi",
            "Bonded",
            "#f59e0b",
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Device("eth1".into()),
                RouteTarget::Proxy("px1".into()),
            ],
            false,
        ));
        assert!(repo.move_target_to_front("eg-multi", &RouteTarget::Device("eth1".into())));
        assert_eq!(
            repo.get_egress("eg-multi").expect("exists").targets,
            vec![
                RouteTarget::Device("eth1".into()),
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Proxy("px1".into()),
            ]
        );
    }

    #[test]
    fn sqlite_add_target_appends_and_persists() {
        // A new target becomes the last fallback, never the first — adding it
        // must not change which target traffic uses right now.
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-vpn",
            "VPN",
            "#22c55e",
            vec![RouteTarget::Tun("wg0".into())],
            false,
        ));
        assert!(repo.add_target_to_back("eg-vpn", &RouteTarget::Proxy("px1".into())));

        let reopened = SqliteRuleRepository::open(&path).expect("sqlite reopen");
        assert_eq!(
            reopened.get_egress("eg-vpn").expect("exists").targets,
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Proxy("px1".into()),
            ]
        );
    }

    #[test]
    fn add_target_rejects_duplicates_and_unknown_egresses() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-vpn",
            "VPN",
            "#22c55e",
            vec![RouteTarget::Tun("wg0".into())],
            false,
        ));
        assert!(!repo.add_target_to_back("eg-vpn", &RouteTarget::Tun("wg0".into())));
        assert!(!repo.add_target_to_back("eg-missing", &RouteTarget::Tun("wg0".into())));
        assert_eq!(
            repo.get_egress("eg-vpn").expect("exists").targets,
            vec![RouteTarget::Tun("wg0".into())]
        );
    }

    #[test]
    fn adding_a_target_can_give_a_single_target_egress_a_second_one() {
        // The case that motivated this: every egress had one target, so the
        // tray submenu had nothing to switch between and no way to add one.
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_egress(&mk_egress(
            "eg-wifi",
            "Wifi",
            "#3b82f6",
            vec![RouteTarget::Device("wlan0".into())],
            false,
        ));
        assert!(repo.add_target_to_back("eg-wifi", &RouteTarget::Proxy("px1".into())));
        assert_eq!(
            repo.get_egress("eg-wifi").expect("exists").targets,
            vec![
                RouteTarget::Device("wlan0".into()),
                RouteTarget::Proxy("px1".into()),
            ]
        );
    }

    #[test]
    fn sqlite_remove_target_keeps_the_rest_in_order() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-multi",
            "Bonded",
            "#f59e0b",
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Device("eth1".into()),
                RouteTarget::Proxy("px1".into()),
            ],
            false,
        ));
        assert!(repo.remove_target("eg-multi", &RouteTarget::Device("eth1".into())));

        let reopened = SqliteRuleRepository::open(&path).expect("sqlite reopen");
        assert_eq!(
            reopened.get_egress("eg-multi").expect("exists").targets,
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Proxy("px1".into()),
            ]
        );
    }

    #[test]
    fn remove_target_rejects_unknown_target_or_egress() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_egress(&mk_egress(
            "eg-vpn",
            "VPN",
            "#22c55e",
            vec![RouteTarget::Tun("wg0".into())],
            false,
        ));
        assert!(!repo.remove_target("eg-vpn", &RouteTarget::Device("eth9".into())));
        assert!(!repo.remove_target("eg-missing", &RouteTarget::Tun("wg0".into())));
        assert_eq!(
            repo.get_egress("eg-vpn").expect("exists").targets,
            vec![RouteTarget::Tun("wg0".into())]
        );
    }

    // --- A1: RuleSet destination storage ---

    #[test]
    fn rule_set_destination_round_trips_through_sqlite() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        let mut rule = mk_rule("rs-rule");
        rule.destination = DestinationMatcher::RuleSet {
            set_id: "geoip:ir".to_string(),
        };
        repo.upsert_rule(rule.clone());
        assert_eq!(repo.get_rule("rs-rule"), Some(rule.clone()));
        assert_eq!(repo.list_rules(), vec![rule]);

        let reopened = SqliteRuleRepository::open(&path).expect("sqlite reopen");
        assert_eq!(
            reopened.get_rule("rs-rule").map(|r| r.destination),
            Some(DestinationMatcher::RuleSet {
                set_id: "geoip:ir".to_string()
            })
        );
    }

    #[test]
    fn rule_set_destination_kind_is_five_and_unknown_kind_is_none() {
        assert_eq!(
            destination_to_parts(&DestinationMatcher::RuleSet {
                set_id: "geosite:ads".to_string()
            }),
            (5, "geosite:ads")
        );
        assert_eq!(
            parts_to_destination(5, "geosite:ads".to_string()),
            Some(DestinationMatcher::RuleSet {
                set_id: "geosite:ads".to_string()
            })
        );
        assert_eq!(parts_to_destination(99, "x".to_string()), None);
        assert_eq!(parts_to_destination(-1, "x".to_string()), None);
    }

    // --- A6: rule_sets table and repository ---

    fn mk_set(id: &str, digest: &str, updated_at_secs: u64) -> RuleSetMeta {
        RuleSetMeta {
            id: id.to_string(),
            name: id.to_string(),
            format: RuleSetFormat::Geoip,
            source_path: format!("/var/lib/netkeep/rule-sets/{id}.dat"),
            digest: digest.to_string(),
            entry_count: 1748,
            updated_at_secs,
        }
    }

    #[test]
    fn rule_sets_round_trip_update_and_delete() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");

        let first = mk_set("geoip:ir", "aaa", 100);
        assert!(repo.upsert_rule_set(&first), "first insert adds a row");
        assert_eq!(repo.get_rule_set("geoip:ir"), Some(first.clone()));
        assert_eq!(repo.list_rule_sets(), vec![first.clone()]);

        // Update replaces digest and updated_at_secs, not the row count.
        let updated = mk_set("geoip:ir", "bbb", 200);
        assert!(!repo.upsert_rule_set(&updated), "update is not a new row");
        assert_eq!(repo.get_rule_set("geoip:ir"), Some(updated));

        // A rule referencing the set stays after the set row is deleted.
        let mut rule = mk_rule("uses-ir");
        rule.destination = DestinationMatcher::RuleSet {
            set_id: "geoip:ir".to_string(),
        };
        repo.upsert_rule(rule.clone());
        assert!(repo.delete_rule_set("geoip:ir"));
        assert!(repo.get_rule_set("geoip:ir").is_none());
        assert_eq!(
            repo.get_rule("uses-ir").map(|r| r.destination),
            Some(DestinationMatcher::RuleSet {
                set_id: "geoip:ir".to_string()
            }),
            "deleting the set must not delete rules that reference it"
        );
        assert!(!repo.delete_rule_set("geoip:ir"));
    }

    #[test]
    fn rule_sets_list_is_ordered_by_id_and_persists() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("sqlite open");
        repo.upsert_rule_set(&mk_set("geosite:ads", "d2", 2));
        repo.upsert_rule_set(&mk_set("geoip:ir", "d1", 1));
        let reopened = SqliteRuleRepository::open(&path).expect("reopen");
        let ids: Vec<String> = reopened
            .list_rule_sets()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids, vec!["geoip:ir", "geosite:ads"]);
    }

    #[test]
    fn in_memory_rule_sets_match_sqlite_semantics() {
        let mut repo = InMemoryRuleRepository::default();
        assert!(repo.upsert_rule_set(&mk_set("geoip:ir", "a", 1)));
        assert!(!repo.upsert_rule_set(&mk_set("geoip:ir", "b", 2)));
        assert_eq!(repo.get_rule_set("geoip:ir").unwrap().digest, "b");
        assert_eq!(repo.list_rule_sets().len(), 1);
        assert!(repo.delete_rule_set("geoip:ir"));
        assert!(repo.get_rule_set("geoip:ir").is_none());
    }

    #[test]
    fn legacy_route_rows_migrate_to_allow_and_route_rule_once() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        {
            let conn = Connection::open(&path).expect("open");
            conn.execute_batch(
                "CREATE TABLE rules (
                    id TEXT PRIMARY KEY, enabled INTEGER NOT NULL, action INTEGER NOT NULL,
                    duration INTEGER NOT NULL, process_name TEXT NULL,
                    destination_kind INTEGER NOT NULL, destination_value TEXT NOT NULL,
                    egress_id TEXT NULL, process_exe TEXT NULL,
                    priority REAL NOT NULL DEFAULT 1.0
                );
                INSERT INTO rules VALUES
                  ('legacy-route', 1, 4, 2, 'curl', 3, 'example.com', 'eg-vpn', NULL, 500.0),
                  ('legacy-no-egress', 1, 4, 2, NULL, 0, '', NULL, NULL, 400.0),
                  ('plain-allow', 1, 1, 2, 'curl', 3, 'other.com', NULL, NULL, 9.5);
                PRAGMA user_version = 2;",
            )
            .expect("seed legacy db");
        }
        let repo = SqliteRuleRepository::open(&path).expect("migrate");
        let allow = repo.get_rule("legacy-route").expect("converted Allow");
        assert_eq!(allow.action, RuleAction::Allow);
        assert_eq!(allow.process_name.as_deref(), Some("curl"));
        let route = repo
            .get_route_rule("legacy-route")
            .expect("converted route");
        assert_eq!(route.egress_id, "eg-vpn");
        assert_eq!(
            route.destination,
            DestinationMatcher::DomainExact("example.com".into())
        );
        assert_eq!(route.duration, RuleDuration::Permanent);
        assert_eq!(route.priority, 500.0, "route keeps its original priority");
        // The Allow rule was re-seeded from the ladder (not 500).
        assert!(
            allow.priority < 20.0,
            "allow got re-seeded: {}",
            allow.priority
        );
        // A Route row with no egress becomes only the Allow rule.
        assert!(repo.get_route_rule("legacy-no-egress").is_none());
        assert_eq!(
            repo.get_rule("legacy-no-egress").unwrap().action,
            RuleAction::Allow
        );
        // Unrelated rules untouched.
        assert_eq!(repo.get_rule("plain-allow").unwrap().priority, 9.5);

        // Reopening is a no-op: the route rule keeps the migrated priority.
        let mut reopened = SqliteRuleRepository::open(&path).expect("reopen");
        assert_eq!(
            reopened.get_route_rule("legacy-route").unwrap().priority,
            500.0
        );
        // A route rule referencing a now-missing egress still loads.
        assert_eq!(reopened.list_route_rules().len(), 1);
        assert!(reopened.get_egress("eg-vpn").is_none());
        reopened.delete_route_rule("legacy-route");
        assert!(reopened.list_route_rules().is_empty());
    }

    #[test]
    fn routing_default_and_route_rule_round_trip_in_sqlite() {
        let file = NamedTempFile::new().expect("temp file");
        let path = file.path().to_string_lossy().to_string();
        let mut repo = SqliteRuleRepository::open(&path).expect("open");
        assert_eq!(repo.get_default_route(), None);
        repo.set_default_route(Some("eg-vpn".into()));
        assert_eq!(repo.get_default_route().as_deref(), Some("eg-vpn"));
        repo.set_default_route(None);
        assert_eq!(repo.get_default_route(), None);

        let mut rule = RouteRule {
            id: "r".into(),
            enabled: true,
            process_name: Some("curl".into()),
            process_exe: None,
            destination: DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            egress_id: "eg-vpn".into(),
            duration: RuleDuration::Permanent,
            priority: 3.0,
        };
        repo.upsert_route_rule(rule.clone());
        let got = repo.get_route_rule("r").expect("route rule");
        assert_eq!(got, rule);
        rule.egress_id = "eg-direct".into();
        repo.upsert_route_rule(rule.clone());
        assert_eq!(repo.get_route_rule("r").unwrap().egress_id, "eg-direct");
    }
}
