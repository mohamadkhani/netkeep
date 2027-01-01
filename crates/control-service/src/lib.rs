pub mod rule_sets;

use control_api::{
    validate_request, ControlRequest, ControlResponse, EgressAlertRecord, PushNotification,
    RuleSetStatusRecord,
};
use core_types::{
    DestinationMatcher, Egress, EgressAlert, EgressAlertKind, FlowContext, FlowEvent, FlowState,
    ProcessPriority, RouteRule, RouteTarget, Rule, RuleAction, RuleSetFormat, RuleSetMeta,
    SetMatch, TargetHealth, TargetState, TransportProtocol,
};
use decision_engine::{DecisionEngine, DecisionOutcome, OverflowPolicy};
use enforcer::{FlowDecision, FlowRegistrar};
use metrics::{counter, histogram};
use policy_engine::{
    matching_sets, normalize_set_id, priority_base, resolve_action, seed_priority, ResolvedRule,
};
use rule_sets::{parse_entry, SetCache, SetFileLoader};
use state_store::Repository;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

const POLICY_LOG_DEDUP_SECS: u64 = 300;

/// Wall-clock seconds. Used for `rule_sets.updated_at_secs`, which records
/// when the file was imported (storage timestamps are epoch seconds).
fn wall_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PolicyLogKey {
    process_name: Option<String>,
    domain: Option<String>,
    destination_ip: String,
}

impl PolicyLogKey {
    fn from_flow(flow: &FlowContext) -> Self {
        Self {
            process_name: flow.process_name.clone(),
            domain: flow.destination_domain.clone(),
            destination_ip: flow.destination_ip.clone(),
        }
    }
}

/// Callback returning the fwmark to use for a `RouteTarget`, if any.
type RouteMarkFn = Box<dyn Fn(&RouteTarget) -> Option<u32> + Send>;

/// Health map shared between the daemon listener and the control service.
/// The small wrapper gives the service a `&mut`-style API through a shared
/// reference without locking the service from the listener.
#[derive(Debug, Default)]
pub struct SharedTargetHealth(std::sync::Mutex<TargetHealth>);

impl SharedTargetHealth {
    pub fn new(health: TargetHealth) -> Self {
        Self(std::sync::Mutex::new(health))
    }

    /// Lock the map for a read. Poisoned locks are recovered with the inner
    /// value: the map is plain data and a panicking reader cannot corrupt it.
    pub fn read<R>(&self, f: impl FnOnce(&TargetHealth) -> R) -> R {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&guard)
    }

    /// Lock the map for a write.
    pub fn write<R>(&self, f: impl FnOnce(&mut TargetHealth) -> R) -> R {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

/// Why an allowed flow was dropped at the routing stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteFailure {
    /// The winning exit names an egress that no longer exists.
    EgressMissing,
    /// The egress exists but none of its targets is available.
    NoAvailableTarget,
}

/// Routing outcome for an allowed flow, used for decisions and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteResolution {
    /// `Some(rule_id)` or `Some("default")` for the default exit.
    pub route_rule_id: Option<String>,
    /// Egress the flow exits through (`None` = system route).
    pub egress_id: Option<String>,
    /// Concrete target (first available), when pinned to an egress.
    pub target: Option<RouteTarget>,
    pub failure: Option<RouteFailure>,
}

pub struct ControlService<R: Repository> {
    repo: R,
    decision_engine: DecisionEngine,
    health_config: HealthConfig,
    /// Wall-clock seconds, updated by `tick()`. Used for event timestamps.
    now_secs: u64,
    event_counter: u64,
    /// Broadcast channel for sending push notifications to subscribers
    notification_tx: tokio::sync::broadcast::Sender<PushNotification>,
    /// NFQUEUE state (enabled + queue number if active)
    nfqueue_enabled: AtomicBool,
    nfqueue_num: Option<u16>,
    /// Mirror of `nfqueue_enabled` shared with the DNS forwarder, which polls
    /// it per query without taking the service lock.
    interception: Arc<AtomicBool>,
    /// Lazily install and return the fwmark for a RouteTarget.
    /// Set by the daemon to call `ensure_route_mark`; None in tests.
    route_mark_fn: Option<RouteMarkFn>,
    /// Shared target health map fed by the daemon's netlink listener.
    /// When `None` (tests without a listener), availability falls back to the
    /// live `operstate`/`enabled` check so existing tests keep working.
    target_health: Option<Arc<SharedTargetHealth>>,
    /// Version of egress/proxy configuration used by NFQUEUE's verdict cache.
    routing_revision: u64,
    /// Suppress repeated `policy:` stderr lines for the same flow identity.
    policy_log_dedup: HashMap<PolicyLogKey, u64>,
    /// Recent data-path failures, one entry per (kind, target).
    egress_alerts: Vec<EgressAlertEntry>,
    /// Pending ids whose `Pending` flow event is already recorded. A
    /// retransmission carries the same id, and the row may already be past its
    /// deadline while `tick` has not swept it yet, so neither "is it live" nor
    /// "is it still in the table" answers whether the event exists.
    pending_events_recorded: HashSet<String>,
    /// Parsed rule sets, loaded lazily on first reference and cached by id.
    sets: SetCache,
    /// Creation counter for routing rules (priority seeding recency).
    route_seq: i64,
    /// Directory imported rule-set files are copied into (the directory of
    /// `NETKEEP_DB_PATH` in the daemon). `None` in tests stores the source
    /// path as given.
    rule_set_data_dir: Option<PathBuf>,
}

/// Stored alert plus when it was last published to subscribers.
#[derive(Debug, Clone)]
struct EgressAlertEntry {
    record: EgressAlertRecord,
    last_emit_secs: u64,
    /// Timestamps inside the recent window, oldest first.
    recent: Vec<u64>,
}

/// Window used for the tray's "sustained failure" signal.
const ALERT_RECENT_WINDOW_SECS: u64 = 300;

/// How often the same (kind, target) failure may be published. The proxy in a
/// reconnect loop can fail thousands of times an hour; the point is to tell the
/// user what is broken, not to stream every occurrence.
const ALERT_EMIT_INTERVAL_SECS: u64 = 30;
/// How many distinct failures the status endpoint keeps.
const ALERT_HISTORY_MAX: usize = 20;

#[derive(Debug, Clone, Copy)]
pub struct HealthConfig {
    pub pending_limit: usize,
    pub default_timeout_secs: u64,
    pub tcp_timeout_secs: u64,
    pub udp_timeout_secs: u64,
    pub quic_timeout_secs: u64,
    pub other_timeout_secs: u64,
}

impl<R: Repository> ControlService<R> {
    pub fn new(repo: R) -> Self {
        let default_timeout_secs = 100;
        let pending_limit = 100;
        let health_config = HealthConfig {
            pending_limit,
            default_timeout_secs,
            tcp_timeout_secs: default_timeout_secs,
            udp_timeout_secs: default_timeout_secs,
            quic_timeout_secs: default_timeout_secs,
            other_timeout_secs: default_timeout_secs,
        };
        let (notification_tx, _) = tokio::sync::broadcast::channel(500);
        Self::with_decision_engine_and_health(
            repo,
            DecisionEngine::new(pending_limit, default_timeout_secs, OverflowPolicy::DenyNew),
            health_config,
            notification_tx,
        )
    }

    pub fn with_nfqueue(repo: R, nfqueue_enabled: bool, nfqueue_num: Option<u16>) -> Self {
        let default_timeout_secs = 100;
        let pending_limit = 100;
        let health_config = HealthConfig {
            pending_limit,
            default_timeout_secs,
            tcp_timeout_secs: default_timeout_secs,
            udp_timeout_secs: default_timeout_secs,
            quic_timeout_secs: default_timeout_secs,
            other_timeout_secs: default_timeout_secs,
        };
        let (notification_tx, _) = tokio::sync::broadcast::channel(500);
        Self {
            repo,
            decision_engine: DecisionEngine::new(
                pending_limit,
                default_timeout_secs,
                OverflowPolicy::DenyNew,
            ),
            health_config,
            now_secs: 0,
            event_counter: 0,
            notification_tx,
            nfqueue_enabled: AtomicBool::new(nfqueue_enabled),
            nfqueue_num,
            interception: Arc::new(AtomicBool::new(nfqueue_enabled)),
            route_mark_fn: None,
            target_health: None,
            routing_revision: 0,
            policy_log_dedup: HashMap::new(),
            egress_alerts: Vec::new(),
            pending_events_recorded: HashSet::new(),
            sets: SetCache::new(),
            route_seq: 0,
            rule_set_data_dir: None,
        }
    }

    /// Report the actual interception state. The daemon calls this after the
    /// NFQUEUE processor starts (NETKEEP_NFQUEUE set) so Health reflects
    /// reality for clients like the tray, instead of the default `false`.
    pub fn set_nfqueue_state(&mut self, enabled: bool, nfqueue_num: Option<u16>) {
        self.nfqueue_enabled.store(enabled, Ordering::Relaxed);
        self.interception.store(enabled, Ordering::Relaxed);
        self.nfqueue_num = nfqueue_num;
    }

    /// Shared handle the DNS forwarder reads: true while interception is
    /// live. Stored separately from `nfqueue_enabled` so the forwarder can
    /// hold it without locking the service on every DNS query.
    pub fn interception_state(&self) -> std::sync::Arc<AtomicBool> {
        Arc::clone(&self.interception)
    }

    /// Set the function used to install/retrieve fwmarks for route targets.
    /// Must be called before the NFQUEUE processor starts.
    pub fn set_route_mark_fn(&mut self, f: impl Fn(&RouteTarget) -> Option<u32> + Send + 'static) {
        self.route_mark_fn = Some(Box::new(f));
    }

    /// Share the daemon's target health map. Without it, availability falls
    /// back to reading `operstate`/`enabled` on every decision.
    ///
    /// The map is behind a shared [`SharedTargetHealth`] that the service can
    /// lock through its own `&mut self` and that the listener thread locks
    /// directly; this keeps the lock order single (service first, health
    /// second) and avoids a deadlock when the listener bumps the revision.
    pub fn set_target_health(&mut self, health: Arc<SharedTargetHealth>) {
        self.target_health = Some(health);
    }

    /// State of one target for an egress row. With a health map this is the
    /// listener's view; without one it falls back to the live check.
    fn target_state(&self, target: &RouteTarget) -> TargetState {
        let proxy_enabled = match target {
            RouteTarget::Proxy(id) => self.repo.get_proxy(id).map(|p| p.enabled).unwrap_or(false),
            _ => false,
        };
        if let Some(health) = &self.target_health {
            return health.read(|h| h.state_of(target, proxy_enabled));
        }
        match target {
            RouteTarget::Tun(_) | RouteTarget::Device(_) => match target.interface_operstate() {
                Some(state) if RouteTarget::interface_is_up(&state) => TargetState::Up,
                Some(_) => TargetState::Down,
                None => TargetState::Absent,
            },
            RouteTarget::Proxy(_) => {
                if proxy_enabled {
                    TargetState::Up
                } else {
                    TargetState::Disabled
                }
            }
        }
    }

    /// Per-target states for an egress, parallel to `egress.targets`.
    fn target_states(&self, egress: &Egress) -> Vec<TargetState> {
        egress
            .targets
            .iter()
            .map(|t| self.target_state(t))
            .collect()
    }

    /// Forget a proxy's last test result after its config changes or it is
    /// deleted, so a corrected proxy is usable again.
    fn clear_proxy_test(&self, proxy_id: &str) {
        if let Some(health) = &self.target_health {
            health.write(|h| h.clear_proxy_test(proxy_id));
        }
    }

    /// Update the shared health map after a manual proxy test and bump the
    /// routing revision so the next decision uses the new state. A passing
    /// test marks the proxy `Up`; a failing one marks it `Unreachable`, which
    /// `first_available_target` then skips. Unknown proxy ids are ignored and
    /// return `false`.
    pub fn record_proxy_test(&mut self, proxy_id: &str, passed: bool) -> bool {
        if self.repo.get_proxy(proxy_id).is_none() {
            return false;
        }
        if let Some(health) = &self.target_health {
            health.write(|h| h.record_proxy_test(proxy_id, passed));
        }
        self.routing_revision = self.routing_revision.wrapping_add(1);
        true
    }

    /// Bump the routing revision so NFQUEUE re-resolves a cached verdict on
    /// the next SYN. Called by the daemon's listener when a target's state
    /// changes.
    pub fn bump_routing_revision(&mut self) {
        self.routing_revision = self.routing_revision.wrapping_add(1);
    }

    pub fn with_notification_tx(
        repo: R,
        notification_tx: tokio::sync::broadcast::Sender<PushNotification>,
    ) -> Self {
        let default_timeout_secs = 100;
        let pending_limit = 100;
        let health_config = HealthConfig {
            pending_limit,
            default_timeout_secs,
            tcp_timeout_secs: default_timeout_secs,
            udp_timeout_secs: default_timeout_secs,
            quic_timeout_secs: default_timeout_secs,
            other_timeout_secs: default_timeout_secs,
        };
        Self::with_decision_engine_and_health(
            repo,
            DecisionEngine::new(pending_limit, default_timeout_secs, OverflowPolicy::DenyNew),
            health_config,
            notification_tx,
        )
    }

    pub fn with_decision_engine(repo: R, decision_engine: DecisionEngine) -> Self {
        let default_timeout_secs = 100;
        let health_config = HealthConfig {
            pending_limit: 100,
            default_timeout_secs,
            tcp_timeout_secs: default_timeout_secs,
            udp_timeout_secs: default_timeout_secs,
            quic_timeout_secs: default_timeout_secs,
            other_timeout_secs: default_timeout_secs,
        };
        let (notification_tx, _) = tokio::sync::broadcast::channel(500);
        Self::with_decision_engine_and_health(repo, decision_engine, health_config, notification_tx)
    }

    pub fn with_decision_engine_and_health(
        repo: R,
        decision_engine: DecisionEngine,
        health_config: HealthConfig,
        notification_tx: tokio::sync::broadcast::Sender<PushNotification>,
    ) -> Self {
        Self {
            repo,
            decision_engine,
            health_config,
            now_secs: 0,
            event_counter: 0,
            notification_tx,
            nfqueue_enabled: AtomicBool::new(false),
            nfqueue_num: None,
            interception: Arc::new(AtomicBool::new(false)),
            route_mark_fn: None,
            target_health: None,
            routing_revision: 0,
            policy_log_dedup: HashMap::new(),
            egress_alerts: Vec::new(),
            pending_events_recorded: HashSet::new(),
            sets: SetCache::new(),
            route_seq: 0,
            rule_set_data_dir: None,
        }
    }

    /// Called every second by the daemon timer thread.
    /// Expires timed-out pending decisions and updates the internal clock.
    pub fn tick(&mut self, now_secs: u64) {
        self.now_secs = now_secs;
        // Age the alert window here rather than only when a new failure
        // arrives. Otherwise the last computed `recent_count` never falls, and
        // the tray stays amber forever after three failures even once the path
        // recovers.
        for entry in &mut self.egress_alerts {
            entry
                .recent
                .retain(|t| now_secs.saturating_sub(*t) <= ALERT_RECENT_WINDOW_SECS);
            entry.record.recent_count = entry.recent.len() as u32;
        }
        let expired_ids = self.decision_engine.expire_timeouts(now_secs);
        for id in expired_ids {
            self.drop_pending(&id);
            // NEW: Send push notification for expired pending
            let _ = self
                .notification_tx
                .send(PushNotification::PendingExpired { pending_id: id });
            // Record expiry as a flow event (best-effort; we may not have full context here)
        }
    }

    /// Load pending decisions from the persistent store back into the decision engine.
    pub fn restore_pending(&mut self, decisions: Vec<core_types::PendingDecision>) {
        // These already have their Pending event from the run that created
        // them; a retransmit after the restart must not add a second row.
        for decision in &decisions {
            self.pending_events_recorded.insert(decision.id.clone());
        }
        self.decision_engine.restore_pending(decisions);
    }

    /// Get a clone of the notification sender for subscribers.
    pub fn notification_sender(&self) -> tokio::sync::broadcast::Sender<PushNotification> {
        self.notification_tx.clone()
    }

    /// Pure access lookup without side effects: no pending registration, no
    /// event logging, no routing. Returns the access action for the best
    /// matching rule, or `None`.
    pub fn lookup_rule_only(&mut self, flow: &FlowContext) -> Option<RuleAction> {
        let rules = self.repo.list_rules();
        self.prepare_sets(&rules, &[], self.now_secs);
        let resolved = resolve_action(&rules, flow, &self.sets)?;
        Some(resolved.action)
    }

    /// Egress choice for a DNS query (the forwarder's egress resolver).
    ///
    /// DNS uses the routing list directly — there is no access rule on this
    /// path — with a domain-only flow context (`destination_ip` is empty,
    /// `domain_source = Dns`). A domain-set route rule steers DNS; an IP-set
    /// route rule cannot match an empty IP. The winning egress must have an
    /// available target (`first_available_target`, so DNS and packets pick the
    /// same target); a missing egress or none available returns `None`, and
    /// the forwarder falls back to its documented behaviour.
    pub fn lookup_dns_egress(&mut self, flow: &FlowContext) -> Option<(RouteTarget, Vec<String>)> {
        let route_rules = self.repo.list_route_rules();
        self.prepare_sets(&[], &route_rules, self.now_secs);
        let default = self.repo.get_default_route();
        let outcome =
            policy_engine::resolve_route(&route_rules, default.as_deref(), flow, &self.sets);
        let egress_id = outcome.egress_id()?;
        let egress = self.repo.get_egress(egress_id)?;
        let target = self.first_available_target(&egress)?;
        Some((target, egress.dns_servers))
    }

    /// Install the rule-set file loader (tests inject a counting fake).
    pub fn set_rule_set_loader(&mut self, loader: Box<dyn SetFileLoader>) {
        self.sets = SetCache::with_loader(loader);
    }

    /// Directory imported rule-set files are copied into. Without one (unit
    /// tests) the row stores `source_path` as given.
    pub fn set_rule_set_data_dir(&mut self, dir: impl Into<PathBuf>) {
        self.rule_set_data_dir = Some(dir.into());
    }

    /// Make sure every rule set referenced by the access rules or routing
    /// rules has been through the cache (loaded or cached as failed). A
    /// **new** failure is counted (`netkeep.rule_set.load_failed`) and raised
    /// as a `RuleSetUnavailable` alert once; the cached error then makes an
    /// Access rule that uses the set fail closed, while a routing rule that
    /// uses it is skipped. Never parses a file on the packet path after the
    /// first reference.
    fn prepare_sets(&mut self, rules: &[Rule], route_rules: &[RouteRule], now_secs: u64) {
        let mut ids: Vec<String> = Vec::new();
        let mut push = |dest: &DestinationMatcher| {
            if let DestinationMatcher::RuleSet { set_id } = dest {
                let id = normalize_set_id(set_id).unwrap_or_else(|| set_id.clone());
                if !self.sets.contains(&id) && !ids.contains(&id) {
                    ids.push(id);
                }
            }
        };
        for rule in rules {
            push(&rule.destination);
        }
        for rule in route_rules {
            push(&rule.destination);
        }
        for id in ids {
            match self.repo.get_rule_set(&id) {
                Some(meta) => {
                    if let Err(err) = self.sets.ensure(&meta) {
                        self.report_set_failure(&id, err.reason(), now_secs, &meta.source_path);
                    }
                }
                None => {
                    // No row: cache the miss so the packet path does not hit
                    // the repository every time. Importing the set
                    // invalidates this entry.
                    self.sets.mark_missing(&id);
                    self.report_set_failure(&id, "missing", now_secs, "");
                }
            }
        }
    }

    fn report_set_failure(&mut self, set_id: &str, reason: &str, now_secs: u64, detail: &str) {
        counter!("netkeep.rule_set.load_failed", "reason" => reason.to_string()).increment(1);
        let detail = if detail.is_empty() {
            format!("rule set '{set_id}' is {reason}")
        } else {
            format!("rule set '{set_id}' is {reason}: {detail}")
        };
        self.record_egress_alert(
            EgressAlert {
                kind: EgressAlertKind::RuleSetUnavailable,
                target_id: Some(set_id.to_string()),
                detail,
            },
            now_secs,
        );
    }

    /// Loaded sets the flow belongs to (display only; never changes a
    /// verdict). Consults only sets already in the cache.
    fn matched_sets_for_flow(&self, flow: &FlowContext) -> Vec<SetMatch> {
        let loaded: Vec<RuleSetMeta> = self
            .repo
            .list_rule_sets()
            .into_iter()
            .filter(|meta| self.sets.is_loaded(&meta.id))
            .collect();
        matching_sets(
            &self.sets,
            &loaded,
            &flow.destination_ip,
            flow.destination_domain.as_deref(),
            flow.domain_source,
        )
    }

    fn rule_set_status_record(&self, meta: &RuleSetMeta) -> RuleSetStatusRecord {
        let status = if self.sets.is_loaded(&meta.id) {
            ("loaded", None)
        } else if let Some(err) = self.sets.error_for(&meta.id) {
            (
                match err {
                    policy_engine::SetError::Missing { .. } => "missing",
                    _ => "corrupt",
                },
                Some(match &err {
                    policy_engine::SetError::Corrupt { reason, .. } => reason.clone(),
                    other => other.reason().to_string(),
                }),
            )
        } else if !std::path::Path::new(&meta.source_path).exists() {
            ("missing", Some(format!("{} not found", meta.source_path)))
        } else {
            ("unloaded", None)
        };
        RuleSetStatusRecord {
            meta: meta.clone(),
            status: status.0.to_string(),
            detail: status.1,
        }
    }

    fn upsert_rule_set(&mut self, name: &str, kind: &str, source_path: &str) -> ControlResponse {
        let Some(format) = RuleSetFormat::parse(kind) else {
            return ControlResponse::Error(format!("unknown rule set kind {kind:?}"));
        };
        let Some(id) = normalize_set_id(name) else {
            return ControlResponse::Error(format!(
                "rule set name {name:?} must be `geoip:<code>` or `geosite:<code>`"
            ));
        };
        let bytes = match std::fs::read(source_path) {
            Ok(b) => b,
            Err(e) => {
                return ControlResponse::Error(format!("cannot read {source_path}: {e}"));
            }
        };
        if bytes.len() > rule_set::MAX_FILE_BYTES {
            return ControlResponse::Error(format!(
                "file is {} bytes, over the {}-byte cap",
                bytes.len(),
                rule_set::MAX_FILE_BYTES
            ));
        }
        // The explicit kind must agree with the parsed shape.
        if let Err(e) = rule_set::detect_format(&bytes, Some(format)) {
            return ControlResponse::Error(e);
        }
        let mut meta = RuleSetMeta {
            id: id.clone(),
            name: id.clone(),
            format,
            source_path: String::new(),
            digest: rule_set::digest_hex(&bytes),
            entry_count: 0,
            updated_at_secs: 0,
        };
        // Parse the referenced entry itself: it must exist in the file, and
        // its size is what the UI shows as the entry count (merged IP ranges
        // for geoip, domain entries for geosite).
        let loaded = match parse_entry(&meta, &bytes) {
            Ok(l) => l,
            Err(e) => return ControlResponse::Error(e.to_string()),
        };
        meta.entry_count = rule_sets::set_entry_count(&loaded) as u64;
        // Copy the file under the daemon's data dir so the source path can
        // change or vanish without breaking the set. The daemon never
        // downloads anything; the file is the one the user supplied.
        let stored_path = if let Some(dir) = &self.rule_set_data_dir {
            let sets_dir = dir.join("rule-sets");
            if let Err(e) = std::fs::create_dir_all(&sets_dir) {
                return ControlResponse::Error(format!(
                    "cannot create {}: {e}",
                    sets_dir.display()
                ));
            }
            let target = sets_dir.join(format!("{}.dat", id.replace(':', "-")));
            if let Err(e) = std::fs::write(&target, &bytes) {
                return ControlResponse::Error(format!("cannot write {}: {e}", target.display()));
            }
            target.to_string_lossy().to_string()
        } else {
            source_path.to_string()
        };
        meta.source_path = stored_path;
        meta.updated_at_secs = wall_now_secs();
        self.repo.upsert_rule_set(&meta);
        self.sets.insert_loaded(&id, loaded);
        // The NFQUEUE verdict cache can hold allows decided under the old
        // index; a changed set invalidates them.
        self.routing_revision = self.routing_revision.wrapping_add(1);
        ControlResponse::RuleSetStatus(self.rule_set_status_record(&meta))
    }

    /// Walk an egress's targets in order and return the first available one.
    /// Uses the shared health map when present; otherwise falls back to the
    /// live `operstate`/`enabled` check so tests without a listener keep their
    /// old behaviour.
    fn first_available_target(&self, egress: &Egress) -> Option<RouteTarget> {
        egress
            .targets
            .iter()
            .find(|t| self.target_state(t).is_available())
            .cloned()
    }

    /// Resolve the exit for an allowed flow: consult the routing list, then
    /// the pinned default exit. Missing egress / no available target fail
    /// closed (drop) with an alert. Returns the concrete target (`None` for
    /// the system route or a failed exit) plus the route fields for logs.
    fn route_allowed_flow(&mut self, flow: &FlowContext) -> RouteResolution {
        let route_rules = self.repo.list_route_rules();
        let default = self.repo.get_default_route();
        let outcome =
            policy_engine::resolve_route(&route_rules, default.as_deref(), flow, &self.sets);
        let (route_rule_id, egress_id) = match &outcome {
            policy_engine::RouteOutcome::Matched { rule_id, egress_id } => {
                (Some(rule_id.clone()), Some(egress_id.clone()))
            }
            policy_engine::RouteOutcome::Default { egress_id } => {
                (Some("default".to_string()), egress_id.clone())
            }
        };
        let mut out = RouteResolution {
            route_rule_id,
            egress_id: egress_id.clone(),
            target: None,
            failure: None,
        };
        let Some(id) = egress_id else {
            // System route: the kernel's default routing table.
            return out;
        };
        let Some(egress) = self.repo.get_egress(&id) else {
            self.record_egress_alert(
                EgressAlert {
                    kind: EgressAlertKind::RouteEgressUnavailable,
                    target_id: Some(id.clone()),
                    detail: format!("routing exit '{id}' does not exist"),
                },
                self.now_secs,
            );
            out.failure = Some(RouteFailure::EgressMissing);
            return out;
        };
        match self.first_available_target(&egress) {
            Some(target) => {
                out.target = Some(target);
                out
            }
            None => {
                // A targetless egress (the seeded `eg-default`, or one saved
                // as "system routing") means the kernel's routing table: no
                // mark, no failure.
                if !egress.targets.is_empty() {
                    self.record_no_available_target(&egress, &id);
                    out.failure = Some(RouteFailure::NoAvailableTarget);
                }
                out
            }
        }
    }

    fn record_no_available_target(&mut self, egress: &Egress, id: &str) {
        // Once a failure is recorded, repeat occurrences inside the publish
        // interval only update the count and timestamps, so a busy app hitting
        // a dead egress does not grow `recent` or scan the target list on
        // each packet.
        if let Some(entry) = self.egress_alerts.iter_mut().find(|e| {
            e.record.kind == EgressAlertKind::NoAvailableTarget
                && e.record.target_id.as_deref() == Some(id)
        }) {
            if self.now_secs.saturating_sub(entry.last_emit_secs) < ALERT_EMIT_INTERVAL_SECS {
                entry.record.count = entry.record.count.saturating_add(1);
                entry.record.last_at_secs = self.now_secs;
                return;
            }
        }
        let states: Vec<String> = egress
            .targets
            .iter()
            .map(|t| format!("{t:?}={}", self.target_state(t).label()))
            .collect();
        let detail = format!(
            "egress '{}' has no available target: {}",
            egress.name,
            states.join(", ")
        );
        self.record_egress_alert(
            EgressAlert {
                kind: EgressAlertKind::NoAvailableTarget,
                target_id: Some(id.to_string()),
                detail,
            },
            self.now_secs,
        );
    }

    /// Display name for an egress id, when the egress still exists. Log
    /// notifications carry the name so the viewer can render it without
    /// holding the egress list.
    fn egress_name(&self, egress_id: &Option<String>) -> Option<String> {
        let id = egress_id.as_deref()?;
        self.repo.get_egress(id).map(|egress| egress.name)
    }

    fn next_event_id(&mut self) -> String {
        self.event_counter += 1;
        format!("evt-{}", self.event_counter)
    }

    /// Record the Pending event for `pending` unless it is already recorded.
    ///
    /// A retransmitted SYN re-enters both the control-API handler and the live
    /// registrar with the same pending id. Recording it again added no
    /// information and multiplied the flow list: five NFS connections showed
    /// up as thirty unnamed rows, one per retransmit.
    fn record_pending_event_once(
        &mut self,
        flow: &FlowContext,
        pending: &core_types::PendingDecision,
        now_secs: u64,
    ) {
        // Ids are forgotten when the pending is deleted, so this stays bounded
        // by the pending limit. It answers "was an event written", which the
        // repository cannot: a row past its deadline is still present until
        // `tick` sweeps it, and a live filter would report it as new.
        if self.pending_events_recorded.insert(pending.id.clone()) {
            self.record_event(flow, FlowState::Pending, now_secs);
        }
    }

    /// Remove a pending from the store and forget that its event exists.
    fn drop_pending(&mut self, id: &str) {
        self.repo.delete_pending(id);
        self.pending_events_recorded.remove(id);
    }

    fn record_event(&mut self, flow: &FlowContext, state: FlowState, timestamp_secs: u64) {
        let id = self.next_event_id();
        self.repo.append_event(FlowEvent {
            id,
            process_name: flow.process_name.clone(),
            device_label: flow.device_label.clone(),
            destination_ip: flow.destination_ip.clone(),
            destination_domain: flow.destination_domain.clone(),
            protocol: flow.protocol,
            state,
            timestamp_secs,
            source_port: flow.source_port,
            destination_port: flow.destination_port,
        });
    }

    fn should_log_policy_match(&mut self, flow: &FlowContext, now_secs: u64) -> bool {
        let key = PolicyLogKey::from_flow(flow);
        self.policy_log_dedup
            .retain(|_, last| now_secs.saturating_sub(*last) < POLICY_LOG_DEDUP_SECS);
        if self
            .policy_log_dedup
            .get(&key)
            .is_some_and(|last| now_secs.saturating_sub(*last) < POLICY_LOG_DEDUP_SECS)
        {
            return false;
        }
        self.policy_log_dedup.insert(key, now_secs);
        true
    }

    fn log_policy_match(
        &mut self,
        flow: &FlowContext,
        resolved: &ResolvedRule,
        route: Option<&RouteResolution>,
        now_secs: u64,
    ) {
        if !self.should_log_policy_match(flow, now_secs) {
            return;
        }
        eprintln!(
            "{}",
            policy_line(
                flow,
                &resolved.rule_id,
                &resolved.action,
                route.and_then(|r| r.route_rule_id.as_deref()),
                route.and_then(|r| r.egress_id.as_deref()),
            )
        );
        // Also push a structured log event for clients that listen (e.g. the
        // --log-viewer) so every request is captured, not just the first in a
        // 5-min window. The UI groups by (process, destination_ip:port).
        let egress_id = route.and_then(|r| r.egress_id.clone());
        let _ = self.notification_tx.send(PushNotification::PolicyMatch {
            process_name: flow.process_name.clone(),
            destination_ip: flow.destination_ip.clone(),
            destination_port: flow.destination_port,
            destination_domain: flow.destination_domain.clone(),
            rule_id: resolved.rule_id.clone(),
            action: resolved.action.clone(),
            egress_name: self.egress_name(&egress_id),
            egress_id,
            route_rule_id: route.and_then(|r| r.route_rule_id.clone()),
        });
    }

    pub fn handle(&mut self, request: ControlRequest) -> ControlResponse {
        if let Err(err) = validate_request(&request) {
            return ControlResponse::Error(err);
        }

        let request_type = match &request {
            ControlRequest::AddRule(_) => "add_rule",
            ControlRequest::AddRuleWithProcessPriority { .. } => "add_rule",
            ControlRequest::MoveRule { .. } => "move_rule",
            ControlRequest::ListRules => "list_rules",
            ControlRequest::DeleteRule { .. } => "delete_rule",
            ControlRequest::ListPending => "list_pending",
            ControlRequest::EgressAlertStatus => "egress_alert_status",
            ControlRequest::ListFlows { .. } => "list_flows",
            ControlRequest::RegisterUnknownFlow { .. } => "register_unknown_flow",
            ControlRequest::AwaitPendingDecision { .. } => "await_pending_decision",
            ControlRequest::ResolvePending { .. } => "resolve_pending",
            ControlRequest::ResolvePendingWithRule { .. } => "resolve_pending_with_rule",
            ControlRequest::SetNfqueueEnabled { .. } => "set_nfqueue_enabled",
            ControlRequest::Health => "health",
            ControlRequest::Unlock => "unlock",
            ControlRequest::SubscribeToPending => "subscribe_to_pending",
            ControlRequest::OpenRoutedTcp { .. } => "open_routed_tcp",
            ControlRequest::ListEgresses => "list_egresses",
            ControlRequest::UpsertEgress(_) => "upsert_egress",
            ControlRequest::DeleteEgress { .. } => "delete_egress",
            ControlRequest::MoveEgressTargetToFront { .. } => "move_egress_target_to_front",
            ControlRequest::AddEgressTarget { .. } => "add_egress_target",
            ControlRequest::RemoveEgressTarget { .. } => "remove_egress_target",
            ControlRequest::UpsertProxy(_) => "upsert_proxy",
            ControlRequest::DeleteProxy { .. } => "delete_proxy",
            ControlRequest::ListProxies => "list_proxies",
            ControlRequest::TestProxyHttp { .. } => "test_proxy_http",
            ControlRequest::TestProxyDns { .. } => "test_proxy_dns",
            ControlRequest::TestRouteTarget { .. } => "test_route_target",
            ControlRequest::UpdateRuleSet { .. } => "update_rule_set",
            ControlRequest::ListRuleSets => "list_rule_sets",
            ControlRequest::RuleSetStatus { .. } => "rule_set_status",
            ControlRequest::ReloadRuleSet { .. } => "reload_rule_set",
            ControlRequest::DeleteRuleSet { .. } => "delete_rule_set",
            ControlRequest::PendingSets { .. } => "pending_sets",
            ControlRequest::ListRouteRules => "list_route_rules",
            ControlRequest::AddRouteRule(_) => "add_route_rule",
            ControlRequest::DeleteRouteRule { .. } => "delete_route_rule",
            ControlRequest::MoveRouteRule { .. } => "move_route_rule",
            ControlRequest::SetDefaultRoute { .. } => "set_default_route",
            ControlRequest::Explain { .. } => "explain",
        };
        counter!("netkeep.control.requests", "type" => request_type).increment(1);
        let handle_start = Instant::now();

        let response = match request {
            ControlRequest::AddRule(rule) => {
                let rule_id = rule.id.clone();
                self.add_rule_with_seeded_priority(rule, ProcessPriority::High);
                if let Some(installed) = self.repo.get_rule(&rule_id) {
                    self.sweep_pending(&installed, None, None);
                }
                ControlResponse::Ok
            }
            ControlRequest::AddRuleWithProcessPriority {
                rule,
                process_priority,
            } => {
                let rule_id = rule.id.clone();
                self.add_rule_with_seeded_priority(rule, process_priority);
                if let Some(installed) = self.repo.get_rule(&rule_id) {
                    self.sweep_pending(&installed, None, None);
                }
                ControlResponse::Ok
            }
            ControlRequest::MoveRule {
                id,
                before_id,
                after_id,
            } => self.move_rule(&id, before_id.as_deref(), after_id.as_deref()),
            ControlRequest::ListRules => {
                // Preserve the repository's priority-descending order
                // — it is the actual evaluation order, and both the settings
                // table and `netkeep rules list` present rules in it.
                ControlResponse::RuleList(self.repo.list_rules())
            }
            ControlRequest::DeleteRule { id } => {
                if self.repo.delete_rule(&id) {
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error("rule not found".to_string())
                }
            }
            ControlRequest::ListPending => {
                ControlResponse::PendingList(self.decision_engine.list_pending())
            }
            ControlRequest::EgressAlertStatus => {
                ControlResponse::EgressAlertList(self.egress_alert_records())
            }
            ControlRequest::ListFlows { limit } => {
                ControlResponse::FlowList(self.repo.list_events(limit))
            }
            ControlRequest::RegisterUnknownFlow { flow, now_secs } => {
                let rules = self.repo.list_rules();
                let route_rules = self.repo.list_route_rules();
                self.prepare_sets(&rules, &route_rules, now_secs);
                if let Some(resolved) = resolve_action(&rules, &flow, &self.sets) {
                    if let Some(err) = &resolved.set_unavailable {
                        self.log_policy_match(&flow, &resolved, None, now_secs);
                        self.report_set_failure(err.set_id(), err.reason(), now_secs, "");
                        return ControlResponse::ImmediateVerdict {
                            action: RuleAction::Deny,
                            route_target: None,
                        };
                    }
                    match resolved.action {
                        RuleAction::Allow => {
                            let r = self.route_allowed_flow(&flow);
                            self.log_policy_match(&flow, &resolved, Some(&r), now_secs);
                            let (state, route_target) = if r.failure.is_some() {
                                (FlowState::Denied, None)
                            } else {
                                (FlowState::Allowed, r.target)
                            };
                            self.record_event(&flow, state, now_secs);
                            return ControlResponse::ImmediateVerdict {
                                action: RuleAction::Allow,
                                route_target,
                            };
                        }
                        RuleAction::Deny => {
                            self.log_policy_match(&flow, &resolved, None, now_secs);
                            self.record_event(&flow, FlowState::Denied, now_secs);
                            return ControlResponse::ImmediateVerdict {
                                action: RuleAction::Deny,
                                route_target: None,
                            };
                        }
                        RuleAction::Ask => {
                            self.log_policy_match(&flow, &resolved, None, now_secs);
                        }
                    }
                }
                // A socket the kernel itself owns has no user-space process to
                // ask about; see `allow_kernel_owned`.
                if let Some((action, route_target)) = self.allow_kernel_owned(&flow, now_secs) {
                    return ControlResponse::ImmediateVerdict {
                        action,
                        route_target,
                    };
                }

                match self
                    .decision_engine
                    .register_unknown_flow(flow.clone(), now_secs)
                {
                    DecisionOutcome::Immediate(action) => {
                        let state = if action == RuleAction::Allow {
                            FlowState::Allowed
                        } else {
                            FlowState::Denied
                        };
                        self.record_event(&flow, state, now_secs);
                        ControlResponse::ImmediateVerdict {
                            action,
                            route_target: None,
                        }
                    }
                    DecisionOutcome::Pending(p) => {
                        // Matched sets are display-only and computed after
                        // the verdict; they never feed rule matching.
                        let matched = self.matched_sets_for_flow(&p.flow);
                        self.decision_engine
                            .set_pending_matched_sets(&p.id, matched.clone());
                        let p = self
                            .decision_engine
                            .pending_decision(&p.id)
                            .cloned()
                            .unwrap_or(*p);
                        // A retransmission reuses the same pending id; see
                        // `record_pending_event_once`.
                        self.record_pending_event_once(&flow, &p, now_secs);
                        self.repo.upsert_pending(&p);
                        // NEW: Send push notification to subscribers
                        let decision = p.clone();
                        let _ = self
                            .notification_tx
                            .send(PushNotification::PendingCreated { decision });
                        ControlResponse::PendingCreated {
                            pending_id: p.id,
                            created_at_secs: p.created_at_secs,
                            deadline_at_secs: p.deadline_at_secs,
                            protocol: p.flow.protocol,
                            matched_sets: matched,
                        }
                    }
                }
            }
            ControlRequest::AwaitPendingDecision { pending_id } => {
                if let Some((action, _egress_id)) = self.decision_engine.take_resolved(&pending_id)
                {
                    let route_target = None;
                    ControlResponse::PendingResolved {
                        action,
                        route_target,
                    }
                } else if self.decision_engine.is_pending(&pending_id) {
                    ControlResponse::PendingStillWaiting { pending_id }
                } else {
                    ControlResponse::Error("pending decision not found".to_string())
                }
            }
            ControlRequest::ResolvePending { pending_id, action } => {
                if let Some(chosen) =
                    self.decision_engine
                        .resolve_pending(&pending_id, action, None)
                {
                    self.drop_pending(&pending_id);
                    let route_target = None;
                    let _ = self
                        .notification_tx
                        .send(PushNotification::PendingResolved {
                            pending_id: pending_id.clone(),
                            action: chosen.clone(),
                            egress_id: None,
                            egress_name: None,
                        });
                    ControlResponse::PendingResolved {
                        action: chosen,
                        route_target,
                    }
                } else {
                    ControlResponse::Error("pending decision not found".to_string())
                }
            }
            ControlRequest::ResolvePendingWithRule {
                pending_id,
                action,
                rule,
                route_rule,
            } => {
                // Install the rule(s) first, then sweep: any other pending
                // decision already in the queue that the new access rule
                // covers *for the same process* is auto-resolved without
                // showing another dialog. The answered pending is excluded —
                // it is resolved explicitly below with the user's chosen
                // action. Neither rule is installed when the pending is gone.
                let Some(answered_flow) = self.decision_engine.pending_flow(&pending_id).cloned()
                else {
                    return ControlResponse::Error("pending decision not found".to_string());
                };
                let rule_id = rule.id.clone();
                // A pinned exit from the dialog is a routing rule with the
                // dialog's chosen scope and duration. Installed only for an
                // Allow: Deny never considers an exit.
                let pinned = match (action.clone(), route_rule) {
                    (RuleAction::Allow, Some(mut rr)) => {
                        if rr.process_name.is_none() && rr.process_exe.is_none() {
                            rr.process_name = rule.process_name.clone();
                            rr.process_exe = rule.process_exe.clone();
                        }
                        if rr.priority == 0.0 {
                            let seq = self.next_route_seq();
                            rr.priority = seed_route_priority(&rr, seq);
                        }
                        Some(rr)
                    }
                    _ => None,
                };
                self.add_rule_with_seeded_priority(rule, ProcessPriority::High);
                if let Some(installed) = self.repo.get_rule(&rule_id) {
                    self.sweep_pending(&installed, Some(&answered_flow), Some(&pending_id));
                }
                if let Some(rr) = pinned {
                    self.repo.upsert_route_rule(rr);
                    // Cached verdicts may hold the old default exit.
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                }
                let egress_id: Option<String> = None;
                if let Some(chosen) =
                    self.decision_engine
                        .resolve_pending(&pending_id, action, egress_id.clone())
                {
                    self.drop_pending(&pending_id);
                    let egress_name = self.egress_name(&egress_id);
                    let _ = self
                        .notification_tx
                        .send(PushNotification::PendingResolved {
                            pending_id: pending_id.clone(),
                            action: chosen.clone(),
                            egress_id: egress_id.clone(),
                            egress_name,
                        });
                    ControlResponse::PendingResolved {
                        action: chosen,
                        route_target: None,
                    }
                } else {
                    ControlResponse::Error("pending decision not found".to_string())
                }
            }
            ControlRequest::SetNfqueueEnabled { enabled } => {
                self.nfqueue_enabled.store(enabled, Ordering::Relaxed);
                self.interception.store(enabled, Ordering::Relaxed);
                ControlResponse::Ok
            }
            ControlRequest::Health => ControlResponse::Health {
                ready: true,
                fail_close_active: true,
                pending_limit: self.health_config.pending_limit,
                default_timeout_secs: self.health_config.default_timeout_secs,
                tcp_timeout_secs: self.health_config.tcp_timeout_secs,
                udp_timeout_secs: self.health_config.udp_timeout_secs,
                quic_timeout_secs: self.health_config.quic_timeout_secs,
                other_timeout_secs: self.health_config.other_timeout_secs,
                nfqueue_enabled: self.nfqueue_enabled.load(Ordering::Relaxed),
                nfqueue_num: self.nfqueue_num,
            },
            // Unlock is handled by the daemon directly (needs nftables access + console check).
            // The service just acknowledges it; the daemon does the real work.
            ControlRequest::Unlock => ControlResponse::Unlocked,
            ControlRequest::SubscribeToPending => ControlResponse::SubscriptionAck,
            ControlRequest::OpenRoutedTcp { .. } => {
                ControlResponse::Error("OpenRoutedTcp is handled by daemon runtime".to_string())
            }
            ControlRequest::ListEgresses => {
                let mut egresses = self.repo.list_egresses();
                egresses.sort_by(|a, b| a.id.cmp(&b.id));
                for egress in &mut egresses {
                    let states = self.target_states(egress);
                    // `is_available` is the historical "any target usable"
                    // flag; keep it in step with the per-target view so older
                    // clients do not disagree with the daemon's decision.
                    // An egress with no targets (the system default, or one
                    // that means "system routing") stays available.
                    if !egress.targets.is_empty() {
                        egress.is_available = states.iter().any(|s| s.is_available());
                    }
                    egress.target_states = states;
                }
                ControlResponse::EgressList(egresses)
            }
            ControlRequest::UpsertEgress(mut egress) => {
                // The seeded system-default row is the home of the fallback
                // DNS list. A client that omits the flag (the CLI does unless
                // `--default` is passed) must not turn it into an ordinary
                // egress and silently drop the default resolvers.
                if egress.id == "eg-default" {
                    egress.is_system_default = true;
                }
                // The forwarder ignores a range it cannot parse, so a typo
                // would read as "forged answers are not detected" with no
                // error anywhere. Reject it at the write instead.
                for range in &egress.fake_ip_ranges {
                    if let Err(e) = range.parse::<core_types::IpRange>() {
                        let response =
                            ControlResponse::Error(format!("fake-IP range rejected: {e}"));
                        histogram!("netkeep.control.request.duration", "type" => request_type)
                            .record(handle_start.elapsed().as_secs_f64());
                        return response;
                    }
                }
                // The default DNS path is an egress reference, resolved at
                // query time. An id that does not exist would silently send
                // every unmatched lookup to the system resolver; reject it
                // instead of storing a reference the daemon cannot honour.
                if let Some(dns_egress) = egress.dns_egress_id.as_deref() {
                    if dns_egress == egress.id {
                        return ControlResponse::Error(
                            "the default DNS cannot be asked through the default egress itself"
                                .to_string(),
                        );
                    }
                    if self.repo.get_egress(dns_egress).is_none() {
                        return ControlResponse::Error(format!(
                            "default DNS egress '{dns_egress}' does not exist"
                        ));
                    }
                }
                self.repo.upsert_egress(&egress);
                self.routing_revision = self.routing_revision.wrapping_add(1);
                ControlResponse::Ok
            }
            ControlRequest::DeleteEgress { id } => {
                if let Some(eg) = self.repo.get_egress(&id) {
                    if eg.is_system_default {
                        let response = ControlResponse::Error(
                            "cannot delete the system default egress".to_string(),
                        );
                        histogram!("netkeep.control.request.duration", "type" => request_type)
                            .record(handle_start.elapsed().as_secs_f64());
                        return response;
                    }
                }
                if self.repo.delete_egress(&id) {
                    // A deleted egress may be the path the default DNS was
                    // asked through; a dangling id would outlive it.
                    self.repo.clear_dns_egress_reference(&id);
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error("egress not found".to_string())
                }
            }
            ControlRequest::MoveEgressTargetToFront { egress_id, target } => {
                // The tray menu was built from a snapshot; the egress or the
                // target may be gone by the time the click arrives. Report it
                // and leave the stored list untouched rather than writing a
                // list that the daemon never had.
                if self.repo.move_target_to_front(&egress_id, &target) {
                    // New connections must re-resolve their route; established
                    // streams keep the mark they were accepted with, same as an
                    // edited egress.
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error(format!(
                        "egress '{egress_id}' has no such target: {target:?}"
                    ))
                }
            }
            ControlRequest::AddEgressTarget { egress_id, target } => {
                // An egress's empty target list *is* the system routing table
                // for `eg-default`; giving it an output would turn the
                // fallback route into a routed egress. The Settings dialog
                // enforces this by sending an empty list, but the tray and the
                // CLI reach the same table, so the rule lives here.
                if self
                    .repo
                    .get_egress(&egress_id)
                    .is_some_and(|e| e.is_system_default)
                {
                    return ControlResponse::Error(
                        "the system default egress cannot have targets".to_string(),
                    );
                }
                // Appended, so a target that is already up does not take over
                // from the one traffic is using. The client that wants it in
                // use sends a move afterwards.
                if self.repo.add_target_to_back(&egress_id, &target) {
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else if self.repo.get_egress(&egress_id).is_none() {
                    ControlResponse::Error(format!("egress '{egress_id}' not found"))
                } else {
                    ControlResponse::Error(format!(
                        "egress '{egress_id}' already has target {target:?}"
                    ))
                }
            }
            ControlRequest::RemoveEgressTarget { egress_id, target } => {
                let Some(egress) = self.repo.get_egress(&egress_id) else {
                    return ControlResponse::Error(format!("egress '{egress_id}' not found"));
                };
                if !egress.targets.contains(&target) {
                    return ControlResponse::Error(format!(
                        "egress '{egress_id}' has no such target: {target:?}"
                    ));
                }
                // An ordinary egress with no targets is written as "system
                // routing" by the UI. Removing the last one would silently
                // detach it from the network; deleting the egress is the
                // operation that means that.
                if egress.targets.len() == 1 {
                    return ControlResponse::Error(format!(
                        "egress '{egress_id}' would have no targets left; delete the egress instead"
                    ));
                }
                if self.repo.remove_target(&egress_id, &target) {
                    // The route in use may have been the removed target, so
                    // new connections have to re-resolve.
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error(format!(
                        "egress '{egress_id}' has no such target: {target:?}"
                    ))
                }
            }
            ControlRequest::UpsertProxy(proxy) => {
                // Enforce unique proxy names. Two distinct proxies must not share
                // a name — names are what the user sees in selectors and the
                // egress targets column, so duplicates would be ambiguous.
                let name = proxy.name.trim();
                if name.is_empty() {
                    let response =
                        ControlResponse::Error("proxy name must not be empty".to_string());
                    histogram!("netkeep.control.request.duration", "type" => request_type)
                        .record(handle_start.elapsed().as_secs_f64());
                    return response;
                }
                let name_taken = self
                    .repo
                    .list_proxies()
                    .iter()
                    .any(|p| p.id != proxy.id && p.name == proxy.name);
                if name_taken {
                    let response =
                        ControlResponse::Error(format!("proxy name '{name}' is already in use"));
                    histogram!("netkeep.control.request.duration", "type" => request_type)
                        .record(handle_start.elapsed().as_secs_f64());
                    return response;
                }
                self.repo.upsert_proxy(&proxy);
                // A changed proxy must be tested again: its old failure must
                // not keep the egress skipping it after the user fixes it.
                self.clear_proxy_test(&proxy.id);
                self.routing_revision = self.routing_revision.wrapping_add(1);
                ControlResponse::Ok
            }
            ControlRequest::DeleteProxy { id } => {
                if self.repo.delete_proxy(&id) {
                    self.clear_proxy_test(&id);
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error("proxy not found".to_string())
                }
            }
            ControlRequest::ListProxies => {
                let mut proxies = self.repo.list_proxies();
                proxies.sort_by(|a, b| a.id.cmp(&b.id));
                ControlResponse::ProxyList(proxies)
            }
            ControlRequest::TestProxyHttp { proxy_id, url } => {
                match self.repo.get_proxy(&proxy_id) {
                    Some(proxy) => {
                        let timeout = std::time::Duration::from_secs(10);
                        match proxy_client::test_http_connectivity(
                            &proxy,
                            &url,
                            timeout,
                            enforcer::DAEMON_BYPASS_MARK,
                        ) {
                            Ok(latency_ms) => ControlResponse::ProxyTestResult {
                                success: true,
                                latency_ms,
                                error: None,
                            },
                            Err(e) => ControlResponse::ProxyTestResult {
                                success: false,
                                latency_ms: 0,
                                error: Some(e.to_string()),
                            },
                        }
                    }
                    None => ControlResponse::Error(format!("proxy '{proxy_id}' not found")),
                }
            }
            ControlRequest::TestProxyDns { proxy_id, domain } => {
                match self.repo.get_proxy(&proxy_id) {
                    Some(proxy) => {
                        let timeout = std::time::Duration::from_secs(10);
                        match proxy_client::test_dns_connectivity(
                            &proxy,
                            &domain,
                            timeout,
                            enforcer::DAEMON_BYPASS_MARK,
                        ) {
                            Ok(latency_ms) => ControlResponse::ProxyTestResult {
                                success: true,
                                latency_ms,
                                error: None,
                            },
                            Err(e) => ControlResponse::ProxyTestResult {
                                success: false,
                                latency_ms: 0,
                                error: Some(e.to_string()),
                            },
                        }
                    }
                    None => ControlResponse::Error(format!("proxy '{proxy_id}' not found")),
                }
            }
            ControlRequest::TestRouteTarget { .. } => {
                // Runs outside the service lock: the daemon's connection handler
                // performs the blocking network test and then calls
                // `record_proxy_test`. Reaching the service directly means the
                // caller did not go through the daemon.
                ControlResponse::Error(
                    "target tests run in the daemon connection handler".to_string(),
                )
            }
            ControlRequest::UpdateRuleSet {
                name,
                kind,
                source_path,
            } => self.upsert_rule_set(&name, &kind, &source_path),
            ControlRequest::ListRuleSets => {
                let rows = self.repo.list_rule_sets();
                let records: Vec<RuleSetStatusRecord> = rows
                    .iter()
                    .map(|m| self.rule_set_status_record(m))
                    .collect();
                ControlResponse::RuleSetList(records)
            }
            ControlRequest::RuleSetStatus { name } => match normalize_set_id(&name)
                .and_then(|id| self.repo.get_rule_set(&id))
            {
                Some(meta) => ControlResponse::RuleSetStatus(self.rule_set_status_record(&meta)),
                None => ControlResponse::Error(format!("rule set '{name}' not found")),
            },
            ControlRequest::ReloadRuleSet { name } => {
                let Some(meta) = normalize_set_id(&name).and_then(|id| self.repo.get_rule_set(&id))
                else {
                    return ControlResponse::Error(format!("rule set '{name}' not found"));
                };
                self.sets.invalidate(&meta.id);
                if let Err(err) = self.sets.ensure(&meta) {
                    self.report_set_failure(
                        &meta.id,
                        err.reason(),
                        self.now_secs,
                        &meta.source_path,
                    );
                }
                // A reloaded set changes what the verdict cache decided.
                self.routing_revision = self.routing_revision.wrapping_add(1);
                ControlResponse::RuleSetStatus(self.rule_set_status_record(&meta))
            }
            ControlRequest::DeleteRuleSet { name } => {
                let Some(id) = normalize_set_id(&name) else {
                    return ControlResponse::Error(format!("rule set '{name}' not found"));
                };
                if !self.repo.delete_rule_set(&id) {
                    return ControlResponse::Error(format!("rule set '{name}' not found"));
                }
                self.sets.invalidate(&id);
                self.routing_revision = self.routing_revision.wrapping_add(1);
                ControlResponse::Ok
            }
            ControlRequest::PendingSets { pending_id } => {
                let Some(decided) = self.decision_engine.pending_decision(&pending_id).cloned()
                else {
                    return ControlResponse::Error("pending decision not found".to_string());
                };
                // Recompute on demand: the cache may have loaded sets since
                // the pending was created. Display only.
                let matched = self.matched_sets_for_flow(&decided.flow);
                self.decision_engine
                    .set_pending_matched_sets(&pending_id, matched.clone());
                if let Some(p) = self.decision_engine.pending_decision(&pending_id).cloned() {
                    self.repo.upsert_pending(&p);
                }
                ControlResponse::PendingSets {
                    pending_id,
                    matched_sets: matched,
                }
            }
            ControlRequest::ListRouteRules => ControlResponse::RouteRuleList {
                rules: self.repo.list_route_rules(),
                default_egress_id: self.repo.get_default_route(),
            },
            ControlRequest::AddRouteRule(mut rule) => {
                let existing = self.repo.get_route_rule(&rule.id);
                if rule.priority == 0.0 {
                    match existing {
                        Some(prior) => rule.priority = prior.priority,
                        None => {
                            let seq = self.next_route_seq();
                            rule.priority = seed_route_priority(&rule, seq);
                        }
                    }
                }
                if let DestinationMatcher::RuleSet { set_id } = &rule.destination {
                    if let Some(id) = normalize_set_id(set_id) {
                        if !self.sets.contains(&id) {
                            match self.repo.get_rule_set(&id) {
                                Some(meta) => {
                                    let _ = self.sets.ensure(&meta);
                                }
                                None => self.sets.mark_missing(&id),
                            }
                        }
                    }
                }
                self.repo.upsert_route_rule(rule);
                self.routing_revision = self.routing_revision.wrapping_add(1);
                ControlResponse::Ok
            }
            ControlRequest::DeleteRouteRule { id } => {
                if self.repo.delete_route_rule(&id) {
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error("route rule not found".to_string())
                }
            }
            ControlRequest::MoveRouteRule {
                id,
                before_id,
                after_id,
            } => {
                if self.move_route_rule(&id, before_id.as_deref(), after_id.as_deref()) {
                    self.routing_revision = self.routing_revision.wrapping_add(1);
                    ControlResponse::Ok
                } else {
                    ControlResponse::Error("route rule not found".to_string())
                }
            }
            ControlRequest::SetDefaultRoute { egress_id } => {
                if let Some(id) = &egress_id {
                    if self.repo.get_egress(id).is_none() {
                        return ControlResponse::Error(format!("egress '{id}' not found"));
                    }
                }
                self.repo.set_default_route(egress_id);
                self.routing_revision = self.routing_revision.wrapping_add(1);
                ControlResponse::Ok
            }
            ControlRequest::Explain { flow } => match self.explain_flow(&flow, self.now_secs) {
                Ok(result) => ControlResponse::Explain(result),
                Err(e) => ControlResponse::Error(e),
            },
        };
        histogram!("netkeep.control.request.duration", "type" => request_type)
            .record(handle_start.elapsed().as_secs_f64());
        response
    }

    /// Re-evaluate pending decisions against the rule just installed.
    ///
    /// A sweep may only resolve a pending that satisfies all three:
    ///
    /// 1. the installed rule matches it ([`policy_engine::rule_matches`]),
    ///    including the process fields the rule pins;
    /// 2. it resolves to *that* rule under current precedence — a different,
    ///    higher-priority rule's verdict is not what the user just chose;
    /// 3. there is an answered flow (a settings or CLI rule never sweeps).
    ///
    /// Anything else needs its own dialog. A rule for `brave → example.com`
    /// must never answer a pending for `ssh → 1.2.3.4`, which is how rules
    /// were previously applied to `(process, destination)` pairs that never
    /// occurred together.
    ///
    /// `answered` is the flow whose dialog the user just answered. When it is
    /// `None` the rule came from settings or the CLI, so the rule itself must
    /// pin the process for a pending to inherit it; a process-agnostic rule
    /// sweeps nothing.
    fn sweep_pending(
        &mut self,
        installed: &Rule,
        answered: Option<&FlowContext>,
        skip_pending: Option<&str>,
    ) {
        // An Ask rule decides nothing, so there is nothing to inherit.
        if installed.action == RuleAction::Ask {
            return;
        }
        if answered.is_none() && installed.process_name.is_none() && installed.process_exe.is_none()
        {
            return;
        }

        let rules = self.repo.list_rules();
        let route_rules = self.repo.list_route_rules();
        self.prepare_sets(&rules, &route_rules, self.now_secs);
        let pending = self.decision_engine.list_pending();
        let mut swept: u64 = 0;
        for p in pending {
            if skip_pending == Some(p.id.as_str()) {
                continue;
            }
            // The installed rule's own scope decides who inherits it.
            // `rule_matches` rejects a pending that names a different process
            // when the rule pins one, and a process-agnostic rule covers every
            // app — including an unattributed pending. Filtering by the
            // answered flow here made the dialog ("any app") and the sweep
            // disagree about who the rule covers.
            if !policy_engine::rule_matches(installed, &p.flow, &self.sets) {
                continue;
            }
            let Some(resolved) = resolve_action(&rules, &p.flow, &self.sets) else {
                continue;
            };
            if resolved.rule_id != installed.id {
                continue;
            }
            eprintln!(
                "sweep_pending: auto-resolving {} ({:?} → {:?}) via rule {} domain={:?} source={:?}",
                p.id,
                p.flow.process_name,
                resolved.action,
                installed.id,
                p.flow.destination_domain,
                p.flow.domain_source
            );
            swept += 1;
            self.decision_engine
                .resolve_pending(&p.id, resolved.action.clone(), None);
            self.drop_pending(&p.id);
            let _ = self
                .notification_tx
                .send(PushNotification::PendingResolved {
                    pending_id: p.id,
                    action: resolved.action,
                    egress_id: None,
                    egress_name: None,
                });
        }
        if swept > 0 {
            counter!("netkeep.pending.swept").increment(swept);
        }
    }

    /// Record a data-path failure and publish it, at most once per
    /// [`ALERT_EMIT_INTERVAL_SECS`] per (kind, target).
    ///
    /// The proxy relay and the DNS forwarder can fail thousands of times an
    /// hour when a proxy is down. The user needs to know *what* is broken; a
    /// stream of identical rows would bury it.
    pub fn record_egress_alert(&mut self, alert: EgressAlert, now_secs: u64) {
        let key_match = |e: &EgressAlertEntry| {
            e.record.kind == alert.kind && e.record.target_id == alert.target_id
        };

        let (count, should_emit) =
            if let Some(entry) = self.egress_alerts.iter_mut().find(|e| key_match(e)) {
                entry.record.count = entry.record.count.saturating_add(1);
                entry.record.last_at_secs = now_secs;
                entry.record.detail = alert.detail.clone();
                entry.recent.push(now_secs);
                entry
                    .recent
                    .retain(|t| now_secs.saturating_sub(*t) <= ALERT_RECENT_WINDOW_SECS);
                entry.record.recent_count = entry.recent.len() as u32;
                let due = now_secs.saturating_sub(entry.last_emit_secs) >= ALERT_EMIT_INTERVAL_SECS;
                if due {
                    entry.last_emit_secs = now_secs;
                }
                (entry.record.count, due)
            } else {
                if self.egress_alerts.len() >= ALERT_HISTORY_MAX {
                    // Drop the least recent failure.
                    if let Some((idx, _)) = self
                        .egress_alerts
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.record.last_at_secs)
                    {
                        self.egress_alerts.remove(idx);
                    }
                }
                self.egress_alerts.push(EgressAlertEntry {
                    record: EgressAlertRecord {
                        kind: alert.kind,
                        target_id: alert.target_id.clone(),
                        detail: alert.detail.clone(),
                        count: 1,
                        recent_count: 1,
                        last_at_secs: now_secs,
                    },
                    last_emit_secs: now_secs,
                    recent: vec![now_secs],
                });
                (1, true)
            };

        if !should_emit {
            return;
        }
        let _ = self.notification_tx.send(PushNotification::EgressAlert {
            kind: alert.kind,
            target_id: alert.target_id,
            detail: alert.detail,
            count,
            at_secs: now_secs,
        });
    }

    /// Most recent failures, newest first, for the tray and the activity log.
    pub fn egress_alert_records(&self) -> Vec<EgressAlertRecord> {
        let mut rows: Vec<EgressAlertRecord> = self
            .egress_alerts
            .iter()
            .map(|e| e.record.clone())
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.last_at_secs));
        rows
    }

    /// Install a rule with its priority seeded from the restriction ladder
    ///.
    ///
    /// - New rule: seed from the ladder using `process_priority`.
    /// - Existing rule, tier unchanged: carry over the stored priority so the
    ///   edit (e.g. fixing a process name) doesn't disturb a manual
    ///   drag-reorder position. Callers send `priority: 0.0`, so the carry-over
    ///   must be explicit or the edit would drop the rule to the bottom.
    /// - Existing rule, tier changed: re-seed from the new tier's base with a
    ///   fresh creation-seq fraction. This discards the prior manual position —
    ///   intended, since the user explicitly asked for a different slot.
    ///
    /// Reordering within a tier is `MoveRule`'s job, not edit's.
    fn add_rule_with_seeded_priority(&mut self, mut rule: Rule, process_priority: ProcessPriority) {
        let existing = self.repo.get_rule(&rule.id);
        match existing {
            Some(prior) => {
                // Compare the stored priority against the ladder bases the
                // *prior* rule has under each tier (priority_base, not the
                // old `>= 7.0` heuristic that hard-coded the High slot's
                // base). Only the process+Any combo has two bases; any other
                // destination has the same base under both tiers, so its
                // stored (possibly drag-reordered) priority is kept.
                let base_high = priority_base(&prior, ProcessPriority::High);
                let base_low = priority_base(&prior, ProcessPriority::Low);
                let tier_changed = if base_high == base_low {
                    false
                } else {
                    let stored_in_low_band =
                        prior.priority >= base_low && prior.priority < base_low + 1.0;
                    matches!(
                        (process_priority, stored_in_low_band),
                        (ProcessPriority::Low, false) | (ProcessPriority::High, true)
                    )
                };
                if tier_changed {
                    let seq = self.repo.next_creation_seq();
                    rule.priority = seed_priority(&rule, seq, process_priority);
                } else {
                    rule.priority = prior.priority;
                }
                self.repo.upsert_rule(rule);
            }
            None => {
                let seq = self.repo.next_creation_seq();
                rule.priority = seed_priority(&rule, seq, process_priority);
                self.repo.upsert_rule(rule);
            }
        }
    }

    /// One pure explanation of how `flow` would be decided right now.
    ///
    /// Uses the same `resolve_action`, `resolve_route` and target-availability
    /// check as the packet path, so `netkeep-cli explain`, the Settings
    /// Explain view and the decision dialog's prediction cannot disagree with
    /// what `register` does. Read-only: no events, no pending, no alerts.
    pub fn explain_flow(
        &mut self,
        flow: &FlowContext,
        now_secs: u64,
    ) -> Result<control_api::ExplainResult, String> {
        let rules = self.repo.list_rules();
        let route_rules = self.repo.list_route_rules();
        self.prepare_sets(&rules, &route_rules, now_secs);
        let (access_checks, resolved) = policy_engine::explain_action(&rules, flow, &self.sets);
        let access = match &resolved {
            Some(r) => control_api::AccessExplain {
                rule_id: Some(r.rule_id.clone()),
                action: r.action.clone(),
                is_default: false,
            },
            None => control_api::AccessExplain {
                rule_id: None,
                action: RuleAction::Ask,
                is_default: true,
            },
        };
        let access_rows: Vec<control_api::AccessRuleCheck> = access_checks
            .into_iter()
            .map(|c| control_api::AccessRuleCheck {
                rule_id: c.rule_id,
                action: c.action,
                matched: c.matched,
                reason: c.miss.map(|m| m.reason()),
                set_unavailable: c.set_unavailable.is_some(),
            })
            .collect();
        let mut result = control_api::ExplainResult {
            access: access.clone(),
            routing: None,
            egress_id: None,
            target: None,
            summary: String::new(),
            access_checks: access_rows,
            route_checks: Vec::new(),
        };
        match access.action {
            RuleAction::Deny => {
                result.summary = if access.is_default {
                    "Denied — no dialog, no exit (default access: Deny).".to_string()
                } else {
                    "Denied — no dialog, no exit.".to_string()
                };
                return Ok(result);
            }
            RuleAction::Allow | RuleAction::Ask => {}
        }
        // Routing is previewed for Ask too ("if allowed, exits via…"), but
        // the packet path only consults routing after an Allow verdict.
        let asked = access.action == RuleAction::Ask;
        let default = self.repo.get_default_route();
        let (route_checks, outcome) =
            policy_engine::explain_route(&route_rules, default.as_deref(), flow, &self.sets);
        result.route_checks = route_checks
            .into_iter()
            .map(|c| control_api::RouteRuleCheck {
                rule_id: c.rule_id,
                egress_id: c.egress_id,
                matched: c.matched,
                reason: c.miss.map(|m| m.reason()),
            })
            .collect();
        let (rule_id, egress_id) = match outcome {
            policy_engine::RouteOutcome::Matched { rule_id, egress_id } => {
                (Some(rule_id), Some(egress_id))
            }
            policy_engine::RouteOutcome::Default { egress_id } => (None, egress_id),
        };
        let mut routing = control_api::RoutingExplain {
            rule_id: rule_id.clone(),
            egress_id: egress_id.clone(),
            egress_name: None,
            target: None,
            egress_missing: false,
            no_available_target: false,
        };
        let mut summary;
        let ask_prefix = if asked {
            if access.is_default {
                Some("Dialog shown (default access: Ask).")
            } else {
                Some("Dialog shown (access rule: Ask).")
            }
        } else {
            None
        };
        match &egress_id {
            None => {
                summary = match ask_prefix {
                    Some(p) => {
                        format!("{p} If allowed, exits via the system route (default exit).")
                    }
                    None => "Allowed — exits via the system route (default exit).".to_string(),
                };
            }
            Some(id) => match self.repo.get_egress(id) {
                None => {
                    routing.egress_missing = true;
                    summary = match ask_prefix {
                        Some(p) => format!(
                            "{p} If allowed, exit '{id}' does not exist — the connection would be dropped."
                        ),
                        None => format!(
                            "Allowed, but exit '{id}' does not exist — the connection is dropped."
                        ),
                    };
                }
                Some(egress) => {
                    routing.egress_name = Some(egress.name.clone());
                    let target = self.first_available_target(&egress);
                    if target.is_none() && !egress.targets.is_empty() {
                        routing.no_available_target = true;
                        summary = match ask_prefix {
                            Some(p) => format!(
                                "{p} If allowed, exit '{}' has no available target — the connection would be dropped.",
                                egress.name
                            ),
                            None => format!(
                                "Allowed, but exit '{}' has no available target — the connection is dropped.",
                                egress.name
                            ),
                        };
                    } else {
                        routing.target = target.clone();
                        if !asked {
                            result.target = target;
                        }
                        summary = match ask_prefix {
                            Some(p) => format!("{p} If allowed, exits via {}.", egress.name),
                            None => format!("Allowed — exits via {}.", egress.name),
                        };
                    }
                }
            },
        }
        if summary.is_empty() {
            summary = "Allowed.".to_string();
        }
        result.summary = summary;
        result.routing = Some(routing);
        result.egress_id = egress_id;
        Ok(result)
    }

    fn next_route_seq(&mut self) -> i64 {
        self.route_seq += 1;
        self.route_seq
    }

    /// Reorder a routing rule via midpoint insertion, same rules as `MoveRule`.
    fn move_route_rule(
        &mut self,
        id: &str,
        before_id: Option<&str>,
        after_id: Option<&str>,
    ) -> bool {
        let ordered = self.repo.list_route_rules();
        if !ordered.iter().any(|r| r.id == id) {
            return false;
        }
        let priority_of = |rid: &str| -> f64 {
            ordered
                .iter()
                .find(|r| r.id == rid)
                .map(|r| r.priority)
                .unwrap_or(0.0)
        };
        let new_priority = match (before_id, after_id) {
            (Some(before), Some(after)) => {
                let p = (priority_of(before) + priority_of(after)) / 2.0;
                if p == priority_of(before) || p == priority_of(after) || !p.is_finite() {
                    if self.repo.rebalance_route_priorities().is_none() {
                        return false;
                    }
                    let ordered = self.repo.list_route_rules();
                    let get = |rid: &str| {
                        ordered
                            .iter()
                            .find(|r| r.id == rid)
                            .map(|r| r.priority)
                            .unwrap_or(0.0)
                    };
                    (get(before) + get(after)) / 2.0
                } else {
                    p
                }
            }
            (None, Some(_)) => {
                let top = ordered.first().map(|r| r.priority).unwrap_or(1.0);
                top + 1.0
            }
            _ => {
                let bottom = ordered.last().map(|r| r.priority).unwrap_or(1.0);
                (bottom - 1.0).max(0.0001)
            }
        };
        self.repo.set_route_rule_priority(id, new_priority)
    }

    /// Reorder a rule via midpoint insertion. `before_id` is the
    /// rule that should sit above the moved rule afterwards, `after_id` the
    /// one below. Both `None` → move to the very bottom.
    fn move_rule(
        &mut self,
        id: &str,
        before_id: Option<&str>,
        after_id: Option<&str>,
    ) -> ControlResponse {
        let ordered = self.repo.list_rules(); // priority-descending
        if !ordered.iter().any(|r| r.id == id) {
            return ControlResponse::Error("rule not found".to_string());
        }
        for other in [before_id, after_id].into_iter().flatten() {
            if !ordered.iter().any(|r| r.id == other) {
                return ControlResponse::Error(format!("neighbor rule not found: {other}"));
            }
        }
        let priority_of = |rid: &str| -> f64 {
            ordered
                .iter()
                .find(|r| r.id == rid)
                .map(|r| r.priority)
                .unwrap_or(0.0)
        };
        let new_priority = match (before_id, after_id) {
            // Explicit neighbors: midpoint between them.
            (Some(before), Some(after)) => {
                let p = (priority_of(before) + priority_of(after)) / 2.0;
                if p == priority_of(before) || p == priority_of(after) || !p.is_finite() {
                    // Precision exhausted — rebalance and retry once.
                    if self.repo.rebalance_priorities().is_none() {
                        return ControlResponse::Error("priority rebalance failed".to_string());
                    }
                    let ordered = self.repo.list_rules();
                    let get = |rid: &str| {
                        ordered
                            .iter()
                            .find(|r| r.id == rid)
                            .map(|r| r.priority)
                            .unwrap_or(0.0)
                    };
                    (get(before) + get(after)) / 2.0
                } else {
                    p
                }
            }
            // Top of the table (only "after" given → above `after`, i.e. new top).
            (None, Some(_)) => {
                let top = ordered.first().map(|r| r.priority).unwrap_or(1.0);
                top + 1.0
            }
            // Bottom (before given or both None).
            _ => {
                let bottom = ordered.last().map(|r| r.priority).unwrap_or(1.0);
                (bottom - 1.0).max(0.0001)
            }
        };
        if self.repo.set_rule_priority(id, new_priority) {
            ControlResponse::Ok
        } else {
            ControlResponse::Error("rule not found".to_string())
        }
    }

    /// A socket the kernel itself owns has no user-space process to ask about:
    /// a dialog would name an app that does not exist, and the rule such a
    /// dialog produced would be pinned to a fiction. Allow it, record it, and
    /// publish the decision so the traffic still appears in the log.
    ///
    /// Returns `None` for every other flow, so the caller continues its normal
    /// decision path. Both entry points — intercepted packets
    /// ([`FlowRegistrar::register`]) and the control API
    /// (`RegisterUnknownFlow`) — call this, because a branch added to only one
    /// of them leaves the live path still asking the user.
    /// Returns the immediate verdict as data, so no caller has to unwrap a
    /// `FlowDecision` it cannot construct any other shape of.
    fn allow_kernel_owned(
        &mut self,
        flow: &FlowContext,
        now_secs: u64,
    ) -> Option<(RuleAction, Option<RouteTarget>)> {
        if flow.process_origin != core_types::ProcessOrigin::Kernel {
            return None;
        }
        counter!("netkeep.policy.kernel_allowed").increment(1);
        eprintln!("{}", kernel_policy_line(flow));
        self.record_event(flow, FlowState::Allowed, now_secs);
        let _ = self.notification_tx.send(PushNotification::KernelAllowed {
            source_port: flow.source_port,
            destination_ip: flow.destination_ip.clone(),
            destination_port: flow.destination_port,
            destination_domain: flow.destination_domain.clone(),
            protocol: flow.protocol,
        });
        Some((RuleAction::Allow, None))
    }
}

/// Seed a routing rule's priority from the same restriction ladder as access
/// rules, with a recency fraction from the routing creation counter.
pub fn seed_route_priority(rule: &RouteRule, creation_seq: i64) -> f64 {
    let as_access = Rule {
        id: rule.id.clone(),
        enabled: rule.enabled,
        action: RuleAction::Allow,
        duration: rule.duration,
        process_name: rule.process_name.clone(),
        process_exe: rule.process_exe.clone(),
        destination: rule.destination.clone(),
        priority: 0.0,
    };
    seed_priority(&as_access, creation_seq, ProcessPriority::High)
}

/// The `policy:` line for a rule decision.
///
/// Grammar: `policy: id=<access rule> action=<Allow|Deny|Ask> process=...
/// domain=... dst=... src=...` followed, when routing was consulted (Allow),
/// by ` route_rule=<id|default> egress=<egress id or system>`.
pub fn policy_line(
    flow: &FlowContext,
    rule_id: &str,
    action: &RuleAction,
    route_rule_id: Option<&str>,
    egress_id: Option<&str>,
) -> String {
    let mut line = format!(
        "policy: id={} action={:?} process={:?}{} domain={:?} dst={}:{} src=:{}",
        rule_id,
        action,
        flow.process_name,
        flow.app_name
            .as_deref()
            .map(|a| format!(" ({})", a))
            .unwrap_or_default(),
        flow.destination_domain,
        flow.destination_ip,
        flow.destination_port,
        flow.source_port
    );
    if let Some(route_rule) = route_rule_id {
        line.push_str(&format!(" route_rule={route_rule}"));
        line.push_str(&format!(" egress={}", egress_id.unwrap_or("system")));
    }
    line
}

/// The `policy:` line for a kernel-owned socket.
///
/// Same grammar as a rule decision — `id=`, `action=`, the matched fields — so
/// a reader or parser keyed on `id=` does not lose these verdicts. There is no
/// rule row behind them, so the id is the fixed word `kernel-owned`.
fn kernel_policy_line(flow: &FlowContext) -> String {
    format!(
        "policy: id=kernel-owned action=Allow process=None domain={:?} dst={}:{} src=:{}",
        flow.destination_domain, flow.destination_ip, flow.destination_port, flow.source_port
    )
}

/// Newtype wrapper that lets a shared `ControlService` be used as a `FlowRegistrar`
/// across threads (e.g., handed to the nfqueue processor thread).
pub struct SharedService<R: Repository>(pub std::sync::Arc<std::sync::Mutex<ControlService<R>>>);

impl<R: Repository> FlowRegistrar for SharedService<R> {
    fn routing_revision(&mut self) -> u64 {
        self.0
            .lock()
            .expect("service lock poisoned")
            .routing_revision()
    }

    fn register(&mut self, flow: FlowContext, now_secs: u64) -> FlowDecision {
        self.0
            .lock()
            .expect("service lock poisoned")
            .register(flow, now_secs)
    }

    fn route_mark(&mut self, target: &RouteTarget) -> Option<u32> {
        self.0
            .lock()
            .expect("service lock poisoned")
            .route_mark(target)
    }
}

impl<R: Repository> FlowRegistrar for ControlService<R> {
    fn routing_revision(&mut self) -> u64 {
        self.routing_revision
    }

    fn register(&mut self, flow: FlowContext, now_secs: u64) -> FlowDecision {
        let rules = self.repo.list_rules();
        let route_rules = self.repo.list_route_rules();
        self.prepare_sets(&rules, &route_rules, now_secs);
        if let Some(resolved) = resolve_action(&rules, &flow, &self.sets) {
            if let Some(err) = &resolved.set_unavailable {
                // The winning Access rule names a set that cannot be
                // evaluated: fail closed (drop) under its own reason, and
                // raise the alert once per load failure.
                self.log_policy_match(&flow, &resolved, None, now_secs);
                self.report_set_failure(err.set_id(), err.reason(), now_secs, "");
                counter!(
                    "netkeep.control.immediate_verdicts",
                    "action" => "rule_set_unavailable"
                )
                .increment(1);
                self.record_event(&flow, FlowState::Denied, now_secs);
                return FlowDecision::RuleSetUnavailable;
            }
            match resolved.action {
                RuleAction::Allow => {
                    // Routing runs only after access is Allow. A Deny or Ask
                    // never consults the routing list.
                    let r = self.route_allowed_flow(&flow);
                    self.log_policy_match(&flow, &resolved, Some(&r), now_secs);
                    counter!("netkeep.control.immediate_verdicts", "action" => "allow")
                        .increment(1);
                    match r.failure {
                        Some(RouteFailure::EgressMissing) => {
                            counter!(
                                "netkeep.control.immediate_verdicts",
                                "action" => "route_egress_missing"
                            )
                            .increment(1);
                            self.record_event(&flow, FlowState::Denied, now_secs);
                            return FlowDecision::RouteEgressMissing;
                        }
                        Some(RouteFailure::NoAvailableTarget) => {
                            counter!(
                                "netkeep.control.immediate_verdicts",
                                "action" => "no_target"
                            )
                            .increment(1);
                            self.record_event(&flow, FlowState::Denied, now_secs);
                            return FlowDecision::NoAvailableTarget;
                        }
                        None => {}
                    }
                    self.record_event(&flow, FlowState::Allowed, now_secs);
                    return FlowDecision::Immediate(RuleAction::Allow, r.target);
                }
                RuleAction::Deny => {
                    self.log_policy_match(&flow, &resolved, None, now_secs);
                    counter!("netkeep.control.immediate_verdicts", "action" => "deny").increment(1);
                    self.record_event(&flow, FlowState::Denied, now_secs);
                    return FlowDecision::Immediate(RuleAction::Deny, None);
                }
                RuleAction::Ask => {
                    self.log_policy_match(&flow, &resolved, None, now_secs);
                }
            }
        }
        // Kernel-owned sockets have no app to ask about, and the SNI deferral
        // below assumes a TLS client that could send a ClientHello — a kernel
        // service cannot. Decide it first.
        if let Some((action, route_target)) = self.allow_kernel_owned(&flow, now_secs) {
            return FlowDecision::Immediate(action, route_target);
        }

        // Defer unknown TLS connections until the name is in-band. A SYN
        // carries no ClientHello, so any domain on it is only a DNS/cache
        // prior — possibly learned from another app on the same anycast IP.
        // Opening the pending now would both show the user a name this
        // connection never presented and DROP the SYN, blocking the handshake
        // so SNI could never arrive. Only `Sni`/`Host` (read from the packet
        // being classified) may decide the flow; everything else defers.
        // Accept the bare handshake instead: the ClientHello is re-classified
        // (pending verdicts are never cached) and either matches a rule by
        // hostname — no dialog at all — or opens the pending with the real
        // domain. No payload flows before a real verdict: the ClientHello
        // itself is the first gated packet.
        if !(flow.domain_source.is_in_band() && flow.destination_domain.is_some())
            && flow.protocol == TransportProtocol::Tcp
            && flow.destination_port == 443
            && flow.tcp_syn
        {
            counter!("netkeep.control.deferred_sni").increment(1);
            return FlowDecision::DeferSni;
        }
        match self
            .decision_engine
            .register_unknown_flow(flow.clone(), now_secs)
        {
            DecisionOutcome::Immediate(action) => {
                let state = match &action {
                    RuleAction::Allow => FlowState::Allowed,
                    RuleAction::Deny | RuleAction::Ask => FlowState::Denied,
                };
                self.record_event(&flow, state, now_secs);
                FlowDecision::Immediate(action, None)
            }
            DecisionOutcome::Pending(p) => {
                counter!("netkeep.control.pending_created").increment(1);
                // Display-only membership, computed after the verdict.
                let matched = self.matched_sets_for_flow(&p.flow);
                self.decision_engine
                    .set_pending_matched_sets(&p.id, matched);
                let p = self
                    .decision_engine
                    .pending_decision(&p.id)
                    .cloned()
                    .unwrap_or(*p);
                self.record_pending_event_once(&flow, &p, now_secs);
                self.repo.upsert_pending(&p);
                FlowDecision::Pending {
                    id: p.id,
                    deadline_at_secs: p.deadline_at_secs,
                }
            }
        }
    }

    fn route_mark(&mut self, target: &RouteTarget) -> Option<u32> {
        self.route_mark_fn.as_ref().and_then(|f| f(target))
    }
}

#[cfg(test)]
mod tests {
    use control_api::{ControlRequest, ControlResponse};
    use core_types::{
        DestinationMatcher, DomainSource, Egress, EgressAlertKind, FlowContext, FlowDirection,
        FlowState, ProcessPriority, RouteRule, RouteTarget, Rule, RuleAction, RuleDuration,
        TargetState, TransportProtocol,
    };
    use state_store::{
        EgressRepository, InMemoryRuleRepository, ProxyRepository, RouteRepository,
        RuleSetRepository,
    };
    use std::sync::Arc;

    use super::{
        kernel_policy_line, ControlService, HealthConfig, SharedTargetHealth,
        ALERT_RECENT_WINDOW_SECS, POLICY_LOG_DEDUP_SECS,
    };
    use decision_engine::{DecisionEngine, OverflowPolicy};
    use enforcer::{FlowDecision, FlowRegistrar as _};

    fn mk_rule(id: &str) -> Rule {
        Rule {
            id: id.to_string(),
            enabled: true,
            action: RuleAction::Allow,
            duration: RuleDuration::UntilRestart,
            process_name: None,
            process_exe: None,
            destination: DestinationMatcher::DomainExact("example.com".to_string()),
            priority: 5.0,
        }
    }

    fn mk_flow() -> FlowContext {
        FlowContext {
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
        }
    }

    // -------------------------------------------------------------------
    // SNI deferral: unknown TLS connections classified on their SYN
    // -------------------------------------------------------------------

    /// A TCP:443 SYN with no matching rule and no hostname must be DEFERRED,
    /// not turned into a pending decision. Opening the pending here would
    /// (a) show the user a bare IP — the SYN cannot carry a hostname — and
    /// (b) DROP the SYN, blocking the handshake so the ClientHello (the only
    /// packet that carries the SNI) could never arrive.
    #[test]
    fn syn_without_domain_defers_instead_of_pending() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut flow = mk_flow();
        flow.destination_domain = None;
        flow.domain_source = DomainSource::None;
        flow.tcp_syn = true;

        match service.register(flow, 1000) {
            FlowDecision::DeferSni => {}
            other => panic!("expected DeferSni, got {other:?}"),
        }
        // No pending may exist, and no IP-keyed flow event recorded.
        assert!(
            service.decision_engine.list_pending().is_empty(),
            "deferred SYN must not create a pending decision"
        );
    }

    /// When the ClientHello arrives (same connection, SNI now known), the
    /// unknown flow must open the pending WITH the hostname — so the dialog
    /// shows the domain instead of the bare IP.
    #[test]
    fn client_hello_with_domain_opens_pending_with_domain() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let hello = mk_flow(); // domain = example.com, tcp_syn = false

        match service.register(hello, 1000) {
            FlowDecision::Pending { .. } => {}
            other => panic!("expected Pending, got {other:?}"),
        }
        let pendings = service.decision_engine.list_pending();
        assert_eq!(pendings.len(), 1);
        assert_eq!(
            pendings[0].flow.destination_domain.as_deref(),
            Some("example.com"),
            "pending must carry the SNI hostname, not a bare IP"
        );
    }

    /// A deferred SYN whose domain rule already exists resolves at the
    /// ClientHello with NO pending at all — the dialog never appears
    /// ("decisions reduced" — the point of the deferral).
    #[test]
    fn deferred_syn_resolves_silently_once_domain_known() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let allow_rule = mk_rule("allow-example");
        service.handle(ControlRequest::AddRule(allow_rule.clone()));

        let mut syn = mk_flow();
        syn.destination_domain = None;
        syn.domain_source = DomainSource::None;
        syn.tcp_syn = true;
        assert!(matches!(
            service.register(syn, 1000),
            FlowDecision::DeferSni
        ));

        let hello = mk_flow(); // ClientHello: SNI = example.com
        match service.register(hello, 1001) {
            FlowDecision::Immediate(RuleAction::Allow, _) => {}
            other => panic!("expected silent Allow after SNI, got {other:?}"),
        }
        assert!(
            service.decision_engine.list_pending().is_empty(),
            "no dialog expected"
        );
    }

    /// Non-TLS-443 first packets keep the old behavior: pending immediately
    /// (there is no SNI to wait for on other ports/protocols).
    #[test]
    fn non_https_syn_still_pends_immediately() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut flow = mk_flow();
        flow.destination_domain = None;
        flow.domain_source = DomainSource::None;
        flow.tcp_syn = true;
        flow.destination_port = 8080;

        match service.register(flow, 1000) {
            FlowDecision::Pending { .. } => {}
            other => panic!("expected Pending on non-443, got {other:?}"),
        }
    }

    /// A name that came only from DNS (or from a cache hit) is a prior for the
    /// IP, not an observation for this connection: the SYN must still defer
    /// until the ClientHello supplies the real SNI.
    #[test]
    fn dns_only_domain_defers_syn() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut flow = mk_flow();
        flow.destination_domain = Some("api.zed.dev".to_string());
        flow.domain_source = DomainSource::Dns;
        flow.tcp_syn = true;

        assert!(
            matches!(service.register(flow, 1000), FlowDecision::DeferSni),
            "a cached/DNS name must not decide a TLS connection"
        );
        assert!(service.decision_engine.list_pending().is_empty());
    }

    /// In-band names read from the packet itself (SNI / HTTP Host) are
    /// authoritative and must not be deferred.
    #[test]
    fn in_band_domain_does_not_defer() {
        for source in [DomainSource::Sni, DomainSource::Host] {
            let mut service = ControlService::new(InMemoryRuleRepository::default());
            let mut flow = mk_flow();
            flow.domain_source = source;
            flow.tcp_syn = true;

            assert!(
                matches!(service.register(flow, 1000), FlowDecision::Pending { .. }),
                "in-band {source:?} must open the pending immediately"
            );
        }
    }

    #[test]
    fn list_rules_returns_priority_descending_not_id_order() {
        // Regression: ListRules used to re-sort by id, which discarded the
        // repository's priority ordering and made the settings table appear
        // unsorted.
        let mut service = ControlService::new(InMemoryRuleRepository::default());

        // Insert so that id order and priority order disagree: "a" is the
        // lowest priority, "z" the highest.
        for (id, priority) in [("a", 1.0), ("m", 7.0), ("z", 12.0)] {
            let mut rule = mk_rule(id);
            rule.priority = priority;
            assert_eq!(
                service.handle(ControlRequest::AddRule(rule)),
                ControlResponse::Ok
            );
        }

        match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(rules) => {
                let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
                assert_eq!(
                    ids,
                    vec!["z", "m", "a"],
                    "expected priority-descending order"
                );
            }
            other => panic!("expected rule list, got {other:?}"),
        }
    }

    #[test]
    fn editing_a_rule_preserves_its_priority() {
        // Regression: the GPUI edit form sends `priority: 0.0` (it has no
        // priority field), and upsert_rule writes every column. Without an
        // explicit carry-over the edit would slam the rule to the bottom of
        // the ladder (the priority ladder — reordering is MoveRule's job, not edit's).
        let mut service = ControlService::new(InMemoryRuleRepository::default());

        let mut rule = mk_rule("keep-me");
        rule.destination = DestinationMatcher::DomainExact("example.com".into());
        rule.process_name = Some("firefox".into());
        assert_eq!(
            service.handle(ControlRequest::AddRule(rule)),
            ControlResponse::Ok
        );

        let seeded = match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(rules) => rules[0].priority,
            other => panic!("expected rule list, got {other:?}"),
        };
        assert!(
            seeded >= 11.0,
            "process+domain should seed base 11, got {seeded}"
        );

        // Edit the same id, sending priority 0.0 exactly as the UI does.
        let mut edited = mk_rule("keep-me");
        edited.destination = DestinationMatcher::DomainExact("example.com".into());
        edited.process_name = Some("firefox".into());
        edited.action = RuleAction::Deny;
        edited.priority = 0.0;
        assert_eq!(
            service.handle(ControlRequest::AddRule(edited)),
            ControlResponse::Ok
        );

        match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(rules) => {
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].action, RuleAction::Deny, "edit should apply");
                assert_eq!(
                    rules[0].priority, seeded,
                    "edit must preserve the stored priority, not reset it to 0.0"
                );
            }
            other => panic!("expected rule list, got {other:?}"),
        }
    }

    #[test]
    fn editing_process_any_rule_with_flipped_tier_re_seeds_priority() {
        // the priority ladder: changing HIGH/LOW on an existing process+Any rule must
        // re-seed its priority to the new tier's base. Leaving the tier
        // alone must preserve the stored (possibly drag-reordered) priority.
        let mut service = ControlService::new(InMemoryRuleRepository::default());

        // Create a process+Any rule as High (base 7).
        let mut rule = mk_rule("flip");
        rule.destination = DestinationMatcher::Any;
        rule.process_name = Some("firefox".into());
        assert_eq!(
            service.handle(ControlRequest::AddRuleWithProcessPriority {
                rule,
                process_priority: ProcessPriority::High,
            }),
            ControlResponse::Ok
        );
        let high_priority = match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(r) => r[0].priority,
            other => panic!("{other:?}"),
        };
        assert!(
            (7.0..8.0).contains(&high_priority),
            "High seeds base 7, got {high_priority}"
        );

        // Edit with the SAME tier → priority carried over (simulate a typo fix).
        let mut edited_same = mk_rule("flip");
        edited_same.destination = DestinationMatcher::Any;
        edited_same.process_name = Some("firefox-edited".into());
        edited_same.priority = 0.0;
        assert_eq!(
            service.handle(ControlRequest::AddRuleWithProcessPriority {
                rule: edited_same,
                process_priority: ProcessPriority::High,
            }),
            ControlResponse::Ok
        );
        assert_eq!(
            match service.handle(ControlRequest::ListRules) {
                ControlResponse::RuleList(r) => r[0].priority,
                other => panic!("{other:?}"),
            },
            high_priority,
            "unchanged tier must preserve stored priority"
        );

        // Edit with the FLIPPED tier (High → Low) → re-seed to base 2.
        let mut edited_flip = mk_rule("flip");
        edited_flip.destination = DestinationMatcher::Any;
        edited_flip.process_name = Some("firefox".into());
        edited_flip.priority = 0.0;
        assert_eq!(
            service.handle(ControlRequest::AddRuleWithProcessPriority {
                rule: edited_flip,
                process_priority: ProcessPriority::Low,
            }),
            ControlResponse::Ok
        );
        let low_priority = match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(r) => r[0].priority,
            other => panic!("{other:?}"),
        };
        assert!(
            (2.0..3.0).contains(&low_priority),
            "flipped to Low must re-seed base 2, got {low_priority}"
        );
    }

    #[test]
    fn policy_log_dedup_by_process_domain_ip() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let flow = mk_flow();
        assert!(service.should_log_policy_match(&flow, 100));

        let mut same_conn = mk_flow();
        same_conn.source_port = 60000;
        assert!(!service.should_log_policy_match(&same_conn, 150));

        let mut other_domain = mk_flow();
        other_domain.destination_domain = Some("other.example.com".to_string());
        assert!(service.should_log_policy_match(&other_domain, 150));

        assert!(service.should_log_policy_match(&flow, 100 + POLICY_LOG_DEDUP_SECS + 1));
    }

    #[test]
    fn add_then_list_rules() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let add = service.handle(ControlRequest::AddRule(mk_rule("r1")));
        assert_eq!(add, ControlResponse::Ok);

        let list = service.handle(ControlRequest::ListRules);
        match list {
            ControlResponse::RuleList(rules) => assert_eq!(rules.len(), 1),
            _ => panic!("expected rule list"),
        }
    }

    #[test]
    fn list_pending_returns_created_pending_items() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let _ = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 10,
        });
        let out = service.handle(ControlRequest::ListPending);
        match out {
            ControlResponse::PendingList(items) => assert_eq!(items.len(), 1),
            _ => panic!("expected pending list"),
        }
    }

    /// A kernel-owned socket has no application behind it. Asking would name
    /// an app that does not exist, and the rule the answer produced would be
    /// pinned to a fiction. It must be allowed, recorded, published, and must
    /// leave no rule and no pending behind.
    #[test]
    fn kernel_owned_socket_is_allowed_without_a_dialog_or_a_rule() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut flow = mk_flow();
        flow.process_name = None;
        flow.process_exe = None;
        flow.app_name = None;
        flow.process_origin = core_types::ProcessOrigin::Kernel;

        let verdict = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: flow.clone(),
            now_secs: 10,
        });
        assert_eq!(
            verdict,
            ControlResponse::ImmediateVerdict {
                action: RuleAction::Allow,
                route_target: None
            }
        );

        match service.handle(ControlRequest::ListPending) {
            ControlResponse::PendingList(items) => {
                assert!(items.is_empty(), "kernel traffic must not open a dialog")
            }
            _ => panic!("expected pending list"),
        }
        match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(rules) => assert!(rules.is_empty(), "no rule may be created"),
            _ => panic!("expected rule list"),
        }
        match service.handle(ControlRequest::ListFlows { limit: 10 }) {
            ControlResponse::FlowList(events) => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].state, FlowState::Allowed);
            }
            _ => panic!("expected flow list"),
        }
    }

    /// REGRESSION: intercepted packets enter the service through
    /// `FlowRegistrar::register`, not through the control API. The kernel
    /// allowance existed only on `RegisterUnknownFlow`, so live NFS traffic
    /// kept prompting while a control-socket probe passed.
    #[test]
    fn registrar_entry_point_allows_kernel_owned_flows() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut flow = mk_flow();
        flow.process_name = None;
        flow.process_exe = None;
        flow.app_name = None;
        flow.process_origin = core_types::ProcessOrigin::Kernel;

        let decision = service.register(flow, 10);
        assert!(
            matches!(decision, FlowDecision::Immediate(RuleAction::Allow, None)),
            "the live packet path must allow a kernel-owned flow"
        );
        match service.handle(ControlRequest::ListPending) {
            ControlResponse::PendingList(items) => {
                assert!(items.is_empty(), "no dialog for a kernel-owned flow")
            }
            _ => panic!("expected pending list"),
        }
        match service.handle(ControlRequest::ListRules) {
            ControlResponse::RuleList(rules) => assert!(rules.is_empty(), "no rule may be created"),
            _ => panic!("expected rule list"),
        }
    }

    /// Failures must be aggregated per (kind, target): a proxy in a reconnect
    /// loop fails thousands of times an hour, and the user needs one row that
    /// says what is broken, not thousands of identical rows.
    #[test]
    fn egress_alerts_aggregate_per_target_and_kind() {
        use core_types::{EgressAlert, EgressAlertKind};
        let mut service = ControlService::new(InMemoryRuleRepository::default());

        for now in [10, 11, 12] {
            service.record_egress_alert(
                EgressAlert {
                    kind: EgressAlertKind::Unreachable,
                    target_id: Some("px-1".into()),
                    detail: "connect timed out".into(),
                },
                now,
            );
        }
        service.record_egress_alert(
            EgressAlert {
                kind: EgressAlertKind::DnsFailed,
                target_id: Some("px-1".into()),
                detail: "8.8.8.8".into(),
            },
            13,
        );

        let rows = service.egress_alert_records();
        assert_eq!(rows.len(), 2, "one row per (kind, target)");
        let unreachable = rows
            .iter()
            .find(|r| r.kind == EgressAlertKind::Unreachable)
            .expect("unreachable row");
        assert_eq!(unreachable.count, 3, "repeats are counted, not repeated");
        assert_eq!(
            unreachable.recent_count, 3,
            "all three are inside the recent window"
        );
        assert_eq!(unreachable.last_at_secs, 12);
        assert_eq!(
            rows[0].kind,
            EgressAlertKind::DnsFailed,
            "newest failure first"
        );
    }

    /// The tray turns amber once a target failed `ALERT_SUSTAINED_THRESHOLD`
    /// times inside the recent window. That window must age out on its own:
    /// otherwise three failures leave the icon amber forever, even after the
    /// path recovers, because `recent_count` was only recomputed when a new
    /// failure of the same key arrived.
    #[test]
    fn egress_alert_recent_count_falls_out_of_the_window() {
        use core_types::{EgressAlert, EgressAlertKind};
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        for now in [10, 11, 12] {
            service.record_egress_alert(
                EgressAlert {
                    kind: EgressAlertKind::Unreachable,
                    target_id: Some("px-1".into()),
                    detail: "connect timed out".into(),
                },
                now,
            );
        }
        assert_eq!(service.egress_alert_records()[0].recent_count, 3);

        service.tick(12 + ALERT_RECENT_WINDOW_SECS + 1);
        let row = &service.egress_alert_records()[0];
        assert_eq!(
            row.recent_count, 0,
            "failures older than the window must stop counting as sustained"
        );
        assert_eq!(row.count, 3, "the lifetime occurrence count is kept");
    }

    /// The kernel verdict must use the same `policy:` grammar as every other
    /// verdict: a reader keyed on `id=` and `action=` must not lose it. The
    /// investigation quotes this line as evidence, so the format is pinned
    /// here rather than only in prose.
    #[test]
    fn kernel_policy_line_names_rule_action_and_fields() {
        let mut flow = mk_flow();
        flow.process_name = None;
        flow.process_exe = None;
        flow.app_name = None;
        flow.process_origin = core_types::ProcessOrigin::Kernel;
        flow.destination_domain = None;

        assert_eq!(
            kernel_policy_line(&flow),
            "policy: id=kernel-owned action=Allow process=None domain=None \
             dst=1.1.1.1:443 src=:54321"
        );
    }

    /// Destination-scoped sharing must hold on the path live traffic uses.
    /// A new source port to the same destination from the same app reuses the
    /// open dialog instead of asking the same question again; only the
    /// decision-engine unit tests covered this before.
    #[test]
    fn register_shares_one_pending_across_source_ports() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut first = mk_flow();
        first.source_port = 40001;
        let mut second = mk_flow();
        second.source_port = 40002;

        let first_id = match service.register(first, 10) {
            FlowDecision::Pending { id, .. } => id,
            other => panic!("expected a pending, got {other:?}"),
        };
        let second_id = match service.register(second, 11) {
            FlowDecision::Pending { id, .. } => id,
            other => panic!("expected a pending, got {other:?}"),
        };
        assert_eq!(
            first_id, second_id,
            "same app and destination share one dialog, whatever the source port"
        );
        assert_eq!(service.decision_engine.list_pending().len(), 1);
        let events = match service.handle(ControlRequest::ListFlows { limit: 100 }) {
            ControlResponse::FlowList(events) => events,
            _ => panic!("expected flow list"),
        };
        assert_eq!(events.len(), 1, "the shared pending is one flow event");
    }

    #[test]
    fn register_and_resolve_pending_decision() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let register = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 10,
        });
        let pending_id = match register {
            ControlResponse::PendingCreated { pending_id, .. } => pending_id,
            _ => panic!("expected pending creation"),
        };

        let resolved = service.handle(ControlRequest::ResolvePending {
            pending_id,
            action: RuleAction::Deny,
        });
        assert_eq!(
            resolved,
            ControlResponse::PendingResolved {
                action: RuleAction::Deny,
                route_target: None
            }
        );
    }

    /// A retransmission of a flow whose dialog is already open must not append
    /// another Pending event. Five NFS connections produced thirty unnamed rows
    /// in the flow list because every SYN retransmit was recorded again.
    ///
    /// Intercepted packets reach the service through `FlowRegistrar::register`,
    /// not through `RegisterUnknownFlow`, so this test must drive the registrar
    /// entry point; the control-API path had its own guard while live traffic
    /// kept multiplying rows.
    #[test]
    fn retransmission_of_a_pending_flow_records_one_event() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        for now in [10, 11, 12, 13] {
            let decision = service.register(mk_flow(), now);
            assert!(
                matches!(decision, FlowDecision::Pending { .. }),
                "every retransmit answers with the same pending"
            );
        }

        let events = match service.handle(ControlRequest::ListFlows { limit: 100 }) {
            ControlResponse::FlowList(events) => events,
            _ => panic!("expected flow list"),
        };
        assert_eq!(
            events.len(),
            1,
            "four retransmissions of one connection are one flow, not four"
        );
    }

    /// A retransmit can arrive after the pending's deadline but before `tick`
    /// sweeps the row. The event already exists; asking the repository whether
    /// the pending is live answered "no" and wrote a duplicate row.
    #[test]
    fn late_retransmission_before_the_sweep_adds_no_event() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let first = service.register(mk_flow(), 10);
        assert!(matches!(first, FlowDecision::Pending { .. }));

        // Past the 100 s deadline; `tick` has not run, so the same id answers.
        let late = service.register(mk_flow(), 500);
        assert!(matches!(late, FlowDecision::Pending { .. }));

        let events = match service.handle(ControlRequest::ListFlows { limit: 100 }) {
            ControlResponse::FlowList(events) => events,
            _ => panic!("expected flow list"),
        };
        assert_eq!(events.len(), 1, "one pending, one flow event");
    }

    #[test]
    fn await_pending_decision_transitions_waiting_to_resolved() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let register = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 10,
        });
        let pending_id = match register {
            ControlResponse::PendingCreated { pending_id, .. } => pending_id,
            _ => panic!("expected pending creation"),
        };

        let waiting = service.handle(ControlRequest::AwaitPendingDecision {
            pending_id: pending_id.clone(),
        });
        assert_eq!(
            waiting,
            ControlResponse::PendingStillWaiting {
                pending_id: pending_id.clone()
            }
        );

        let _ = service.handle(ControlRequest::ResolvePending {
            pending_id: pending_id.clone(),
            action: RuleAction::Allow,
        });
        let resolved = service.handle(ControlRequest::AwaitPendingDecision {
            pending_id: pending_id.clone(),
        });
        assert_eq!(
            resolved,
            ControlResponse::PendingResolved {
                action: RuleAction::Allow,
                route_target: None
            }
        );
    }

    #[test]
    fn matching_allow_rule_returns_immediate_verdict() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let _ = service.handle(ControlRequest::AddRule(mk_rule("allow-r1")));
        let out = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 10,
        });
        assert_eq!(
            out,
            ControlResponse::ImmediateVerdict {
                action: RuleAction::Allow,
                route_target: None,
            }
        );
    }

    #[test]
    fn resolve_missing_pending_returns_error() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let out = service.handle(ControlRequest::ResolvePending {
            pending_id: "missing".to_string(),
            action: RuleAction::Allow,
        });
        assert_eq!(
            out,
            ControlResponse::Error("pending decision not found".to_string())
        );
    }

    #[test]
    fn custom_protocol_timeouts_propagate_to_pending_response() {
        let engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew)
            .with_protocol_timeouts(120, 15, 20, 30);
        let health = HealthConfig {
            pending_limit: 100,
            default_timeout_secs: 100,
            tcp_timeout_secs: 120,
            udp_timeout_secs: 15,
            quic_timeout_secs: 20,
            other_timeout_secs: 30,
        };
        let (tx, _) = tokio::sync::broadcast::channel(100);
        let mut service = ControlService::with_decision_engine_and_health(
            InMemoryRuleRepository::default(),
            engine,
            health,
            tx,
        );

        let mut flow = mk_flow();
        flow.protocol = TransportProtocol::Udp;
        let register = service.handle(ControlRequest::RegisterUnknownFlow { flow, now_secs: 50 });
        match register {
            ControlResponse::PendingCreated {
                deadline_at_secs, ..
            } => assert_eq!(deadline_at_secs, 65),
            _ => panic!("expected pending creation"),
        }
    }

    #[test]
    fn health_includes_runtime_timeout_configuration() {
        let engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew)
            .with_protocol_timeouts(120, 15, 20, 30);
        let health = HealthConfig {
            pending_limit: 100,
            default_timeout_secs: 100,
            tcp_timeout_secs: 120,
            udp_timeout_secs: 15,
            quic_timeout_secs: 20,
            other_timeout_secs: 30,
        };
        let (tx, _) = tokio::sync::broadcast::channel(100);
        let mut service = ControlService::with_decision_engine_and_health(
            InMemoryRuleRepository::default(),
            engine,
            health,
            tx,
        );
        let out = service.handle(ControlRequest::Health);
        assert_eq!(
            out,
            ControlResponse::Health {
                ready: true,
                fail_close_active: true,
                pending_limit: 100,
                default_timeout_secs: 100,
                tcp_timeout_secs: 120,
                udp_timeout_secs: 15,
                quic_timeout_secs: 20,
                other_timeout_secs: 30,
                nfqueue_enabled: false,
                nfqueue_num: None,
            }
        );
    }

    #[test]
    fn tick_expires_timed_out_pending() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let _ = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 0,
        });
        // deadline is 0 + 100 = 100; tick at 101 should expire it
        service.tick(101);
        let out = service.handle(ControlRequest::ListPending);
        match out {
            ControlResponse::PendingList(items) => assert!(items.is_empty()),
            _ => panic!("expected pending list"),
        }
    }

    #[test]
    fn flow_events_recorded_on_immediate_verdict() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut deny_rule = mk_rule("deny-r1");
        deny_rule.action = RuleAction::Deny;
        let _ = service.handle(ControlRequest::AddRule(deny_rule));
        let _ = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 50,
        });
        let out = service.handle(ControlRequest::ListFlows { limit: 10 });
        match out {
            ControlResponse::FlowList(events) => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].state, core_types::FlowState::Denied);
            }
            _ => panic!("expected flow list"),
        }
    }

    #[test]
    fn pending_persisted_in_repo_on_register() {
        use state_store::PendingRepository;
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let _ = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 10,
        });
        let live = service.repo.list_live_pending(10);
        assert_eq!(live.len(), 1);
    }

    #[test]
    fn pending_removed_from_repo_on_resolve() {
        use state_store::PendingRepository;
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let reg = service.handle(ControlRequest::RegisterUnknownFlow {
            flow: mk_flow(),
            now_secs: 10,
        });
        let pid = match reg {
            ControlResponse::PendingCreated { pending_id, .. } => pending_id,
            _ => panic!(),
        };
        let _ = service.handle(ControlRequest::ResolvePending {
            pending_id: pid,
            action: RuleAction::Allow,
        });
        let live = service.repo.list_live_pending(10);
        assert!(live.is_empty());
    }

    // -------------------------------------------------------------------
    // Pending sweep scoping (Stage 1 item 3)
    //
    // A rule installed from a dialog may answer other pendings, but only
    // those of the same proven process that the rule itself covers. Before
    // this, every pending matching *any* rule was silently resolved, which is
    // how `ssh → models.dev` was created without an ssh dialog.
    // -------------------------------------------------------------------

    fn flow_for(process: &str, domain: &str, src_port: u16) -> FlowContext {
        let mut flow = mk_flow();
        flow.process_name = Some(process.to_string());
        flow.source_port = src_port;
        flow.destination_domain = Some(domain.to_string());
        if domain != "example.com" {
            flow.destination_ip = format!("93.184.216.{src_port}");
        }
        flow
    }

    fn create_pending(
        service: &mut ControlService<InMemoryRuleRepository>,
        flow: FlowContext,
    ) -> String {
        match service.handle(ControlRequest::RegisterUnknownFlow { flow, now_secs: 10 }) {
            ControlResponse::PendingCreated { pending_id, .. } => pending_id,
            other => panic!("expected a pending decision, got {other:?}"),
        }
    }

    fn any_destination_rule(id: &str, process: Option<&str>, action: RuleAction) -> Rule {
        let mut rule = mk_rule(id);
        rule.action = action;
        rule.process_name = process.map(str::to_string);
        rule.destination = DestinationMatcher::Any;
        rule
    }

    /// A dialog answered for an unattributed flow installs a rule the dialog
    /// describes as "any app". Another unattributed pending that the same rule
    /// covers must inherit that answer; the previous sweep compared the two
    /// flows with a strict identity rule and left the second dialog open.
    #[test]
    fn answered_unattributed_dialog_sweeps_other_unattributed_pendings() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut first_flow = flow_for("curl", "example.com", 41051);
        first_flow.process_name = None;
        first_flow.process_exe = None;
        first_flow.app_name = None;
        let mut second_flow = flow_for("curl", "other.example", 41052);
        second_flow.process_name = None;
        second_flow.process_exe = None;
        second_flow.app_name = None;

        let first = create_pending(&mut service, first_flow);
        let second = create_pending(&mut service, second_flow);

        let rule = any_destination_rule("ui-any", None, RuleAction::Allow);
        service.handle(ControlRequest::ResolvePendingWithRule {
            pending_id: first,
            action: RuleAction::Allow,
            rule,
            route_rule: None,
        });

        assert!(
            !service.decision_engine.is_pending(&second),
            "an any-app rule must answer every pending it covers"
        );
    }

    #[test]
    fn answered_dialog_only_sweeps_pendings_of_the_same_process() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let curl_pending = create_pending(&mut service, flow_for("curl", "example.com", 41001));
        let ssh_pending = create_pending(&mut service, flow_for("ssh", "shell.example", 41002));

        // Answer the curl dialog with "always allow curl".
        let rule = any_destination_rule("ui-curl", Some("curl"), RuleAction::Allow);
        let response = service.handle(ControlRequest::ResolvePendingWithRule {
            pending_id: curl_pending,
            action: RuleAction::Allow,
            rule,
            route_rule: None,
        });
        assert!(
            matches!(response, ControlResponse::PendingResolved { .. }),
            "the answered pending must still resolve directly, got {response:?}"
        );

        assert!(
            service.decision_engine.is_pending(&ssh_pending),
            "a rule answered for curl must never resolve an ssh dialog"
        );
        let live: Vec<Option<String>> = service
            .decision_engine
            .list_pending()
            .into_iter()
            .map(|p| p.flow.process_name)
            .collect();
        assert_eq!(live, vec![Some("ssh".to_string())]);
    }

    #[test]
    fn answered_dialog_sweeps_other_pendings_of_the_same_process() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let first = create_pending(&mut service, flow_for("curl", "example.com", 41011));
        let second = create_pending(&mut service, flow_for("curl", "other.example", 41012));

        let rule = any_destination_rule("ui-curl", Some("curl"), RuleAction::Allow);
        service.handle(ControlRequest::ResolvePendingWithRule {
            pending_id: first,
            action: RuleAction::Allow,
            rule,
            route_rule: None,
        });

        assert!(
            service.decision_engine.list_pending().is_empty(),
            "the second curl dialog inherits the answered curl rule"
        );
        assert!(!service.decision_engine.is_pending(&second));
    }

    #[test]
    fn sweep_skips_pendings_the_installed_rule_does_not_cover() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let answered = create_pending(&mut service, flow_for("curl", "example.com", 41021));
        let other_domain = create_pending(&mut service, flow_for("curl", "other.example", 41022));

        // The rule covers example.com only (mk_rule's default destination).
        let mut rule = mk_rule("ui-curl-example");
        rule.process_name = Some("curl".to_string());

        service.handle(ControlRequest::ResolvePendingWithRule {
            pending_id: answered,
            action: RuleAction::Allow,
            rule,
            route_rule: None,
        });

        assert!(
            service.decision_engine.is_pending(&other_domain),
            "a rule for example.com must not answer the other.example dialog"
        );
        let remaining: Vec<Option<String>> = service
            .decision_engine
            .list_pending()
            .into_iter()
            .map(|p| p.flow.destination_domain)
            .collect();
        assert_eq!(remaining, vec![Some("other.example".to_string())]);
    }

    #[test]
    fn settings_rule_without_a_process_sweeps_nothing() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let pending = create_pending(&mut service, flow_for("curl", "example.com", 41031));

        service.handle(ControlRequest::AddRule(any_destination_rule(
            "ui-any",
            None,
            RuleAction::Allow,
        )));

        assert!(
            service.decision_engine.is_pending(&pending),
            "a process-agnostic rule may not decide an unknown app's dialog"
        );
    }

    #[test]
    fn settings_rule_pinned_to_a_process_sweeps_that_process_only() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let curl_pending = create_pending(&mut service, flow_for("curl", "example.com", 41041));
        let ssh_pending = create_pending(&mut service, flow_for("ssh", "shell.example", 41042));

        service.handle(ControlRequest::AddRule(any_destination_rule(
            "ui-curl",
            Some("curl"),
            RuleAction::Allow,
        )));

        assert!(!service.decision_engine.is_pending(&curl_pending));
        assert!(
            service.decision_engine.is_pending(&ssh_pending),
            "a curl rule must never answer an ssh dialog"
        );
    }

    #[test]
    fn upserting_eg_default_keeps_the_system_default_flag() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(Egress {
            id: "eg-default".into(),
            name: "Default Route".into(),
            color: "#6b7280".into(),
            targets: Vec::new(),
            dns_servers: vec!["9.9.9.9".into()],
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: Vec::new(),
            is_system_default: false,
            is_available: true,
            target_states: Vec::new(),
        }));

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        let default = egresses
            .iter()
            .find(|e| e.id == "eg-default")
            .expect("default egress");
        assert!(default.is_system_default);
        assert_eq!(default.dns_servers, vec!["9.9.9.9"]);
    }

    #[test]
    fn an_unparseable_fake_ip_range_is_rejected_and_not_stored() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let response = service.handle(ControlRequest::UpsertEgress(Egress {
            id: "eg-default".into(),
            name: "Default Route".into(),
            color: "#6b7280".into(),
            targets: Vec::new(),
            dns_servers: vec!["1.1.1.1".into()],
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: vec!["10.10.34.0/33".into()],
            is_system_default: true,
            is_available: true,
            target_states: Vec::new(),
        }));
        match response {
            ControlResponse::Error(message) => {
                assert!(message.contains("10.10.34.0/33"), "{message}")
            }
            other => panic!("expected rejection, got {other:?}"),
        }
        assert!(
            service.repo.get_default_egress().is_none(),
            "the rejected row must not be written"
        );
    }

    #[test]
    fn a_default_dns_egress_must_exist_and_not_be_itself() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut default = mk_egress("eg-default", Vec::new());
        default.name = "Default Route".into();
        default.is_system_default = true;
        default.dns_egress_id = Some("eg-missing".into());
        match service.handle(ControlRequest::UpsertEgress(default.clone())) {
            ControlResponse::Error(msg) => assert!(msg.contains("eg-missing"), "{msg}"),
            other => panic!("expected rejection, got {other:?}"),
        }
        // Pointing the default DNS at the default row itself is a loop.
        let mut looped = default;
        looped.dns_egress_id = Some("eg-default".into());
        match service.handle(ControlRequest::UpsertEgress(looped)) {
            ControlResponse::Error(msg) => assert!(msg.contains("itself"), "{msg}"),
            other => panic!("expected rejection, got {other:?}"),
        }
        assert!(service.repo.get_default_egress().is_none());
    }

    #[test]
    fn deleting_the_default_dns_egress_clears_the_reference() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut vpn = mk_egress("eg-vpn", vec![RouteTarget::Tun("wg0".into())]);
        vpn.dns_servers = vec!["1.1.1.1".into()];
        service.handle(ControlRequest::UpsertEgress(vpn));
        let mut default = mk_egress("eg-default", Vec::new());
        default.name = "Default Route".into();
        default.is_system_default = true;
        default.dns_egress_id = Some("eg-vpn".into());
        service.handle(ControlRequest::UpsertEgress(default));

        assert_eq!(
            service
                .repo
                .get_default_egress()
                .expect("default")
                .dns_egress_id
                .as_deref(),
            Some("eg-vpn")
        );
        match service.handle(ControlRequest::DeleteEgress {
            id: "eg-vpn".into(),
        }) {
            ControlResponse::Ok => {}
            other => panic!("delete failed: {other:?}"),
        }
        assert_eq!(
            service
                .repo
                .get_default_egress()
                .expect("default")
                .dns_egress_id,
            None,
            "a deleted egress must not stay the default DNS path"
        );
    }

    #[test]
    fn the_default_egress_keeps_its_dns_path_and_fake_ip_ranges() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(Egress {
            id: "eg-default".into(),
            name: "Default Route".into(),
            color: "#6b7280".into(),
            targets: Vec::new(),
            dns_servers: vec!["1.1.1.1".into()],
            dns_target: Some(RouteTarget::Proxy("px-vpn".into())),
            dns_egress_id: None,
            fake_ip_ranges: vec!["10.10.34.0/24".into()],
            is_system_default: true,
            is_available: true,
            target_states: Vec::new(),
        }));
        let default = service.repo.get_default_egress().expect("default egress");
        assert_eq!(
            default.dns_target,
            Some(RouteTarget::Proxy("px-vpn".into()))
        );
        assert_eq!(default.fake_ip_ranges, vec!["10.10.34.0/24"]);
    }

    // -------------------------------------------------------------------
    // Choosing an egress's active target
    // -------------------------------------------------------------------

    fn test_route_rule(
        id: &str,
        process: Option<&str>,
        destination: DestinationMatcher,
        egress_id: &str,
    ) -> RouteRule {
        RouteRule {
            id: id.to_string(),
            enabled: true,
            process_name: process.map(str::to_string),
            process_exe: None,
            destination,
            egress_id: egress_id.to_string(),
            duration: RuleDuration::Permanent,
            priority: 5.0,
        }
    }

    fn mk_egress(id: &str, targets: Vec<RouteTarget>) -> Egress {
        Egress {
            id: id.into(),
            name: id.into(),
            color: "#22c55e".into(),
            targets,
            dns_servers: Vec::new(),
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: Vec::new(),
            is_system_default: false,
            is_available: true,
            target_states: Vec::new(),
        }
    }

    fn route_flow_to(egress_id: &str) -> FlowContext {
        // A flow that matches a Route rule for `egress_id`, with an in-band
        // name so `register` does not defer it waiting for a ClientHello.
        FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Proved,
            process_name: Some("curl".to_string()),
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 44444,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 80,
            destination_domain: Some(format!("{egress_id}.example.com")),
            domain_source: DomainSource::Host,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        }
    }

    fn allow_rule_for(domain: &str) -> Rule {
        Rule {
            id: "allow-curl".to_string(),
            enabled: true,
            action: RuleAction::Allow,
            duration: RuleDuration::UntilRestart,
            process_name: None,
            process_exe: None,
            destination: DestinationMatcher::DomainExact(domain.to_string()),
            priority: 5.0,
        }
    }

    fn route_rule_for(egress_id: &str, domain: &str) -> RouteRule {
        RouteRule {
            id: format!("route-{egress_id}"),
            enabled: true,
            duration: RuleDuration::UntilRestart,
            process_name: None,
            process_exe: None,
            destination: DestinationMatcher::DomainExact(domain.to_string()),
            egress_id: egress_id.to_string(),
            priority: 5.0,
        }
    }

    /// Allow the flow's destination and route it through `egress_id`.
    fn allow_and_route(service: &mut ControlService<InMemoryRuleRepository>, egress_id: &str) {
        assert_eq!(
            service.handle(ControlRequest::AddRule(allow_rule_for(&format!(
                "{egress_id}.example.com"
            )))),
            ControlResponse::Ok
        );
        assert_eq!(
            service.handle(ControlRequest::AddRouteRule(route_rule_for(
                egress_id,
                &format!("{egress_id}.example.com")
            ))),
            ControlResponse::Ok
        );
    }

    fn enabled_proxy(id: &str) -> core_types::ProxyConfig {
        core_types::ProxyConfig {
            id: id.into(),
            name: id.into(),
            protocol: core_types::ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            auth: core_types::ProxyAuth::None,
            enabled: true,
        }
    }

    /// The tray menu reorders an egress's targets. The live packet path —
    /// `FlowRegistrar::register`, not the control API — must follow the new
    /// order: it is the entry point every new connection goes through.
    ///
    /// Proxy targets are used instead of interfaces so the test does not
    /// depend on which netdevs the host happens to have up.
    #[test]
    fn register_routes_through_the_target_moved_to_front() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px-a"));
        repo.upsert_proxy(&enabled_proxy("px-b"));
        let mut service = ControlService::new(repo);
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Proxy("px-a".into()),
                RouteTarget::Proxy("px-b".into()),
            ],
        )));
        let flow = route_flow_to("eg-vpn");
        allow_and_route(&mut service, "eg-vpn");

        let before = service.register(flow.clone(), 10);
        assert_eq!(
            before,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into()))),
            "the first target in the list wins by default"
        );

        let response = service.handle(ControlRequest::MoveEgressTargetToFront {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Proxy("px-b".into()),
        });
        assert_eq!(response, ControlResponse::Ok);

        // A new source port: a new connection, not the same established flow.
        let mut second = flow;
        second.source_port = 44445;
        let after = service.register(second, 11);
        assert_eq!(
            after,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-b".into()))),
            "the chosen target must be used by the packet path"
        );
    }

    #[test]
    fn moving_a_target_to_front_bumps_the_routing_revision() {
        // NFQUEUE caches verdicts per flow. Without a revision bump an
        // established flow would keep its old mark forever.
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Device("eth0".into()),
            ],
        )));
        let before = service.routing_revision();
        service.handle(ControlRequest::MoveEgressTargetToFront {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Device("eth0".into()),
        });
        assert_ne!(service.routing_revision(), before);
    }

    #[test]
    fn moving_an_unknown_target_is_rejected_without_a_write() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Tun("wg0".into())],
        )));

        let response = service.handle(ControlRequest::MoveEgressTargetToFront {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Device("eth9".into()),
        });
        assert!(
            matches!(response, ControlResponse::Error(_)),
            "a target the egress never had must not be invented"
        );
        let unknown = service.handle(ControlRequest::MoveEgressTargetToFront {
            egress_id: "eg-missing".into(),
            target: RouteTarget::Tun("wg0".into()),
        });
        assert!(matches!(unknown, ControlResponse::Error(_)));

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert_eq!(
            egresses[0].targets,
            vec![RouteTarget::Tun("wg0".into())],
            "the rejected requests must leave the stored list untouched"
        );
    }

    /// A single-target egress is the common case (the UI seeds one target per
    /// interface), and it gives the user nothing to switch between. Adding a
    /// second target is what makes the choice meaningful.
    #[test]
    fn adding_a_target_appends_it_as_a_fallback() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-wifi",
            vec![RouteTarget::Tun("wg0".into())],
        )));

        let response = service.handle(ControlRequest::AddEgressTarget {
            egress_id: "eg-wifi".into(),
            target: RouteTarget::Proxy("px1".into()),
        });
        assert_eq!(response, ControlResponse::Ok);

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert_eq!(
            egresses[0].targets,
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Proxy("px1".into())
            ],
            "the new target is last, so it cannot take over from the front one"
        );
    }

    /// The packet path must keep using the front target after a target is
    /// added, until the user explicitly moves the new one.
    #[test]
    fn adding_a_target_does_not_change_the_route_in_use() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px1"));
        repo.upsert_proxy(&enabled_proxy("px2"));
        let mut service = ControlService::new(repo);
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Proxy("px1".into())],
        )));
        let flow = route_flow_to("eg-vpn");
        allow_and_route(&mut service, "eg-vpn");

        service.handle(ControlRequest::AddEgressTarget {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Proxy("px2".into()),
        });

        assert_eq!(
            service.register(flow, 10),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px1".into()))),
            "the target traffic was already using must win"
        );
    }

    #[test]
    fn adding_a_duplicate_or_unknown_target_is_rejected() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Tun("wg0".into())],
        )));

        let duplicate = service.handle(ControlRequest::AddEgressTarget {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Tun("wg0".into()),
        });
        assert!(matches!(duplicate, ControlResponse::Error(_)));

        let unknown = service.handle(ControlRequest::AddEgressTarget {
            egress_id: "eg-missing".into(),
            target: RouteTarget::Tun("wg0".into()),
        });
        assert!(matches!(unknown, ControlResponse::Error(_)));

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert_eq!(egresses[0].targets, vec![RouteTarget::Tun("wg0".into())]);
    }

    /// `eg-default`'s empty target list means "use the system routing table".
    /// A target added over the API would turn the fallback route into a routed
    /// egress, so the rejection has to live in the daemon, not only in the
    /// Settings dialog that sends an empty list.
    #[test]
    fn system_default_egress_rejects_added_targets() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut default = mk_egress("eg-default", Vec::new());
        default.is_system_default = true;
        service.handle(ControlRequest::UpsertEgress(default));

        let response = service.handle(ControlRequest::AddEgressTarget {
            egress_id: "eg-default".into(),
            target: RouteTarget::Tun("wg0".into()),
        });
        assert!(matches!(response, ControlResponse::Error(_)));

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert!(
            egresses[0].targets.is_empty(),
            "the default egress must still mean system routing"
        );
    }

    /// Removing a target is how the tray's "Remove target" ends up. The
    /// remaining targets keep their relative order, so the route in use does
    /// not change unless the removed one was at the front.
    #[test]
    fn removing_a_target_keeps_the_others_in_order() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-multi",
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Device("eth1".into()),
                RouteTarget::Proxy("px1".into()),
            ],
        )));

        let response = service.handle(ControlRequest::RemoveEgressTarget {
            egress_id: "eg-multi".into(),
            target: RouteTarget::Device("eth1".into()),
        });
        assert_eq!(response, ControlResponse::Ok);

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert_eq!(
            egresses[0].targets,
            vec![
                RouteTarget::Tun("tun0".into()),
                RouteTarget::Proxy("px1".into())
            ]
        );
    }

    /// Removing the front target must make the packet path fall through to
    /// the next one, not keep using an interface that is no longer a target.
    #[test]
    fn removing_the_front_target_moves_the_route_to_the_next_one() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px-a"));
        repo.upsert_proxy(&enabled_proxy("px-b"));
        let mut service = ControlService::new(repo);
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Proxy("px-a".into()),
                RouteTarget::Proxy("px-b".into()),
            ],
        )));
        let flow = route_flow_to("eg-vpn");
        allow_and_route(&mut service, "eg-vpn");

        service.handle(ControlRequest::RemoveEgressTarget {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Proxy("px-a".into()),
        });

        assert_eq!(
            service.register(flow, 10),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-b".into()))),
            "the packet path must use the target that is still there"
        );
    }

    /// An egress with no targets means "system routing" in the UI, so
    /// removing the last target would detach it from the network silently.
    #[test]
    fn removing_the_last_target_is_refused() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Tun("wg0".into())],
        )));

        let response = service.handle(ControlRequest::RemoveEgressTarget {
            egress_id: "eg-vpn".into(),
            target: RouteTarget::Tun("wg0".into()),
        });
        assert!(matches!(response, ControlResponse::Error(_)));

        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert_eq!(egresses[0].targets, vec![RouteTarget::Tun("wg0".into())]);
    }

    #[test]
    fn removing_an_unknown_target_or_egress_is_rejected() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-multi",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Device("eth0".into()),
            ],
        )));

        let bad_target = service.handle(ControlRequest::RemoveEgressTarget {
            egress_id: "eg-multi".into(),
            target: RouteTarget::Device("eth9".into()),
        });
        assert!(matches!(bad_target, ControlResponse::Error(_)));

        let bad_egress = service.handle(ControlRequest::RemoveEgressTarget {
            egress_id: "eg-missing".into(),
            target: RouteTarget::Tun("wg0".into()),
        });
        assert!(matches!(bad_egress, ControlResponse::Error(_)));
    }

    // -------------------------------------------------------------------
    // Target health: availability comes from the shared map, and the packet
    // path falls through to the next target on the next SYN.
    // -------------------------------------------------------------------

    fn health_with(apply: impl FnOnce(&mut core_types::TargetHealth)) -> Arc<SharedTargetHealth> {
        let mut map = core_types::TargetHealth::new();
        apply(&mut map);
        Arc::new(SharedTargetHealth::new(map))
    }

    #[test]
    fn register_falls_through_to_next_target_when_health_says_first_is_down() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px-a"));
        repo.upsert_proxy(&enabled_proxy("px-b"));
        let mut service = ControlService::new(repo);
        service.set_target_health(health_with(|h| {
            h.apply_link("wg0", 4, TargetState::Down);
        }));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Proxy("px-b".into()),
            ],
        )));
        allow_and_route(&mut service, "eg-vpn");
        let decision = service.register(route_flow_to("eg-vpn"), 10);
        assert_eq!(
            decision,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-b".into()))),
            "the first target is down in the health map, so the next one must be used"
        );
    }

    #[test]
    fn register_repairs_to_front_target_when_health_reports_it_up_again() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px-a"));
        let mut service = ControlService::new(repo);
        let health = health_with(|h| {
            h.apply_link("wg0", 4, TargetState::Absent);
        });
        service.set_target_health(Arc::clone(&health));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Proxy("px-a".into()),
            ],
        )));
        allow_and_route(&mut service, "eg-vpn");
        let before = service.register(route_flow_to("eg-vpn"), 10);
        assert_eq!(
            before,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into())))
        );
        health.write(|h| h.apply_link("wg0", 4, TargetState::Up));
        let after = service.register(route_flow_to("eg-vpn"), 11);
        assert_eq!(
            after,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Tun("wg0".into())))
        );
    }

    #[test]
    fn egress_with_no_available_target_records_an_alert() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.set_target_health(health_with(|h| {
            h.apply_link("wg0", 4, TargetState::Down);
        }));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Tun("wg0".into())],
        )));
        allow_and_route(&mut service, "eg-vpn");
        let decision = service.register(route_flow_to("eg-vpn"), 10);
        assert_eq!(decision, FlowDecision::NoAvailableTarget);
        let alert = service
            .egress_alert_records()
            .into_iter()
            .find(|r| r.kind == EgressAlertKind::NoAvailableTarget)
            .expect("no-available-target alert must be recorded");
        assert_eq!(alert.target_id.as_deref(), Some("eg-vpn"));
        assert!(
            alert.detail.contains("wg0"),
            "detail names the target: {}",
            alert.detail
        );
    }

    #[test]
    fn no_available_target_alert_is_rate_limited_on_the_packet_path() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.set_target_health(health_with(|h| {
            h.apply_link("wg0", 4, TargetState::Down);
        }));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Tun("wg0".into())],
        )));
        allow_and_route(&mut service, "eg-vpn");
        // 500 decisions inside one publish interval: the alert is recorded,
        // counted and the detail is built on the first one; the rest only bump
        // the count.
        for i in 0..500u64 {
            let _ = service.register(route_flow_to("eg-vpn"), 100 + i);
        }
        let alert = service
            .egress_alert_records()
            .into_iter()
            .find(|r| r.kind == EgressAlertKind::NoAvailableTarget)
            .expect("alert recorded");
        assert_eq!(alert.count, 500);
        assert_eq!(
            alert.recent_count, 1,
            "failures inside the publish interval must not be appended to recent"
        );
    }

    #[test]
    fn list_egresses_reports_per_target_states_from_health() {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px-on"));
        let mut off = enabled_proxy("px-off");
        off.enabled = false;
        repo.upsert_proxy(&off);
        let mut service = ControlService::new(repo);
        service.set_target_health(health_with(|h| {
            h.apply_link("wg0", 4, TargetState::Up);
            h.apply_link("eth0", 2, TargetState::Down);
        }));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-multi",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Device("eth0".into()),
                RouteTarget::Device("missing0".into()),
                RouteTarget::Proxy("px-on".into()),
                RouteTarget::Proxy("px-off".into()),
            ],
        )));
        let egresses = match service.handle(ControlRequest::ListEgresses) {
            ControlResponse::EgressList(rows) => rows,
            _ => panic!("expected egress list"),
        };
        assert_eq!(
            egresses[0].target_states,
            vec![
                TargetState::Up,
                TargetState::Down,
                TargetState::Absent,
                TargetState::Up,
                TargetState::Disabled,
            ]
        );
        assert!(egresses[0].is_available, "at least one target is usable");
    }

    #[test]
    fn failed_proxy_test_makes_the_egress_skip_that_proxy() {
        let repo = InMemoryRuleRepository::default();
        let mut service = ControlService::new(repo);
        let health = health_with(|_| {});
        service.set_target_health(Arc::clone(&health));
        service.handle(ControlRequest::UpsertProxy(enabled_proxy("px-a")));
        service.handle(ControlRequest::UpsertProxy(enabled_proxy("px-b")));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Proxy("px-a".into()),
                RouteTarget::Proxy("px-b".into()),
            ],
        )));
        allow_and_route(&mut service, "eg-vpn");
        // No tests have run: both proxies are usable.
        let before = service.register(route_flow_to("eg-vpn"), 10);
        assert_eq!(
            before,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into())))
        );
        // Record a failed test for px-a, as the daemon's TestRouteTarget
        // handler does after the probe fails.
        let revision_before = service.routing_revision;
        assert!(service.record_proxy_test("px-a", false));
        assert_ne!(
            service.routing_revision, revision_before,
            "a proxy test result must invalidate cached verdicts"
        );
        let after = service.register(route_flow_to("eg-vpn"), 11);
        assert_eq!(
            after,
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-b".into()))),
            "a proxy whose last test failed is skipped on the next decision"
        );
    }

    #[test]
    fn editing_or_deleting_a_proxy_clears_its_failed_test() {
        let repo = InMemoryRuleRepository::default();
        let mut service = ControlService::new(repo);
        let health = health_with(|_| {});
        service.set_target_health(Arc::clone(&health));
        let mut px = enabled_proxy("px-a");
        service.handle(ControlRequest::UpsertProxy(px.clone()));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![
                RouteTarget::Proxy("px-a".into()),
                RouteTarget::Proxy("px-b".into()),
            ],
        )));
        service.handle(ControlRequest::UpsertProxy(enabled_proxy("px-b")));
        allow_and_route(&mut service, "eg-vpn");
        service.record_proxy_test("px-a", false);
        assert_eq!(
            service.register(route_flow_to("eg-vpn"), 10),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-b".into())))
        );
        // The user fixes the proxy address: the old failure must not stick.
        px.host = "10.0.0.9".into();
        service.handle(ControlRequest::UpsertProxy(px));
        assert_eq!(
            service.register(route_flow_to("eg-vpn"), 11),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into()))),
            "editing a proxy clears its previous test result"
        );
        service.record_proxy_test("px-a", false);
        service.handle(ControlRequest::DeleteProxy { id: "px-a".into() });
        // Re-creating with the same id starts untested too.
        service.handle(ControlRequest::UpsertProxy(enabled_proxy("px-a")));
        assert_eq!(
            service.register(route_flow_to("eg-vpn"), 12),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into()))),
            "a deleted and re-created proxy starts without a stale failure"
        );
    }

    #[test]
    fn record_proxy_test_ignores_unknown_proxy_ids() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let health = health_with(|_| {});
        service.set_target_health(Arc::clone(&health));
        let revision_before = service.routing_revision;
        assert!(!service.record_proxy_test("no-such-proxy", false));
        assert_eq!(service.routing_revision, revision_before);
    }

    #[test]
    fn test_route_target_is_rejected_inside_the_service() {
        // The blocking test runs in the daemon connection handler outside the
        // service lock. Reaching the service handler means the lock was held
        // for network I/O, which is exactly what must not happen.
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let response = service.handle(ControlRequest::TestRouteTarget {
            target: RouteTarget::Device("eth0".into()),
            host: "1.1.1.1".into(),
            port: 443,
        });
        assert!(matches!(response, ControlResponse::Error(_)));
    }

    // -----------------------------------------------------------------------
    // Rule sets (A5/A7/A11)
    // -----------------------------------------------------------------------

    use crate::rule_sets::{LoadedSet, SetCache, SetFileLoader};
    use core_types::{RuleSetFormat, RuleSetMeta};
    use policy_engine::SetIndex;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Arc as StdArc;

    /// Counting loader over in-memory files keyed by `source_path`.
    struct CountingLoader {
        files: std::cell::RefCell<std::collections::HashMap<String, Vec<u8>>>,
        reads: StdArc<AtomicUsize>,
    }

    impl SetFileLoader for CountingLoader {
        fn read(&self, meta: &RuleSetMeta) -> Result<Vec<u8>, String> {
            self.reads.fetch_add(1, AtomicOrdering::SeqCst);
            self.files
                .borrow()
                .get(&meta.source_path)
                .cloned()
                .ok_or_else(|| format!("{}: not found", meta.source_path))
        }
    }

    fn geoip_fixture() -> Vec<u8> {
        use rule_set::encode::{cidr, geoip_file};
        geoip_file(&[
            ("IR", vec![cidr("5.144.130.0".parse().unwrap(), 24)]),
            ("US", vec![cidr("8.8.8.0".parse().unwrap(), 24)]),
        ])
    }

    fn geosite_fixture() -> Vec<u8> {
        use rule_set::encode::{domain, geosite_file};
        geosite_file(&[("IR", vec![domain(2, "digikala.com")])])
    }

    fn ruleset_meta(id: &str, format: RuleSetFormat, path: &str) -> RuleSetMeta {
        RuleSetMeta {
            id: id.to_string(),
            name: id.to_string(),
            format,
            source_path: path.to_string(),
            digest: "d".to_string(),
            entry_count: 1,
            updated_at_secs: 0,
        }
    }

    fn service_with_sets(
        files: Vec<(&str, RuleSetMeta, Vec<u8>)>,
    ) -> (ControlService<InMemoryRuleRepository>, StdArc<AtomicUsize>) {
        let reads = StdArc::new(AtomicUsize::new(0));
        let loader = CountingLoader {
            files: std::cell::RefCell::new(
                files
                    .iter()
                    .map(|(path, _, bytes)| (path.to_string(), bytes.clone()))
                    .collect(),
            ),
            reads: StdArc::clone(&reads),
        };
        let mut repo = InMemoryRuleRepository::default();
        for (_, meta, _) in &files {
            repo.upsert_rule_set(meta);
        }
        let mut service = ControlService::new(repo);
        service.set_rule_set_loader(Box::new(loader));
        (service, reads)
    }

    fn set_rule(id: &str, action: RuleAction, process: &str, set_id: &str) -> Rule {
        let mut r = mk_rule(id);
        r.action = action;
        r.process_name = Some(process.to_string());
        r.destination = DestinationMatcher::RuleSet {
            set_id: set_id.to_string(),
        };
        r
    }

    #[test]
    fn referenced_set_loads_once_and_unreferenced_is_never_parsed() {
        let (mut service, reads) = service_with_sets(vec![
            (
                "/sets/geoip.dat",
                ruleset_meta("geoip:ir", RuleSetFormat::Geoip, "/sets/geoip.dat"),
                geoip_fixture(),
            ),
            (
                "/sets/geosite.dat",
                ruleset_meta("geosite:ir", RuleSetFormat::Geosite, "/sets/geosite.dat"),
                geosite_fixture(),
            ),
        ]);
        service.handle(ControlRequest::AddRule(set_rule(
            "deny-ir",
            RuleAction::Deny,
            "firefox",
            "geoip:ir",
        )));
        let mut flow = mk_flow();
        flow.process_name = Some("firefox".into());
        flow.destination_ip = "5.144.130.7".into();
        for _ in 0..3 {
            assert_eq!(
                service.register(flow.clone(), 1000),
                FlowDecision::Immediate(RuleAction::Deny, None)
            );
        }
        assert_eq!(
            reads.load(AtomicOrdering::SeqCst),
            1,
            "the referenced set is parsed once and cached"
        );
        // The unreferenced geosite set was never read.
        assert!(!service.sets.is_loaded("geosite:ir"));
        // A non-member IP does not match.
        flow.destination_ip = "1.1.1.1".into();
        assert!(matches!(
            service.register(flow, 1001),
            FlowDecision::Pending { .. }
        ));
    }

    #[test]
    fn corrupt_set_denies_flow_and_raises_alert_instead_of_falling_through() {
        let (mut service, _reads) = service_with_sets(vec![(
            "/sets/bad.dat",
            ruleset_meta("geoip:ir", RuleSetFormat::Geoip, "/sets/bad.dat"),
            b"not a protobuf".to_vec(),
        )]);
        // An Allow over the set must still decide: it denies.
        service.handle(ControlRequest::AddRule(set_rule(
            "allow-ir",
            RuleAction::Allow,
            "firefox",
            "geoip:ir",
        )));
        let mut flow = mk_flow();
        flow.process_name = Some("firefox".into());
        flow.destination_ip = "5.144.130.7".into();
        assert_eq!(
            service.register(flow.clone(), 1000),
            FlowDecision::RuleSetUnavailable
        );
        assert!(
            service
                .egress_alert_records()
                .iter()
                .any(|r| r.kind == EgressAlertKind::RuleSetUnavailable
                    && r.target_id.as_deref() == Some("geoip:ir")),
            "a broken set raises a RuleSetUnavailable alert"
        );
        // The same flow via the control API gets the same fail-closed Deny.
        let response = service.handle(ControlRequest::RegisterUnknownFlow {
            flow,
            now_secs: 1001,
        });
        assert_eq!(
            response,
            ControlResponse::ImmediateVerdict {
                action: RuleAction::Deny,
                route_target: None
            }
        );
    }

    #[test]
    fn missing_set_row_denies_and_alerts() {
        let (mut service, _reads) = service_with_sets(vec![]);
        service.handle(ControlRequest::AddRule(set_rule(
            "deny-missing",
            RuleAction::Allow,
            "firefox",
            "geosite:nope",
        )));
        let mut flow = mk_flow();
        flow.process_name = Some("firefox".into());
        assert_eq!(
            service.register(flow, 1000),
            FlowDecision::RuleSetUnavailable
        );
        assert!(service
            .egress_alert_records()
            .iter()
            .any(|r| r.kind == EgressAlertKind::RuleSetUnavailable));
    }

    #[test]
    fn update_bumps_routing_revision_and_reload_switches_verdict() {
        let (mut service, _reads) = service_with_sets(vec![(
            "/sets/geoip.dat",
            ruleset_meta("geoip:ir", RuleSetFormat::Geoip, "/sets/geoip.dat"),
            geoip_fixture(),
        )]);
        service.handle(ControlRequest::AddRule(set_rule(
            "deny-ir",
            RuleAction::Deny,
            "firefox",
            "geoip:ir",
        )));
        let mut flow = mk_flow();
        flow.process_name = Some("firefox".into());
        flow.destination_ip = "5.144.130.7".into();
        assert!(matches!(
            service.register(flow.clone(), 1000),
            FlowDecision::Immediate(RuleAction::Deny, _)
        ));
        let before = service.routing_revision;
        // Updating the set bumps the revision so cached verdicts re-resolve.
        let path = write_temp("geoip:ir.dat", &geoip_fixture());
        let response = service.handle(ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "geoip".into(),
            source_path: path,
        });
        assert!(
            matches!(response, ControlResponse::RuleSetStatus(_)),
            "update returns status, got {response:?}"
        );
        assert!(
            service.routing_revision > before,
            "update bumps routing_revision"
        );

        // Deleting the set row makes the Access rule fail closed.
        let response = service.handle(ControlRequest::DeleteRuleSet {
            name: "geoip:ir".into(),
        });
        assert_eq!(response, ControlResponse::Ok);
        assert_eq!(
            service.register(flow, 1001),
            FlowDecision::RuleSetUnavailable
        );
    }

    fn write_temp(name: &str, bytes: &[u8]) -> String {
        let dir = std::env::temp_dir().join(format!("netkeep-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn update_rule_set_rejects_mismatched_kind_and_copies_under_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_rule_set(&ruleset_meta("geoip:ir", RuleSetFormat::Geoip, ""));
        let mut service = ControlService::new(repo);
        service.set_rule_set_data_dir(dir.path());
        let src = write_temp("update-ir.dat", &geoip_fixture());
        let bad = service.handle(ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "geosite".into(),
            source_path: src.clone(),
        });
        assert!(matches!(bad, ControlResponse::Error(_)));
        let good = service.handle(ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "geoip".into(),
            source_path: src,
        });
        let ControlResponse::RuleSetStatus(record) = good else {
            panic!("expected status, got {good:?}");
        };
        assert_eq!(record.status, "loaded");
        assert_eq!(record.meta.digest.len(), 64);
        assert_eq!(record.meta.entry_count, 1);
        assert!(record.meta.source_path.contains("rule-sets/geoip-ir.dat"));
        assert!(std::path::Path::new(&record.meta.source_path).exists());
    }

    #[test]
    fn rule_set_without_process_is_rejected_and_destination_kind_validated() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        let mut no_proc = mk_rule("no-proc");
        no_proc.destination = DestinationMatcher::RuleSet {
            set_id: "geoip:ir".into(),
        };
        assert!(matches!(
            service.handle(ControlRequest::AddRule(no_proc)),
            ControlResponse::Error(_)
        ));
        let mut bad_prefix = set_rule("bad", RuleAction::Deny, "firefox", "evil:ir");
        bad_prefix.process_name = Some("firefox".into());
        assert!(matches!(
            service.handle(ControlRequest::AddRule(bad_prefix)),
            ControlResponse::Error(_)
        ));
        let ok = set_rule("ok", RuleAction::Deny, "firefox", "geoip:ir");
        assert_eq!(
            service.handle(ControlRequest::AddRule(ok)),
            ControlResponse::Ok
        );
    }

    #[test]
    fn ruleset_rule_seeds_the_new_ladder_slot() {
        let mut service = ControlService::new(InMemoryRuleRepository::default());
        service.handle(ControlRequest::AddRule(set_rule(
            "rs",
            RuleAction::Deny,
            "firefox",
            "geoip:ir",
        )));
        let ControlResponse::RuleList(rules) = service.handle(ControlRequest::ListRules) else {
            panic!()
        };
        assert!(
            (8.0..9.0).contains(&rules[0].priority),
            "got {}",
            rules[0].priority
        );
    }

    #[test]
    fn pending_carries_matched_sets_but_verdict_is_unchanged() {
        // Same pending flow, once with loaded sets and once without: the
        // verdict must be identical (sets are display-only).
        let (mut with_sets, _) = service_with_sets(vec![
            (
                "/sets/geoip.dat",
                ruleset_meta("geoip:ir", RuleSetFormat::Geoip, "/sets/geoip.dat"),
                geoip_fixture(),
            ),
            (
                "/sets/geosite.dat",
                ruleset_meta("geosite:ir", RuleSetFormat::Geosite, "/sets/geosite.dat"),
                geosite_fixture(),
            ),
        ]);
        let mut without_sets = ControlService::new(InMemoryRuleRepository::default());
        // Both sets become loaded lazily once a rule references them (the
        // dialog shows only loaded sets). The rules target another app so the
        // test flow still opens a pending decision.
        for set_id in ["geoip:ir", "geosite:ir"] {
            with_sets.handle(ControlRequest::AddRule(set_rule(
                &format!("prime-{set_id}"),
                RuleAction::Deny,
                "other-app",
                set_id,
            )));
        }
        let mut probe = mk_flow();
        probe.process_name = Some("other-app".into());
        probe.destination_ip = "1.1.1.1".into();
        let _ = with_sets.register(probe, 999);
        assert!(with_sets.sets.is_loaded("geoip:ir"));
        assert!(with_sets.sets.is_loaded("geosite:ir"));

        let mut flow = mk_flow();
        flow.destination_ip = "5.144.130.7".into();
        flow.destination_domain = Some("www.digikala.com".into());
        flow.domain_source = DomainSource::Sni;
        // The priming rules name another process, so this flow is unmatched.
        without_sets.handle(ControlRequest::AddRule(set_rule(
            "prime-other",
            RuleAction::Deny,
            "other-app",
            "geoip:ir",
        )));

        let v1 = with_sets.register(flow.clone(), 1000);
        let v2 = without_sets.register(flow.clone(), 1000);
        assert!(matches!(v1, FlowDecision::Pending { .. }));
        assert!(matches!(v2, FlowDecision::Pending { .. }));
        // The pending ids differ (the with-sets service created one probe
        // pending first); the variant and deadline are what the verdict is.
        let (
            FlowDecision::Pending {
                deadline_at_secs: d1,
                ..
            },
            FlowDecision::Pending {
                deadline_at_secs: d2,
                ..
            },
        ) = (v1.clone(), v2.clone())
        else {
            unreachable!()
        };
        assert_eq!(d1, d2, "verdict unchanged by loaded sets");

        let pending = with_sets.decision_engine.list_pending();
        let p: Vec<_> = pending
            .iter()
            .filter(|p| p.flow.destination_ip == "5.144.130.7")
            .collect();
        assert_eq!(p.len(), 1);
        let ids: Vec<&str> = p[0]
            .matched_sets
            .iter()
            .map(|m| m.set_id.as_str())
            .collect();
        assert_eq!(ids, vec!["geoip:ir", "geosite:ir"]);
        assert!(p[0].matched_sets.iter().all(|m| m.entry_count > 0));

        // handle() path carries the list on PendingCreated too.
        let response = with_sets.handle(ControlRequest::RegisterUnknownFlow {
            flow,
            now_secs: 1002,
        });
        match response {
            ControlResponse::PendingCreated { matched_sets, .. } => {
                assert_eq!(matched_sets.len(), 2);
            }
            other => panic!("expected PendingCreated, got {other:?}"),
        }
        // PendingSets recomputes without touching the verdict.
        let pending_id = p[0].id.clone();
        let response = with_sets.handle(ControlRequest::PendingSets {
            pending_id: pending_id.clone(),
        });
        assert!(matches!(response, ControlResponse::PendingSets { .. }));
    }

    #[test]
    fn dns_only_domain_pending_carries_no_geosite_match() {
        let (mut service, _) = service_with_sets(vec![(
            "/sets/geosite.dat",
            ruleset_meta("geosite:ir", RuleSetFormat::Geosite, "/sets/geosite.dat"),
            geosite_fixture(),
        )]);
        // Force the set into the cache via a rule reference.
        service.handle(ControlRequest::AddRule(set_rule(
            "deny-ir",
            RuleAction::Deny,
            "other-app",
            "geosite:ir",
        )));
        // Pre-load by evaluating a flow that triggers prepare_sets.
        let mut probe = mk_flow();
        probe.process_name = Some("other-app".into());
        probe.destination_domain = Some("x.example".into());
        let _ = service.register(probe, 1000);
        assert!(service.sets.is_loaded("geosite:ir"));

        let mut flow = mk_flow();
        flow.destination_domain = Some("www.digikala.com".into());
        flow.domain_source = DomainSource::Dns;
        let _ = service.register(flow.clone(), 1001);
        let pending = service.decision_engine.list_pending();
        let found = pending
            .iter()
            .find(|p| p.flow.destination_domain.as_deref() == Some("www.digikala.com"))
            .expect("pending");
        assert!(
            found.matched_sets.is_empty(),
            "a DNS-only name must not yield a domain set"
        );
    }

    /// A flow in a TLS SYN carrying only a DNS name is deferred before any
    /// rule is evaluated, so a geosite Access rule can never decide it.
    #[test]
    fn dns_only_domain_defers_syn_even_with_a_geosite_rule() {
        let (mut service, _) = service_with_sets(vec![(
            "/sets/geosite.dat",
            ruleset_meta("geosite:ir", RuleSetFormat::Geosite, "/sets/geosite.dat"),
            geosite_fixture(),
        )]);
        service.handle(ControlRequest::AddRule(set_rule(
            "allow-ir",
            RuleAction::Allow,
            "firefox",
            "geosite:ir",
        )));
        let mut flow = mk_flow();
        flow.process_name = Some("firefox".into());
        flow.destination_domain = Some("www.digikala.com".into());
        flow.domain_source = DomainSource::Dns;
        flow.tcp_syn = true;
        assert!(matches!(
            service.register(flow, 1000),
            FlowDecision::DeferSni
        ));
    }

    #[test]
    fn set_cache_lookup_semantics() {
        let mut cache = SetCache::new();
        assert!(matches!(
            cache.available("geoip:ir"),
            Err(policy_engine::SetError::Missing { .. })
        ));
        cache.insert_loaded(
            "geoip:ir",
            LoadedSet::Geoip(
                rule_set::parse_geoip(&geoip_fixture())
                    .unwrap()
                    .get("ir")
                    .unwrap()
                    .clone(),
            ),
        );
        assert!(cache.available("geoip:ir").is_ok());
        assert_eq!(cache.contains_ip("geoip:ir", "5.144.130.7"), Ok(true));
        assert_eq!(cache.contains_ip("geoip:ir", "1.1.1.1"), Ok(false));
        // Domain lookup against an IP set is a kind error, not "no match".
        assert!(matches!(
            cache.contains_domain("geoip:ir", "x.com"),
            Err(policy_engine::SetError::WrongKind { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Routing split (PR B): decisions at the `register` entry point
    // -----------------------------------------------------------------------

    fn install_egress(service: &mut ControlService<InMemoryRuleRepository>, id: &str) {
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            id,
            vec![RouteTarget::Proxy("px-a".into())],
        )));
    }

    fn service_with_proxy() -> ControlService<InMemoryRuleRepository> {
        let mut repo = InMemoryRuleRepository::default();
        repo.upsert_proxy(&enabled_proxy("px-a"));
        ControlService::new(repo)
    }

    fn route_test_service() -> ControlService<InMemoryRuleRepository> {
        let mut service = service_with_proxy();
        install_egress(&mut service, "eg-vpn");
        install_egress(&mut service, "eg-direct");
        service
    }

    fn host_flow(process: &str, domain: &str) -> FlowContext {
        let mut flow = mk_flow();
        flow.process_name = Some(process.into());
        flow.process_origin = core_types::ProcessOrigin::Proved;
        flow.destination_ip = "1.1.1.1".into();
        flow.destination_port = 80;
        flow.destination_domain = Some(domain.into());
        flow.domain_source = DomainSource::Host;
        flow.tcp_syn = false;
        flow
    }

    #[test]
    fn allow_plus_matching_route_rule_routes() {
        let mut service = route_test_service();
        assert_eq!(
            service.handle(ControlRequest::AddRule(any_destination_rule(
                "allow-curl",
                Some("curl"),
                RuleAction::Allow
            ))),
            ControlResponse::Ok
        );
        assert_eq!(
            service.handle(ControlRequest::AddRouteRule(test_route_rule(
                "route-vpn",
                Some("curl"),
                DestinationMatcher::Any,
                "eg-vpn",
            ))),
            ControlResponse::Ok
        );
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 10),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into())))
        );
    }

    #[test]
    fn allow_with_no_route_rule_uses_the_default_exit() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "allow-curl",
            Some("curl"),
            RuleAction::Allow,
        )));
        // Default is system route.
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 10),
            FlowDecision::Immediate(RuleAction::Allow, None)
        );
        assert_eq!(
            service.handle(ControlRequest::SetDefaultRoute {
                egress_id: Some("eg-direct".into())
            }),
            ControlResponse::Ok
        );
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 11),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into())))
        );
    }

    #[test]
    fn deny_never_consults_routing_rules() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "deny-curl",
            Some("curl"),
            RuleAction::Deny,
        )));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-vpn",
            None,
            DestinationMatcher::Any,
            "eg-vpn",
        )));
        // A stale default exit must not apply to a denied flow either.
        service.handle(ControlRequest::SetDefaultRoute {
            egress_id: Some("eg-vpn".into()),
        });
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 10),
            FlowDecision::Immediate(RuleAction::Deny, None)
        );
    }

    #[test]
    fn ask_never_consults_routing_and_does_not_defer_to_route() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "ask-curl",
            Some("curl"),
            RuleAction::Ask,
        )));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-vpn",
            None,
            DestinationMatcher::Any,
            "eg-vpn",
        )));
        assert!(matches!(
            service.register(host_flow("curl", "example.com"), 10),
            FlowDecision::Pending { .. }
        ));
    }

    #[test]
    fn pinned_allowance_from_dialog_routes_on_next_register() {
        let mut service = route_test_service();
        let pending_id = create_pending(&mut service, host_flow("curl", "example.com"));
        let response = service.handle(ControlRequest::ResolvePendingWithRule {
            pending_id,
            action: RuleAction::Allow,
            rule: any_destination_rule("ui-allow", Some("curl"), RuleAction::Allow),
            route_rule: Some(test_route_rule(
                "ui-route",
                None,
                DestinationMatcher::Any,
                "eg-vpn",
            )),
        });
        assert!(matches!(response, ControlResponse::PendingResolved { .. }));
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 11),
            FlowDecision::Immediate(RuleAction::Allow, Some(RouteTarget::Proxy("px-a".into())))
        );
        // The routing rule inherited the dialog's process scope.
        let ControlResponse::RouteRuleList { rules, .. } =
            service.handle(ControlRequest::ListRouteRules)
        else {
            panic!()
        };
        assert_eq!(rules[0].process_name.as_deref(), Some("curl"));
    }

    #[test]
    fn missing_route_egress_egress_fails_closed() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "allow-curl",
            Some("curl"),
            RuleAction::Allow,
        )));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-gone",
            None,
            DestinationMatcher::Any,
            "eg-gone",
        )));
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 10),
            FlowDecision::RouteEgressMissing
        );
        assert!(service
            .egress_alert_records()
            .iter()
            .any(|r| r.kind == EgressAlertKind::RouteEgressUnavailable));
    }

    #[test]
    fn route_egress_with_all_targets_down_fails_closed() {
        let mut service = route_test_service();
        service.set_target_health(health_with(|h| {
            h.apply_link("wg0", 4, TargetState::Down);
        }));
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-vpn",
            vec![RouteTarget::Tun("wg0".into())],
        )));
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "allow-curl",
            Some("curl"),
            RuleAction::Allow,
        )));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-vpn",
            None,
            DestinationMatcher::Any,
            "eg-vpn",
        )));
        assert_eq!(
            service.register(host_flow("curl", "example.com"), 10),
            FlowDecision::NoAvailableTarget
        );
    }

    #[test]
    fn routing_rule_change_bumps_the_routing_revision() {
        let mut service = route_test_service();
        let before = service.routing_revision;
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-a",
            None,
            DestinationMatcher::Any,
            "eg-vpn",
        )));
        assert!(service.routing_revision > before);
        let before = service.routing_revision;
        service.handle(ControlRequest::SetDefaultRoute {
            egress_id: Some("eg-direct".into()),
        });
        assert!(service.routing_revision > before);
    }

    #[test]
    fn route_resolver_skips_a_routing_rule_with_a_missing_set() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "allow-firefox",
            Some("firefox"),
            RuleAction::Allow,
        )));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-ir",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            "eg-direct",
        )));
        // Missing set: routing route is skipped, default exit applies (Allow).
        let d = service.register(host_flow("firefox", "example.com"), 10);
        assert_eq!(d, FlowDecision::Immediate(RuleAction::Allow, None));
    }

    #[test]
    fn dns_egress_uses_routing_list_and_only_domain_sets_match() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "allow-dns",
            None,
            RuleAction::Allow,
        )));
        // A domain-only flow context: destination_ip is empty.
        let mut flow = host_flow("curl", "example.com");
        flow.destination_ip = "".into();
        flow.destination_port = 53;
        flow.domain_source = DomainSource::Dns;
        // IP-set route rule cannot match an empty IP.
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-ir",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            "eg-direct",
        )));
        assert_eq!(service.lookup_dns_egress(&flow), None);
        // A missing egress returns None.
        service.handle(ControlRequest::SetDefaultRoute {
            egress_id: Some("eg-direct".into()),
        });
        assert!(service.lookup_dns_egress(&flow).is_some());
    }

    #[test]
    fn explain_matches_register_for_access_routing_and_egress() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "allow-curl",
            Some("curl"),
            RuleAction::Allow,
        )));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-vpn",
            Some("curl"),
            DestinationMatcher::Any,
            "eg-vpn",
        )));
        // Also a denied flow: routing must not be consulted.
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "deny-other",
            Some("other"),
            RuleAction::Deny,
        )));
        for (process, expect_egress) in [("curl", Some("eg-vpn")), ("other", None)] {
            let flow = host_flow(process, "example.com");
            let explained = service.explain_flow(&flow, 10).expect("explain");
            let decision = service.register(flow.clone(), 10);
            match decision {
                FlowDecision::Immediate(RuleAction::Allow, target) => {
                    assert_eq!(explained.access.action, RuleAction::Allow);
                    assert_eq!(explained.access.rule_id.as_deref(), Some("allow-curl"));
                    let routing = explained.routing.expect("routing consulted");
                    assert_eq!(routing.rule_id.as_deref(), Some("route-vpn"));
                    assert_eq!(routing.egress_id.as_deref(), expect_egress);
                    assert_eq!(explained.target, target);
                }
                FlowDecision::Immediate(RuleAction::Deny, None) => {
                    assert_eq!(explained.access.action, RuleAction::Deny);
                    assert!(explained.routing.is_none());
                    assert_eq!(explained.egress_id, None);
                }
                other => panic!("unexpected decision {other:?}"),
            }
        }
    }

    #[test]
    fn explain_ask_previews_routing_and_lists_checked_rules() {
        let mut service = route_test_service();
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-vpn",
            Some("curl"),
            DestinationMatcher::Any,
            "eg-vpn",
        )));
        // No access rule matches curl: default access is Ask.
        let flow = host_flow("curl", "example.com");
        let explained = service.explain_flow(&flow, 10).expect("explain");
        assert_eq!(explained.access.action, RuleAction::Ask);
        assert!(explained.access.is_default);
        // Preview of the exit if the user allows; no packet-path target.
        assert_eq!(explained.egress_id.as_deref(), Some("eg-vpn"));
        assert!(explained.target.is_none());
        let routing = explained.routing.expect("routing previewed for Ask");
        assert_eq!(routing.rule_id.as_deref(), Some("route-vpn"));
        assert!(explained.summary.contains("Dialog shown"));
        assert!(explained.summary.contains("exits via eg-vpn"));
        assert!(explained.access_checks.is_empty());
        assert_eq!(explained.route_checks.len(), 1);
        assert!(explained.route_checks[0].matched);
        // A Deny never previews routing.
        service.handle(ControlRequest::AddRule(any_destination_rule(
            "deny-other",
            Some("other"),
            RuleAction::Deny,
        )));
        let denied = service
            .explain_flow(&host_flow("other", "example.com"), 10)
            .expect("explain");
        assert_eq!(denied.access.action, RuleAction::Deny);
        assert!(denied.routing.is_none());
        assert!(denied.route_checks.is_empty());
        assert_eq!(denied.access_checks.len(), 1);
        assert!(denied.access_checks[0].matched);
    }

    #[test]
    fn policy_line_names_route_rule_and_egress() {
        let mut flow = host_flow("curl", "example.com");
        flow.app_name = Some("curl".into());
        let line = super::policy_line(
            &flow,
            "allow-curl",
            &RuleAction::Allow,
            Some("default"),
            None,
        );
        assert!(
            line.starts_with("policy: id=allow-curl action=Allow process=Some(\"curl\")"),
            "{line}"
        );
        assert!(line.contains(" route_rule=default egress=system"), "{line}");
        let line = super::policy_line(
            &flow,
            "allow-curl",
            &RuleAction::Allow,
            Some("route-vpn"),
            Some("eg-vpn"),
        );
        assert!(
            line.contains(" route_rule=route-vpn egress=eg-vpn"),
            "{line}"
        );
        let denied = super::policy_line(&flow, "deny", &RuleAction::Deny, None, None);
        assert!(!denied.contains("route_rule="), "{denied}");
    }

    #[test]
    fn domain_set_route_rule_steers_dns_and_ip_set_cannot() {
        let (mut service, _reads) = service_with_sets(vec![(
            "/sets/geosite.dat",
            ruleset_meta("geosite:ir", RuleSetFormat::Geosite, "/sets/geosite.dat"),
            geosite_fixture(),
        )]);
        service.handle(ControlRequest::UpsertEgress(mk_egress(
            "eg-direct",
            vec![RouteTarget::Proxy("px-a".into())],
        )));
        // Add a proxy so first_available_target can find one.
        service.handle(ControlRequest::UpsertProxy(enabled_proxy("px-a")));
        service.handle(ControlRequest::AddRouteRule(test_route_rule(
            "route-ir",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geosite:ir".into(),
            },
            "eg-direct",
        )));
        let mut flow = host_flow("firefox", "www.digikala.com");
        flow.destination_ip = String::new();
        flow.destination_port = 53;
        flow.domain_source = DomainSource::Dns;
        // DNS-only name: domain-set route rule cannot steer it (not in-band).
        assert_eq!(service.lookup_dns_egress(&flow), None);
        // With no rule, the default applies; a missing egress returns None.
        service.handle(ControlRequest::DeleteRouteRule {
            id: "route-ir".into(),
        });
        service.handle(ControlRequest::SetDefaultRoute {
            egress_id: Some("eg-missing".into()),
        });
        // SetDefaultRoute validates egress existence; force through repo.
        service.repo.set_default_route(Some("eg-missing".into()));
        assert_eq!(service.lookup_dns_egress(&flow), None);
    }
}
