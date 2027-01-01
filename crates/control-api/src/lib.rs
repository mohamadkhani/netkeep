use core_types::{
    Egress, EgressAlertKind, FlowContext, FlowEvent, PendingDecision, ProcessPriority, ProxyConfig,
    RouteRule, RouteTarget, Rule, RuleAction, RuleSetMeta, SetMatch, TransportProtocol,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlRequest {
    AddRule(Rule),
    /// Add a rule with an explicit process-priority tier for process-only
    /// rules (the priority ladder ladder bases 7/8/2). The daemon seeds the rule's
    /// fractional priority from the restriction ladder; the client never
    /// supplies a priority float.
    AddRuleWithProcessPriority {
        rule: Rule,
        process_priority: ProcessPriority,
    },
    ListRules,
    DeleteRule {
        id: String,
    },
    /// Reorder a rule by position. The daemon computes the new
    /// priority via midpoint insertion between `before_id` (rule above) and
    /// `after_id` (rule below); both `None` means move to the very bottom,
    /// both present must be adjacent in evaluation order is NOT required —
    /// the midpoint of the two named rules is used regardless.
    MoveRule {
        id: String,
        before_id: Option<String>,
        after_id: Option<String>,
    },
    ListPending,
    /// Most recent data-path failures (proxy unreachable, egress DNS failed,
    /// egress without resolvers), one row per (kind, target).
    EgressAlertStatus,
    ListFlows {
        limit: usize,
    },
    RegisterUnknownFlow {
        flow: FlowContext,
        now_secs: u64,
    },
    AwaitPendingDecision {
        pending_id: String,
    },
    ResolvePending {
        pending_id: String,
        action: RuleAction,
    },
    /// Resolve a pending decision and atomically install the rule in one request,
    /// eliminating the race window between two separate ResolvePending + AddRule calls.
    ResolvePendingWithRule {
        pending_id: String,
        action: RuleAction,
        rule: Rule,
        /// Routing rule installed atomically with the Allow rule (the dialog's
        /// pinned exit). `#[serde(default)]` so older clients still parse.
        #[serde(default)]
        route_rule: Option<RouteRule>,
    },
    Health,
    Unlock,
    SubscribeToPending, // NEW: Subscribe to push notifications
    OpenRoutedTcp {
        host: String,
        port: u16,
        target: RouteTarget,
    },
    ListEgresses,
    UpsertEgress(Egress),
    DeleteEgress {
        id: String,
    },
    /// Move one of an egress's targets to the front of its list.
    ///
    /// `first_available_target()` walks the list in order, so the front target
    /// is the one used while it stays up. Expressed as an intent rather than a
    /// rewritten `Egress` so a stale client cannot clobber other fields.
    MoveEgressTargetToFront {
        egress_id: String,
        target: RouteTarget,
    },
    /// Append a target to an egress's list as the last fallback.
    ///
    /// Appending rather than prepending: the user adds a fallback, and a
    /// target that happens to be up must not silently take over from the one
    /// traffic is using. Rejected when the egress is unknown or already lists
    /// the target.
    AddEgressTarget {
        egress_id: String,
        target: RouteTarget,
    },
    /// Remove a target from an egress's list.
    ///
    /// Refused when it is the egress's only target: an ordinary egress with no
    /// targets is saved as "system routing", which would detach it from the
    /// network without the user asking. `eg-default` and targetless egresses
    /// have nothing to remove.
    RemoveEgressTarget {
        egress_id: String,
        target: RouteTarget,
    },
    // Proxy management
    UpsertProxy(ProxyConfig),
    DeleteProxy {
        id: String,
    },
    ListProxies,
    // NFQUEUE management
    SetNfqueueEnabled {
        enabled: bool,
    },
    // Proxy connectivity testing
    /// Test HTTP/HTTPS connectivity through a proxy.
    TestProxyHttp {
        proxy_id: String,
        url: String,
    },
    /// Test DNS resolution through a proxy.
    TestProxyDns {
        proxy_id: String,
        domain: String,
    },
    /// Test a single egress target (Device, Tun or Proxy) end to end.
    ///
    /// For a Proxy target this runs the same HTTP connectivity test as
    /// `TestProxyHttp` and records the result in the target health map. For a
    /// Device/Tun target the daemon opens a TCP connection to `host:port`
    /// bound to that interface or marked with the target's policy-route mark.
    TestRouteTarget {
        target: RouteTarget,
        host: String,
        port: u16,
    },
    // Rule sets
    /// Import a rule set: the daemon copies `source_path` under its data
    /// directory, parses it to validate and count entries, records the
    /// digest, and bumps `routing_revision`. The CLI builds this request
    /// after reading the file; the daemon never downloads anything.
    UpdateRuleSet {
        /// Set id, `<kind>:<code>` (e.g. `geoip:ir`).
        name: String,
        /// Kind: geoip | geosite.
        kind: String,
        /// Path to the `.dat` file on the machine (the daemon reads it).
        source_path: String,
    },
    /// List imported rule sets with status.
    ListRuleSets,
    /// Status of one imported rule set (loaded / missing / corrupt).
    RuleSetStatus {
        name: String,
    },
    /// Re-read a set from its stored file (after the user replaced it).
    ReloadRuleSet {
        name: String,
    },
    /// Remove an imported rule set row and its copied file. Rules that
    /// reference it stay and start failing closed on Access rules.
    DeleteRuleSet {
        name: String,
    },
    /// Recompute the loaded sets a pending decision's flow belongs to
    /// (display only; never changes the verdict).
    PendingSets {
        pending_id: String,
    },
    // Routing rules (PR B)
    ListRouteRules,
    AddRouteRule(RouteRule),
    DeleteRouteRule {
        id: String,
    },
    MoveRouteRule {
        id: String,
        before_id: Option<String>,
        after_id: Option<String>,
    },
    /// Pin the default exit. `None` = system route.
    SetDefaultRoute {
        egress_id: Option<String>,
    },
    /// Explain a flow against the current rules without side effects.
    Explain {
        flow: FlowContext,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlResponse {
    Ok,
    RuleList(Vec<Rule>),
    PendingList(Vec<PendingDecision>),
    FlowList(Vec<FlowEvent>),
    EgressAlertList(Vec<EgressAlertRecord>),
    PendingCreated {
        pending_id: String,
        created_at_secs: u64,
        deadline_at_secs: u64,
        protocol: TransportProtocol,
        /// Loaded rule sets the flow belongs to (display only).
        #[serde(default)]
        matched_sets: Vec<SetMatch>,
    },
    /// Returned when a flow immediately matches a stored rule.
    /// `route_target` is `Some` only when `action == Route`; it holds the
    /// first available target resolved from the rule's egress at decision time.
    ImmediateVerdict {
        action: RuleAction,
        route_target: Option<RouteTarget>,
    },
    PendingStillWaiting {
        pending_id: String,
    },
    /// Returned after a pending decision is resolved.
    /// `route_target` is `Some` only when `action == Route`.
    PendingResolved {
        action: RuleAction,
        route_target: Option<RouteTarget>,
    },
    Health {
        ready: bool,
        fail_close_active: bool,
        pending_limit: usize,
        default_timeout_secs: u64,
        tcp_timeout_secs: u64,
        udp_timeout_secs: u64,
        quic_timeout_secs: u64,
        other_timeout_secs: u64,
        nfqueue_enabled: bool,
        nfqueue_num: Option<u16>,
    },
    Unlocked,
    SubscriptionAck, // NEW: Confirms subscription established
    RoutedTcpReady {
        listen_addr: String,
    },
    Error(String),
    EgressList(Vec<Egress>),
    ProxyList(Vec<ProxyConfig>),
    NfqueueStatus {
        enabled: bool,
        queue_num: Option<u16>,
    },
    /// Result of a proxy connectivity test (HTTP or DNS).
    ProxyTestResult {
        success: bool,
        latency_ms: u64,
        error: Option<String>,
    },
    RuleSetList(Vec<RuleSetStatusRecord>),
    RuleSetStatus(RuleSetStatusRecord),
    PendingSets {
        pending_id: String,
        matched_sets: Vec<SetMatch>,
    },
    RouteRuleList {
        rules: Vec<RouteRule>,
        /// Pinned default exit (`None` = system route).
        default_egress_id: Option<String>,
    },
    /// Pure explanation used by `netkeep-cli explain` and the Settings
    /// Explain view.
    Explain(ExplainResult),
}

/// One Access rule as Explain checked it, in evaluation order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessRuleCheck {
    pub rule_id: String,
    pub action: RuleAction,
    /// The rule that decides the flow (the first match in priority order).
    pub matched: bool,
    /// Why an earlier rule did not match; `None` for the deciding row and
    /// for rules that also matched below the winner.
    #[serde(default)]
    pub reason: Option<String>,
    /// True when the deciding rule matched only because its rule set is
    /// unavailable — the action is then Deny (fail closed).
    #[serde(default)]
    pub set_unavailable: bool,
}

/// One Routing rule as Explain checked it, in evaluation order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteRuleCheck {
    pub rule_id: String,
    pub egress_id: String,
    /// The rule that decides the exit (the first match in priority order).
    pub matched: bool,
    /// Why the rule was skipped; `None` for the deciding row and for rules
    /// that also matched below the winner.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Result of `ControlRequest::Explain`. Access is resolved first; routing is
/// consulted only when access resolves to Allow (or would, for Ask).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainResult {
    pub access: AccessExplain,
    #[serde(default)]
    pub routing: Option<RoutingExplain>,
    /// The egress the flow would exit through when access is Allow. `None`
    /// when routing was not consulted (Deny) or no egress is pinned (system).
    #[serde(default)]
    pub egress_id: Option<String>,
    /// Resolved target for the egress, when resolvable.
    #[serde(default)]
    pub target: Option<RouteTarget>,
    /// Human sentence summarising the outcome.
    pub summary: String,
    /// Every Access rule in the order Explain checked it.
    #[serde(default)]
    pub access_checks: Vec<AccessRuleCheck>,
    /// Every Routing rule in the order Explain checked it. Empty when
    /// routing was not consulted (Access = Deny).
    #[serde(default)]
    pub route_checks: Vec<RouteRuleCheck>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessExplain {
    /// Rule id that won, `None` for the default row.
    #[serde(default)]
    pub rule_id: Option<String>,
    pub action: RuleAction,
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingExplain {
    /// Routing rule id that won, `None` for the default exit.
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub egress_id: Option<String>,
    #[serde(default)]
    pub egress_name: Option<String>,
    #[serde(default)]
    pub target: Option<RouteTarget>,
    #[serde(default)]
    pub egress_missing: bool,
    #[serde(default)]
    pub no_available_target: bool,
}

/// One row of `RuleSetList` / `RuleSetStatus`: the stored row plus the
/// daemon's current load state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetStatusRecord {
    pub meta: RuleSetMeta,
    /// "loaded" | "missing" | "corrupt" | "unloaded"
    pub status: String,
    /// Reason when not loaded, for the tooltip.
    #[serde(default)]
    pub detail: Option<String>,
}

// NEW: Push notifications sent from daemon to subscribers
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PushNotification {
    PendingCreated {
        decision: PendingDecision,
    },
    PendingResolved {
        pending_id: String,
        action: RuleAction,
        /// Egress the decision routed through, when the resolving rule had one.
        #[serde(default)]
        egress_id: Option<String>,
        /// Display name of that egress (falls back to the id when missing).
        #[serde(default)]
        egress_name: Option<String>,
    },
    PendingExpired {
        pending_id: String,
    },
    PolicyMatch {
        process_name: Option<String>,
        destination_ip: String,
        destination_port: u16,
        destination_domain: Option<String>,
        rule_id: String,
        action: RuleAction,
        /// Egress the flow exits through when access is `Allow`.
        #[serde(default)]
        egress_id: Option<String>,
        /// Display name of that egress (falls back to the id when missing).
        #[serde(default)]
        egress_name: Option<String>,
        /// Routing rule id that chose the exit (`"default"` for the default
        /// exit), or `None` when routing was not consulted (`Deny`/`Ask`).
        #[serde(default)]
        route_rule_id: Option<String>,
    },
    /// A packet from a socket owned by the kernel itself (the `nfsd` threads
    /// behind an NFS mount, and similar). No user-space process exists, so
    /// there is nothing to ask about: the flow is allowed without a dialog and
    /// without a rule. Emitted so the log viewer shows the traffic instead of
    /// it disappearing.
    KernelAllowed {
        source_port: u16,
        destination_ip: String,
        destination_port: u16,
        destination_domain: Option<String>,
        protocol: TransportProtocol,
    },
    /// A data-path failure the user must be able to see: a proxy that cannot
    /// be reached, an egress whose DNS failed, or a rule that sent a lookup to
    /// an egress with no resolvers. Aggregated by the daemon, so `count` is
    /// the total number of occurrences for the same target since the daemon
    /// started (not just since the previous alert).
    EgressAlert {
        kind: EgressAlertKind,
        target_id: Option<String>,
        detail: String,
        count: u32,
        at_secs: u64,
    },
}

/// Failures inside the recent window that make a target count as broken.
/// One reset connection is a log row; a proxy failing repeatedly is a broken
/// path and drives the tray icon.
pub const ALERT_SUSTAINED_THRESHOLD: u32 = 3;

/// One row of `ControlRequest::EgressAlertStatus`: the most recent alert per
/// (kind, target), with how many times it happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAlertRecord {
    pub kind: EgressAlertKind,
    pub target_id: Option<String>,
    pub detail: String,
    /// Occurrences since the daemon started.
    pub count: u32,
    /// Occurrences in the last five minutes. The tray uses this to tell a
    /// one-off failure (a row in the activity log) from a broken path (amber
    /// icon): a proxy in a reconnect loop is a different situation from a
    /// single reset connection.
    #[serde(default)]
    pub recent_count: u32,
    pub last_at_secs: u64,
}

impl PushNotification {
    /// Group key for log dedup: (process_name, destination_ip:port).
    pub fn group_key(&self) -> (Option<String>, String, u16) {
        match self {
            PushNotification::PolicyMatch {
                process_name,
                destination_ip,
                destination_port,
                ..
            } => (
                process_name.clone(),
                destination_ip.clone(),
                *destination_port,
            ),
            PushNotification::PendingCreated { decision } => (
                decision.flow.process_name.clone(),
                decision.flow.destination_ip.clone(),
                decision.flow.destination_port,
            ),
            PushNotification::PendingResolved { pending_id, .. }
            | PushNotification::PendingExpired { pending_id } => {
                // Resolve/expire carry no flow; fall back to pending-id so
                // the row still appears uniquely.
                (None, pending_id.clone(), 0)
            }
            PushNotification::KernelAllowed {
                destination_ip,
                destination_port,
                ..
            } => (
                Some(KERNEL_PROCESS_LABEL.to_string()),
                destination_ip.clone(),
                *destination_port,
            ),
            PushNotification::EgressAlert {
                kind, target_id, ..
            } => (
                Some(format!("egress {}", target_id.as_deref().unwrap_or("?"))),
                kind.label().to_string(),
                0,
            ),
        }
    }
}

/// Decode one JSON line from the control socket into one or more requests.
///
/// `RuleAction::Route` no longer exists. For a deprecation window, a legacy
/// `AddRule` or `ResolvePendingWithRule` carrying `action: "Route"` plus
/// `rule.egress_id` is translated into an Allow rule plus a routing rule with
/// the same condition and egress. A legacy `ResolvePending { action: "Route" }`
/// is rejected: there is no rule to attach an exit to.
pub fn decode_request(line: &str) -> Result<Vec<ControlRequest>, String> {
    let value: serde_json::Value =
        serde_json::from_str(line).map_err(|e| format!("invalid request JSON: {e}"))?;
    // Unit variants (`ListRules`, `Health`, ...) serialize as bare JSON
    // strings under serde's externally tagged enum format, not as objects.
    let Some(obj) = value.as_object() else {
        let req: ControlRequest =
            serde_json::from_value(value).map_err(|e| format!("invalid request JSON: {e}"))?;
        return Ok(vec![req]);
    };
    let is_legacy_route = |rule: &serde_json::Value| {
        rule.get("action").and_then(|a| a.as_str()) == Some("Route")
            || rule.get("egress_id").is_some_and(|e| !e.is_null())
    };
    if let Some(rule) = obj.get("AddRule") {
        if is_legacy_route(rule) {
            return translate_legacy_add(rule);
        }
    }
    if let Some(body) = obj.get("ResolvePendingWithRule") {
        if let Some(rule) = body.get("rule") {
            if is_legacy_route(rule) || body.get("action").and_then(|a| a.as_str()) == Some("Route")
            {
                return translate_legacy_resolve(body, rule);
            }
        }
    }
    if let Some(body) = obj.get("ResolvePending") {
        if body.get("action").and_then(|a| a.as_str()) == Some("Route") {
            return Err(
                "ResolvePending no longer supports action Route: it resolves access only; \
                 pin an exit with ResolvePendingWithRule { action: Allow, route_rule }"
                    .to_string(),
            );
        }
    }
    let req: ControlRequest =
        serde_json::from_value(value).map_err(|e| format!("invalid request JSON: {e}"))?;
    Ok(vec![req])
}

fn legacy_route_rule(rule: &serde_json::Value) -> Result<RouteRule, String> {
    let mut route: RouteRule = serde_json::from_value(rule.clone())
        .map_err(|e| format!("invalid legacy Route rule: {e}"))?;
    if route.egress_id.trim().is_empty() {
        return Err(
            "legacy Route rule has no egress_id; send an Allow rule and a separate route rule"
                .to_string(),
        );
    }
    route.enabled = true;
    Ok(route)
}

fn translate_legacy_add(rule: &serde_json::Value) -> Result<Vec<ControlRequest>, String> {
    let route = legacy_route_rule(rule)?;
    let mut allow = rule.clone();
    allow["action"] = serde_json::Value::String("Allow".to_string());
    if let Some(obj) = allow.as_object_mut() {
        obj.remove("egress_id");
    }
    let allow: Rule =
        serde_json::from_value(allow).map_err(|e| format!("invalid legacy Route rule: {e}"))?;
    Ok(vec![
        ControlRequest::AddRule(allow),
        ControlRequest::AddRouteRule(route),
    ])
}

fn translate_legacy_resolve(
    body: &serde_json::Value,
    rule: &serde_json::Value,
) -> Result<Vec<ControlRequest>, String> {
    let pending_id = body
        .get("pending_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "pending id cannot be empty".to_string())?
        .to_string();
    let route = legacy_route_rule(rule)?;
    let mut allow = rule.clone();
    allow["action"] = serde_json::Value::String("Allow".to_string());
    if let Some(obj) = allow.as_object_mut() {
        obj.remove("egress_id");
    }
    let rule: Rule =
        serde_json::from_value(allow).map_err(|e| format!("invalid legacy Route rule: {e}"))?;
    Ok(vec![ControlRequest::ResolvePendingWithRule {
        pending_id,
        action: RuleAction::Allow,
        rule,
        route_rule: Some(route),
    }])
}

/// Process column text for traffic the kernel itself owns. It is not a
/// process name and no rule can pin it: the point is to tell the reader that
/// no application exists behind the socket, rather than "unknown".
pub const KERNEL_PROCESS_LABEL: &str = "kernel (no process)";

pub fn validate_request(req: &ControlRequest) -> Result<(), String> {
    match req {
        ControlRequest::DeleteRule { id } if id.trim().is_empty() => {
            Err("rule id cannot be empty".to_string())
        }
        ControlRequest::MoveRule { id, .. } if id.trim().is_empty() => {
            Err("rule id cannot be empty".to_string())
        }
        ControlRequest::MoveRule {
            id,
            before_id,
            after_id,
        } if before_id.as_deref() == Some(id.as_str())
            || after_id.as_deref() == Some(id.as_str()) =>
        {
            Err("rule cannot be moved relative to itself".to_string())
        }
        ControlRequest::ResolvePending { pending_id, .. } if pending_id.trim().is_empty() => {
            Err("pending id cannot be empty".to_string())
        }
        ControlRequest::AwaitPendingDecision { pending_id } if pending_id.trim().is_empty() => {
            Err("pending id cannot be empty".to_string())
        }
        ControlRequest::ListFlows { limit } if *limit == 0 => {
            Err("flow list limit must be > 0".to_string())
        }
        ControlRequest::SubscribeToPending => Ok(()), // Always valid
        ControlRequest::DeleteEgress { id } if id.trim().is_empty() => {
            Err("egress id cannot be empty".to_string())
        }
        ControlRequest::MoveEgressTargetToFront { egress_id, .. }
            if egress_id.trim().is_empty() =>
        {
            Err("egress id cannot be empty".to_string())
        }
        ControlRequest::AddEgressTarget { egress_id, .. } if egress_id.trim().is_empty() => {
            Err("egress id cannot be empty".to_string())
        }
        ControlRequest::RemoveEgressTarget { egress_id, .. } if egress_id.trim().is_empty() => {
            Err("egress id cannot be empty".to_string())
        }
        ControlRequest::UpsertEgress(eg) if eg.id.trim().is_empty() => {
            Err("egress id cannot be empty".to_string())
        }
        ControlRequest::UpsertProxy(px) if px.id.trim().is_empty() => {
            Err("proxy id cannot be empty".to_string())
        }
        ControlRequest::DeleteProxy { id } if id.trim().is_empty() => {
            Err("proxy id cannot be empty".to_string())
        }
        ControlRequest::TestProxyHttp { proxy_id, .. } if proxy_id.trim().is_empty() => {
            Err("proxy id cannot be empty".to_string())
        }
        ControlRequest::TestProxyDns { proxy_id, .. } if proxy_id.trim().is_empty() => {
            Err("proxy id cannot be empty".to_string())
        }
        ControlRequest::TestProxyHttp { url, .. } if url.trim().is_empty() => {
            Err("url cannot be empty".to_string())
        }
        ControlRequest::TestProxyDns { domain, .. } if domain.trim().is_empty() => {
            Err("domain cannot be empty".to_string())
        }
        ControlRequest::TestRouteTarget { host, .. } if host.trim().is_empty() => {
            Err("host cannot be empty".to_string())
        }
        ControlRequest::TestRouteTarget { port: 0, .. } => Err("port cannot be 0".to_string()),
        ControlRequest::UpdateRuleSet {
            name,
            kind,
            source_path,
        } => {
            if name.trim().is_empty() {
                return Err("rule set name cannot be empty".to_string());
            }
            let Some(format) = core_types::RuleSetFormat::parse(kind) else {
                return Err(format!(
                    "unknown rule set kind {kind:?}; use geoip or geosite"
                ));
            };
            // A set id must carry the same prefix as its kind: `geoip:ir`
            // imported as `geosite` would shadow the wrong namespace.
            match name.split_once(':') {
                Some((prefix, code))
                    if prefix.eq_ignore_ascii_case(format.as_str()) && !code.trim().is_empty() => {}
                _ => {
                    return Err(format!(
                        "rule set name {name:?} must be `{}:<code>`",
                        format.as_str()
                    ))
                }
            }
            if source_path.trim().is_empty() {
                return Err("rule set file path cannot be empty".to_string());
            }
            Ok(())
        }
        ControlRequest::RuleSetStatus { name }
        | ControlRequest::ReloadRuleSet { name }
        | ControlRequest::DeleteRuleSet { name }
            if name.trim().is_empty() =>
        {
            Err("rule set name cannot be empty".to_string())
        }
        ControlRequest::PendingSets { pending_id } if pending_id.trim().is_empty() => {
            Err("pending id cannot be empty".to_string())
        }
        // A RuleSet destination needs a process constraint (ladder slot) and a
        // known `geoip:` / `geosite:` prefix. Checked here so every front-end
        // (CLI, GPUI, tray) gets the same rejection.
        ControlRequest::AddRule(rule)
        | ControlRequest::AddRuleWithProcessPriority { rule, .. }
        | ControlRequest::ResolvePendingWithRule { rule, .. } => {
            validate_rule_set_destination(rule)?;
            if let ControlRequest::ResolvePendingWithRule {
                route_rule: Some(route),
                ..
            } = req
            {
                validate_route_rule(route)?;
            }
            Ok(())
        }
        ControlRequest::AddRouteRule(rule) => validate_route_rule(rule),
        ControlRequest::DeleteRouteRule { id } if id.trim().is_empty() => {
            Err("route rule id cannot be empty".to_string())
        }
        ControlRequest::MoveRouteRule {
            id,
            before_id,
            after_id,
        } => {
            if id.trim().is_empty() {
                return Err("route rule id cannot be empty".to_string());
            }
            if before_id.as_deref() == Some(id.as_str()) || after_id.as_deref() == Some(id.as_str())
            {
                return Err("route rule cannot be moved relative to itself".to_string());
            }
            Ok(())
        }
        ControlRequest::SetDefaultRoute { egress_id } => {
            if egress_id.as_deref().is_some_and(|e| e.trim().is_empty()) {
                return Err("egress id cannot be empty (omit it for the system route)".to_string());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_route_rule(rule: &RouteRule) -> Result<(), String> {
    if rule.id.trim().is_empty() {
        return Err("route rule id cannot be empty".to_string());
    }
    if rule.egress_id.trim().is_empty() {
        return Err("a routing rule needs an egress".to_string());
    }
    if let core_types::DestinationMatcher::RuleSet { set_id } = &rule.destination {
        if core_types::normalize_set_id(set_id).is_none() {
            return Err(format!(
                "rule set id {set_id:?} must be `geoip:<code>` or `geosite:<code>`"
            ));
        }
    }
    Ok(())
}

fn validate_rule_set_destination(rule: &Rule) -> Result<(), String> {
    match &rule.destination {
        core_types::DestinationMatcher::RuleSet { set_id } => {
            if core_types::normalize_set_id(set_id).is_none() {
                return Err(format!(
                    "rule set id {set_id:?} must be `geoip:<code>` or `geosite:<code>`"
                ));
            }
            if rule.process_name.is_none() && rule.process_exe.is_none() {
                return Err(
                    "a rule-set destination requires a process constraint (--process or --process-exe)"
                        .to_string(),
                );
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{DestinationMatcher, DomainSource, FlowDirection, RuleDuration};

    fn mk_rule(id: &str) -> Rule {
        Rule {
            id: id.to_string(),
            enabled: true,
            action: RuleAction::Allow,
            duration: RuleDuration::UntilRestart,
            process_name: None,
            process_exe: None,
            destination: DestinationMatcher::IpExact("1.1.1.1".to_string()),
            priority: 5.0,
        }
    }

    #[test]
    fn accepts_valid_add_rule_request() {
        let req = ControlRequest::AddRule(mk_rule("r1"));
        assert_eq!(validate_request(&req), Ok(()));
    }

    #[test]
    fn rejects_empty_delete_rule_id() {
        let req = ControlRequest::DeleteRule {
            id: " ".to_string(),
        };
        assert_eq!(
            validate_request(&req),
            Err("rule id cannot be empty".to_string())
        );
    }

    #[test]
    fn rejects_empty_pending_id() {
        let req = ControlRequest::ResolvePending {
            pending_id: "".to_string(),
            action: RuleAction::Deny,
        };
        assert_eq!(
            validate_request(&req),
            Err("pending id cannot be empty".to_string())
        );
    }

    #[test]
    fn rejects_empty_pending_id_for_await() {
        let req = ControlRequest::AwaitPendingDecision {
            pending_id: " ".to_string(),
        };
        assert_eq!(
            validate_request(&req),
            Err("pending id cannot be empty".to_string())
        );
    }

    #[test]
    fn rejects_zero_flow_list_limit() {
        let req = ControlRequest::ListFlows { limit: 0 };
        assert_eq!(
            validate_request(&req),
            Err("flow list limit must be > 0".to_string())
        );
    }

    #[test]
    fn accepts_subscribe_to_pending_request() {
        let req = ControlRequest::SubscribeToPending;
        assert_eq!(validate_request(&req), Ok(()));
    }

    #[test]
    fn rejects_empty_delete_egress_id() {
        let req = ControlRequest::DeleteEgress {
            id: " ".to_string(),
        };
        assert_eq!(
            validate_request(&req),
            Err("egress id cannot be empty".to_string())
        );
    }

    #[test]
    fn rejects_move_egress_target_with_empty_egress_id() {
        let req = ControlRequest::MoveEgressTargetToFront {
            egress_id: " ".to_string(),
            target: RouteTarget::Tun("wg0".to_string()),
        };
        assert_eq!(
            validate_request(&req),
            Err("egress id cannot be empty".to_string())
        );
    }

    #[test]
    fn move_egress_target_round_trips_through_json() {
        // The request crosses the socket as JSON; the target must survive as a
        // typed value, not a string the daemon has to re-parse.
        let req = ControlRequest::MoveEgressTargetToFront {
            egress_id: "eg-vpn".to_string(),
            target: RouteTarget::Proxy("px1".to_string()),
        };
        let encoded = serde_json::to_string(&req).expect("serialize");
        let decoded = serde_json::from_str::<ControlRequest>(&encoded).expect("deserialize");
        assert_eq!(decoded, req);
    }

    #[test]
    fn add_egress_target_round_trips_through_json() {
        let req = ControlRequest::AddEgressTarget {
            egress_id: "eg-vpn".to_string(),
            target: RouteTarget::Tun("wg0".to_string()),
        };
        let encoded = serde_json::to_string(&req).expect("serialize");
        let decoded = serde_json::from_str::<ControlRequest>(&encoded).expect("deserialize");
        assert_eq!(decoded, req);
    }

    #[test]
    fn rejects_add_egress_target_with_empty_egress_id() {
        let req = ControlRequest::AddEgressTarget {
            egress_id: "  ".to_string(),
            target: RouteTarget::Tun("wg0".to_string()),
        };
        assert_eq!(
            validate_request(&req),
            Err("egress id cannot be empty".to_string())
        );
    }

    #[test]
    fn remove_egress_target_round_trips_through_json() {
        let req = ControlRequest::RemoveEgressTarget {
            egress_id: "eg-vpn".to_string(),
            target: RouteTarget::Device("eth0".to_string()),
        };
        let encoded = serde_json::to_string(&req).expect("serialize");
        let decoded = serde_json::from_str::<ControlRequest>(&encoded).expect("deserialize");
        assert_eq!(decoded, req);
    }

    #[test]
    fn rejects_remove_egress_target_with_empty_egress_id() {
        let req = ControlRequest::RemoveEgressTarget {
            egress_id: String::new(),
            target: RouteTarget::Tun("wg0".to_string()),
        };
        assert_eq!(
            validate_request(&req),
            Err("egress id cannot be empty".to_string())
        );
    }

    #[test]
    fn subscription_ack_serializes() {
        let resp = ControlResponse::SubscriptionAck;
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("SubscriptionAck"));
    }

    #[test]
    fn push_notification_pending_created_serializes() {
        let decision = PendingDecision {
            id: "p1".to_string(),
            flow: FlowContext {
                reverse_dns: None,
                process_origin: core_types::ProcessOrigin::Unresolved,
                process_name: Some("firefox".to_string()),
                process_exe: None,
                app_name: None,
                source_ip: "10.0.0.1".to_string(),
                source_port: 54321,
                destination_ip: "8.8.8.8".to_string(),
                destination_port: 443,
                destination_domain: Some("google.com".to_string()),
                domain_source: DomainSource::Sni,
                protocol: TransportProtocol::Tcp,
                direction: FlowDirection::Outbound,
                device_label: None,
                tcp_syn: false,
            },
            created_at_secs: 1000,
            deadline_at_secs: 1100,
            matched_sets: Vec::new(),
        };
        let notif = PushNotification::PendingCreated { decision };
        let json = serde_json::to_string(&notif).unwrap();
        assert!(json.contains("PendingCreated"));
        assert!(json.contains("firefox"));
    }

    #[test]
    fn push_notification_pending_resolved_serializes() {
        let notif = PushNotification::PendingResolved {
            pending_id: "p1".to_string(),
            action: RuleAction::Allow,
            egress_id: None,
            egress_name: None,
        };
        let json = serde_json::to_string(&notif).unwrap();
        assert!(json.contains("PendingResolved"));
        assert!(json.contains("Allow"));
    }

    #[test]
    fn push_notification_pending_expired_serializes() {
        let notif = PushNotification::PendingExpired {
            pending_id: "p1".to_string(),
        };
        let json = serde_json::to_string(&notif).unwrap();
        assert!(json.contains("PendingExpired"));
    }

    #[test]
    fn rejects_empty_proxy_id_for_test_http() {
        let req = ControlRequest::TestProxyHttp {
            proxy_id: "".to_string(),
            url: "https://example.com".to_string(),
        };
        assert_eq!(
            validate_request(&req),
            Err("proxy id cannot be empty".to_string())
        );
    }

    #[test]
    fn rejects_empty_url_for_test_http() {
        let req = ControlRequest::TestProxyHttp {
            proxy_id: "px-1".to_string(),
            url: "  ".to_string(),
        };
        assert_eq!(
            validate_request(&req),
            Err("url cannot be empty".to_string())
        );
    }

    #[test]
    fn rejects_empty_domain_for_test_dns() {
        let req = ControlRequest::TestProxyDns {
            proxy_id: "px-1".to_string(),
            domain: "".to_string(),
        };
        assert_eq!(
            validate_request(&req),
            Err("domain cannot be empty".to_string())
        );
    }

    #[test]
    fn accepts_valid_test_proxy_http() {
        let req = ControlRequest::TestProxyHttp {
            proxy_id: "px-1".to_string(),
            url: "https://example.com".to_string(),
        };
        assert_eq!(validate_request(&req), Ok(()));
    }

    #[test]
    fn accepts_valid_test_proxy_dns() {
        let req = ControlRequest::TestProxyDns {
            proxy_id: "px-1".to_string(),
            domain: "google.com".to_string(),
        };
        assert_eq!(validate_request(&req), Ok(()));
    }

    #[test]
    fn test_route_target_requires_host_and_nonzero_port() {
        assert_eq!(
            validate_request(&ControlRequest::TestRouteTarget {
                target: core_types::RouteTarget::Device("eth0".into()),
                host: "1.1.1.1".into(),
                port: 443,
            }),
            Ok(())
        );
        assert!(validate_request(&ControlRequest::TestRouteTarget {
            target: core_types::RouteTarget::Tun("wg0".into()),
            host: "  ".into(),
            port: 443,
        })
        .is_err());
        assert!(validate_request(&ControlRequest::TestRouteTarget {
            target: core_types::RouteTarget::Proxy("px-1".into()),
            host: "1.1.1.1".into(),
            port: 0,
        })
        .is_err());
    }

    #[test]
    fn proxy_test_result_serializes() {
        let resp = ControlResponse::ProxyTestResult {
            success: true,
            latency_ms: 150,
            error: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("ProxyTestResult"));
        assert!(json.contains("150"));
    }
}

#[cfg(test)]
mod rule_set_tests {
    use super::*;
    use core_types::{DestinationMatcher, RuleDuration};

    fn rule(action: RuleAction, dest: DestinationMatcher, proc: Option<&str>) -> Rule {
        Rule {
            id: "r".into(),
            enabled: true,
            action,
            duration: RuleDuration::Permanent,
            process_name: proc.map(str::to_string),
            process_exe: None,
            destination: dest,
            priority: 0.0,
        }
    }

    #[test]
    fn ruleset_destination_json_round_trips() {
        let r = rule(
            RuleAction::Deny,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            Some("firefox"),
        );
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("RuleSet"), "{json}");
        let back: Rule = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn ruleset_rule_requires_process_and_known_prefix() {
        let ok = ControlRequest::AddRule(rule(
            RuleAction::Deny,
            DestinationMatcher::RuleSet {
                set_id: "geosite:ads".into(),
            },
            Some("firefox"),
        ));
        assert_eq!(validate_request(&ok), Ok(()));
        let no_proc = ControlRequest::AddRule(rule(
            RuleAction::Allow,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            None,
        ));
        assert!(validate_request(&no_proc).is_err());
        let bad_prefix = ControlRequest::AddRule(rule(
            RuleAction::Deny,
            DestinationMatcher::RuleSet {
                set_id: "geoip:".into(),
            },
            Some("f"),
        ));
        assert!(validate_request(&bad_prefix).is_err());
        // The same checks apply to the dialog's atomic resolve.
        let pending = ControlRequest::ResolvePendingWithRule {
            pending_id: "p1".into(),
            action: RuleAction::Deny,
            rule: rule(
                RuleAction::Deny,
                DestinationMatcher::RuleSet {
                    set_id: "bogus:x".into(),
                },
                Some("f"),
            ),
            route_rule: None,
        };
        assert!(validate_request(&pending).is_err());
    }

    #[test]
    fn update_rule_set_request_validation() {
        let ok = ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "geoip".into(),
            source_path: "/tmp/geoip.dat".into(),
        };
        assert_eq!(validate_request(&ok), Ok(()));
        let mismatch = ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "geosite".into(),
            source_path: "/tmp/geoip.dat".into(),
        };
        assert!(validate_request(&mismatch).is_err());
        let unknown = ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "asn".into(),
            source_path: "/tmp/x".into(),
        };
        assert!(validate_request(&unknown).is_err());
        let no_file = ControlRequest::UpdateRuleSet {
            name: "geoip:ir".into(),
            kind: "geoip".into(),
            source_path: " ".into(),
        };
        assert!(validate_request(&no_file).is_err());
    }

    #[test]
    fn pending_created_matched_sets_default_on_old_json() {
        // Older daemons omit `matched_sets`; a new client must still parse.
        let old = r#"{"PendingCreated":{"pending_id":"p1","created_at_secs":1,"deadline_at_secs":2,"protocol":"Tcp"}}"#;
        let decoded: ControlResponse = serde_json::from_str(old).expect("old JSON");
        match decoded {
            ControlResponse::PendingCreated { matched_sets, .. } => {
                assert!(matched_sets.is_empty())
            }
            other => panic!("{other:?}"),
        }
        let with = ControlResponse::PendingCreated {
            pending_id: "p1".into(),
            created_at_secs: 1,
            deadline_at_secs: 2,
            protocol: TransportProtocol::Tcp,
            matched_sets: vec![core_types::SetMatch {
                set_id: "geoip:ir".into(),
                set_type: core_types::RuleSetFormat::Geoip,
                entry_count: 1748,
            }],
        };
        let json = serde_json::to_string(&with).unwrap();
        assert_eq!(
            serde_json::from_str::<ControlResponse>(&json).unwrap(),
            with
        );
    }

    #[test]
    fn pending_sets_round_trips() {
        let req = ControlRequest::PendingSets {
            pending_id: "pending-1".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<ControlRequest>(&json).unwrap(), req);
    }

    fn route_rule_json() -> serde_json::Value {
        serde_json::json!({
            "id": "r1",
            "destination": "Any",
            "egress_id": "eg-vpn"
        })
    }

    #[test]
    fn unit_variant_requests_decode_from_bare_strings() {
        for req in [
            ControlRequest::ListRules,
            ControlRequest::ListEgresses,
            ControlRequest::ListProxies,
            ControlRequest::ListRuleSets,
            ControlRequest::ListRouteRules,
            ControlRequest::Health,
            ControlRequest::SubscribeToPending,
        ] {
            let line = serde_json::to_string(&req).expect("serialize");
            let decoded = decode_request(&line).expect("decode");
            assert_eq!(decoded, vec![req]);
        }
    }

    #[test]
    fn legacy_add_rule_with_route_translates_to_allow_plus_route_rule() {
        let legacy = serde_json::json!({
            "AddRule": {
                "id": "old",
                "enabled": true,
                "action": "Route",
                "duration": "Permanent",
                "process_name": "curl",
                "destination": {"DomainExact": "example.com"},
                "egress_id": "eg-vpn",
                "priority": 3.0
            }
        })
        .to_string();
        let reqs = decode_request(&legacy).expect("translated");
        assert_eq!(reqs.len(), 2);
        match &reqs[0] {
            ControlRequest::AddRule(rule) => {
                assert_eq!(rule.action, RuleAction::Allow);
                assert_eq!(rule.process_name.as_deref(), Some("curl"));
            }
            other => panic!("{other:?}"),
        }
        match &reqs[1] {
            ControlRequest::AddRouteRule(route) => {
                assert_eq!(route.egress_id, "eg-vpn");
                assert_eq!(route.process_name.as_deref(), Some("curl"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn legacy_resolve_pending_with_route_translates_and_plain_resolve_is_rejected() {
        let legacy = serde_json::json!({
            "ResolvePendingWithRule": {
                "pending_id": "p1",
                "action": "Route",
                "rule": {
                    "id": "ui",
                    "enabled": true,
                    "action": "Route",
                    "duration": "UntilRestart",
                    "process_name": "curl",
                    "destination": "Any",
                    "egress_id": "eg-vpn",
                    "priority": 0.0
                }
            }
        })
        .to_string();
        let reqs = decode_request(&legacy).expect("translated");
        assert!(matches!(
            &reqs[0],
            ControlRequest::ResolvePendingWithRule {
                action: RuleAction::Allow,
                route_rule: Some(_),
                ..
            }
        ));
        let rejected = serde_json::json!({
            "ResolvePending": {"pending_id": "p1", "action": "Route"}
        })
        .to_string();
        assert!(decode_request(&rejected).is_err());
    }

    #[test]
    fn route_rule_requests_validate_and_round_trip() {
        let ok = serde_json::from_value::<ControlRequest>(serde_json::json!({
            "AddRouteRule": route_rule_json()
        }))
        .unwrap();
        assert_eq!(validate_request(&ok), Ok(()));
        // A route rule needs an egress and a non-empty id.
        let no_egress = serde_json::from_value::<ControlRequest>(serde_json::json!({
            "AddRouteRule": {"id":"r1","destination":"Any","egress_id":" "}
        }))
        .unwrap();
        assert!(validate_request(&no_egress).is_err());
        let bad_set = serde_json::from_value::<ControlRequest>(serde_json::json!({
            "AddRouteRule": {"id":"r1","destination":{"RuleSet":{"set_id":"bogus:x"}},"egress_id":"eg"}
        }))
        .unwrap();
        assert!(validate_request(&bad_set).is_err());
        let pair = serde_json::from_value::<ControlRequest>(serde_json::json!({
            "ResolvePendingWithRule": {
                "pending_id": "p1",
                "action": "Allow",
                "rule": {
                    "id": "ui",
                    "enabled": true,
                    "action": "Allow",
                    "duration": "UntilRestart",
                    "process_name": null,
                    "destination": "Any",
                    "priority": 0.0
                },
                "route_rule": route_rule_json()
            }
        }))
        .unwrap();
        assert_eq!(validate_request(&pair), Ok(()));
        let json = serde_json::to_string(&pair).unwrap();
        assert_eq!(serde_json::from_str::<ControlRequest>(&json).unwrap(), pair);
    }
}
