use core_types::{
    DestinationMatcher, FlowContext, ProcessPriority, RouteRule, Rule, RuleAction, RuleSetFormat,
    RuleSetMeta,
};
use metrics::{counter, histogram};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRule {
    pub rule_id: String,
    pub action: RuleAction,
    /// Set when the winning rule is an Access rule whose referenced rule set
    /// is missing or corrupt. `action` is then `Deny` (fail closed); the
    /// caller raises the `RuleSetUnavailable` alert and counts the drop under
    /// its own reason.
    pub set_unavailable: Option<SetError>,
}

// ---------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------

/// Why a rule-set lookup could not produce an answer. The caller decides
/// what it means: an Access rule treats it as Deny (fail closed); a Routing
/// rule skips the rule and falls through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// No `rule_sets` row for the id.
    Missing { set_id: String },
    /// The row exists but the file could not be read or parsed.
    Corrupt { set_id: String, reason: String },
    /// The set is a geoip/geosite set that does not answer this kind of
    /// lookup (e.g. an IP lookup against a geosite set, or a host that looks
    /// like an IP against a geosite set).
    WrongKind { set_id: String },
}

impl SetError {
    pub fn set_id(&self) -> &str {
        match self {
            SetError::Missing { set_id }
            | SetError::Corrupt { set_id, .. }
            | SetError::WrongKind { set_id } => set_id,
        }
    }

    /// Short, stable reason for counters and `policy:` lines.
    pub fn reason(&self) -> &'static str {
        match self {
            SetError::Missing { .. } => "missing",
            SetError::Corrupt { .. } => "corrupt",
            SetError::WrongKind { .. } => "wrong_kind",
        }
    }
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetError::Missing { set_id } => write!(f, "rule set {set_id:?} is missing"),
            SetError::Corrupt { set_id, reason } => {
                write!(f, "rule set {set_id:?} is corrupt: {reason}")
            }
            SetError::WrongKind { set_id } => {
                write!(f, "rule set {set_id:?} has the wrong kind for this lookup")
            }
        }
    }
}

impl std::error::Error for SetError {}

/// Read-only view of the imported rule sets, used by `destination_matches`
/// and the display-only membership helper. Implementations may load a set
/// lazily on first reference (the daemon does); `policy-engine` never does
/// I/O itself.
///
/// Both lookups return `Result<bool, SetError>`: an `Err` means the set
/// could not be evaluated, not "no match".
pub trait SetIndex {
    /// Whether the set exists and parsed. `Err` when it is missing or
    /// corrupt — independent of the flow, so an Access rule whose set cannot
    /// be evaluated fails closed whatever the destination looks like.
    fn available(&self, set_id: &str) -> Result<(), SetError>;
    /// True when `ip` is in the set. `Err` when the set is missing, corrupt,
    /// or not an IP set.
    fn contains_ip(&self, set_id: &str, ip: &str) -> Result<bool, SetError>;
    /// True when `host` is in the set. `Err` when the set is missing,
    /// corrupt, or not a domain set.
    fn contains_domain(&self, set_id: &str, host: &str) -> Result<bool, SetError>;
}

/// Index with no sets loaded. Every lookup is `Missing`, so a `RuleSet` rule
/// fails closed (Access rule Deny) instead of silently matching nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSets;

impl SetIndex for NoSets {
    fn available(&self, set_id: &str) -> Result<(), SetError> {
        Err(SetError::Missing {
            set_id: set_id.to_string(),
        })
    }
    fn contains_ip(&self, set_id: &str, _ip: &str) -> Result<bool, SetError> {
        Err(SetError::Missing {
            set_id: set_id.to_string(),
        })
    }
    fn contains_domain(&self, set_id: &str, _host: &str) -> Result<bool, SetError> {
        Err(SetError::Missing {
            set_id: set_id.to_string(),
        })
    }
}

/// Result of matching a destination: a decisive bool, or a set that could
/// not be evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestMatch {
    Yes,
    No,
    /// A referenced set failed to load or is not applicable. On an Access
    /// rule this is a Deny (fail closed); on a Routing rule the rule is
    /// skipped.
    SetUnavailable(SetError),
}

// ---------------------------------------------------------------------------
// Rule-set id helpers
// ---------------------------------------------------------------------------

pub use core_types::{normalize_set_id, parse_set_id};

/// True when every `RuleSet` destination on `rule` has a known prefix.
pub fn rule_set_ids_valid(rule: &Rule) -> bool {
    match &rule.destination {
        DestinationMatcher::RuleSet { set_id } => normalize_set_id(set_id).is_some(),
        _ => true,
    }
}

/// True when `rule` is a `RuleSet` destination without a process constraint.
///
/// The ladder has no slot for a process-less rule-set rule (see
/// `priority_base`); such a rule would match every app against thousands of
/// destinations. Callers reject it at the API boundary.
pub fn rule_set_requires_process(rule: &Rule) -> bool {
    matches!(rule.destination, DestinationMatcher::RuleSet { .. })
        && rule.process_name.is_none()
        && rule.process_exe.is_none()
}

/// Wildcard match for `DomainWildcard(pattern)` against a flow's `destination_domain`.
///
/// The stored pattern is the apex (e.g. `"example.com"`) — the GPUI decision
/// dialog and the CLI both strip the `*.` prefix before persisting. However
/// rules created via the settings form, the JSON-RPC, or imported from a
/// previous schema may still carry the `*.` prefix. This function is
/// intentionally lenient and accepts both `"foo.com"` and `"*.foo.com"` so we
/// don't silently fail to match real rules.
///
/// Semantics: matches the apex itself **and** any depth of proper subdomains.
/// `"example.com"` matches `"example.com"`, `"api.example.com"` and
/// `"a.b.example.com"` but not `"notexample.com"`. This deviates from the
/// original subdomains-only contract: re-prompting the user for the very
/// host they just wildcarded felt like a broken rule (see
/// `docs/decision-dialog-ux.md`).
fn wildcard_matches(pattern: &str, host: &str) -> bool {
    let apex = pattern.strip_prefix("*.").unwrap_or(pattern);
    if apex.is_empty() {
        return false;
    }
    host == apex || host.ends_with(&format!(".{apex}"))
}

/// True when `ip` falls inside the network described by `prefix`.
///
/// Accepts real CIDR notation (`"10.0.0.0/8"` — the form the GPUI dialog,
/// settings form, and CLI all persist). Falls back to a literal string
/// prefix (`"10.0.0."`) for rules stored by older versions or imported
/// from foreign schemas. Unparsable prefixes match nothing rather than
/// everything.
fn cidr_contains(prefix: &str, ip: &str) -> bool {
    if let Some((net_str, len_str)) = prefix.split_once('/') {
        let (Ok(net), Ok(len), Ok(addr)) = (
            net_str.parse::<std::net::Ipv4Addr>(),
            len_str.parse::<u32>(),
            ip.parse::<std::net::Ipv4Addr>(),
        ) else {
            return false;
        };
        if len > 32 {
            return false;
        }
        let mask: u32 = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        (u32::from(net) & mask) == (u32::from(addr) & mask)
    } else {
        ip.starts_with(prefix)
    }
}

/// True when `flow`'s domain is usable for a domain match.
///
/// A DNS-only name is a prior for the IP, not an observation about this
/// connection. On a hostname-bearing port it stays a deferral hint (the
/// SYN defers until the ClientHello), but a `RuleSet` domain rule must not
/// let it decide a TLS SYN — the same rule the plain domain matchers follow
/// via the deferral in `ControlService::register`.
fn flow_has_domain(flow: &FlowContext) -> Option<&str> {
    flow.destination_domain.as_deref()
}

fn destination_matches(rule: &Rule, flow: &FlowContext, sets: &dyn SetIndex) -> DestMatch {
    match &rule.destination {
        DestinationMatcher::Any => DestMatch::Yes,
        DestinationMatcher::IpExact(ip) => bool_match(flow.destination_ip == *ip),
        DestinationMatcher::Cidr(prefix) => bool_match(cidr_contains(prefix, &flow.destination_ip)),
        DestinationMatcher::DomainExact(domain) => {
            bool_match(flow_has_domain(flow) == Some(domain.as_str()))
        }
        DestinationMatcher::DomainWildcard(pattern) => bool_match(
            flow_has_domain(flow)
                .map(|h| wildcard_matches(pattern, h))
                .unwrap_or(false),
        ),
        DestinationMatcher::RuleSet { set_id } => match_set(set_id, flow, sets),
    }
}

fn bool_match(b: bool) -> DestMatch {
    if b {
        DestMatch::Yes
    } else {
        DestMatch::No
    }
}

/// Match a `RuleSet` destination. IP sets answer against the destination IP
/// (never fabricating a domain); domain sets answer against the flow's
/// domain, and only an in-band one on a TLS SYN (`Sni` / `Host`), because
/// a DNS-only name is a prior for the IP, not an observation for this
/// connection.
fn match_set(set_id: &str, flow: &FlowContext, sets: &dyn SetIndex) -> DestMatch {
    let Some((format, _code)) = parse_set_id(set_id) else {
        return DestMatch::SetUnavailable(SetError::Missing {
            set_id: set_id.to_string(),
        });
    };
    // Fail closed on the set before looking at the flow: a rule whose set is
    // missing or corrupt cannot be evaluated at all.
    if let Err(e) = sets.available(set_id) {
        return DestMatch::SetUnavailable(e);
    }
    match format {
        RuleSetFormat::Geoip => match sets.contains_ip(set_id, &flow.destination_ip) {
            Ok(true) => DestMatch::Yes,
            Ok(false) => DestMatch::No,
            Err(e) => DestMatch::SetUnavailable(e),
        },
        RuleSetFormat::Geosite => {
            let Some(host) = flow_has_domain(flow) else {
                return DestMatch::No;
            };
            // Only a name read from the packet (SNI / HTTP Host) proves the
            // destination belongs to a domain set. A DNS-only name is a prior
            // for the IP: on a TLS SYN it must not decide the connection, and
            // elsewhere it is not proof enough for a whole-set match either.
            if !flow.domain_source.is_in_band() {
                return DestMatch::No;
            }
            match sets.contains_domain(set_id, host) {
                Ok(true) => DestMatch::Yes,
                Ok(false) => DestMatch::No,
                Err(e) => DestMatch::SetUnavailable(e),
            }
        }
    }
}

fn process_matches(rule: &Rule, flow: &FlowContext) -> bool {
    process_matches_fields(
        rule.process_exe.as_deref(),
        rule.process_name.as_deref(),
        flow,
    )
}

/// Every identity field the rule pins must be present on the flow and equal.
/// When attribution failed the flow has no process, so it cannot prove it is
/// the app the rule was written for — and an unproven flow must never inherit
/// someone else's permission or exit. This holds for access and routing rules
/// alike: the dialog is the only way to establish the pair.
///
/// The exe path is the stronger key when both sides carry one, but a rule
/// that pins only the exe must not fall through to a flow with no exe (that
/// fallback matched every unnamed flow).
fn process_matches_fields(
    rule_exe: Option<&str>,
    rule_name: Option<&str>,
    flow: &FlowContext,
) -> bool {
    if let Some(rule_exe) = rule_exe {
        if flow.process_exe.as_deref() != Some(rule_exe) {
            return false;
        }
    }
    if let Some(rule_name) = rule_name {
        if flow.process_name.as_deref() != Some(rule_name) {
            return false;
        }
    }
    true
}

/// Built-in restriction ladder — default priority *bases* for new rules.
/// See the priority ladder. Higher base = more restricted combo = higher precedence.
/// Deliberate orderings: wildcard > cidr on both axes (a domain wildcard
/// constrains intent more tightly than a CIDR range); ip > domain (IP match
/// is deterministic, domain match depends on resolution).
///
/// `RuleSet` requires a process constraint and sits in a dedicated slot
/// below `Cidr` (base 8): a set spans thousands of destinations, so it is
/// less specific than one CIDR yet still constrained to one app. A
/// process-less `RuleSet` is rejected at the API (see
/// `rule_set_requires_process`); `priority_base` still returns a value
/// below the global `Any` (1.0) so a hand-written row can never outrank a
/// real rule.
///
/// `process + Any` has no destination specificity to rank by, so it splits
/// into two creator-chosen slots: `High` (7) or `Low` (2). There is no
/// default tier — plain `AddRule` seeds `High`.
pub fn priority_base(rule: &Rule, process_priority: ProcessPriority) -> f64 {
    let has_proc = rule.process_name.is_some() || rule.process_exe.is_some();
    match (&rule.destination, has_proc) {
        (DestinationMatcher::IpExact(_), true) => 12.0,
        (DestinationMatcher::DomainExact(_), true) => 11.0,
        (DestinationMatcher::DomainWildcard(_), true) => 10.0,
        (DestinationMatcher::Cidr(_), true) => 9.0,
        (DestinationMatcher::RuleSet { .. }, true) => 8.0,
        (DestinationMatcher::Any, true) => match process_priority {
            ProcessPriority::High => 7.0,
            ProcessPriority::Low => 2.0,
        },
        (DestinationMatcher::IpExact(_), false) => 6.0,
        (DestinationMatcher::DomainExact(_), false) => 5.0,
        (DestinationMatcher::DomainWildcard(_), false) => 4.0,
        (DestinationMatcher::Cidr(_), false) => 3.0,
        (DestinationMatcher::Any, false) => 1.0,
        // Not creatable (rejected by validation); kept below every real slot
        // so an old or hand-written row cannot outrank them.
        (DestinationMatcher::RuleSet { .. }, false) => 0.0,
    }
}

/// Seed a new rule's priority: `base + recency fraction`.
///
/// `creation_seq` is a monotonically increasing creation counter (SQLite
/// `rowid` works). The fraction stays strictly inside `(base, base + 1)` so
/// it can never leak into a neighboring combo's range, and newer rules in
/// the same combo class rank above older ones (newest intent wins). The
/// `% 999` wrap reorders after 999 same-combo rules — accepted per the priority ladder.
pub fn seed_priority(rule: &Rule, creation_seq: i64, process_priority: ProcessPriority) -> f64 {
    priority_base(rule, process_priority) + (creation_seq.rem_euclid(999) as f64) / 1000.0
}

fn action_rank(action: &RuleAction) -> u8 {
    match action {
        RuleAction::Deny => 3,
        RuleAction::Allow => 2,
        RuleAction::Ask => 1,
    }
}

/// Why one rule did not match a flow, for the Explain view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMiss {
    Disabled,
    /// The process could not be proven for this flow, so an app-pinned rule
    /// cannot match it (fail closed).
    AppNotProven,
    /// The flow's proved app differs from the app the rule pins.
    AppMismatch,
    /// The flow has no destination name the rule can match against.
    NoDomain,
    /// The rule's destination matcher does not match the flow's IP/domain.
    DestinationMismatch,
    /// The rule names a rule set that is missing or corrupt. On an Access
    /// rule this forces Deny (fail closed); on a Routing rule the rule is
    /// skipped and traffic falls through.
    SetUnavailable(SetError),
}

impl RuleMiss {
    /// Short human sentence for the Explain view's "why not" column.
    pub fn reason(&self) -> String {
        match self {
            RuleMiss::Disabled => "disabled".to_string(),
            RuleMiss::AppNotProven => "app not proven — app rule skipped".to_string(),
            RuleMiss::AppMismatch => "app does not match".to_string(),
            RuleMiss::NoDomain => "no domain known".to_string(),
            RuleMiss::DestinationMismatch => "destination does not match".to_string(),
            RuleMiss::SetUnavailable(err) => match err {
                SetError::Missing { set_id } => format!("set {set_id} is missing"),
                SetError::Corrupt { set_id, .. } => format!("set {set_id} is corrupt"),
                SetError::WrongKind { set_id } => format!("set {set_id} has the wrong kind"),
            },
        }
    }
}

/// One Access rule as Explain walked it, in evaluation order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessCheck {
    pub rule_id: String,
    pub action: RuleAction,
    /// `Some` for the deciding rule (the first match in priority order — the
    /// same rule `resolve_action` returns).
    pub matched: bool,
    /// Set when the match came from a rule whose set is unavailable; the
    /// effective action is then Deny (fail closed).
    pub set_unavailable: Option<SetError>,
    pub miss: Option<RuleMiss>,
}

/// One Routing rule as Explain walked it, in evaluation order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCheck {
    pub rule_id: String,
    pub egress_id: String,
    pub matched: bool,
    /// A routing rule whose set is unavailable is skipped, not failed closed.
    pub miss: Option<RuleMiss>,
}

/// Explain the Access list: the deciding rule (same choice as
/// [`resolve_action`]) plus a row per rule in the order it was checked.
///
/// The winner is the highest-priority matching rule. Because the caller's
/// list may not be sorted, the rows are ordered by the same key the resolver
/// uses (priority descending, then id), so the winning row is always first
/// among matches.
pub fn explain_action(
    rules: &[Rule],
    flow: &FlowContext,
    sets: &dyn SetIndex,
) -> (Vec<AccessCheck>, Option<ResolvedRule>) {
    let mut ordered: Vec<&Rule> = rules.iter().collect();
    ordered.sort_by(|a, b| {
        b.priority
            .partial_cmp(&a.priority)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    let resolved = resolve_action(rules, flow, sets);
    let winner_id = resolved.as_ref().map(|r| r.rule_id.clone());
    let mut rows = Vec::with_capacity(ordered.len());
    let mut decided = false;
    for r in ordered {
        let (_matched, effective_action, set_unavailable, miss) = if !r.enabled {
            (false, r.action.clone(), None, Some(RuleMiss::Disabled))
        } else if let Some(why) = process_miss(r, flow) {
            (false, r.action.clone(), None, Some(why))
        } else {
            match destination_matches(r, flow, sets) {
                DestMatch::Yes => (true, r.action.clone(), None, None),
                DestMatch::No => (
                    false,
                    r.action.clone(),
                    None,
                    Some(destination_miss(r, flow)),
                ),
                DestMatch::SetUnavailable(err) => (true, RuleAction::Deny, Some(err.clone()), None),
            }
        };
        // Only the resolver's chosen rule is the deciding row, even when
        // several lower-priority rules also happen to match (the resolver
        // picks by priority, then action rank, then id).
        let is_winner = !decided && winner_id.as_deref() == Some(r.id.as_str());
        if is_winner {
            decided = true;
        }
        rows.push(AccessCheck {
            rule_id: r.id.clone(),
            action: effective_action,
            matched: is_winner,
            set_unavailable: if is_winner { set_unavailable } else { None },
            miss,
        });
    }
    (rows, resolved)
}

/// Explain the Routing list: the deciding rule (same choice as
/// [`resolve_route`]) plus a row per rule in the order it was checked.
pub fn explain_route(
    rules: &[RouteRule],
    default_egress: Option<&str>,
    flow: &FlowContext,
    sets: &dyn SetIndex,
) -> (Vec<RouteCheck>, RouteOutcome) {
    let mut ordered: Vec<&RouteRule> = rules.iter().collect();
    ordered.sort_by(|a, b| {
        b.priority
            .partial_cmp(&a.priority)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    let outcome = resolve_route(rules, default_egress, flow, sets);
    let winner_id = match &outcome {
        RouteOutcome::Matched { rule_id, .. } => Some(rule_id.as_str()),
        RouteOutcome::Default { .. } => None,
    };
    let mut rows = Vec::with_capacity(ordered.len());
    let mut decided = false;
    for r in ordered {
        let miss = if !r.enabled {
            Some(RuleMiss::Disabled)
        } else if let Some(why) =
            process_miss_fields(r.process_exe.as_deref(), r.process_name.as_deref(), flow)
        {
            Some(why)
        } else {
            let probe = Rule {
                id: r.id.clone(),
                enabled: true,
                action: RuleAction::Allow,
                duration: r.duration,
                process_name: None,
                process_exe: None,
                destination: r.destination.clone(),
                priority: 0.0,
            };
            match destination_matches(&probe, flow, sets) {
                DestMatch::Yes => None,
                DestMatch::No => Some(destination_miss(&probe, flow)),
                DestMatch::SetUnavailable(err) => Some(RuleMiss::SetUnavailable(err)),
            }
        };
        let is_winner = !decided && miss.is_none() && winner_id == Some(r.id.as_str());
        if is_winner {
            decided = true;
        }
        rows.push(RouteCheck {
            rule_id: r.id.clone(),
            egress_id: r.egress_id.clone(),
            matched: is_winner,
            miss,
        });
    }
    (rows, outcome)
}

/// Why the process field of `rule` does not match `flow` (if it does not).
fn process_miss(rule: &Rule, flow: &FlowContext) -> Option<RuleMiss> {
    process_miss_fields(
        rule.process_exe.as_deref(),
        rule.process_name.as_deref(),
        flow,
    )
}

fn process_miss_fields(
    rule_exe: Option<&str>,
    rule_name: Option<&str>,
    flow: &FlowContext,
) -> Option<RuleMiss> {
    let pins = rule_exe.is_some() || rule_name.is_some();
    if !pins {
        return None;
    }
    if flow.process_name.is_none() && flow.process_exe.is_none() {
        return Some(RuleMiss::AppNotProven);
    }
    if process_matches_fields(rule_exe, rule_name, flow) {
        None
    } else {
        Some(RuleMiss::AppMismatch)
    }
}

/// A short reason the destination of `rule` does not match `flow`.
fn destination_miss(rule: &Rule, flow: &FlowContext) -> RuleMiss {
    match &rule.destination {
        DestinationMatcher::Any => RuleMiss::DestinationMismatch,
        DestinationMatcher::IpExact(_) | DestinationMatcher::Cidr(_) => {
            RuleMiss::DestinationMismatch
        }
        DestinationMatcher::DomainExact(_) | DestinationMatcher::DomainWildcard(_) => {
            if flow.destination_domain.is_none() {
                RuleMiss::NoDomain
            } else {
                RuleMiss::DestinationMismatch
            }
        }
        DestinationMatcher::RuleSet { set_id } => match parse_set_id(set_id) {
            Some((RuleSetFormat::Geosite, _)) if flow.destination_domain.is_none() => {
                RuleMiss::NoDomain
            }
            Some((RuleSetFormat::Geosite, _)) if !flow.domain_source.is_in_band() => {
                RuleMiss::DestinationMismatch
            }
            _ => RuleMiss::DestinationMismatch,
        },
    }
}

/// True when `rule` is enabled and every field it pins matches the flow.
///
/// A `RuleSet` that cannot be evaluated counts as **not matching** here
/// (the safe reading for the pending sweep, which asks "does this flow fall
/// under the rule I just added?"). Use [`resolve_action_with_sets`] on the
/// decision path, where an unavailable set on an Access rule is a Deny.
pub fn rule_matches(rule: &Rule, flow: &FlowContext, sets: &dyn SetIndex) -> bool {
    rule.enabled
        && process_matches(rule, flow)
        && destination_matches(rule, flow, sets) == DestMatch::Yes
}

/// Resolve the access verdict with sets. An Access rule whose referenced set
/// is missing or corrupt matches **as Deny** (fail closed): the resolver
/// counter `netkeep.policy.set_unavailable` is incremented and the rule
/// competes on its own priority like any other, so a Deny over a set never
/// stops denying and an Allow over a set never silently falls through to
/// the default row.
pub fn resolve_action(
    rules: &[Rule],
    flow: &FlowContext,
    sets: &dyn SetIndex,
) -> Option<ResolvedRule> {
    let start = std::time::Instant::now();
    counter!("netkeep.policy.evaluations").increment(1);

    let mut winner: Option<(&Rule, RuleAction, Option<SetError>)> = None;
    for r in rules {
        if !r.enabled || !process_matches(r, flow) {
            continue;
        }
        let (matched, action, set_err) = match destination_matches(r, flow, sets) {
            DestMatch::Yes => (true, r.action.clone(), None),
            DestMatch::No => (false, r.action.clone(), None),
            // Access rule: fail closed as Deny, whatever the rule's own
            // action was.
            DestMatch::SetUnavailable(err) => (true, RuleAction::Deny, Some(err)),
        };
        if !matched {
            continue;
        }
        let better = match &winner {
            None => true,
            Some((best, best_action, _)) => {
                r.priority
                    .partial_cmp(&best.priority)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| {
                        (action_rank(&action), &r.id).cmp(&(action_rank(best_action), &best.id))
                    })
                    == std::cmp::Ordering::Greater
            }
        };
        if better {
            winner = Some((r, action, set_err));
        }
    }

    let result = winner.map(|(r, action, set_unavailable)| {
        if let Some(err) = &set_unavailable {
            counter!("netkeep.policy.set_unavailable", "reason" => err.reason()).increment(1);
        }
        ResolvedRule {
            rule_id: r.id.clone(),
            action,
            set_unavailable,
        }
    });

    histogram!("netkeep.policy.evaluation.duration").record(start.elapsed().as_secs_f64());

    match &result {
        Some(r) => {
            let action_str = match r.action {
                RuleAction::Allow => "allow",
                RuleAction::Deny => "deny",
                RuleAction::Ask => "ask",
            };
            counter!("netkeep.policy.resolved", "action" => action_str).increment(1);
        }
        None => {
            counter!("netkeep.policy.no_match").increment(1);
        }
    }

    result
}

// ---------------------------------------------------------------------------
// Routing resolution (PR B)
// ---------------------------------------------------------------------------

/// Outcome of consulting the routing list for an allowed flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOutcome {
    /// A routing rule matched.
    Matched { rule_id: String, egress_id: String },
    /// No routing rule matched; `egress_id` is the pinned default exit
    /// (`None` = system route).
    Default { egress_id: Option<String> },
}

impl RouteOutcome {
    /// True when the default exit applies.
    pub fn is_default(&self) -> bool {
        matches!(self, RouteOutcome::Default { .. })
    }

    /// The egress the flow is sent to, when one is pinned. `None` means the
    /// system route.
    pub fn egress_id(&self) -> Option<&str> {
        match self {
            RouteOutcome::Matched { egress_id, .. } => Some(egress_id),
            RouteOutcome::Default { egress_id } => egress_id.as_deref(),
        }
    }
}

/// True when `rule` is enabled, every process field it pins matches, and its
/// destination matches. A `RuleSet` that cannot be evaluated is not a match:
/// the routing list skips the rule and falls through to the next rule or the
/// default exit (access already resolved to Allow).
fn route_rule_matches(rule: &RouteRule, flow: &FlowContext, sets: &dyn SetIndex) -> bool {
    if !rule.enabled {
        return false;
    }
    if !process_matches_fields(
        rule.process_exe.as_deref(),
        rule.process_name.as_deref(),
        flow,
    ) {
        return false;
    }
    let probe = Rule {
        id: rule.id.clone(),
        enabled: true,
        action: RuleAction::Allow,
        duration: rule.duration,
        process_name: None,
        process_exe: None,
        destination: rule.destination.clone(),
        priority: 0.0,
    };
    destination_matches(&probe, flow, sets) == DestMatch::Yes
}

/// Resolve the exit for an allowed flow. First match wins: highest
/// `priority`, then lexicographically greater `id` (no action rank — a route
/// rule has one outcome). A routing rule whose `RuleSet` is missing or
/// corrupt is skipped, never denying: access already resolved to Allow.
pub fn resolve_route(
    rules: &[RouteRule],
    default_egress: Option<&str>,
    flow: &FlowContext,
    sets: &dyn SetIndex,
) -> RouteOutcome {
    let mut winner: Option<&RouteRule> = None;
    for r in rules {
        if !route_rule_matches(r, flow, sets) {
            continue;
        }
        let better = match winner {
            None => true,
            Some(best) => {
                r.priority
                    .partial_cmp(&best.priority)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| r.id.cmp(&best.id))
                    == std::cmp::Ordering::Greater
            }
        };
        if better {
            winner = Some(r);
        }
    }
    match winner {
        Some(rule) => RouteOutcome::Matched {
            rule_id: rule.id.clone(),
            egress_id: rule.egress_id.clone(),
        },
        None => RouteOutcome::Default {
            egress_id: default_egress.map(str::to_string),
        },
    }
}

// ---------------------------------------------------------------------------
// Display-only set membership (decision dialog)
// ---------------------------------------------------------------------------

/// The loaded set the flow belongs to, with the number of entries the user
/// imported. Display only: computed after the verdict and never fed back
/// into `resolve_action`.
pub type SetMatch = core_types::SetMatch;

/// Iterate the **loaded** sets only (no lazy load on the dialog path) and
/// return the ones the flow belongs to, using the same IP/domain match as
/// `destination_matches`.
///
/// - geoip sets match the destination IP (IPv4-mapped IPv6 is folded in by
///   the index);
/// - geosite sets match the domain only when its provenance is in-band
///   (SNI / Host). A DNS-only name never yields a domain set, so a TLS SYN
///   shows no domain set;
/// - missing or corrupt sets yield nothing here and never appear.
pub fn matching_sets(
    sets: &dyn SetIndex,
    loaded: &[RuleSetMeta],
    destination_ip: &str,
    destination_domain: Option<&str>,
    domain_source: core_types::DomainSource,
) -> Vec<SetMatch> {
    let domain = if domain_source.is_in_band() {
        destination_domain
    } else {
        None
    };
    let mut out = Vec::new();
    for meta in loaded {
        let matched = match meta.format {
            RuleSetFormat::Geoip => {
                !destination_ip.is_empty()
                    && matches!(sets.contains_ip(&meta.id, destination_ip), Ok(true))
            }
            RuleSetFormat::Geosite => {
                domain.is_some_and(|host| matches!(sets.contains_domain(&meta.id, host), Ok(true)))
            }
        };
        if matched {
            out.push(SetMatch {
                set_id: meta.id.clone(),
                set_type: meta.format,
                entry_count: meta.entry_count,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{DomainSource, FlowDirection, Rule, RuleDuration, TransportProtocol};

    fn mk_rule(
        id: &str,
        action: RuleAction,
        process_name: Option<&str>,
        destination: DestinationMatcher,
    ) -> Rule {
        mk_rule_at(id, action, process_name, destination, 5.0)
    }

    fn mk_rule_at(
        id: &str,
        action: RuleAction,
        process_name: Option<&str>,
        destination: DestinationMatcher,
        priority: f64,
    ) -> Rule {
        Rule {
            id: id.to_string(),
            enabled: true,
            action,
            duration: RuleDuration::UntilRestart,
            process_name: process_name.map(str::to_string),
            process_exe: None,
            destination,
            priority,
        }
    }

    fn mk_route(
        id: &str,
        process_name: Option<&str>,
        destination: DestinationMatcher,
        egress_id: &str,
    ) -> RouteRule {
        RouteRule {
            id: id.to_string(),
            enabled: true,
            process_name: process_name.map(str::to_string),
            process_exe: None,
            destination,
            egress_id: egress_id.to_string(),
            duration: RuleDuration::Permanent,
            priority: 5.0,
        }
    }

    #[test]
    fn wildcard_matches_apex_and_subdomains() {
        let flow_sub = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 443,
            destination_domain: Some("api.example.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let flow_apex = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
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
        };
        let rule = mk_rule(
            "r1",
            RuleAction::Allow,
            None,
            DestinationMatcher::DomainWildcard("*.example.com".to_string()),
        );
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &flow_sub, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow)
        );
        assert_eq!(
            resolve_action(&[rule], &flow_apex, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow),
            "apex must match too — re-prompting for the wildcarded host reads as a broken rule"
        );
    }

    /// Production storage form: the GPUI decision dialog and the CLI both
    /// strip the `*.` prefix before persisting (see
    /// `apps/gpui/src/components/action_footer.rs::build_dest_matcher` and
    /// `apps/cli/src/main.rs::parse_destination`). Before the lenient
    /// matcher, `wildcard_matches` returned `false` for these rules and
    /// every dialog-installed wildcard silently failed.
    #[test]
    fn wildcard_matches_with_apex_only_storage_form() {
        let flow_sub = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 443,
            destination_domain: Some("api.example.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let flow_deep = FlowContext {
            destination_domain: Some("a.b.c.example.com".to_string()),
            domain_source: DomainSource::Sni,
            ..flow_sub.clone()
        };
        let flow_apex = FlowContext {
            destination_domain: Some("example.com".to_string()),
            domain_source: DomainSource::Sni,
            ..flow_sub.clone()
        };
        let flow_unrelated = FlowContext {
            destination_domain: Some("notexample.com".to_string()),
            domain_source: DomainSource::Sni,
            ..flow_sub.clone()
        };
        let rule = mk_rule(
            "wildcard-apex-form",
            RuleAction::Allow,
            None,
            // No `*.` prefix — what the decision dialog actually writes.
            DestinationMatcher::DomainWildcard("example.com".to_string()),
        );
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &flow_sub, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow),
            "subdomain must match apex-only wildcard storage"
        );
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &flow_deep, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow),
            "deep subdomain must match apex-only wildcard storage"
        );
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &flow_apex, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow),
            "apex must match too (apex + subdomains wildcard semantics)"
        );
        assert_eq!(
            resolve_action(&[rule], &flow_unrelated, &NoSets),
            None,
            "wildcard must not be substring-fooled by `notexample.com`"
        );
    }

    /// Both storage forms — `"example.com"` and `"*.example.com"` — must be
    /// accepted by the matcher so rules created via the GPUI dialog (no
    /// prefix) and via the legacy settings form (with prefix) behave
    /// identically.
    #[test]
    fn wildcard_matches_both_storage_forms_identically() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 443,
            destination_domain: Some("api.example.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let with_prefix = mk_rule(
            "p",
            RuleAction::Allow,
            None,
            DestinationMatcher::DomainWildcard("*.example.com".to_string()),
        );
        let without_prefix = mk_rule(
            "n",
            RuleAction::Allow,
            None,
            DestinationMatcher::DomainWildcard("example.com".to_string()),
        );
        assert_eq!(
            resolve_action(&[with_prefix], &flow, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow)
        );
        assert_eq!(
            resolve_action(&[without_prefix], &flow, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow)
        );
    }

    /// Empty pattern (defensive): must never match anything, otherwise a
    /// malformed import or empty form field could turn into an
    /// allow-everything rule.
    #[test]
    fn wildcard_empty_pattern_matches_nothing() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 443,
            destination_domain: Some("api.example.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        for pat in ["", "*.", "*."] {
            let rule = mk_rule(
                "empty",
                RuleAction::Allow,
                None,
                DestinationMatcher::DomainWildcard(pat.to_string()),
            );
            assert!(
                resolve_action(&[rule], &flow, &NoSets).is_none(),
                "empty pattern `{pat}` must not match anything"
            );
        }
    }

    #[test]
    fn specific_process_rule_beats_general_rule() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("firefox".to_string()),
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "9.9.9.9".to_string(),
            destination_port: 443,
            destination_domain: Some("api.example.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let general = mk_rule(
            "general",
            RuleAction::Allow,
            None,
            DestinationMatcher::DomainWildcard("*.example.com".to_string()),
        );
        let specific = mk_rule(
            "specific",
            RuleAction::Deny,
            Some("firefox"),
            DestinationMatcher::DomainWildcard("*.example.com".to_string()),
        );
        let resolved = resolve_action(&[general, specific], &flow, &NoSets).expect("must resolve");
        assert_eq!(resolved.rule_id, "specific");
        assert_eq!(resolved.action, RuleAction::Deny);
    }

    #[test]
    fn deny_beats_allow_at_same_specificity() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "8.8.8.8".to_string(),
            destination_port: 443,
            destination_domain: Some("example.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let allow = mk_rule(
            "allow",
            RuleAction::Allow,
            None,
            DestinationMatcher::DomainExact("example.com".to_string()),
        );
        let deny = mk_rule(
            "deny",
            RuleAction::Deny,
            None,
            DestinationMatcher::DomainExact("example.com".to_string()),
        );
        let resolved = resolve_action(&[allow, deny], &flow, &NoSets).expect("must resolve");
        assert_eq!(resolved.rule_id, "deny");
    }

    fn flow_unknown_proc(domain: Option<&str>, ip: &str) -> FlowContext {
        FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: None,
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: ip.to_string(),
            destination_port: 443,
            destination_domain: domain.map(str::to_string),
            domain_source: if domain.is_some() {
                DomainSource::Sni
            } else {
                DomainSource::None
            },
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        }
    }

    /// A flow with no process cannot prove it is the app the rule names, so it
    /// must not inherit that app's permission — not even when the destination
    /// is pinned exactly.
    #[test]
    fn unknown_process_never_matches_a_process_rule() {
        for (action, destination, flow) in [
            (
                RuleAction::Allow,
                DestinationMatcher::DomainExact("example.com".to_string()),
                flow_unknown_proc(Some("example.com"), "93.184.216.34"),
            ),
            (
                RuleAction::Allow,
                DestinationMatcher::IpExact("1.1.1.1".to_string()),
                flow_unknown_proc(None, "1.1.1.1"),
            ),
            (
                RuleAction::Deny,
                DestinationMatcher::IpExact("1.1.1.1".to_string()),
                flow_unknown_proc(None, "1.1.1.1"),
            ),
        ] {
            let rule = mk_rule("u-rule", action.clone(), Some("curl"), destination);
            assert_eq!(
                resolve_action(&[rule], &flow, &NoSets),
                None,
                "{action:?} must not apply to a flow with no process"
            );
        }
    }

    /// The same rule does apply once the process is known.
    #[test]
    fn known_process_matches_its_rule() {
        let rule = mk_rule(
            "allow-curl-example",
            RuleAction::Allow,
            Some("curl"),
            DestinationMatcher::DomainExact("example.com".to_string()),
        );
        let mut flow = flow_unknown_proc(Some("example.com"), "93.184.216.34");
        flow.process_name = Some("curl".to_string());
        let resolved = resolve_action(&[rule], &flow, &NoSets).expect("rule must match");
        assert_eq!(resolved.rule_id, "allow-curl-example");
        assert_eq!(resolved.action, RuleAction::Allow);
    }

    /// A rule that pins only the exe path must not fall through to a flow
    /// whose exe is unknown but whose name happens to match nothing: the old
    /// `(None, _) => true` name branch did exactly that and let an unnamed
    /// flow inherit an exe-scoped allowance.
    #[test]
    fn exe_only_rule_requires_the_flows_exe() {
        let mut rule = mk_rule(
            "exe-rule",
            RuleAction::Allow,
            None,
            DestinationMatcher::DomainExact("example.com".to_string()),
        );
        rule.process_exe = Some("/usr/bin/curl".to_string());

        let mut known = flow_unknown_proc(Some("example.com"), "93.184.216.34");
        known.process_exe = Some("/usr/bin/curl".to_string());
        assert!(rule_matches(&rule, &known, &NoSets));

        let mut other_exe = flow_unknown_proc(Some("example.com"), "93.184.216.34");
        other_exe.process_exe = Some("/usr/bin/wget".to_string());
        assert!(!rule_matches(&rule, &other_exe, &NoSets));

        let no_exe = flow_unknown_proc(Some("example.com"), "93.184.216.34");
        assert!(
            !rule_matches(&rule, &no_exe, &NoSets),
            "an unattributed flow must not inherit an exe-scoped rule"
        );
    }

    #[test]
    fn unknown_process_does_not_piggyback_on_wildcard_rule() {
        // Broad destination + unknown process must NOT silently apply.
        // Otherwise a wildcard "allow curl → *.example.com" rule could
        // permit any unattributed traffic to that wildcard.
        let rule = mk_rule(
            "allow-curl-wildcard",
            RuleAction::Allow,
            Some("curl"),
            DestinationMatcher::DomainWildcard("*.example.com".to_string()),
        );
        let flow = flow_unknown_proc(Some("api.example.com"), "1.2.3.4");
        assert!(resolve_action(&[rule], &flow, &NoSets).is_none());
    }

    #[test]
    fn unknown_process_does_not_piggyback_on_any_rule() {
        let rule = mk_rule(
            "allow-curl-any",
            RuleAction::Allow,
            Some("curl"),
            DestinationMatcher::Any,
        );
        let flow = flow_unknown_proc(None, "9.9.9.9");
        assert!(resolve_action(&[rule], &flow, &NoSets).is_none());
    }

    #[test]
    fn unknown_process_does_not_piggyback_on_cidr_rule() {
        let rule = mk_rule(
            "allow-curl-cidr",
            RuleAction::Allow,
            Some("curl"),
            DestinationMatcher::Cidr("10.0.0.".to_string()),
        );
        let flow = flow_unknown_proc(None, "10.0.0.5");
        assert!(resolve_action(&[rule], &flow, &NoSets).is_none());
    }

    /// Exactly the form `build_dest_matcher`, `parse_destination`, and the
    /// settings form persist (`"a.b.c.d/N"`). Before `cidr_contains` this
    /// rule NEVER matched: the matcher ran `"10.0.0.5".starts_with("10.0.0.0/24")`.
    #[test]
    fn cidr_matches_dialog_cidr_notation() {
        let rule = mk_rule(
            "cidr-24",
            RuleAction::Allow,
            None,
            DestinationMatcher::Cidr("10.0.0.0/24".into()),
        );
        let inside = flow_unknown_proc(None, "10.0.0.5");
        let outside = flow_unknown_proc(None, "10.0.1.5");
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &inside, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow)
        );
        assert_eq!(resolve_action(&[rule], &outside, &NoSets), None);
    }

    #[test]
    fn cidr_mask_covers_whole_network() {
        let rule = mk_rule(
            "cidr-8",
            RuleAction::Deny,
            None,
            DestinationMatcher::Cidr("10.0.0.0/8".into()),
        );
        for ip in ["10.0.0.1", "10.9.9.9", "10.255.255.254"] {
            let flow = flow_unknown_proc(None, ip);
            assert_eq!(
                resolve_action(std::slice::from_ref(&rule), &flow, &NoSets).map(|r| r.action),
                Some(RuleAction::Deny),
                "/8 must cover {ip}"
            );
        }
        let outside = flow_unknown_proc(None, "11.0.0.1");
        assert_eq!(resolve_action(&[rule], &outside, &NoSets), None);
    }

    /// Legacy dotted-prefix storage (`"10.0.0."`, no `/N`) keeps working.
    #[test]
    fn cidr_legacy_dotted_prefix_still_matches() {
        let rule = mk_rule(
            "cidr-legacy",
            RuleAction::Allow,
            None,
            DestinationMatcher::Cidr("10.0.0.".into()),
        );
        let flow = flow_unknown_proc(None, "10.0.0.77");
        assert_eq!(
            resolve_action(&[rule], &flow, &NoSets).map(|r| r.action),
            Some(RuleAction::Allow)
        );
    }

    /// A malformed prefix must fail closed — match nothing, not everything.
    #[test]
    fn cidr_unparsable_prefix_matches_nothing() {
        let rule = mk_rule(
            "cidr-bad",
            RuleAction::Allow,
            None,
            DestinationMatcher::Cidr("not-an-ip/24".into()),
        );
        let flow = flow_unknown_proc(None, "10.0.0.5");
        assert!(resolve_action(&[rule], &flow, &NoSets).is_none());
    }

    #[test]
    fn known_process_mismatch_still_blocks_specific_rule() {
        // If proc_resolver succeeded but with a different name, the rule
        // must still NOT match — the unknown-process fallback only kicks
        // in when attribution failed entirely.
        let rule = mk_rule(
            "allow-curl-example",
            RuleAction::Allow,
            Some("curl"),
            DestinationMatcher::DomainExact("example.com".to_string()),
        );
        let mut flow = flow_unknown_proc(Some("example.com"), "93.184.216.34");
        flow.process_name = Some("evil".to_string());
        assert!(resolve_action(&[rule], &flow, &NoSets).is_none());
    }

    #[test]
    fn tie_break_equal_route_rules_prefers_lexicographically_greater_id() {
        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("socks-client".to_string()),
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 54321,
            destination_ip: "0.0.0.0".to_string(),
            destination_port: 443,
            destination_domain: Some("www.digikala.com".to_string()),
            domain_source: DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let tun = mk_route(
            "demo-digikala-tun",
            Some("socks-client"),
            DestinationMatcher::DomainExact("www.digikala.com".to_string()),
            "eg-tun-wg0",
        );
        let wifi = mk_route(
            "demo-digikala-wifi",
            Some("socks-client"),
            DestinationMatcher::DomainExact("www.digikala.com".to_string()),
            "eg-wifi-wlp0",
        );
        let outcome = resolve_route(&[tun, wifi], None, &flow, &NoSets);
        assert_eq!(
            outcome,
            RouteOutcome::Matched {
                rule_id: "demo-digikala-wifi".into(),
                egress_id: "eg-wifi-wlp0".into(),
            }
        );
    }

    #[test]
    fn priority_base_ranks_every_combo_by_restriction() {
        // the priority ladder ladder. Asserts the full ordering, including the two
        // deliberate inversions: wildcard > cidr on both axes, and ip > domain.
        let cases = [
            (
                Some("firefox"),
                DestinationMatcher::IpExact("1.1.1.1".into()),
                12.0,
            ),
            (
                Some("firefox"),
                DestinationMatcher::DomainExact("a.com".into()),
                11.0,
            ),
            (
                Some("firefox"),
                DestinationMatcher::DomainWildcard("*.a.com".into()),
                10.0,
            ),
            (
                Some("firefox"),
                DestinationMatcher::Cidr("10.0.0.0/8".into()),
                9.0,
            ),
            (None, DestinationMatcher::IpExact("1.1.1.1".into()), 6.0),
            (None, DestinationMatcher::DomainExact("a.com".into()), 5.0),
            (
                None,
                DestinationMatcher::DomainWildcard("*.a.com".into()),
                4.0,
            ),
            (None, DestinationMatcher::Cidr("10.0.0.0/8".into()), 3.0),
            (None, DestinationMatcher::Any, 1.0),
        ];
        for (proc_name, dest, expected) in cases {
            let rule = mk_rule("x", RuleAction::Allow, proc_name, dest.clone());
            let got = priority_base(&rule, ProcessPriority::High);
            assert_eq!(got, expected, "base for ({proc_name:?}, {dest:?})");
        }

        // process + Any is the only combo whose base depends on the tier.
        let any = mk_rule(
            "x",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::Any,
        );
        assert_eq!(priority_base(&any, ProcessPriority::High), 7.0);
        assert_eq!(priority_base(&any, ProcessPriority::Low), 2.0);
    }

    #[test]
    fn seed_priority_fraction_stays_inside_its_own_combo_band() {
        // The recency fraction must never leak into a neighboring combo's
        // range, or a broad rule could outrank a more restricted one.
        let rule = mk_rule(
            "x",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::DomainExact("a.com".into()),
        );
        let base = priority_base(&rule, ProcessPriority::High);

        for seq in [0_i64, 1, 42, 998, 999, 1000, 123_456] {
            let p = seed_priority(&rule, seq, ProcessPriority::High);
            assert!(
                p >= base && p < base + 1.0,
                "seq {seq} produced {p}, outside [{base}, {})",
                base + 1.0
            );
        }

        // Newer rules (higher seq) outrank older ones within a combo class.
        let older = seed_priority(&rule, 10, ProcessPriority::High);
        let newer = seed_priority(&rule, 11, ProcessPriority::High);
        assert!(
            newer > older,
            "newer rule must outrank older: {newer} vs {older}"
        );
    }

    #[test]
    fn process_any_high_beats_low_and_below_process_destination() {
        // Two process+Any rules: High (base 7) must outrank Low (base 2).
        let mut high = mk_rule(
            "proc-high",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::Any,
        );
        high.priority = seed_priority(&high, 1, ProcessPriority::High);
        let mut low = mk_rule(
            "proc-low",
            RuleAction::Deny,
            Some("firefox"),
            DestinationMatcher::Any,
        );
        low.priority = seed_priority(&low, 2, ProcessPriority::Low);

        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("firefox".to_string()),
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 1,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        // Low has the higher action_rank (Deny), but priority dominates.
        let resolved = resolve_action(&[low, high], &flow, &NoSets).expect("must resolve");
        assert_eq!(resolved.rule_id, "proc-high");
    }

    #[test]
    fn process_destination_beats_process_any_high() {
        // A destination-only rule (ip, base 6) outranks process+Any High (7)?
        // No — base 7 > base 6, so process+Any High wins. This pins the
        // ladder ordering: process+Any High sits above ip/domain-only rules.
        let mut proc_any = mk_rule(
            "proc-any",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::Any,
        );
        proc_any.priority = seed_priority(&proc_any, 1, ProcessPriority::High);
        let mut ip_only = mk_rule(
            "ip-only",
            RuleAction::Deny,
            None,
            DestinationMatcher::IpExact("1.1.1.1".to_string()),
        );
        ip_only.priority = seed_priority(&ip_only, 2, ProcessPriority::High);

        let flow = FlowContext {
            reverse_dns: None,
            process_origin: core_types::ProcessOrigin::Unresolved,
            process_name: Some("firefox".to_string()),
            process_exe: None,
            app_name: None,
            source_ip: "10.0.0.1".to_string(),
            source_port: 1,
            destination_ip: "1.1.1.1".to_string(),
            destination_port: 443,
            destination_domain: None,
            domain_source: DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        };
        let resolved = resolve_action(&[ip_only, proc_any], &flow, &NoSets).expect("must resolve");
        assert_eq!(resolved.rule_id, "proc-any");
    }

    // -----------------------------------------------------------------------
    // Rule-set destinations (A5)
    // -----------------------------------------------------------------------

    use crate::{
        matching_sets, normalize_set_id, parse_set_id, rule_set_requires_process, SetError,
        SetIndex, SetMatch,
    };
    use core_types::{RuleSetFormat, RuleSetMeta};

    /// Fake index: IP sets map ids to member IPs, domain sets to member hosts.
    #[derive(Default)]
    struct FakeSetIndex {
        ips: std::collections::HashMap<String, Vec<String>>,
        domains: std::collections::HashMap<String, Vec<String>>,
        broken: std::collections::HashMap<String, SetError>,
        /// Recorded lookups, to prove a missing set is queried only once per
        /// evaluation.
        lookups: std::cell::RefCell<Vec<String>>,
    }

    impl FakeSetIndex {
        fn with_ip(mut self, id: &str, ips: &[&str]) -> Self {
            self.ips
                .insert(id.to_string(), ips.iter().map(|s| s.to_string()).collect());
            self
        }

        fn with_domain(mut self, id: &str, hosts: &[&str]) -> Self {
            self.domains.insert(
                id.to_string(),
                hosts.iter().map(|s| s.to_string()).collect(),
            );
            self
        }

        fn with_broken(mut self, id: &str, err: SetError) -> Self {
            self.broken.insert(id.to_string(), err);
            self
        }
    }

    impl SetIndex for FakeSetIndex {
        fn available(&self, set_id: &str) -> Result<(), SetError> {
            if let Some(err) = self.broken.get(set_id) {
                return Err(err.clone());
            }
            if self.ips.contains_key(set_id) || self.domains.contains_key(set_id) {
                Ok(())
            } else {
                Err(SetError::Missing {
                    set_id: set_id.to_string(),
                })
            }
        }

        fn contains_ip(&self, set_id: &str, ip: &str) -> Result<bool, SetError> {
            self.lookups.borrow_mut().push(format!("ip:{set_id}"));
            if let Some(err) = self.broken.get(set_id) {
                return Err(err.clone());
            }
            let Some(list) = self.ips.get(set_id) else {
                return Err(SetError::Missing {
                    set_id: set_id.to_string(),
                });
            };
            Ok(list.iter().any(|v| v == ip))
        }

        fn contains_domain(&self, set_id: &str, host: &str) -> Result<bool, SetError> {
            self.lookups.borrow_mut().push(format!("domain:{set_id}"));
            if let Some(err) = self.broken.get(set_id) {
                return Err(err.clone());
            }
            let Some(list) = self.domains.get(set_id) else {
                return Err(SetError::Missing {
                    set_id: set_id.to_string(),
                });
            };
            let host = host.to_ascii_lowercase();
            Ok(list
                .iter()
                .any(|v| host == v.to_ascii_lowercase() || host.ends_with(&format!(".{v}"))))
        }
    }

    fn mk_meta(id: &str, format: RuleSetFormat, entry_count: u64) -> RuleSetMeta {
        RuleSetMeta {
            id: id.to_string(),
            name: id.to_string(),
            format,
            source_path: String::new(),
            digest: "d".to_string(),
            entry_count,
            updated_at_secs: 0,
        }
    }

    #[test]
    fn set_id_parsing_and_normalisation() {
        assert_eq!(
            parse_set_id("geoip:ir"),
            Some((RuleSetFormat::Geoip, "ir".to_string()))
        );
        assert_eq!(
            parse_set_id("GEOSITE:Ads"),
            Some((RuleSetFormat::Geosite, "ads".to_string()))
        );
        assert_eq!(normalize_set_id("GeoIP:IR"), Some("geoip:ir".to_string()));
        assert_eq!(parse_set_id("evil:ir"), None);
        assert_eq!(parse_set_id("geoip:"), None);
        assert_eq!(parse_set_id("geoip:a:b"), None);
        assert_eq!(parse_set_id("ir"), None);
    }

    #[test]
    fn ruleset_ip_match_and_non_match() {
        let sets = FakeSetIndex::default().with_ip("geoip:ir", &["5.144.130.1"]);
        let rule = mk_rule(
            "deny-ir",
            RuleAction::Deny,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        let mut inside = flow_unknown_proc(None, "5.144.130.1");
        inside.process_name = Some("firefox".into());
        let mut outside = flow_unknown_proc(None, "1.1.1.1");
        outside.process_name = Some("firefox".into());

        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &inside, &sets).map(|r| r.action),
            Some(RuleAction::Deny)
        );
        assert_eq!(resolve_action(&[rule], &outside, &sets), None);
    }

    #[test]
    fn ruleset_domain_match_and_non_match() {
        let sets = FakeSetIndex::default().with_domain("geosite:ir", &["digikala.com"]);
        let mut flow = flow_unknown_proc(Some("www.digikala.com"), "5.144.130.1");
        flow.process_name = Some("firefox".into());
        let rule = mk_rule(
            "allow-ir-sites",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geosite:ir".into(),
            },
        );
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &flow, &sets).map(|r| r.action),
            Some(RuleAction::Allow)
        );
        flow.destination_domain = Some("example.org".into());
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &flow, &sets),
            None
        );
    }

    #[test]
    fn missing_or_corrupt_set_on_access_rule_matches_as_deny() {
        for err in [
            SetError::Missing {
                set_id: "geoip:ir".into(),
            },
            SetError::Corrupt {
                set_id: "geoip:ir".into(),
                reason: "truncated".into(),
            },
        ] {
            let sets = FakeSetIndex::default().with_broken("geoip:ir", err);
            let mut flow = flow_unknown_proc(None, "5.144.130.1");
            flow.process_name = Some("firefox".into());
            // An Allow rule whose set is broken must NOT stop allowing by
            // falling through to the default row: it denies.
            for action in [RuleAction::Allow, RuleAction::Deny, RuleAction::Ask] {
                let rule = mk_rule(
                    "set-rule",
                    action.clone(),
                    Some("firefox"),
                    DestinationMatcher::RuleSet {
                        set_id: "geoip:ir".into(),
                    },
                );
                let resolved = resolve_action(std::slice::from_ref(&rule), &flow, &sets)
                    .expect("a broken set on an access rule must still decide");
                assert_eq!(resolved.rule_id, "set-rule");
                assert_eq!(
                    resolved.action,
                    RuleAction::Deny,
                    "{action:?} with broken set"
                );
            }
        }
    }

    #[test]
    fn unavailable_set_counts_as_no_match_for_rule_matches() {
        let sets = FakeSetIndex::default();
        let rule = mk_rule(
            "r",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        let mut flow = flow_unknown_proc(None, "5.144.130.1");
        flow.process_name = Some("firefox".into());
        assert!(
            !rule_matches(&rule, &flow, &sets),
            "the pending sweep must not treat an unavailable set as a match"
        );
    }

    #[test]
    fn ruleset_ladder_base_and_seed_containment() {
        let rule = mk_rule(
            "x",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        let base = priority_base(&rule, ProcessPriority::High);
        assert_eq!(
            base, 8.0,
            "with-process RuleSet sits below Cidr (9) and above Any (7/2)"
        );
        // Ordering against the neighbours.
        let cidr = mk_rule(
            "c",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::Cidr("10.0.0.0/8".into()),
        );
        assert!(priority_base(&cidr, ProcessPriority::High) > base);
        let any = mk_rule(
            "a",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::Any,
        );
        assert!(priority_base(&any, ProcessPriority::High) < base);
        // Ties on the process+Any Low slot do not collide.
        assert_eq!(priority_base(&rule, ProcessPriority::Low), 8.0);
        for seq in [0_i64, 1, 42, 998, 999, 1000, 123_456] {
            let p = seed_priority(&rule, seq, ProcessPriority::High);
            assert!(p >= base && p < base + 1.0, "seq {seq} → {p}");
        }
    }

    #[test]
    fn ruleset_without_process_is_rejected_by_helper() {
        let no_proc = mk_rule(
            "x",
            RuleAction::Deny,
            None,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        assert!(rule_set_requires_process(&no_proc));
        let proc_only = mk_rule(
            "y",
            RuleAction::Deny,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        assert!(!rule_set_requires_process(&proc_only));
        // A process-less RuleSet still has a base below every real slot.
        assert_eq!(priority_base(&no_proc, ProcessPriority::High), 0.0);
    }

    #[test]
    fn geoip_set_never_matches_through_domain_and_geosite_never_through_ip() {
        let sets = FakeSetIndex::default()
            .with_ip("geoip:ir", &["5.144.130.1"])
            .with_domain("geosite:ir", &["digikala.com"]);
        let mut flow = flow_unknown_proc(Some("digikala.com"), "1.1.1.1");
        flow.process_name = Some("firefox".into());
        let ip_rule = mk_rule(
            "ip",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        let domain_rule = mk_rule(
            "dom",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geosite:ir".into(),
            },
        );
        assert_eq!(resolve_action(&[ip_rule], &flow, &sets), None);
        assert!(resolve_action(&[domain_rule], &flow, &sets).is_some());
    }

    #[test]
    fn dns_only_domain_never_matches_geosite_on_tls_syn() {
        let sets = FakeSetIndex::default().with_domain("geosite:ir", &["digikala.com"]);
        let mut syn = flow_unknown_proc(Some("digikala.com"), "5.144.130.1");
        syn.process_name = Some("firefox".into());
        syn.domain_source = DomainSource::Dns;
        syn.tcp_syn = true;
        let rule = mk_rule(
            "deny-dom",
            RuleAction::Deny,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geosite:ir".into(),
            },
        );
        assert_eq!(
            resolve_action(std::slice::from_ref(&rule), &syn, &sets),
            None,
            "a DNS-only name must not let a geosite rule decide a TLS SYN"
        );
        // Once the ClientHello supplies the SNI, the same rule matches.
        syn.domain_source = DomainSource::Sni;
        syn.tcp_syn = false;
        assert_eq!(
            resolve_action(&[rule], &syn, &sets).map(|r| r.action),
            Some(RuleAction::Deny)
        );
    }

    /// A routing rule whose set is missing/corrupt is skipped and evaluation
    /// falls through to the next rule or the default exit (never denies on its
    /// own).
    #[test]
    fn missing_set_on_routing_rule_falls_through() {
        let sets = FakeSetIndex::default().with_broken(
            "geoip:ir",
            SetError::Missing {
                set_id: "geoip:ir".into(),
            },
        );
        let mut flow = flow_unknown_proc(None, "5.144.130.1");
        flow.process_name = Some("firefox".into());
        let mut route = mk_route(
            "route-ir",
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            "eg-direct",
        );
        route.priority = 70.0;
        let fallback = mk_route("route-vpn", None, DestinationMatcher::Any, "eg-vpn");
        let outcome = resolve_route(&[route.clone(), fallback], Some("eg-default"), &flow, &sets);
        assert_eq!(
            outcome,
            RouteOutcome::Matched {
                rule_id: "route-vpn".into(),
                egress_id: "eg-vpn".into(),
            }
        );
        let outcome = resolve_route(&[route], Some("eg-default"), &flow, &sets);
        assert_eq!(
            outcome,
            RouteOutcome::Default {
                egress_id: Some("eg-default".into())
            }
        );
    }

    /// A geoip match never invents a domain on the flow: rules that look at
    /// the domain must not see a name the packet never carried.
    #[test]
    fn geoip_match_never_fabricates_domain() {
        let sets = FakeSetIndex::default()
            .with_ip("geoip:ir", &["5.144.130.1"])
            .with_domain("geosite:ir", &["digikala.com"]);
        let mut flow = flow_unknown_proc(None, "5.144.130.1");
        flow.process_name = Some("firefox".into());
        flow.destination_domain = None;
        flow.domain_source = DomainSource::None;
        let ip_rule = mk_rule(
            "allow-ir",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        let dom_rule = mk_rule(
            "allow-domain",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::DomainExact("digikala.com".into()),
        );
        // Only the geoip rule matches; the flow has no domain to match.
        let resolved = resolve_action(&[ip_rule, dom_rule], &flow, &sets).unwrap();
        assert_eq!(resolved.rule_id, "allow-ir");
        assert!(flow.destination_domain.is_none());
        // And a geosite rule cannot match the IP either.
        let geosite_rule = mk_rule(
            "allow-geosite",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geosite:ir".into(),
            },
        );
        assert!(resolve_action(&[geosite_rule], &flow, &sets).is_none());
    }

    #[test]
    fn rule_set_ids_valid_helper() {
        let mut rule = mk_rule(
            "r",
            RuleAction::Allow,
            Some("f"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
        );
        assert!(crate::rule_set_ids_valid(&rule));
        rule.destination = DestinationMatcher::RuleSet {
            set_id: "bogus:ir".into(),
        };
        assert!(!crate::rule_set_ids_valid(&rule));
    }

    #[test]
    fn matching_sets_display_only_semantics() {
        let sets = FakeSetIndex::default()
            .with_ip("geoip:ir", &["5.144.130.1"])
            .with_domain("geosite:ir", &["digikala.com"])
            .with_domain("geosite:ads", &["ads.example.com"]);
        let loaded = vec![
            mk_meta("geoip:ir", RuleSetFormat::Geoip, 1748),
            mk_meta("geosite:ir", RuleSetFormat::Geosite, 2214),
            mk_meta("geosite:ads", RuleSetFormat::Geosite, 18422),
            mk_meta("geoip:missing", RuleSetFormat::Geoip, 10),
        ];
        let got = matching_sets(
            &sets,
            &loaded,
            "5.144.130.1",
            Some("www.digikala.com"),
            DomainSource::Sni,
        );
        assert_eq!(
            got,
            vec![
                SetMatch {
                    set_id: "geoip:ir".into(),
                    set_type: RuleSetFormat::Geoip,
                    entry_count: 1748,
                },
                SetMatch {
                    set_id: "geosite:ir".into(),
                    set_type: RuleSetFormat::Geosite,
                    entry_count: 2214,
                },
            ]
        );
        // DNS-only name: IP set only.
        let got = matching_sets(
            &sets,
            &loaded,
            "5.144.130.1",
            Some("www.digikala.com"),
            DomainSource::Dns,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].set_id, "geoip:ir");
        // No domain at all: still the IP set.
        let got = matching_sets(&sets, &loaded, "5.144.130.1", None, DomainSource::None);
        assert_eq!(got.len(), 1);
        // Nothing matches.
        assert!(matching_sets(&sets, &loaded, "1.1.1.1", None, DomainSource::None).is_empty());
        // Only loaded sets are consulted: an unloaded set is never looked up.
        sets.lookups.borrow_mut().clear();
        let loaded_only_geoip = vec![mk_meta("geoip:ir", RuleSetFormat::Geoip, 1748)];
        let got = matching_sets(
            &sets,
            &loaded_only_geoip,
            "5.144.130.1",
            Some("www.digikala.com"),
            DomainSource::Sni,
        );
        assert_eq!(got.len(), 1);
        assert!(!sets.lookups.borrow().iter().any(|l| l.contains("geosite")));
    }

    #[test]
    fn resolve_route_first_match_disabled_and_default() {
        let mut flow = flow_unknown_proc(Some("example.com"), "1.1.1.1");
        flow.process_name = Some("firefox".into());
        let low = mk_route("a-low", Some("firefox"), DestinationMatcher::Any, "eg-low");
        let mut high = mk_route(
            "b-high",
            Some("firefox"),
            DestinationMatcher::Any,
            "eg-high",
        );
        high.priority = 10.0;
        let mut disabled = mk_route("c-off", Some("firefox"), DestinationMatcher::Any, "eg-off");
        disabled.enabled = false;
        disabled.priority = 50.0;
        let rules = vec![low, high, disabled];
        let outcome = resolve_route(&rules, Some("eg-default"), &flow, &NoSets);
        assert_eq!(
            outcome,
            RouteOutcome::Matched {
                rule_id: "b-high".into(),
                egress_id: "eg-high".into()
            }
        );
        // No rule matches: default applies.
        let outcome = resolve_route(
            &rules,
            Some("eg-default"),
            &flow_unknown_proc(None, "9.9.9.9"),
            &NoSets,
        );
        assert_eq!(
            outcome,
            RouteOutcome::Default {
                egress_id: Some("eg-default".into())
            }
        );
    }

    #[test]
    fn explain_action_reports_each_rule_in_order_and_marks_the_winner() {
        let mut flow = flow_unknown_proc(Some("example.com"), "1.1.1.1");
        flow.process_name = Some("firefox".into());
        let mut disabled = mk_rule_at(
            "disabled",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::Any,
            9.0,
        );
        disabled.enabled = false;
        let wrong_app = mk_rule_at(
            "wrong-app",
            RuleAction::Allow,
            Some("curl"),
            DestinationMatcher::Any,
            8.0,
        );
        let missing = mk_rule_at(
            "missing-set",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ru".into(),
            },
            7.0,
        );
        let winner = mk_rule_at(
            "winner",
            RuleAction::Allow,
            Some("firefox"),
            DestinationMatcher::DomainExact("example.com".into()),
            6.0,
        );
        let loser = mk_rule_at(
            "also-matches",
            RuleAction::Deny,
            None,
            DestinationMatcher::Any,
            1.0,
        );
        let rules = vec![loser, winner, missing, wrong_app, disabled];
        let (rows, resolved) = explain_action(&rules, &flow, &NoSets);
        let resolved = resolved.expect("must resolve");
        assert_eq!(resolved.rule_id, "missing-set");
        // Access rules fail closed on a missing set: the deciding row is Deny.
        assert_eq!(resolved.action, RuleAction::Deny);
        assert!(resolved.set_unavailable.is_some());
        let order: Vec<&str> = rows.iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "disabled",
                "wrong-app",
                "missing-set",
                "winner",
                "also-matches"
            ]
        );
        assert_eq!(rows[0].miss, Some(RuleMiss::Disabled));
        assert_eq!(rows[1].miss, Some(RuleMiss::AppMismatch));
        assert!(rows[2].matched);
        assert_eq!(rows[2].action, RuleAction::Deny);
        assert!(rows[2].set_unavailable.is_some());
        assert!(!rows[3].matched);
        assert!(!rows[4].matched);
    }

    #[test]
    fn explain_route_skips_missing_set_and_marks_the_winner() {
        let sets = FakeSetIndex::default()
            .with_ip("geoip:ir", &["2.144.0.1"])
            .with_broken(
                "geoip:xx",
                SetError::Missing {
                    set_id: "geoip:xx".into(),
                },
            );
        let mut missing = mk_route(
            "missing-set",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geoip:xx".into(),
            },
            "eg-a",
        );
        missing.priority = 7.0;
        let mut winner = mk_route(
            "set-match",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into(),
            },
            "eg-b",
        );
        winner.priority = 6.0;
        let mut low = mk_route("low-any", None, DestinationMatcher::Any, "eg-c");
        low.priority = 1.0;
        let (rows, outcome) = explain_route(
            &[low, winner, missing],
            Some("eg-default"),
            &flow_unknown_proc(None, "2.144.0.1"),
            &sets,
        );
        assert_eq!(
            outcome,
            RouteOutcome::Matched {
                rule_id: "set-match".into(),
                egress_id: "eg-b".into()
            }
        );
        let order: Vec<&str> = rows.iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(order, vec!["missing-set", "set-match", "low-any"]);
        // A routing rule with a missing set is skipped, not failed closed.
        assert_eq!(
            rows[0].miss,
            Some(RuleMiss::SetUnavailable(SetError::Missing {
                set_id: "geoip:xx".into()
            }))
        );
        assert!(rows[1].matched);
        assert!(!rows[2].matched);
    }

    /// A domain-set route rule must not match a DNS-only name on a SYN.
    #[test]
    fn domain_set_route_rule_does_not_match_dns_only_name_on_syn() {
        let sets = FakeSetIndex::default().with_domain("geosite:ir", &["digikala.com"]);
        let rule = mk_route(
            "route-ir",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geosite:ir".into(),
            },
            "eg-direct",
        );
        let mut flow = flow_unknown_proc(None, "5.144.130.1");
        flow.destination_domain = Some("digikala.com".into());
        flow.domain_source = DomainSource::Dns;
        flow.tcp_syn = true;
        assert_eq!(
            resolve_route(std::slice::from_ref(&rule), None, &flow, &sets),
            RouteOutcome::Default { egress_id: None }
        );
    }
}
