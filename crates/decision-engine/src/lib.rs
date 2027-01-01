use std::collections::HashMap;

#[cfg(test)]
use core_types::FlowDirection;
use core_types::{FlowContext, PendingDecision, RuleAction, TransportProtocol};
use metrics::{counter, gauge};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowPolicy {
    DenyNew,
    AllowNew,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionOutcome {
    Immediate(RuleAction),
    /// Boxed to keep the enum small: `RuleAction` is tiny, `PendingDecision`
    /// carries a full `FlowContext`.
    Pending(Box<PendingDecision>),
}

/// Identity of a pending connection: the local socket plus the destination.
///
/// The source port is part of the key because it is part of the connection:
/// two sockets to the same host are two flows, and a retransmit that arrives
/// with a different source port must not complete this dialog.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    process_name: Option<String>,
    source_ip: String,
    source_port: u16,
    destination_ip: String,
    destination_port: u16,
    protocol: TransportProtocol,
}

impl FlowKey {
    fn from(flow: &FlowContext) -> Self {
        Self {
            process_name: flow.process_name.clone(),
            source_ip: flow.source_ip.clone(),
            source_port: flow.source_port,
            destination_ip: flow.destination_ip.clone(),
            destination_port: flow.destination_port,
            protocol: flow.protocol,
        }
    }
}

/// True when both flows carry exactly the same process identity.
///
/// Two unattributed flows are equal here: if neither side can prove which app
/// it is, they cannot be told apart, and one dialog answers both. A flow that
/// names a process never matches a flow with a different or missing name.
fn same_process_identity(a: &FlowContext, b: &FlowContext) -> bool {
    a.process_name == b.process_name && a.process_exe == b.process_exe
}

/// True when a flow may share a pending that already displays `existing`'s
/// domain. A named destination must not hide behind a dialog that shows a
/// different name or none at all; a flow with no name yet may join a named
/// pending, because that pending already holds the proven name for the same
/// destination address.
fn destination_name_compatible(existing: &FlowContext, candidate: &FlowContext) -> bool {
    match (&existing.destination_domain, &candidate.destination_domain) {
        (Some(a), Some(b)) => a == b,
        (None, Some(_)) => false,
        _ => true,
    }
}

#[derive(Debug)]
pub struct DecisionEngine {
    pending: HashMap<String, PendingDecision>,
    /// Reverse index: FlowKey → pending_id. Kept in sync with `pending`.
    pending_by_flow: HashMap<FlowKey, String>,
    resolved: HashMap<String, (RuleAction, Option<String>)>,
    next_id: u64,
    pending_limit: usize,
    tcp_timeout_secs: u64,
    udp_timeout_secs: u64,
    quic_timeout_secs: u64,
    other_timeout_secs: u64,
    overflow_policy: OverflowPolicy,
}

impl DecisionEngine {
    pub fn new(
        pending_limit: usize,
        default_timeout_secs: u64,
        overflow_policy: OverflowPolicy,
    ) -> Self {
        Self {
            pending: HashMap::new(),
            pending_by_flow: HashMap::new(),
            resolved: HashMap::new(),
            next_id: 1,
            pending_limit,
            tcp_timeout_secs: default_timeout_secs,
            udp_timeout_secs: default_timeout_secs,
            quic_timeout_secs: default_timeout_secs,
            other_timeout_secs: default_timeout_secs,
            overflow_policy,
        }
    }

    pub fn with_protocol_timeouts(
        mut self,
        tcp_timeout_secs: u64,
        udp_timeout_secs: u64,
        quic_timeout_secs: u64,
        other_timeout_secs: u64,
    ) -> Self {
        self.tcp_timeout_secs = tcp_timeout_secs;
        self.udp_timeout_secs = udp_timeout_secs;
        self.quic_timeout_secs = quic_timeout_secs;
        self.other_timeout_secs = other_timeout_secs;
        self
    }

    fn timeout_for_protocol(&self, protocol: TransportProtocol) -> u64 {
        match protocol {
            TransportProtocol::Tcp => self.tcp_timeout_secs,
            TransportProtocol::Udp => self.udp_timeout_secs,
            TransportProtocol::Quic => self.quic_timeout_secs,
            TransportProtocol::Other => self.other_timeout_secs,
        }
    }

    pub fn register_unknown_flow(&mut self, flow: FlowContext, now_secs: u64) -> DecisionOutcome {
        // Dedup: if this flow is already pending, return the existing decision.
        // This prevents a flood of identical prompts for every retransmitted packet
        // while the user is looking at the dialog for the same logical connection.
        let key = FlowKey::from(&flow);
        if let Some(existing_id) = self.pending_by_flow.get(&key) {
            if let Some(existing) = self.pending.get(existing_id) {
                counter!("netkeep.pending.deduplicated", "type" => "exact").increment(1);
                return DecisionOutcome::Pending(Box::new(existing.clone()));
            }
        }

        // Process-name fallback dedup. proc_resolver loses the /proc/net/tcp
        // race for the first few packets of a new connection: the kernel hasn't
        // written the socket entry yet, so the first packet classifies as
        // process_name=None and later retransmits classify as Some("real-name").
        // Without this, every retransmit that finally learns the name would
        // spawn a fresh dialog. Dedup must be symmetric:
        //   * new packet without process_name → reuse existing pending for the
        //     same (dst_ip, dst_port, protocol).
        //   * new packet WITH process_name → reuse and *upgrade* an existing
        //     "unknown" pending so the dialog shows the real process name.
        // Two pendings with distinct known process_names are kept separate
        // (e.g. chrome and firefox to the same host:port at the same time).
        let src_ip = flow.source_ip.clone();
        let src_port = flow.source_port;
        let dst_ip = flow.destination_ip.clone();
        let dst_port = flow.destination_port;
        let protocol = flow.protocol;
        // The fallback must identify the *same socket*: a retransmit from a
        // different source port is a different connection, and patching it
        // would put another app's name/domain into this dialog. (A different
        // socket may still *share* the dialog — that is decided further down,
        // where nothing is patched.)
        let fallback = self.pending.iter().find_map(|(id, pending)| {
            let p = &pending.flow;
            (p.source_ip == src_ip
                && p.source_port == src_port
                && p.destination_ip == dst_ip
                && p.destination_port == dst_port
                && p.protocol == protocol
                && (flow.process_name.is_none() || p.process_name.is_none()))
            .then(|| (FlowKey::from(p), id.clone()))
        });
        if let Some((existing_key, existing_id)) = fallback {
            // Only patch a pending when the new packet agrees with what the
            // dialog already shows. A contradicting process or domain is
            // ignored instead of overwriting user-visible data.
            if let Some(existing) = self.pending.get(&existing_id).cloned() {
                let process_conflict = match (&existing.flow.process_name, &flow.process_name) {
                    (Some(a), Some(b)) => a != b,
                    _ => false,
                };
                let domain_conflict =
                    match (&existing.flow.destination_domain, &flow.destination_domain) {
                        (Some(a), Some(b)) => a != b,
                        _ => false,
                    };
                let can_upgrade_process =
                    flow.process_name.is_some() && existing.flow.process_name.is_none();
                let can_fill_domain =
                    existing.flow.destination_domain.is_none() && flow.destination_domain.is_some();
                let can_fill_device =
                    existing.flow.device_label.is_none() && flow.device_label.is_some();

                if process_conflict || domain_conflict {
                    counter!("netkeep.pending.deduplicated", "type" => "conflict").increment(1);
                    return DecisionOutcome::Pending(Box::new(existing.clone()));
                }
                if can_upgrade_process || can_fill_domain || can_fill_device {
                    self.pending_by_flow.remove(&existing_key);
                    if let Some(existing) = self.pending.get_mut(&existing_id) {
                        if can_upgrade_process {
                            existing.flow.process_name = flow.process_name.clone();
                            existing.flow.process_exe = flow.process_exe.clone();
                            existing.flow.app_name = flow.app_name.clone();
                        }
                        if can_fill_domain {
                            existing.flow.destination_domain = flow.destination_domain.clone();
                            existing.flow.domain_source = flow.domain_source;
                        }
                        if can_fill_device {
                            existing.flow.device_label = flow.device_label.clone();
                        }
                        let new_key = FlowKey::from(&existing.flow);
                        self.pending_by_flow.insert(new_key, existing_id.clone());
                        counter!("netkeep.pending.deduplicated", "type" => "name_upgrade")
                            .increment(1);
                        return DecisionOutcome::Pending(Box::new(existing.clone()));
                    }
                }
                counter!("netkeep.pending.deduplicated", "type" => "symmetric").increment(1);
                return DecisionOutcome::Pending(Box::new(existing.clone()));
            }
        }

        // Destination-scoped reuse. The socket key above keeps a retransmit
        // from a different connection out of someone else's dialog, but it
        // also means an app that opens a new socket to the same destination
        // every few seconds asks the same question again and again. When the
        // process identity is *identical* — including the "not identified"
        // case — and the destination is the same, the user's answer can only
        // be the same decision. Reuse the pending without copying any field
        // from the new flow, so nothing is fabricated inside the dialog.
        if let Some(existing) = self.pending.values().find(|pending| {
            // An expired pending is only waiting for the sweep thread. It
            // must not absorb a live connection: that flow would wait on a
            // decision that is already over.
            let p = &pending.flow;
            pending.deadline_at_secs > now_secs
                && same_process_identity(p, &flow)
                && p.destination_ip == dst_ip
                && p.destination_port == dst_port
                && p.protocol == protocol
                && p.direction == flow.direction
                && destination_name_compatible(p, &flow)
        }) {
            counter!("netkeep.pending.deduplicated", "type" => "destination").increment(1);
            return DecisionOutcome::Pending(Box::new(existing.clone()));
        }

        if self.pending.len() >= self.pending_limit {
            let policy_str = match self.overflow_policy {
                OverflowPolicy::DenyNew => "deny_new",
                OverflowPolicy::AllowNew => "allow_new",
            };
            counter!("netkeep.pending.overflow", "policy" => policy_str).increment(1);
            return match self.overflow_policy {
                OverflowPolicy::DenyNew => DecisionOutcome::Immediate(RuleAction::Deny),
                OverflowPolicy::AllowNew => DecisionOutcome::Immediate(RuleAction::Allow),
            };
        }

        let id = format!("pending-{}", self.next_id);
        self.next_id += 1;
        let proto_str = match flow.protocol {
            TransportProtocol::Tcp => "tcp",
            TransportProtocol::Udp => "udp",
            TransportProtocol::Quic => "quic",
            TransportProtocol::Other => "other",
        };
        let decision = PendingDecision {
            id: id.clone(),
            deadline_at_secs: now_secs + self.timeout_for_protocol(flow.protocol),
            flow,
            created_at_secs: now_secs,
            matched_sets: Vec::new(),
        };
        self.pending_by_flow.insert(key, id.clone());
        self.pending.insert(id, decision.clone());
        counter!("netkeep.pending.created", "protocol" => proto_str).increment(1);
        gauge!("netkeep.pending.decisions").set(self.pending.len() as f64);
        DecisionOutcome::Pending(Box::new(decision))
    }

    pub fn resolve_pending(
        &mut self,
        pending_id: &str,
        action: RuleAction,
        egress_id: Option<String>,
    ) -> Option<RuleAction> {
        if let Some(decision) = self.pending.remove(pending_id) {
            let key = FlowKey::from(&decision.flow);
            self.pending_by_flow.remove(&key);
            self.resolved
                .insert(pending_id.to_string(), (action.clone(), egress_id));
            let action_str = match &action {
                RuleAction::Allow => "allow",
                RuleAction::Deny => "deny",
                RuleAction::Ask => "ask",
                RuleAction::Route => "route",
            };
            counter!("netkeep.pending.resolved", "action" => action_str).increment(1);
            gauge!("netkeep.pending.decisions").set(self.pending.len() as f64);
            Some(action)
        } else {
            None
        }
    }

    pub fn is_pending(&self, pending_id: &str) -> bool {
        self.pending.contains_key(pending_id)
    }

    /// The flow of a still-unanswered pending decision.
    ///
    /// The pending sweep needs the answered flow's process identity to scope
    /// which other pendings may inherit the answer.
    /// Attach the display-only set matches to a live pending decision.
    /// Returns `true` when the pending exists. Never affects resolution.
    pub fn set_pending_matched_sets(
        &mut self,
        pending_id: &str,
        sets: Vec<core_types::SetMatch>,
    ) -> bool {
        match self.pending.get_mut(pending_id) {
            Some(d) => {
                d.matched_sets = sets;
                true
            }
            None => false,
        }
    }

    /// Look up a live pending's flow (for the read-only `PendingSets` query).
    pub fn pending_decision(&self, pending_id: &str) -> Option<&PendingDecision> {
        self.pending.get(pending_id)
    }

    pub fn pending_flow(&self, pending_id: &str) -> Option<&FlowContext> {
        self.pending.get(pending_id).map(|d| &d.flow)
    }

    /// Returns `(action, egress_id)` for the resolved pending, consuming the entry.
    pub fn take_resolved(&mut self, pending_id: &str) -> Option<(RuleAction, Option<String>)> {
        self.resolved.remove(pending_id)
    }

    pub fn expire_timeouts(&mut self, now_secs: u64) -> Vec<String> {
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, v)| v.deadline_at_secs <= now_secs)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired.len() as u64;
        for id in &expired {
            if let Some(decision) = self.pending.remove(id) {
                self.pending_by_flow.remove(&FlowKey::from(&decision.flow));
            }
        }
        if count > 0 {
            counter!("netkeep.pending.expired").increment(count);
            gauge!("netkeep.pending.decisions").set(self.pending.len() as f64);
        }
        expired
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn list_pending(&self) -> Vec<PendingDecision> {
        let mut items = self.pending.values().cloned().collect::<Vec<_>>();
        items.sort_by(|a, b| {
            a.created_at_secs
                .cmp(&b.created_at_secs)
                .then(a.id.cmp(&b.id))
        });
        items
    }

    /// Reload pending decisions from persistent storage (called at daemon startup).
    /// Advances `next_id` past any restored ids so no collision occurs.
    pub fn restore_pending(&mut self, decisions: Vec<PendingDecision>) {
        for d in decisions {
            if let Some(n) =
                d.id.strip_prefix("pending-")
                    .and_then(|s| s.parse::<u64>().ok())
            {
                if n >= self.next_id {
                    self.next_id = n + 1;
                }
            }
            let key = FlowKey::from(&d.flow);
            self.pending_by_flow.insert(key, d.id.clone());
            self.pending.insert(d.id.clone(), d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            domain_source: core_types::DomainSource::Sni,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        }
    }

    #[test]
    fn unknown_flow_creates_pending_decision() {
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let out = engine.register_unknown_flow(mk_flow(), 1000);
        match out {
            DecisionOutcome::Pending(p) => {
                assert_eq!(p.created_at_secs, 1000);
                assert_eq!(p.deadline_at_secs, 1100);
                assert_eq!(engine.pending_count(), 1);
            }
            _ => panic!("expected pending"),
        }
    }

    #[test]
    fn duplicate_flow_returns_existing_pending() {
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let out1 = engine.register_unknown_flow(mk_flow(), 0);
        let id1 = match &out1 {
            DecisionOutcome::Pending(p) => p.id.clone(),
            _ => panic!(),
        };

        // Same flow key, different src_port / domain variance — still deduped.
        let mut flow2 = mk_flow();
        flow2.destination_domain = None; // domain not inferred on this packet
        let out2 = engine.register_unknown_flow(flow2, 1);
        let id2 = match &out2 {
            DecisionOutcome::Pending(p) => p.id.clone(),
            _ => panic!(),
        };

        assert_eq!(id1, id2, "second packet should reuse the existing pending");
        assert_eq!(engine.pending_count(), 1, "only one pending should exist");
    }

    #[test]
    fn unknown_then_named_packet_reuses_and_upgrades_pending() {
        // Reproduces the duplicate-dialog bug: first packet loses the
        // /proc/net/tcp race (process_name=None), retransmit wins it
        // (process_name=Some("electron")). Both packets must collapse to a
        // single pending and the pending must end up carrying the real name.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut first = mk_flow();
        first.process_name = None;
        first.destination_domain = None;
        let out1 = engine.register_unknown_flow(first, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let second = mk_flow();
        let out2 = engine.register_unknown_flow(second, 1);
        let pending2 = match out2 {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_eq!(
            pending2.id, id1,
            "retransmit must reuse the existing pending"
        );
        assert_eq!(
            engine.pending_count(),
            1,
            "no second pending should be created"
        );
        assert_eq!(pending2.flow.process_name.as_deref(), Some("curl"));
        assert_eq!(
            pending2.flow.destination_domain.as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn named_then_unknown_packet_reuses_pending() {
        // Reverse order of the upgrade case: the existing pending already has
        // a process name, a later packet without one must still dedup.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let out1 = engine.register_unknown_flow(mk_flow(), 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.process_name = None;
        let out2 = engine.register_unknown_flow(second, 1);
        let pending2 = match out2 {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_eq!(pending2.id, id1);
        assert_eq!(engine.pending_count(), 1);
        assert_eq!(pending2.flow.process_name.as_deref(), Some("curl"));
    }

    #[test]
    fn distinct_named_processes_to_same_destination_are_not_deduped() {
        // Chrome and Firefox both opening google.com:443 at the same moment
        // must remain two independent decisions; the upgrade fallback must
        // never collapse them.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut chrome = mk_flow();
        chrome.process_name = Some("chrome".to_string());
        let mut firefox = mk_flow();
        firefox.process_name = Some("firefox".to_string());

        let out1 = engine.register_unknown_flow(chrome, 0);
        let out2 = engine.register_unknown_flow(firefox, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };
        let id2 = match out2 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };
        assert_ne!(id1, id2);
        assert_eq!(engine.pending_count(), 2);
    }

    #[test]
    fn new_socket_from_the_same_process_reuses_the_destination_pending() {
        // The same app opening a second connection to the same destination is
        // the same decision: the user must not see a fresh dialog per socket.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let out1 = engine.register_unknown_flow(mk_flow(), 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.source_port = 54322;
        let pending2 = match engine.register_unknown_flow(second, 1) {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_eq!(
            pending2.id, id1,
            "the same app and destination must reuse the dialog"
        );
        assert_eq!(engine.pending_count(), 1);
        assert_eq!(
            pending2.flow.source_port, 54321,
            "the dialog keeps the socket it was created for"
        );
    }

    #[test]
    fn unattributed_sockets_to_one_destination_share_one_pending() {
        // Every connection from an app the resolver cannot identify used to
        // open its own dialog. With no identity to tell them apart, one
        // dialog answers all of them.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut first = mk_flow();
        first.process_name = None;
        first.process_exe = None;
        first.destination_domain = None;
        first.source_port = 40704;
        let out1 = engine.register_unknown_flow(first, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.process_name = None;
        second.process_exe = None;
        second.destination_domain = None;
        second.source_port = 40712;
        let pending2 = match engine.register_unknown_flow(second, 1) {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_eq!(pending2.id, id1);
        assert_eq!(engine.pending_count(), 1);
    }

    #[test]
    fn a_named_destination_does_not_join_a_nameless_pending() {
        // The pending shows no hostname. Letting a flow that knows its name
        // share that dialog would let the user answer for a destination they
        // were never shown.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut first = mk_flow();
        first.process_name = None;
        first.process_exe = None;
        first.destination_domain = None;
        first.source_port = 1000;
        let out1 = engine.register_unknown_flow(first, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.process_name = None;
        second.process_exe = None;
        second.destination_domain = Some("api.example.com".to_string());
        second.source_port = 1001;
        let pending2 = match engine.register_unknown_flow(second, 1) {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_ne!(pending2.id, id1, "a named destination needs its own dialog");
        assert_eq!(engine.pending_count(), 2);
        assert_eq!(
            pending2.flow.destination_domain.as_deref(),
            Some("api.example.com")
        );
    }

    #[test]
    fn same_name_different_exe_keeps_separate_pendings() {
        // Two binaries that share a comm name are two apps. Sharing a dialog
        // between them is the misattribution this change set exists to stop.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut first = mk_flow();
        first.process_exe = Some("/usr/bin/node".to_string());
        first.source_port = 2000;
        let out1 = engine.register_unknown_flow(first, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.process_exe = Some("/usr/local/bin/node".to_string());
        second.source_port = 2001;
        let pending2 = match engine.register_unknown_flow(second, 1) {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_ne!(pending2.id, id1);
        assert_eq!(engine.pending_count(), 2);
    }

    #[test]
    fn an_expired_pending_does_not_absorb_a_new_connection() {
        // The sweep thread runs once a second; a pending whose deadline has
        // passed must not capture a live flow in that window, or the flow
        // would wait on a decision that is already over.
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let out1 = engine.register_unknown_flow(mk_flow(), 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.source_port = 54322;
        let pending2 = match engine.register_unknown_flow(second, 100) {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_ne!(pending2.id, id1);
        assert_eq!(pending2.created_at_secs, 100);
        assert_eq!(engine.pending_count(), 2);
    }

    #[test]
    fn different_destination_port_creates_separate_pending() {
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let _ = engine.register_unknown_flow(mk_flow(), 0);
        let mut flow2 = mk_flow();
        flow2.destination_port = 80;
        let _ = engine.register_unknown_flow(flow2, 0);
        assert_eq!(engine.pending_count(), 2);
    }

    /// A retransmit from another socket is a different connection: the
    /// upgrade path must not patch a pending keyed on a different source port.
    #[test]
    fn pending_upgrade_refuses_a_different_source_port() {
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut first = mk_flow();
        first.process_name = None;
        first.source_port = 40000;
        let out1 = engine.register_unknown_flow(first, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow();
        second.source_port = 40001; // different socket, same destination
        let out2 = engine.register_unknown_flow(second, 1);
        let id2 = match out2 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        assert_ne!(
            id1, id2,
            "a different source socket must keep its own pending"
        );
        assert_eq!(engine.pending_count(), 2);
        assert_eq!(
            engine.pending_by_flow.len(),
            engine.pending.len(),
            "the reverse index must keep one entry per pending, not collapse them"
        );
    }

    /// The pending's dialog must not have its domain overwritten by a later
    /// packet that disagrees. The same applies to a process name.
    #[test]
    fn pending_upgrade_refuses_a_contradicting_domain() {
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let mut first = mk_flow();
        first.process_name = None;
        first.destination_domain = Some("api.zed.dev".to_string());
        let out1 = engine.register_unknown_flow(first, 0);
        let id1 = match out1 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };

        let mut second = mk_flow(); // process curl, domain example.com
        second.destination_domain = Some("events.kiloapps.io".to_string());
        let pending = match engine.register_unknown_flow(second, 1) {
            DecisionOutcome::Pending(p) => p,
            _ => panic!("expected pending"),
        };

        assert_eq!(pending.id, id1);
        assert_eq!(
            pending.flow.destination_domain.as_deref(),
            Some("api.zed.dev"),
            "a contradicting domain must not replace the dialog's value"
        );
        assert_eq!(engine.pending_count(), 1);
    }

    #[test]
    fn resolve_cleans_up_flow_index() {
        let mut engine = DecisionEngine::new(100, 100, OverflowPolicy::DenyNew);
        let out = engine.register_unknown_flow(mk_flow(), 0);
        let id = match out {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!(),
        };
        engine.resolve_pending(&id, RuleAction::Allow, None);

        // After resolve, the same flow should create a new pending (not deduplicate).
        let out2 = engine.register_unknown_flow(mk_flow(), 1);
        let id2 = match out2 {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!(),
        };
        assert_ne!(id, id2);
        assert_eq!(engine.pending_count(), 1);
    }

    #[test]
    fn expire_cleans_up_flow_index() {
        let mut engine = DecisionEngine::new(10, 100, OverflowPolicy::DenyNew);
        let out = engine.register_unknown_flow(mk_flow(), 5);
        let id = match out {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };
        let expired = engine.expire_timeouts(105);
        assert_eq!(expired, vec![id]);
        assert_eq!(engine.pending_count(), 0);

        // After expiry, the same flow creates a fresh pending.
        let out2 = engine.register_unknown_flow(mk_flow(), 106);
        assert!(matches!(out2, DecisionOutcome::Pending(_)));
        assert_eq!(engine.pending_count(), 1);
    }

    #[test]
    fn queue_overflow_denies_new_by_default() {
        let mut engine = DecisionEngine::new(1, 100, OverflowPolicy::DenyNew);
        let _ = engine.register_unknown_flow(mk_flow(), 0);
        // Different flow (different port) hits limit.
        let mut flow2 = mk_flow();
        flow2.destination_port = 80;
        let out = engine.register_unknown_flow(flow2, 1);
        assert_eq!(out, DecisionOutcome::Immediate(RuleAction::Deny));
    }

    #[test]
    fn protocol_specific_timeout_is_applied_for_udp() {
        let mut engine = DecisionEngine::new(10, 100, OverflowPolicy::DenyNew)
            .with_protocol_timeouts(120, 15, 20, 30);
        let mut flow = mk_flow();
        flow.protocol = TransportProtocol::Udp;
        let out = engine.register_unknown_flow(flow, 50);
        match out {
            DecisionOutcome::Pending(p) => assert_eq!(p.deadline_at_secs, 65),
            _ => panic!("expected pending"),
        }
    }

    #[test]
    fn protocol_specific_timeout_is_applied_for_tcp() {
        let mut engine = DecisionEngine::new(10, 100, OverflowPolicy::DenyNew)
            .with_protocol_timeouts(120, 15, 20, 30);
        let out = engine.register_unknown_flow(mk_flow(), 50);
        match out {
            DecisionOutcome::Pending(p) => assert_eq!(p.deadline_at_secs, 170),
            _ => panic!("expected pending"),
        }
    }

    #[test]
    fn resolved_action_can_be_polled_once() {
        let mut engine = DecisionEngine::new(10, 100, OverflowPolicy::DenyNew);
        let out = engine.register_unknown_flow(mk_flow(), 5);
        let id = match out {
            DecisionOutcome::Pending(p) => p.id,
            _ => panic!("expected pending"),
        };
        assert!(engine.is_pending(&id));
        let resolved = engine.resolve_pending(&id, RuleAction::Allow, None);
        assert_eq!(resolved, Some(RuleAction::Allow));
        assert!(!engine.is_pending(&id));
        assert_eq!(engine.take_resolved(&id), Some((RuleAction::Allow, None)));
        assert_eq!(engine.take_resolved(&id), None);
    }

    #[test]
    fn list_pending_returns_sorted_items() {
        let mut engine = DecisionEngine::new(10, 100, OverflowPolicy::DenyNew);
        let f1 = mk_flow();
        let mut f2 = mk_flow();
        f2.destination_ip = "2.2.2.2".to_string();
        let _ = engine.register_unknown_flow(f1, 20);
        let _ = engine.register_unknown_flow(f2, 10);
        let list = engine.list_pending();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].created_at_secs, 10);
        assert_eq!(list[1].created_at_secs, 20);
    }
}
