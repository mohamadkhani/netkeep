//! Shared helper functions for the settings window.

use control_api::{ControlRequest, ControlResponse, RuleSetStatusRecord};
use core_types::{ProxyConfig, RouteTarget};
use gpui::{AppContext as _, AsyncApp, WeakEntity};

use crate::daemon;

use super::SettingsState;

/// Fetch rules, egresses, and proxies from the daemon and apply them to the state entity.
pub async fn fetch_and_apply(
    state: WeakEntity<SettingsState>,
    socket_path: &str,
    cx: &mut AsyncApp,
) {
    let rules_task = cx.background_executor().spawn({
        let p = socket_path.to_string();
        async move { daemon::send_request(&p, &ControlRequest::ListRules) }
    });
    let egress_task = cx.background_executor().spawn({
        let p = socket_path.to_string();
        async move { daemon::send_request(&p, &ControlRequest::ListEgresses) }
    });
    let proxies_task = cx.background_executor().spawn({
        let p = socket_path.to_string();
        async move { daemon::send_request(&p, &ControlRequest::ListProxies) }
    });
    let rule_sets_task = cx.background_executor().spawn({
        let p = socket_path.to_string();
        async move { daemon::send_request(&p, &ControlRequest::ListRuleSets) }
    });
    let route_rules_task = cx.background_executor().spawn({
        let p = socket_path.to_string();
        async move { daemon::send_request(&p, &ControlRequest::ListRouteRules) }
    });
    let (rules_r, egress_r, proxies_r, rule_sets_r, route_rules_r) = (
        rules_task.await,
        egress_task.await,
        proxies_task.await,
        rule_sets_task.await,
        route_rules_task.await,
    );
    // Routing list is optional for older daemons: still parse as empty.
    let (route_rules, default_egress_id) = match route_rules_r {
        Ok(ControlResponse::RouteRuleList {
            rules,
            default_egress_id,
        }) => (rules, default_egress_id),
        _ => (Vec::new(), None),
    };
    // Rule-set list is optional for older daemons: a missing response just
    // leaves the list empty.
    let rule_sets: Vec<RuleSetStatusRecord> = match rule_sets_r {
        Ok(ControlResponse::RuleSetList(rows)) => rows,
        _ => Vec::new(),
    };

    let Some(entity) = state.upgrade() else {
        return;
    };

    match (rules_r, egress_r, proxies_r) {
        (
            Ok(ControlResponse::RuleList(rules)),
            Ok(ControlResponse::EgressList(egresses)),
            Ok(ControlResponse::ProxyList(proxies)),
        ) => {
            let merged = daemon::merge_egress_availability(egresses);
            cx.update_entity(&entity, |s: &mut SettingsState, cx| {
                s.rules = rules;
                s.egresses = merged;
                s.proxies = proxies;
                s.rule_sets = rule_sets;
                s.route_rules = route_rules;
                s.default_egress_id = default_egress_id;
                s.load_generation = s.load_generation.saturating_add(1);
                s.status = None;
                cx.notify();
            });
        }
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            cx.update_entity(&entity, |s: &mut SettingsState, cx| {
                s.status = Some(format!("load failed: {e}"));
                cx.notify();
            });
        }
        _ => {
            cx.update_entity(&entity, |s: &mut SettingsState, cx| {
                s.status = Some("unexpected response from daemon".into());
                cx.notify();
            });
        }
    }
}

/// Parse a comma/space/newline/tab-separated DNS server string into a list.
pub fn parse_dns_csv(s: &str) -> Vec<String> {
    s.split([',', ' ', '\n', '\t'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse a comma-separated targets string (e.g. "dev:eth0, tun:wg0, proxy:id") into RouteTargets.
/// Bare names without a prefix are treated as Device targets.
pub fn parse_targets_csv(s: &str) -> Vec<RouteTarget> {
    s.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| {
            if let Some(n) = t.strip_prefix("tun:") {
                RouteTarget::Tun(n.to_string())
            } else if let Some(n) = t.strip_prefix("proxy:") {
                RouteTarget::Proxy(n.to_string())
            } else if let Some(n) = t.strip_prefix("dev:") {
                RouteTarget::Device(n.to_string())
            } else {
                RouteTarget::Device(t.to_string())
            }
        })
        .collect()
}

/// Short human-readable summary of a route target.
pub fn route_summary(t: &RouteTarget) -> String {
    match t {
        RouteTarget::Tun(n) => format!("tun:{n}"),
        RouteTarget::Device(n) => format!("dev:{n}"),
        RouteTarget::Proxy(n) => format!("proxy:{n}"),
    }
}

/// Short human-readable summary of a route target that resolves proxy IDs to names.
/// Uses a fallback to the ID if the proxy is not found.
pub fn route_summary_with_proxy_lookup(t: &RouteTarget, proxies: &[ProxyConfig]) -> String {
    match t {
        RouteTarget::Tun(n) => format!("tun:{n}"),
        RouteTarget::Device(n) => format!("dev:{n}"),
        RouteTarget::Proxy(proxy_id) => proxies
            .iter()
            .find(|p| p.id == *proxy_id)
            .map(|p| format!("proxy:{}", p.name))
            .unwrap_or_else(|| format!("proxy:{proxy_id}")),
    }
}
