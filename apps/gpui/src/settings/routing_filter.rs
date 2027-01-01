//! Routing tab filter model — search + facet filters applied client-side.
//!
//! Mirrors `rules_filter.rs` for the Routing tab: search terms match app,
//! destination, exit name/id, and rule id; facets narrow by exit and by
//! status. State lives in `SettingsState` so it survives tab switches and
//! resets on app restart (same as the Access filter).

use core_types::{Egress, RouteRule, RuleDuration};

/// Single-select facet values. `None` = "Any" (filter disabled).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoutingFilter {
    /// Case-insensitive substring(s), AND semantics, matched against rule id,
    /// app (`process_name`), destination display text, exit name and id.
    pub search: String,
    pub duration: Option<RoutingDurationFilter>,
    /// Some(enabled) / Some(disabled)
    pub status: Option<bool>,
    /// Egress id, or `None` for any exit.
    pub exit: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingDurationFilter {
    Permanent,
    UntilRestart,
}

impl RoutingFilter {
    pub fn is_active(&self) -> bool {
        !self.search.is_empty()
            || self.duration.is_some()
            || self.status.is_some()
            || self.exit.is_some()
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn apply(&self, rules: &[RouteRule], egresses: &[Egress]) -> Vec<RouteRule> {
        let terms: Vec<String> = self
            .search
            .to_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        rules
            .iter()
            .filter(|r| {
                if !terms.is_empty() {
                    let exit_name = egresses
                        .iter()
                        .find(|e| e.id == r.egress_id)
                        .map(|e| e.name.as_str())
                        .unwrap_or("");
                    if !terms.iter().all(|t| matches_search(r, exit_name, t)) {
                        return false;
                    }
                }
                if let Some(d) = self.duration {
                    let matches = matches!(
                        (r.duration, d),
                        (RuleDuration::Permanent, RoutingDurationFilter::Permanent)
                            | (
                                RuleDuration::UntilRestart,
                                RoutingDurationFilter::UntilRestart
                            )
                    );
                    if !matches {
                        return false;
                    }
                }
                if let Some(status) = self.status {
                    if r.enabled != status {
                        return false;
                    }
                }
                if let Some(exit_id) = &self.exit {
                    if &r.egress_id != exit_id {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }
}

fn matches_search(rule: &RouteRule, exit_name: &str, needle: &str) -> bool {
    rule.id.to_lowercase().contains(needle)
        || rule
            .process_name
            .as_deref()
            .is_some_and(|p| p.to_lowercase().contains(needle))
        || rule
            .process_exe
            .as_deref()
            .is_some_and(|e| e.to_lowercase().contains(needle))
        || dest_search_text(&rule.destination).contains(needle)
        || rule.egress_id.to_lowercase().contains(needle)
        || exit_name.to_lowercase().contains(needle)
}

fn dest_search_text(dest: &core_types::DestinationMatcher) -> String {
    match dest {
        core_types::DestinationMatcher::Any => "any".to_string(),
        other => crate::components::dest_text(other).to_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::DestinationMatcher;

    fn egress(id: &str, name: &str) -> Egress {
        Egress {
            id: id.into(),
            name: name.into(),
            color: "#22c55e".into(),
            targets: vec![],
            dns_servers: vec![],
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: vec![],
            is_system_default: false,
            is_available: true,
            target_states: vec![],
        }
    }

    fn route(id: &str, app: Option<&str>, egress_id: &str, enabled: bool) -> RouteRule {
        RouteRule {
            id: id.into(),
            enabled,
            process_name: app.map(str::to_string),
            process_exe: None,
            destination: DestinationMatcher::Any,
            egress_id: egress_id.into(),
            duration: RuleDuration::Permanent,
            priority: 1.0,
        }
    }

    #[test]
    fn search_matches_app_destination_id_and_exit_name() {
        let egresses = vec![egress("eg-vpn", "VPN"), egress("eg-lan", "LAN")];
        let rules = vec![
            route("r-steam", Some("steam"), "eg-vpn", true),
            route("r-ssh", Some("ssh"), "eg-lan", true),
        ];
        let with_search = |q: &str| RoutingFilter {
            search: q.into(),
            ..Default::default()
        };
        assert_eq!(with_search("steam").apply(&rules, &egresses).len(), 1);
        let out = with_search("vpn").apply(&rules, &egresses);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "r-steam");
        assert_eq!(with_search("r-ssh").apply(&rules, &egresses)[0].id, "r-ssh");
        assert_eq!(with_search("ssh lan").apply(&rules, &egresses).len(), 1);
        assert!(with_search("nothing").apply(&rules, &egresses).is_empty());
    }

    #[test]
    fn facets_by_exit_status_and_duration() {
        let egresses = vec![egress("eg-vpn", "VPN"), egress("eg-lan", "LAN")];
        let mut disabled = route("r3", Some("node"), "eg-lan", false);
        disabled.duration = RuleDuration::UntilRestart;
        let rules = vec![
            route("r1", Some("steam"), "eg-vpn", true),
            route("r2", Some("ssh"), "eg-lan", true),
            disabled,
        ];
        let mut f = RoutingFilter {
            exit: Some("eg-lan".into()),
            ..Default::default()
        };
        assert_eq!(f.apply(&rules, &egresses).len(), 2);
        f.status = Some(false);
        assert_eq!(f.apply(&rules, &egresses)[0].id, "r3");
        f.duration = Some(RoutingDurationFilter::UntilRestart);
        assert_eq!(f.apply(&rules, &egresses).len(), 1);
        f.duration = Some(RoutingDurationFilter::Permanent);
        assert!(f.apply(&rules, &egresses).is_empty());
        assert!(f.is_active());
        f.clear();
        assert!(!f.is_active());
        assert_eq!(f.apply(&rules, &egresses).len(), 3);
    }

    #[test]
    fn no_terms_keep_every_rule() {
        let egresses = vec![egress("eg-vpn", "VPN")];
        let rules = vec![route("r1", Some("steam"), "eg-vpn", true)];
        let f = RoutingFilter {
            search: "   ".into(),
            ..Default::default()
        };
        assert_eq!(f.apply(&rules, &egresses).len(), 1);
    }
}
