//! Routing tab — DataTable delegate for routing rules (condition → exit).
//!
//! Routing rules only choose where an *allowed* connection exits. They never
//! allow or deny anything; the Access tab owns that verdict.
//!
//! The delegate holds the *filtered* view (see `routing_filter.rs`); the rank
//! column shows the real evaluation position (`priority_rank`), not the row
//! index, so a filter never renumbers the list.

use control_api::{ControlRequest, ControlResponse, RuleSetStatusRecord};
use core_types::{Egress, RouteRule};
use gpui::{
    div, prelude::FluentBuilder as _, px, App, AppContext as _, Context, IntoElement,
    ParentElement, StatefulInteractiveElement, Styled, WeakEntity, Window,
};
use gpui_component::h_flex;
use gpui_component::label::Label;
use gpui_component::table::{Column, TableDelegate, TableState};

use crate::colors;
use crate::components::{action_btn, dest_text, table_badge};
use crate::daemon;

use super::helpers::route_summary_with_proxy_lookup;
use super::{fetch_and_apply, SettingsState};

// ── Delegate ───────────────────────────────────────────────────────────

pub struct RoutingDelegate {
    /// Filtered view shown in the table, in evaluation order.
    pub rules: Vec<RouteRule>,
    /// Every routing rule in evaluation order, for real rank numbers and
    /// neighbor lookups when reordering inside a filtered view.
    pub all_rules: Vec<RouteRule>,
    pub egresses: Vec<Egress>,
    pub rule_sets: Vec<RuleSetStatusRecord>,
    pub proxies: Vec<core_types::ProxyConfig>,
    pub state_weak: WeakEntity<SettingsState>,
    pub socket_path: String,
    columns: Vec<Column>,
}

impl RoutingDelegate {
    pub fn new(
        rules: Vec<RouteRule>,
        egresses: Vec<Egress>,
        rule_sets: Vec<RuleSetStatusRecord>,
        proxies: Vec<core_types::ProxyConfig>,
        state_weak: WeakEntity<SettingsState>,
        socket_path: String,
    ) -> Self {
        Self {
            all_rules: rules.clone(),
            rules,
            egresses,
            rule_sets,
            proxies,
            state_weak,
            socket_path,
            columns: vec![
                // Wide enough for the strip + a 4-digit evaluation rank; at
                // 40px the number pushed the strip to zero width once rules
                // were reordered far down the list.
                Column::new("rank", "#").width(px(60.)).resizable(false),
                Column::new("id", "ID").width(px(90.)),
                Column::new("app", "App").width(px(130.)),
                Column::new("destination", "Destination").width(px(200.)),
                Column::new("exit", "Exit").width(px(190.)),
                Column::new("controls", "").width(px(220.)).resizable(false),
            ],
        }
    }
}

/// Whether a rule names a rule set that is not loaded right now. Routing
/// skips such a rule (the allowed connection falls through to the next rule
/// or the default exit), so the row says so instead of pretending it applies.
pub fn rule_set_unavailable(rule: &RouteRule, rule_sets: &[RuleSetStatusRecord]) -> Option<String> {
    let core_types::DestinationMatcher::RuleSet { set_id } = &rule.destination else {
        return None;
    };
    let id = core_types::normalize_set_id(set_id).unwrap_or_else(|| set_id.clone());
    match rule_sets.iter().find(|r| r.meta.id == id) {
        Some(row) if row.status == "loaded" => None,
        Some(row) => Some(format!("set {id} is {}", row.status)),
        None => Some(format!("set {id} is missing")),
    }
}

/// Real evaluation position (1-based) of `rule_id` in the full route list.
/// Falls back to `fallback` when the rule is not found (e.g. a stale view).
pub fn route_rank(all_rules: &[RouteRule], rule_id: &str, fallback: usize) -> usize {
    all_rules
        .iter()
        .position(|r| r.id == rule_id)
        .map(|i| i + 1)
        .unwrap_or(fallback)
}

/// Neighbor ids for a reorder step in the *visible* (filtered) view, same as
/// the Access tab's rules table: `(above_above, above, below, below_below)`
/// around `rule_id`. Moving up places the rule between `above_above` and
/// `above`; moving down between `below` and `below_below` (daemon
/// `MoveRouteRule` semantics). With a filter active this means a click moves
/// the rule one visible row, so each click produces a visible change and the
/// edge rows are no-ops exactly like Access.
pub fn route_neighbors(
    visible_rules: &[RouteRule],
    rule_id: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let pos = visible_rules.iter().position(|r| r.id == rule_id);
    let id_at = |i: usize| visible_rules.get(i).map(|r| r.id.clone());
    let above = pos.and_then(|p| p.checked_sub(1)).and_then(id_at);
    let above_above = pos.and_then(|p| p.checked_sub(2)).and_then(id_at);
    let below = pos.and_then(|p| id_at(p + 1));
    let below_below = pos.and_then(|p| id_at(p + 2));
    (above_above, above, below, below_below)
}

/// Short "name · target" label for an egress picker option.
pub fn egress_option_label(egress: &Egress, proxies: &[core_types::ProxyConfig]) -> String {
    if egress.is_system_default {
        return "System route".to_string();
    }
    let target = egress
        .targets
        .first()
        .map(|t| route_summary_with_proxy_lookup(t, proxies))
        .unwrap_or_else(|| "no target".to_string());
    if egress.is_available {
        format!("{} · {target}", egress.name)
    } else {
        format!("{} · {target} — offline", egress.name)
    }
}

/// One-line reading of the current routing configuration, top to bottom,
/// ending in the pinned default exit: e.g. `steam → VPN · geoip:ir → Direct
/// · everything else → VPN (default exit)`.
///
/// A long list is capped after the first `SUM_MAX_RULES` enabled rules so the
/// bar stays a readable sentence; the table above still lists every rule.
pub const SUM_MAX_RULES: usize = 4;

pub fn routing_summary_line(
    rules: &[RouteRule],
    default_id: Option<&str>,
    egresses: &[Egress],
) -> String {
    let name_of = |id: &str| {
        egresses
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.name.clone())
            .unwrap_or_else(|| id.to_string())
    };
    let enabled: Vec<&RouteRule> = rules.iter().filter(|r| r.enabled).collect();
    let mut parts: Vec<String> = enabled
        .iter()
        .take(SUM_MAX_RULES)
        .map(|r| {
            let app = r.process_name.as_deref().unwrap_or("any app");
            let dest = dest_text(&r.destination);
            let cond = match (app, dest.as_str()) {
                ("any app", "any destination") => "everything".to_string(),
                ("any app", d) => d.to_string(),
                (a, "any destination") => a.to_string(),
                (a, d) => format!("{a} → {d}"),
            };
            format!("{cond} → {}", name_of(&r.egress_id))
        })
        .collect();
    let default = match default_id {
        Some(id) => format!("everything else → {} (default exit)", name_of(id)),
        None => "everything else → System route (default exit)".to_string(),
    };
    if parts.is_empty() {
        return default;
    }
    if enabled.len() > SUM_MAX_RULES {
        parts.push(format!("+{} more rules", enabled.len() - SUM_MAX_RULES));
    }
    parts.push(default);
    parts.join(" · ")
}

impl TableDelegate for RoutingDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rules.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        _cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some(rule) = self.rules.get(row_ix).cloned() else {
            return h_flex().into_any_element();
        };
        let dimmed = !rule.enabled;
        // Real evaluation position in the full list; falls back to the row
        // index when the rule is somehow not in `all_rules`.
        let rank = route_rank(&self.all_rules, &rule.id, row_ix + 1);

        match col_ix {
            // Rank: restriction strip + order number. The strip must never
            // shrink: the cell is a flex row, and a wide rank number used to
            // squeeze the 4px strip down to nothing.
            0 => h_flex()
                .gap(px(6.))
                .items_center()
                .child(
                    h_flex()
                        .w(px(4.))
                        .h(px(16.))
                        .flex_shrink_0()
                        .rounded(px(2.))
                        .bg(if dimmed {
                            colors::muted()
                        } else {
                            colors::priority_color(rule.priority)
                        }),
                )
                .child(
                    Label::new(format!("{}", rank))
                        .text_size(px(11.))
                        .text_color(colors::muted()),
                )
                .into_any_element(),

            // ID: enabled dot + short id
            1 => {
                let id_short = rule
                    .id
                    .chars()
                    .rev()
                    .take(8)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>();
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(h_flex().size(px(7.)).flex_shrink_0().rounded(px(4.)).bg(
                        if rule.enabled {
                            colors::green()
                        } else {
                            colors::muted()
                        },
                    ))
                    .child(
                        Label::new(id_short)
                            .text_size(px(10.))
                            .text_color(colors::muted()),
                    )
                    .into_any_element()
            }

            // App
            2 => {
                let app = rule.process_name.as_deref().unwrap_or("—");
                // Long process names (e.g. tor-0.4.9.17-linux-brave) must stay
                // inside the cell; without min_w_0 + overflow_hidden they draw
                // over the Destination column.
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(Label::new(app.to_string()).text_size(px(12.)).text_color(
                        if dimmed || rule.process_name.is_none() {
                            colors::muted()
                        } else {
                            colors::text()
                        },
                    ))
                    .into_any_element()
            }

            // Destination: SET badge for rule sets, MISSING when the set is
            // not loaded (the rule matches nothing and traffic falls through).
            3 => {
                let dest_label = dest_text(&rule.destination);
                let unavailable = rule_set_unavailable(&rule, &self.rule_sets);
                h_flex()
                    .min_w_0()
                    .gap(px(6.))
                    .items_center()
                    .child(
                        div().min_w_0().overflow_hidden().whitespace_nowrap().child(
                            Label::new(dest_label)
                                .text_size(px(12.))
                                .text_color(if dimmed {
                                    colors::muted()
                                } else {
                                    colors::text()
                                }),
                        ),
                    )
                    .when(
                        matches!(
                            rule.destination,
                            core_types::DestinationMatcher::RuleSet { .. }
                        ),
                        |el| el.child(table_badge("SET", colors::teal())),
                    )
                    .when(unavailable.is_some(), |el| {
                        el.child(table_badge("MISSING", colors::error()))
                    })
                    .into_any_element()
            }

            // Exit: colour dot, name, first target, availability badge
            4 => {
                let egress = self.egresses.iter().find(|e| e.id == rule.egress_id);
                let Some(egress) = egress else {
                    return h_flex()
                        .gap(px(6.))
                        .items_center()
                        .child(
                            Label::new(rule.egress_id.clone())
                                .text_size(px(12.))
                                .text_color(colors::error()),
                        )
                        .child(table_badge("MISSING", colors::error()))
                        .into_any_element();
                };
                let target = egress
                    .targets
                    .first()
                    .map(|t| route_summary_with_proxy_lookup(t, &self.proxies))
                    .unwrap_or_default();
                let (status_label, status_color) = if egress.is_available {
                    ("UP", colors::green())
                } else {
                    ("DOWN", colors::error())
                };
                h_flex()
                    .gap(px(6.))
                    .items_center()
                    .child(
                        h_flex()
                            .size(px(7.))
                            .flex_shrink_0()
                            .rounded(px(4.))
                            .bg(colors::hex_to_hsla(&egress.color)),
                    )
                    .child(
                        Label::new(egress.name.clone())
                            .text_size(px(12.))
                            .text_color(if dimmed {
                                colors::muted()
                            } else {
                                colors::text()
                            }),
                    )
                    .when(!target.is_empty(), |el| {
                        el.child(
                            Label::new(target)
                                .text_size(px(10.))
                                .text_color(colors::muted()),
                        )
                    })
                    .child(table_badge(status_label, status_color))
                    .into_any_element()
            }

            // Controls: edit, enable/disable, up/down, delete
            5 => {
                // Reorder neighbors come from the visible (filtered) view,
                // matching the Access tab: a click moves the rule one visible
                // row, so it is never a silent no-op because a filter hid the
                // full-order neighbor.
                let (above_above, above, below, below_below) =
                    route_neighbors(&self.rules, &rule.id);

                let rule_toggle = rule.clone();
                let sock_toggle = self.socket_path.clone();
                let state_toggle = self.state_weak.clone();
                let id_toggle = rule.id.clone();

                let sock_up = self.socket_path.clone();
                let state_up = self.state_weak.clone();
                let id_up = rule.id.clone();
                let sock_down = self.socket_path.clone();
                let state_down = self.state_weak.clone();
                let id_down = rule.id.clone();

                let rule_edit = rule.clone();
                let state_edit = self.state_weak.clone();

                h_flex()
                    .gap(px(4.))
                    .child(
                        action_btn(format!("route-edit-{}", rule.id), "Edit", colors::primary())
                            .on_click(move |_, _, cx| {
                                let r = rule_edit.clone();
                                if let Some(st) = state_edit.upgrade() {
                                    cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                        s.routing_edit_request = Some(r);
                                        cx.notify();
                                    });
                                }
                            }),
                    )
                    .child(
                        action_btn(
                            format!("route-en-{id_toggle}"),
                            if rule_toggle.enabled {
                                "Disable"
                            } else {
                                "Enable"
                            },
                            if rule_toggle.enabled {
                                colors::muted()
                            } else {
                                colors::green()
                            },
                        )
                        .on_click(move |_, _, cx| {
                            let mut r = rule_toggle.clone();
                            let sock = sock_toggle.clone();
                            let sw = state_toggle.clone();
                            let id = id_toggle.clone();
                            cx.spawn(async move |cx| {
                                r.enabled = !r.enabled;
                                let new_enabled = r.enabled;
                                let sock_send = sock.clone();
                                let _ = cx
                                    .background_executor()
                                    .spawn(async move {
                                        daemon::send_request(
                                            &sock_send,
                                            &ControlRequest::AddRouteRule(r),
                                        )
                                    })
                                    .await;
                                if let Some(st) = sw.upgrade() {
                                    cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                        if let Some(x) =
                                            s.route_rules.iter_mut().find(|x| x.id == id)
                                        {
                                            x.enabled = new_enabled;
                                        }
                                        cx.notify();
                                    });
                                }
                            })
                            .detach();
                        }),
                    )
                    .child(
                        action_btn(format!("route-up-{id_up}"), "↑", colors::muted()).on_click(
                            move |_, _, cx| {
                                let Some(above_id) = above.clone() else {
                                    return;
                                };
                                let rid = id_up.clone();
                                let sock = sock_up.clone();
                                let sw = state_up.clone();
                                let before = above_above.clone();
                                let after = Some(above_id);
                                cx.spawn(async move |cx| {
                                    let sock_send = sock.clone();
                                    let _ = cx
                                        .background_executor()
                                        .spawn(async move {
                                            daemon::send_request(
                                                &sock_send,
                                                &ControlRequest::MoveRouteRule {
                                                    id: rid,
                                                    before_id: before,
                                                    after_id: after,
                                                },
                                            )
                                        })
                                        .await;
                                    fetch_and_apply(sw, &sock, cx).await;
                                })
                                .detach();
                            },
                        ),
                    )
                    .child(
                        action_btn(format!("route-down-{id_down}"), "↓", colors::muted()).on_click(
                            move |_, _, cx| {
                                let Some(below_id) = below.clone() else {
                                    return;
                                };
                                let rid = id_down.clone();
                                let sock = sock_down.clone();
                                let sw = state_down.clone();
                                let before = Some(below_id);
                                let after = below_below.clone();
                                cx.spawn(async move |cx| {
                                    let sock_send = sock.clone();
                                    let _ = cx
                                        .background_executor()
                                        .spawn(async move {
                                            daemon::send_request(
                                                &sock_send,
                                                &ControlRequest::MoveRouteRule {
                                                    id: rid,
                                                    before_id: before,
                                                    after_id: after,
                                                },
                                            )
                                        })
                                        .await;
                                    fetch_and_apply(sw, &sock, cx).await;
                                })
                                .detach();
                            },
                        ),
                    )
                    .child(
                        action_btn(format!("route-del-{}", rule.id), "Delete", colors::error())
                            .on_click({
                                let rid = rule.id.clone();
                                let sock = self.socket_path.clone();
                                let sw = self.state_weak.clone();
                                move |_, _, cx| {
                                    let rid = rid.clone();
                                    let sock = sock.clone();
                                    let sw = sw.clone();
                                    cx.spawn(async move |cx| {
                                        let rid_cmp = rid.clone();
                                        let res = cx
                                            .background_executor()
                                            .spawn(async move {
                                                daemon::send_request(
                                                    &sock,
                                                    &ControlRequest::DeleteRouteRule { id: rid },
                                                )
                                            })
                                            .await;
                                        if let Some(st) = sw.upgrade() {
                                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                                if matches!(res, Ok(ControlResponse::Ok)) {
                                                    s.route_rules.retain(|r| r.id != rid_cmp);
                                                } else {
                                                    s.status = Some(
                                                        "Could not delete the routing rule.".into(),
                                                    );
                                                }
                                                cx.notify();
                                            });
                                        }
                                    })
                                    .detach();
                                }
                            }),
                    )
                    .into_any_element()
            }
            _ => h_flex().into_any_element(),
        }
    }
}

/// A destination type option label for the routing-rule form.
pub fn route_destination_summary(
    process: Option<&str>,
    dest: &core_types::DestinationMatcher,
) -> String {
    let app = process.unwrap_or("any app");
    let dest = dest_text(dest);
    match (app, dest.as_str()) {
        ("any app", "any destination") => "Connections to any destination from any app".to_string(),
        ("any app", d) => format!("Connections to destinations in {d} from any app"),
        (a, "any destination") => format!("Connections from {a} to any destination"),
        (a, d) => format!("Connections from {a} to destinations in {d}"),
    }
}

/// Full live sentence for the routing-rule form dialog.
pub fn route_rule_sentence(
    process: Option<&str>,
    dest: &core_types::DestinationMatcher,
    exit_name: Option<&str>,
) -> String {
    match exit_name {
        Some(exit) => format!(
            "{} exit via {exit}.",
            route_destination_summary(process, dest)
        ),
        None => format!(
            "{} — pick an exit.",
            route_destination_summary(process, dest)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{DestinationMatcher, Egress, RouteRule, RuleDuration};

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

    fn route(
        id: &str,
        process: Option<&str>,
        dest: DestinationMatcher,
        egress_id: &str,
    ) -> RouteRule {
        RouteRule {
            id: id.into(),
            enabled: true,
            process_name: process.map(str::to_string),
            process_exe: None,
            destination: dest,
            egress_id: egress_id.into(),
            duration: RuleDuration::Permanent,
            priority: 1.0,
        }
    }

    #[test]
    fn rank_uses_full_list_not_filtered_row_index() {
        let rules = vec![
            route("r1", Some("a"), DestinationMatcher::Any, "eg"),
            route("r2", Some("b"), DestinationMatcher::Any, "eg"),
            route("r3", Some("c"), DestinationMatcher::Any, "eg"),
        ];
        assert_eq!(route_rank(&rules, "r1", 9), 1);
        assert_eq!(route_rank(&rules, "r3", 9), 3);
        assert_eq!(route_rank(&rules, "gone", 9), 9);
    }

    #[test]
    fn neighbors_follow_the_visible_rows_like_access() {
        let rules = vec![
            route("r1", Some("a"), DestinationMatcher::Any, "eg"),
            route("r2", Some("b"), DestinationMatcher::Any, "eg"),
            route("r3", Some("c"), DestinationMatcher::Any, "eg"),
        ];
        // Middle: nothing two steps up, r1 above, r3 below, nothing two steps down.
        assert_eq!(
            route_neighbors(&rules, "r2"),
            (None, Some("r1".into()), Some("r3".into()), None)
        );
        // Top: nothing above; below=r2, below_below=r3.
        assert_eq!(
            route_neighbors(&rules, "r1"),
            (None, None, Some("r2".into()), Some("r3".into()))
        );
        // Bottom: above=r2, above_above=r1, nothing below.
        assert_eq!(
            route_neighbors(&rules, "r3"),
            (Some("r1".into()), Some("r2".into()), None, None)
        );
        assert_eq!(route_neighbors(&rules, "gone"), (None, None, None, None));

        // Filtered view hiding r2: r1's click-down neighbor is r3, not the
        // hidden r2, so moving r1 down exchanges it with r3 (a visible step).
        let filtered = vec![rules[0].clone(), rules[2].clone()];
        assert_eq!(
            route_neighbors(&filtered, "r1"),
            (None, None, Some("r3".into()), None)
        );
        // r3 is the bottom of the filtered view — its click-down is a no-op.
        assert_eq!(
            route_neighbors(&filtered, "r3"),
            (None, Some("r1".into()), None, None)
        );
    }

    #[test]
    fn summary_reads_rules_then_default_exit() {
        let egresses = vec![egress("eg-vpn", "VPN"), egress("eg-direct", "Direct")];
        let rules = vec![
            route("r1", Some("steam"), DestinationMatcher::Any, "eg-vpn"),
            route(
                "r2",
                None,
                DestinationMatcher::RuleSet {
                    set_id: "geoip:ir".into(),
                },
                "eg-direct",
            ),
        ];
        let line = routing_summary_line(&rules, Some("eg-vpn"), &egresses);
        assert_eq!(
            line,
            "steam → VPN · geoip:ir → Direct · everything else → VPN (default exit)"
        );
    }

    #[test]
    fn summary_without_rules_names_the_default_exit() {
        let egresses = vec![egress("eg-vpn", "VPN")];
        let line = routing_summary_line(&[], Some("eg-vpn"), &egresses);
        assert_eq!(line, "everything else → VPN (default exit)");
        let line = routing_summary_line(&[], None, &egresses);
        assert_eq!(line, "everything else → System route (default exit)");
    }

    #[test]
    fn summary_skips_disabled_rules() {
        let egresses = vec![egress("eg-vpn", "VPN"), egress("eg-direct", "Direct")];
        let mut r = route("r1", Some("steam"), DestinationMatcher::Any, "eg-vpn");
        r.enabled = false;
        let line = routing_summary_line(&[r], Some("eg-direct"), &egresses);
        assert_eq!(line, "everything else → Direct (default exit)");
    }

    #[test]
    fn summary_caps_long_rule_lists() {
        let egresses = vec![egress("eg-vpn", "VPN")];
        let rules: Vec<RouteRule> = (0..6)
            .map(|i| {
                route(
                    &format!("r{i}"),
                    Some(&format!("app{i}")),
                    DestinationMatcher::Any,
                    "eg-vpn",
                )
            })
            .collect();
        let line = routing_summary_line(&rules, Some("eg-vpn"), &egresses);
        assert_eq!(
            line,
            "app0 → VPN · app1 → VPN · app2 → VPN · app3 → VPN · +2 more rules · \
             everything else → VPN (default exit)"
        );
    }

    #[test]
    fn missing_set_is_reported_on_the_row() {
        let r = route(
            "r1",
            None,
            DestinationMatcher::RuleSet {
                set_id: "geoip:ru".into(),
            },
            "eg-direct",
        );
        assert_eq!(
            rule_set_unavailable(&r, &[]).as_deref(),
            Some("set geoip:ru is missing")
        );
        let r = route("r2", Some("curl"), DestinationMatcher::Any, "eg-direct");
        assert!(rule_set_unavailable(&r, &[]).is_none());
    }

    #[test]
    fn sentence_names_scope_and_exit() {
        let dest = DestinationMatcher::RuleSet {
            set_id: "geoip:ir".into(),
        };
        assert_eq!(
            route_rule_sentence(None, &dest, Some("Direct")),
            "Connections to destinations in geoip:ir from any app exit via Direct."
        );
        assert!(
            route_rule_sentence(Some("steam"), &DestinationMatcher::Any, None)
                .ends_with("pick an exit.")
        );
    }
}
