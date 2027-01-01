//! Targets tab — one row per route target (Device, Tun, Proxy) with the
//! daemon's current health state and a manual connectivity test.
//!
//! The same target can belong to several egresses; it appears once, and the
//! Egresses column lists who uses it. State comes from the daemon's health
//! map: Device/Tun from netlink link events, Proxy from `enabled` and the last
//! test. A manual test is sent as `TestRouteTarget`; a Proxy result updates
//! that proxy's state (a failed test makes the egress skip it on the next
//! decision), while Device/Tun state stays owned by the kernel listener.

use control_api::{ControlRequest, ControlResponse};
use core_types::{Egress, ProxyConfig, RouteTarget, TargetState};
use gpui::{
    div, px, App, AppContext as _, Context, IntoElement, ParentElement, StatefulInteractiveElement,
    Styled, WeakEntity, Window,
};

use gpui_component::table::{Column, TableDelegate};

use crate::colors;
use crate::components::{action_btn, table_badge};
use crate::daemon;

use super::helpers::route_summary_with_proxy_lookup;
use super::SettingsState;

/// One row of the Targets tab.
#[derive(Debug, Clone, PartialEq)]
pub struct TargetRow {
    pub target: RouteTarget,
    pub state: TargetState,
    /// Names of the egresses that list this target, in egress order.
    pub egress_names: Vec<String>,
}

/// Build the unique-target rows from egresses, proxies and the daemon's
/// per-target states. Keeps first-seen order so the table is stable across
/// refreshes.
pub fn build_target_rows(egresses: &[Egress], proxies: &[ProxyConfig]) -> Vec<TargetRow> {
    let mut rows: Vec<TargetRow> = Vec::new();
    for egress in egresses {
        for (i, target) in egress.targets.iter().enumerate() {
            let state = match egress.target_states.get(i) {
                Some(state) => *state,
                None => fallback_state(target, proxies),
            };
            match rows.iter_mut().find(|r| &r.target == target) {
                Some(row) => {
                    if !row.egress_names.contains(&egress.name) {
                        row.egress_names.push(egress.name.clone());
                    }
                    // Any egress reporting the target as usable wins: the same
                    // interface is up or down everywhere.
                    if state.is_available() {
                        row.state = state;
                    }
                }
                None => rows.push(TargetRow {
                    target: target.clone(),
                    state,
                    egress_names: vec![egress.name.clone()],
                }),
            }
        }
    }
    rows
}

/// State used when the daemon did not send `target_states` (older daemon):
/// Device/Tun via sysfs, Proxy via `enabled`.
fn fallback_state(target: &RouteTarget, proxies: &[ProxyConfig]) -> TargetState {
    match target {
        RouteTarget::Tun(_) | RouteTarget::Device(_) => match target.interface_operstate() {
            Some(state) if RouteTarget::interface_is_up(&state) => TargetState::Up,
            Some(_) => TargetState::Down,
            None => TargetState::Absent,
        },
        RouteTarget::Proxy(id) => match proxies.iter().find(|p| p.id == *id) {
            Some(p) if p.enabled => TargetState::Up,
            _ => TargetState::Disabled,
        },
    }
}

/// Kind label and colour for a target.
pub fn target_kind_label(target: &RouteTarget) -> (&'static str, gpui::Hsla) {
    match target {
        RouteTarget::Tun(_) => ("TUN", colors::green()),
        RouteTarget::Device(_) => ("DEV", colors::primary()),
        RouteTarget::Proxy(_) => ("PROXY", colors::teal()),
    }
}

/// Badge label/colour for a state.
pub fn state_badge(state: TargetState) -> (&'static str, gpui::Hsla) {
    match state {
        TargetState::Up => ("UP", colors::green()),
        TargetState::Down => ("DOWN", colors::orange()),
        TargetState::Absent => ("ABSENT", colors::error()),
        TargetState::Disabled => ("DISABLED", colors::muted()),
        TargetState::Unreachable => ("UNREACHABLE", colors::error()),
    }
}

/// Table delegate that displays every target with its state.
pub struct TargetsDelegate {
    pub egresses: Vec<Egress>,
    pub proxies: Vec<ProxyConfig>,
    pub state_weak: WeakEntity<SettingsState>,
    columns: Vec<Column>,
}

impl TargetsDelegate {
    pub fn new(
        egresses: Vec<Egress>,
        proxies: Vec<ProxyConfig>,
        state_weak: WeakEntity<SettingsState>,
    ) -> Self {
        Self {
            egresses,
            proxies,
            state_weak,
            columns: vec![
                Column::new("target", "Target").width(px(200.)),
                Column::new("kind", "Kind").width(px(70.)),
                Column::new("state", "State").width(px(100.)),
                Column::new("egresses", "Egresses").width(px(180.)),
                Column::new("controls", "").width(px(90.)).resizable(false),
            ],
        }
    }

    fn rows(&self) -> Vec<TargetRow> {
        build_target_rows(&self.egresses, &self.proxies)
    }
}

impl TableDelegate for TargetsDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rows().len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        _cx: &mut Context<gpui_component::table::TableState<Self>>,
    ) -> impl IntoElement {
        let rows = self.rows();
        let Some(row) = rows.get(row_ix).cloned() else {
            return div().into_any_element();
        };
        match col_ix {
            // Target name
            0 => div()
                .text_color(colors::text())
                .child(route_summary_with_proxy_lookup(&row.target, &self.proxies))
                .into_any_element(),
            // Kind badge
            1 => {
                let (label, color) = target_kind_label(&row.target);
                table_badge(label, color)
            }
            // State badge
            2 => {
                let (label, color) = state_badge(row.state);
                table_badge(label, color)
            }
            // Egresses using this target
            3 => div()
                .text_color(colors::muted())
                .child(if row.egress_names.is_empty() {
                    "—".to_string()
                } else {
                    row.egress_names.join(", ")
                })
                .into_any_element(),
            // Controls: Test
            _ => {
                let target = row.target.clone();
                let state = self.state_weak.clone();
                let btn_id = format!("target-test-{row_ix}");
                div()
                    .flex()
                    .items_center()
                    .child(
                        action_btn(btn_id, "Test", colors::teal()).on_click(move |_, _, cx| {
                            let target = target.clone();
                            if let Some(st) = state.upgrade() {
                                cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                    s.target_test_request = Some(target);
                                    cx.notify();
                                });
                            }
                        }),
                    )
                    .into_any_element()
            }
        }
    }
}

/// Test a target from the dialog: sends `TestRouteTarget` for
/// Device/Tun/Proxy and returns `(ok, latency_ms, error)` like the proxy
/// dialog. Runs on the background executor at the call site.
pub fn send_target_test(
    socket_path: &str,
    target: &RouteTarget,
    host: &str,
    port: u16,
) -> (bool, u64, String) {
    let request = ControlRequest::TestRouteTarget {
        target: target.clone(),
        host: host.to_string(),
        port,
    };
    match daemon::send_request(socket_path, &request) {
        Ok(ControlResponse::ProxyTestResult {
            success,
            latency_ms,
            error,
        }) => (success, latency_ms, error.unwrap_or_default()),
        Ok(ControlResponse::Error(msg)) => (false, 0, msg),
        Ok(other) => (false, 0, format!("unexpected response: {other:?}")),
        Err(e) => (false, 0, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::ProxyAuth;

    fn proxy(id: &str, enabled: bool) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            name: format!("proxy-{id}"),
            protocol: core_types::ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            auth: ProxyAuth::None,
            enabled,
        }
    }

    fn egress(id: &str, targets: Vec<RouteTarget>, states: Vec<TargetState>) -> Egress {
        Egress {
            id: id.into(),
            name: format!("name-{id}"),
            color: "#22c55e".into(),
            targets,
            dns_servers: vec![],
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: Vec::new(),
            is_system_default: false,
            is_available: states.iter().any(|s| s.is_available()),
            target_states: states,
        }
    }

    #[test]
    fn each_target_appears_once_and_lists_every_egress_that_uses_it() {
        let wg = RouteTarget::Tun("wg0".into());
        let px = RouteTarget::Proxy("px1".into());
        let egresses = vec![
            egress(
                "a",
                vec![wg.clone(), px.clone()],
                vec![TargetState::Up, TargetState::Up],
            ),
            egress("b", vec![wg.clone()], vec![TargetState::Up]),
        ];
        let rows = build_target_rows(&egresses, &[proxy("px1", true)]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].target, wg);
        assert_eq!(rows[0].egress_names, vec!["name-a", "name-b"]);
        assert_eq!(rows[1].target, px);
        assert_eq!(rows[1].egress_names, vec!["name-a"]);
    }

    #[test]
    fn state_comes_from_daemon_target_states() {
        let px = RouteTarget::Proxy("px1".into());
        // Proxy is enabled in config, but the daemon's last test marked it
        // unreachable: the daemon's state wins.
        let rows = build_target_rows(
            &[egress(
                "a",
                vec![px.clone()],
                vec![TargetState::Unreachable],
            )],
            &[proxy("px1", true)],
        );
        assert_eq!(rows[0].state, TargetState::Unreachable);
    }

    #[test]
    fn fallback_without_daemon_states_uses_proxy_enabled() {
        let on = RouteTarget::Proxy("px-on".into());
        let off = RouteTarget::Proxy("px-off".into());
        let rows = build_target_rows(
            &[egress("a", vec![on, off], vec![])],
            &[proxy("px-on", true), proxy("px-off", false)],
        );
        assert_eq!(rows[0].state, TargetState::Up);
        assert_eq!(rows[1].state, TargetState::Disabled);
    }
}
