//! Egress tab — DataTable delegate for egress route management.

use control_api::{ControlRequest, ControlResponse};
use core_types::{Egress, ProxyConfig, RouteTarget};
use gpui::{
    div, px, App, AppContext as _, Context, IntoElement, ParentElement, StatefulInteractiveElement,
    Styled, WeakEntity, Window,
};

use gpui_component::table::{Column, TableDelegate, TableState};

use crate::colors;
use crate::components::{action_btn, table_badge};
use crate::daemon;

use super::helpers::route_summary_with_proxy_lookup;
use super::SettingsState;

// ── Delegate ───────────────────────────────────────────────────────────

/// Table delegate that displays egress routes.
pub struct EgressDelegate {
    pub egresses: Vec<Egress>,
    pub proxies: Vec<ProxyConfig>,
    pub state_weak: WeakEntity<SettingsState>,
    pub socket_path: String,
    columns: Vec<Column>,
}

impl EgressDelegate {
    pub fn new(
        egresses: Vec<Egress>,
        proxies: Vec<ProxyConfig>,
        state_weak: WeakEntity<SettingsState>,
        socket_path: String,
    ) -> Self {
        Self {
            egresses,
            proxies,
            state_weak,
            socket_path,
            columns: vec![
                Column::new("id", "ID").width(px(90.)),
                Column::new("name", "Name").width(px(130.)),
                Column::new("type", "Type").width(px(80.)),
                Column::new("targets", "Targets").width(px(180.)),
                Column::new("dns", "DNS").width(px(120.)),
                Column::new("status", "Status").width(px(80.)),
                Column::new("controls", "").width(px(220.)).resizable(false),
            ],
        }
    }
}

impl EgressDelegate {
    fn egress_type_label(egress: &Egress) -> (&'static str, gpui::Hsla) {
        if egress.is_system_default {
            return ("SYSTEM", colors::muted());
        }
        if egress
            .targets
            .iter()
            .any(|t| matches!(t, RouteTarget::Proxy(_)))
        {
            return ("PROXY", colors::teal());
        }
        if egress
            .targets
            .iter()
            .any(|t| matches!(t, RouteTarget::Tun(_)))
        {
            return ("VPN", colors::green());
        }
        ("DIRECT", colors::muted())
    }

    /// Returns true if this egress has at least one proxy target.
    fn has_proxy_target(egress: &Egress) -> bool {
        egress
            .targets
            .iter()
            .any(|t| matches!(t, RouteTarget::Proxy(_)))
    }
}

/// Status badge for an egress row. System default is always active (system
/// routing). Otherwise the daemon's per-target states decide: the first
/// available target is the one traffic uses, and if none is available the
/// badge says so instead of a plain gap.
fn egress_status(egress: &Egress) -> (&'static str, gpui::Hsla) {
    if egress.is_system_default {
        return ("ACTIVE", colors::green());
    }
    if egress.targets.is_empty() {
        return ("UNROUTED", colors::muted());
    }
    if !egress.target_states.is_empty() {
        return if egress.target_states.iter().any(|s| s.is_available()) {
            ("ACTIVE", colors::green())
        } else {
            ("NO TARGET", colors::error())
        };
    }
    if egress.is_available {
        ("ACTIVE", colors::green())
    } else {
        ("INACTIVE", colors::muted())
    }
}

impl TableDelegate for EgressDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.egresses.len()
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
        let Some(egress) = self.egresses.get(row_ix) else {
            return div().into_any_element();
        };

        match col_ix {
            // ID
            0 => div()
                .text_color(colors::muted())
                .text_size(px(11.))
                .child(egress.id.clone())
                .into_any_element(),
            // Name
            1 => div()
                .flex()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .text_color(colors::text())
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .child(egress.name.clone()),
                )
                .into_any_element(),
            // Type badge
            2 => {
                let (label, color) = Self::egress_type_label(egress);
                table_badge(label, color)
            }
            // Targets
            3 => {
                if egress.targets.is_empty() {
                    div()
                        .text_color(colors::muted())
                        .child("default routing")
                        .into_any_element()
                } else {
                    let targets: Vec<String> = egress
                        .targets
                        .iter()
                        .enumerate()
                        .map(|(i, t)| {
                            let name = route_summary_with_proxy_lookup(t, &self.proxies);
                            match egress.target_states.get(i) {
                                Some(state) => format!("{name} ({})", state.label()),
                                None => name,
                            }
                        })
                        .collect();
                    div()
                        .text_color(colors::text())
                        .child(targets.join(", "))
                        .into_any_element()
                }
            }
            // DNS
            4 => {
                // The path matters as much as the servers: a public resolver
                // asked over the ISP link is what answers with a block page.
                // It is shown even with an empty server list, so a chosen
                // egress (or a pinned target) is never invisible.
                let path = match &egress.dns_egress_id {
                    Some(id) => {
                        let name = self
                            .egresses
                            .iter()
                            .find(|e| e.id == *id)
                            .map(|e| e.name.as_str())
                            .unwrap_or(id);
                        Some(format!("via {name}"))
                    }
                    None => egress.dns_target.as_ref().map(|target| {
                        format!(
                            "via {}",
                            route_summary_with_proxy_lookup(target, &self.proxies)
                        )
                    }),
                };
                if egress.dns_servers.is_empty() {
                    match path {
                        Some(path) => div()
                            .text_color(colors::orange())
                            .child(format!("no server, {path}"))
                            .into_any_element(),
                        None => div()
                            .text_color(colors::muted())
                            .child("—")
                            .into_any_element(),
                    }
                } else {
                    let servers = egress.dns_servers.join(", ");
                    let text = match path {
                        Some(path) => format!("{servers} {path}"),
                        None => servers,
                    };
                    div()
                        .text_color(colors::text())
                        .child(text)
                        .into_any_element()
                }
            }
            // Status badge: name the active target when the daemon reports
            // per-target states, or say that none is usable (fail-close).
            5 => {
                let (label, color) = egress_status(egress);
                table_badge(label, color)
            }
            // Controls (test + edit + delete for non-system; the default
            // route has only a DNS action: its resolver list, the path to
            // reach it and the fake-IP ranges are machine-wide settings)
            6 => {
                let eid = egress.id.clone();
                if egress.is_system_default {
                    let egress_edit = egress.clone();
                    let state_edit = self.state_weak.clone();
                    return div()
                        .flex()
                        .items_center()
                        .child(
                            action_btn(format!("eg-edit-{eid}"), "DNS", colors::primary())
                                .on_click(move |_, _, cx| {
                                    let egress = egress_edit.clone();
                                    if let Some(st) = state_edit.upgrade() {
                                        cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                            s.egress_edit_request = Some(egress);
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                        .into_any_element();
                }
                let socket_path = self.socket_path.clone();
                let weak = self.state_weak.clone();

                let egress_edit = egress.clone();
                let state_edit = self.state_weak.clone();

                // Test button — only shown for egresses with proxy targets
                let has_proxy = Self::has_proxy_target(egress);
                let egress_for_test = egress.clone();
                let state_test = self.state_weak.clone();

                let mut row = div().flex().items_center().gap(px(4.));

                // Test button (only for proxy-containing egresses)
                if has_proxy {
                    row = row.child(
                        action_btn(format!("eg-test-{eid}"), "Test", colors::teal()).on_click(
                            move |_, _, cx| {
                                let egress = egress_for_test.clone();
                                if let Some(st) = state_test.upgrade() {
                                    cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                        s.egress_test_request = Some(egress);
                                        cx.notify();
                                    });
                                }
                            },
                        ),
                    );
                }

                row
                    // Edit button — sets egress_edit_request side-channel
                    .child(
                        action_btn(format!("eg-edit-{eid}"), "Edit", colors::primary()).on_click(
                            move |_, _, cx| {
                                let egress = egress_edit.clone();
                                if let Some(st) = state_edit.upgrade() {
                                    cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                        s.egress_edit_request = Some(egress);
                                        cx.notify();
                                    });
                                }
                            },
                        ),
                    )
                    // Delete button
                    .child(
                        action_btn(format!("eg-del-{eid}"), "Del", colors::error()).on_click(
                            move |_, _, cx| {
                                let eid_req = eid.clone();
                                let eid_cmp = eid.clone();
                                let socket_path = socket_path.clone();
                                let weak = weak.clone();
                                cx.spawn(async move |cx| {
                                    let res = cx
                                        .background_executor()
                                        .spawn(async move {
                                            daemon::send_request(
                                                &socket_path,
                                                &ControlRequest::DeleteEgress { id: eid_req },
                                            )
                                        })
                                        .await;
                                    if let Some(st) = weak.upgrade() {
                                        cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                            match res {
                                                Ok(ControlResponse::Ok) => {
                                                    s.egresses.retain(|e| e.id != eid_cmp);
                                                    s.load_generation =
                                                        s.load_generation.saturating_add(1);
                                                    s.status = Some("Egress removed.".into());
                                                }
                                                Ok(ControlResponse::Error(msg)) => {
                                                    s.status =
                                                        Some(format!("delete failed: {msg}"));
                                                }
                                                Err(e) => {
                                                    s.status = Some(format!("delete failed: {e}"));
                                                }
                                                _ => {
                                                    s.status =
                                                        Some("unexpected delete response".into());
                                                }
                                            }
                                            cx.notify();
                                        });
                                    }
                                })
                                .detach();
                            },
                        ),
                    )
                    .into_any_element()
            }
            _ => div().into_any_element(),
        }
    }
}
