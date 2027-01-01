//! Settings window (opened from the tray menu).
//!
//! Uses gpui-component `Table` (DataTable) for each tab and `Dialog` for
//! editing/viewing details of egress and proxy items.

mod egress_form;
mod egress_tab;
mod helpers;
mod proxies_tab;
mod routing_filter;
mod routing_tab;
mod rule_sets_tab;
mod rules_filter;
mod rules_tab;
mod rules_toolbar;
mod targets_tab;

use std::rc::Rc;
use std::sync::{Arc, Mutex};

use control_api::{ControlRequest, ControlResponse};
use core_types::{
    DestinationMatcher, Egress, ProcessPriority, ProxyAuth, ProxyConfig, ProxyProtocol, Rule,
    RuleAction, RuleDuration,
};
use gpui::{
    div, prelude::FluentBuilder as _, px, AppContext as _, Context, Entity, InteractiveElement,
    IntoElement, ParentElement, Render, StatefulInteractiveElement, Styled, Subscription, Window,
};
use gpui_component::input::{Input, InputState};
use gpui_component::label::Label;
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::select::{SelectEvent, SelectState};
use gpui_component::switch::Switch;
use gpui_component::tab::{Tab, TabBar};
use gpui_component::table::{TableEvent, TableState};
use gpui_component::TitleBar;
use gpui_component::WindowExt as _;
use gpui_component::{h_flex, v_flex};

use crate::colors;
use crate::components::{action_btn, field_label, modal_header, proto_btn, table_badge};
use crate::daemon;
use crate::preferences::Preferences;

use egress_tab::EgressDelegate;
use proxies_tab::ProxiesDelegate;
use routing_tab::RoutingDelegate;
use rules_tab::RulesDelegate;
use targets_tab::TargetsDelegate;

// Re-export helpers needed by main.rs (refresh action).
pub use helpers::fetch_and_apply;

// ── Facet label → filter value mappers ─────────────────────────────────

fn apply_action(label: &str, f: &mut rules_filter::RulesFilter) {
    use rules_filter::ActionFilter;
    f.action = match label {
        "Allow" => Some(ActionFilter::Allow),
        "Deny" => Some(ActionFilter::Deny),
        "Ask" => Some(ActionFilter::Ask),
        _ => None,
    };
}

fn apply_duration(label: &str, f: &mut rules_filter::RulesFilter) {
    use rules_filter::DurationFilter;
    f.duration = match label {
        "Forever" => Some(DurationFilter::Permanent),
        "Session" => Some(DurationFilter::UntilRestart),
        _ => None,
    };
}

fn apply_status(label: &str, f: &mut rules_filter::RulesFilter) {
    f.status = match label {
        "Enabled" => Some(true),
        "Disabled" => Some(false),
        _ => None,
    };
}

/// Facet selects for the Routing tab toolbar.
#[derive(Clone)]
struct RoutingFacetSelects {
    exit: Entity<SelectState<Vec<String>>>,
    duration: Entity<SelectState<Vec<String>>>,
    status: Entity<SelectState<Vec<String>>>,
}

fn apply_routing_duration(label: &str, f: &mut routing_filter::RoutingFilter) {
    use routing_filter::RoutingDurationFilter;
    f.duration = match label {
        "Forever" => Some(RoutingDurationFilter::Permanent),
        "Session" => Some(RoutingDurationFilter::UntilRestart),
        _ => None,
    };
}

fn apply_routing_status(label: &str, f: &mut routing_filter::RoutingFilter) {
    f.status = match label {
        "Enabled" => Some(true),
        "Disabled" => Some(false),
        _ => None,
    };
}

fn apply_routing_exit(label: &str, f: &mut routing_filter::RoutingFilter, egresses: &[Egress]) {
    // "Any" = index 0; otherwise the label is the egress name, resolved to id.
    f.exit = match label {
        "Any" => None,
        other => egresses
            .iter()
            .find(|e| e.name == other)
            .map(|e| e.id.clone()),
    };
}

/// Exit select items: "All exits" first, then one entry per named egress in
/// stable order, then "(missing)" when a rule names an egress that is gone.
fn routing_exit_items(egresses: &[Egress]) -> Vec<String> {
    let mut items = vec!["All exits".to_string()];
    items.extend(
        egresses
            .iter()
            .filter(|e| !e.is_system_default)
            .map(|e| e.name.clone()),
    );
    items
}

// ── Tab enum ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
pub enum SettingsTab {
    Rules,
    Routing,
    Explain,
    Egress,
    Targets,
    Proxies,
    RuleSets,
    General,
}

// ── State ──────────────────────────────────────────────────────────────

pub struct SettingsState {
    pub rules: Vec<core_types::Rule>,
    pub egresses: Vec<Egress>,
    pub proxies: Vec<ProxyConfig>,
    /// Imported rule sets with load status (Settings → Rule sets tab and
    /// the rule form's SET destination picker).
    pub rule_sets: Vec<control_api::RuleSetStatusRecord>,
    /// Routing list and the pinned default exit (Settings → Routing tab).
    pub route_rules: Vec<core_types::RouteRule>,
    pub default_egress_id: Option<String>,
    /// Last Explain result for the Explain tab.
    pub explain_result: Option<control_api::ExplainResult>,
    pub explain_error: Option<String>,
    pub status: Option<String>,
    /// Incremented after each successful load so DNS input widgets rebuild.
    pub load_generation: u64,
    pub socket_path: String,
    pub active_tab: SettingsTab,
    /// Set by the Edit button in the egress table; drained by SettingsApp observer.
    pub egress_edit_request: Option<Egress>,
    /// Set by the Edit button in the proxy table; drained by SettingsApp observer.
    pub proxy_edit_request: Option<ProxyConfig>,
    /// Set by double-clicking a rule row; drained by SettingsApp observer.
    pub rule_edit_request: Option<Rule>,
    /// Set by the Edit button in the routing table; drained by observer.
    pub routing_edit_request: Option<core_types::RouteRule>,
    /// Set by Remove on a rule set row; drained by observer to open the dialog.
    pub ruleset_remove_request: Option<String>,

    /// Rules table filter state — survives tab switches, resets on restart.
    pub rules_filter: rules_filter::RulesFilter,
    /// Routing table filter state — survives tab switches, resets on restart.
    pub routing_filter: routing_filter::RoutingFilter,
    /// Set by Test button in proxy table rows; drained by SettingsApp observer.
    pub proxy_test_request: Option<ProxyConfig>,
    /// Set by Test button in egress table rows; drained by SettingsApp observer.
    pub egress_test_request: Option<Egress>,
    /// Set by Test button in the Targets tab; drained by SettingsApp observer.
    pub target_test_request: Option<core_types::RouteTarget>,
    /// v2fly catalog cache per file (Rule sets tab). `None` = not downloaded
    /// yet; `Some(Err)` = last download failed.
    pub catalog_geoip: Option<Result<crate::rule_set_catalog::Catalog, String>>,
    pub catalog_geosite: Option<Result<crate::rule_set_catalog::Catalog, String>>,
    pub catalog_loading_geoip: bool,
    pub catalog_loading_geosite: bool,
    /// Per-file filter text over the catalog list (lives on the state so the
    /// list re-renders on every keystroke).
    pub catalog_filter_geoip: String,
    pub catalog_filter_geosite: String,
    /// GUI-only preferences (not daemon policy), loaded once at window open.
    pub preferences: Preferences,
}

impl SettingsState {
    pub fn new(socket_path: String) -> Self {
        Self {
            rules: Vec::new(),
            rules_filter: rules_filter::RulesFilter::default(),
            routing_filter: routing_filter::RoutingFilter::default(),
            egresses: Vec::new(),
            proxies: Vec::new(),
            rule_sets: Vec::new(),
            route_rules: Vec::new(),
            default_egress_id: None,
            explain_result: None,
            explain_error: None,
            status: None,
            load_generation: 0,
            socket_path,
            active_tab: SettingsTab::Rules,
            egress_edit_request: None,
            proxy_edit_request: None,
            rule_edit_request: None,
            routing_edit_request: None,
            ruleset_remove_request: None,
            catalog_geoip: None,
            catalog_geosite: None,
            catalog_loading_geoip: false,
            catalog_loading_geosite: false,
            catalog_filter_geoip: String::new(),
            catalog_filter_geosite: String::new(),
            proxy_test_request: None,
            egress_test_request: None,
            target_test_request: None,
            preferences: Preferences::load(),
        }
    }
}

/// Human label for a target in the test dialog header.
fn targets_tab_label(target: &core_types::RouteTarget) -> String {
    match target {
        core_types::RouteTarget::Tun(name) => format!("TUN: {name}"),
        core_types::RouteTarget::Device(name) => format!("DEV: {name}"),
        core_types::RouteTarget::Proxy(id) => format!("PROXY: {id}"),
    }
}

// ── App (Render) ───────────────────────────────────────────────────────

pub struct SettingsApp {
    state: Entity<SettingsState>,
    rules_search_input: Entity<InputState>,
    rules_facets: rules_toolbar::FacetSelects,
    routing_search_input: Entity<InputState>,
    routing_facets: RoutingFacetSelects,
    /// Items the exit facet select was last built from (names can change).
    routing_exit_items_snapshot: Vec<String>,
    /// Egress (id, name) snapshot the Route select was last built from;
    /// items are only rebuilt when this changes.
    rules_table: Entity<TableState<RulesDelegate>>,
    egress_table: Entity<TableState<EgressDelegate>>,
    targets_table: Entity<TableState<TargetsDelegate>>,
    proxy_table: Entity<TableState<ProxiesDelegate>>,
    routing_table: Entity<TableState<RoutingDelegate>>,
    /// Explain tab inputs.
    explain_app_input: Entity<InputState>,
    explain_dest_input: Entity<InputState>,
    /// Rule sets tab: filter over the downloaded geoip / geosite set lists.
    catalog_geoip_filter: Entity<InputState>,
    catalog_geosite_filter: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl SettingsApp {
    pub fn new(state: Entity<SettingsState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let socket_path = state.read(cx).socket_path.clone();
        let weak = state.downgrade();

        // Search input for the rules filter toolbar.
        let rules_search_input = cx
            .new(|cx| InputState::new(window, cx).placeholder("Search process, destination, ID…"));
        // Live filtering on every keystroke → mirror text into filter state.
        let mut subscriptions = Vec::new();
        subscriptions.push(cx.subscribe_in(
            &rules_search_input,
            window,
            |this, _, event: &gpui_component::input::InputEvent, _, cx| {
                if let gpui_component::input::InputEvent::Change = event {
                    let text = this.rules_search_input.read(cx).value().to_string();
                    cx.update_entity(&this.state, |s, cx| {
                        s.rules_filter.search = text;
                        cx.notify();
                    });
                }
            },
        ));

        // Facet selects. Items are plain strings; index 0 is always "Any".
        // Option labels are stable across all tabs; the Route list is
        // rebuilt on state sync (egress names can change).
        let facet_items =
            |options: &[&str]| options.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let rules_facets = rules_toolbar::FacetSelects {
            action: cx.new(|cx| {
                SelectState::new(
                    facet_items(&["Any", "Allow", "Deny", "Ask"]),
                    None,
                    window,
                    cx,
                )
            }),
            duration: cx.new(|cx| {
                SelectState::new(
                    facet_items(&["Any", "Forever", "Session"]),
                    None,
                    window,
                    cx,
                )
            }),
            status: cx.new(|cx| {
                SelectState::new(
                    facet_items(&["Any", "Enabled", "Disabled"]),
                    None,
                    window,
                    cx,
                )
            }),
        };
        // Confirm → apply to filter state. Confirm carries the selected
        // label; we map label → filter value. Route labels are dynamic
        // (egress names), so its handler resolves the egress by name.
        for (select, apply) in [
            (
                &rules_facets.action,
                apply_action as fn(&str, &mut rules_filter::RulesFilter),
            ),
            (&rules_facets.duration, apply_duration),
            (&rules_facets.status, apply_status),
        ] {
            subscriptions.push(cx.subscribe_in(
                select,
                window,
                move |this, _, event: &SelectEvent<Vec<String>>, _, cx| {
                    if let SelectEvent::Confirm(Some(label)) = event {
                        let label = label.clone();
                        cx.update_entity(&this.state, |s, cx| {
                            apply(&label, &mut s.rules_filter);
                            cx.notify();
                        });
                    }
                },
            ));
        }
        // Routing tab: search input + exit / duration / status facets.
        let routing_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Search app, destination, exit, ID…")
        });
        subscriptions.push(cx.subscribe_in(
            &routing_search_input,
            window,
            |this, _, event: &gpui_component::input::InputEvent, _, cx| {
                if let gpui_component::input::InputEvent::Change = event {
                    let text = this.routing_search_input.read(cx).value().to_string();
                    cx.update_entity(&this.state, |s, cx| {
                        s.routing_filter.search = text;
                        cx.notify();
                    });
                }
            },
        ));
        let routing_facets = RoutingFacetSelects {
            exit: cx.new(|cx| {
                SelectState::new(
                    routing_exit_items(&state.read(cx).egresses),
                    None,
                    window,
                    cx,
                )
            }),
            duration: cx.new(|cx| {
                SelectState::new(
                    facet_items(&["Any", "Forever", "Session"]),
                    None,
                    window,
                    cx,
                )
            }),
            status: cx.new(|cx| {
                SelectState::new(
                    facet_items(&["Any", "Enabled", "Disabled"]),
                    None,
                    window,
                    cx,
                )
            }),
        };
        for (select, apply) in [
            (
                &routing_facets.duration,
                (|label: &str, f: &mut routing_filter::RoutingFilter, _: &[Egress]| {
                    apply_routing_duration(label, f)
                }) as fn(&str, &mut routing_filter::RoutingFilter, &[Egress]),
            ),
            (
                &routing_facets.status,
                (|label: &str, f: &mut routing_filter::RoutingFilter, _: &[Egress]| {
                    apply_routing_status(label, f)
                }) as fn(&str, &mut routing_filter::RoutingFilter, &[Egress]),
            ),
        ] {
            subscriptions.push(cx.subscribe_in(
                select,
                window,
                move |this, _, event: &SelectEvent<Vec<String>>, _, cx| {
                    if let SelectEvent::Confirm(Some(label)) = event {
                        let label = label.clone();
                        cx.update_entity(&this.state, |s, cx| {
                            apply(&label, &mut s.routing_filter, &s.egresses);
                            cx.notify();
                        });
                    }
                },
            ));
        }
        subscriptions.push(cx.subscribe_in(
            &routing_facets.exit,
            window,
            |this, _, event: &SelectEvent<Vec<String>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = event {
                    let label = label.clone();
                    cx.update_entity(&this.state, |s, cx| {
                        apply_routing_exit(&label, &mut s.routing_filter, &s.egresses);
                        cx.notify();
                    });
                }
            },
        ));

        // Create table delegates
        let rules_table = cx.new(|cx| {
            TableState::new(
                RulesDelegate::new(vec![], vec![], weak.clone(), socket_path.clone()),
                window,
                cx,
            )
        });

        let egress_table = cx.new(|cx| {
            TableState::new(
                EgressDelegate::new(vec![], vec![], weak.clone(), socket_path.clone()),
                window,
                cx,
            )
        });

        let targets_table = cx.new(|cx| {
            TableState::new(
                TargetsDelegate::new(vec![], vec![], weak.clone()),
                window,
                cx,
            )
        });

        let proxy_table = cx.new(|cx| {
            TableState::new(
                ProxiesDelegate::new(vec![], weak.clone(), socket_path.clone()),
                window,
                cx,
            )
        });

        let routing_table = cx.new(|cx| {
            TableState::new(
                RoutingDelegate::new(
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    weak.clone(),
                    socket_path.clone(),
                ),
                window,
                cx,
            )
        });
        let explain_app_input = cx.new(|cx| InputState::new(window, cx).placeholder("any app"));
        let explain_dest_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("e.g. accounts.google.com or 142.250.80.100")
        });
        // Pressing Enter in either Explain field runs the query, matching
        // the CLI's `netkeep-cli explain`.
        for input in [&explain_app_input, &explain_dest_input] {
            subscriptions.push(cx.subscribe_in(
                input,
                window,
                |this, _, event: &gpui_component::input::InputEvent, window, cx| {
                    if matches!(event, gpui_component::input::InputEvent::PressEnter { .. }) {
                        this.run_explain(window, cx);
                    }
                },
            ));
        }

        // Subscribe to table events (double-click opens dialog)
        subscriptions.push(cx.subscribe_in(&rules_table, window, Self::on_rules_table_event));
        subscriptions.push(cx.subscribe_in(&egress_table, window, Self::on_egress_table_event));
        subscriptions.push(cx.subscribe_in(&proxy_table, window, Self::on_proxy_table_event));

        // Observe state changes: refresh tables, handle edit requests, re-render.
        // Note: do NOT call cx.notify() when clearing request fields — that would re-trigger this observer.
        cx.observe_in(&state, window, |this, _, window, cx| {
            this.sync_tables(window, cx);
            cx.notify();

            // Drain rule edit request → open pre-filled rule form.
            let rule_edit = this.state.read(cx).rule_edit_request.clone();
            if let Some(rule) = rule_edit {
                cx.update_entity(&this.state, |s, _cx| {
                    s.rule_edit_request = None;
                });
                this.open_rule_form_dialog(Some(rule), window, cx);
                return;
            }

            // Drain routing edit request → open pre-filled routing form.
            let routing_edit = this.state.read(cx).routing_edit_request.clone();
            if let Some(rule) = routing_edit {
                cx.update_entity(&this.state, |s, _cx| {
                    s.routing_edit_request = None;
                });
                this.open_routing_form_dialog(Some(rule), window, cx);
                return;
            }

            // Drain egress edit request → open pre-filled egress form.
            let egress_edit = this.state.read(cx).egress_edit_request.clone();
            if let Some(egress) = egress_edit {
                cx.update_entity(&this.state, |s, _cx| {
                    s.egress_edit_request = None;
                    // intentionally no cx.notify() — would re-enter this observer
                });
                this.open_egress_form_dialog(Some(egress), window, cx);
                return;
            }

            // Drain proxy edit request → open pre-filled proxy form.
            let proxy_edit = this.state.read(cx).proxy_edit_request.clone();
            if let Some(proxy) = proxy_edit {
                cx.update_entity(&this.state, |s, _cx| {
                    s.proxy_edit_request = None;
                    // intentionally no cx.notify() here to avoid re-entering this observer
                });
                this.open_proxy_form_dialog(Some(proxy), window, cx);
                return;
            }

            // Drain proxy test request → open proxy test dialog.
            let proxy_test = this.state.read(cx).proxy_test_request.clone();
            if let Some(proxy) = proxy_test {
                cx.update_entity(&this.state, |s, _cx| {
                    s.proxy_test_request = None;
                });
                this.open_proxy_test_dialog(proxy, window, cx);
                return;
            }

            // Drain egress test request → resolve first proxy target and open test dialog.
            let egress_test = this.state.read(cx).egress_test_request.clone();
            if let Some(egress) = egress_test {
                // Find the first proxy target in the egress
                let proxy_config = egress.targets.iter().find_map(|t| match t {
                    core_types::RouteTarget::Proxy(pid) => this
                        .state
                        .read(cx)
                        .proxies
                        .iter()
                        .find(|p| p.id == *pid)
                        .cloned(),
                    _ => None,
                });
                cx.update_entity(&this.state, |s, _cx| {
                    s.egress_test_request = None;
                });
                if let Some(proxy) = proxy_config {
                    this.open_proxy_test_dialog(proxy, window, cx);
                    return;
                }
            }

            // Drain rule-set remove request → open the confirmation dialog.
            let remove_set = this.state.read(cx).ruleset_remove_request.clone();
            if let Some(set_id) = remove_set {
                cx.update_entity(&this.state, |s, _cx| {
                    s.ruleset_remove_request = None;
                });
                this.open_ruleset_remove_dialog(set_id, window, cx);
                return;
            }

            // Drain target test request from the Targets tab.
            let target_test = this.state.read(cx).target_test_request.clone();
            if let Some(target) = target_test {
                cx.update_entity(&this.state, |s, _cx| {
                    s.target_test_request = None;
                });
                this.open_target_test_dialog(target, window, cx);
                return;
            }

            cx.notify();
        })
        .detach();

        let catalog_geoip_filter =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter sets…"));
        let catalog_geosite_filter =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter sets…"));
        for (input, key) in [
            (&catalog_geoip_filter, true),
            (&catalog_geosite_filter, false),
        ] {
            subscriptions.push(cx.subscribe_in(
                input,
                window,
                move |this, _, event: &gpui_component::input::InputEvent, _, cx| {
                    if let gpui_component::input::InputEvent::Change = event {
                        let text = if key {
                            this.catalog_geoip_filter.read(cx).value().to_string()
                        } else {
                            this.catalog_geosite_filter.read(cx).value().to_string()
                        };
                        cx.update_entity(&this.state, |s, cx| {
                            if key {
                                s.catalog_filter_geoip = text;
                            } else {
                                s.catalog_filter_geosite = text;
                            }
                            cx.notify();
                        });
                    }
                },
            ));
        }

        // Initial fetch
        let weak_refresh = weak.clone();
        let socket_for_refresh = socket_path.clone();
        cx.spawn(async move |_this, cx| {
            fetch_and_apply(weak_refresh, &socket_for_refresh, cx).await;
        })
        .detach();

        let routing_exit_items_snapshot = routing_exit_items(&state.read(cx).egresses);
        Self {
            state,
            rules_search_input,
            rules_facets,
            routing_search_input,
            routing_facets,
            routing_exit_items_snapshot,
            rules_table,
            egress_table,
            targets_table,
            proxy_table,
            routing_table,
            explain_app_input,
            explain_dest_input,
            catalog_geoip_filter,
            catalog_geosite_filter,
            _subscriptions: subscriptions,
        }
    }

    /// Sync table delegate data from the shared state entity.
    fn sync_tables(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (rules, egresses, proxies, route_rules, all_route_rules, rule_sets, weak, socket) = {
            let state = self.state.read(cx);
            let filtered_routes = state
                .routing_filter
                .apply(&state.route_rules, &state.egresses);
            (
                state.rules_filter.apply(&state.rules),
                state.egresses.clone(),
                state.proxies.clone(),
                filtered_routes,
                state.route_rules.clone(),
                state.rule_sets.clone(),
                self.state.downgrade(),
                state.socket_path.clone(),
            )
        };
        // Keep the exit facet items in step with the egress list (names can
        // change after an edit or refresh). A selected exit that no longer
        // exists resets the filter so the table never hides every row by a
        // stale choice.
        let exit_items = routing_exit_items(&egresses);
        if exit_items != self.routing_exit_items_snapshot {
            let prev_selected = self.routing_facets.exit.read(cx).selected_value().cloned();
            let still_valid = prev_selected
                .as_ref()
                .is_some_and(|v| exit_items.contains(v));
            self.routing_facets.exit.update(cx, |select, cx| {
                select.set_items(exit_items.clone(), window, cx);
                match (&prev_selected, still_valid) {
                    (Some(v), true) => select.set_selected_value(v, window, cx),
                    _ => select.set_selected_index(None, window, cx),
                }
            });
            if !still_valid && prev_selected.is_some() {
                cx.update_entity(&self.state, |s, cx| {
                    let mut f = s.routing_filter.clone();
                    f.exit = None;
                    s.routing_filter = f;
                    cx.notify();
                });
            }
            self.routing_exit_items_snapshot = exit_items;
        }

        self.rules_table.update(cx, |table, _| {
            table.delegate_mut().rules = rules;
            table.delegate_mut().egresses = egresses.clone();
            table.delegate_mut().state_weak = weak.clone();
            table.delegate_mut().socket_path = socket.clone();
        });
        self.egress_table.update(cx, |table, _| {
            table.delegate_mut().egresses = egresses.clone();
            table.delegate_mut().proxies = proxies.clone();
            table.delegate_mut().state_weak = weak.clone();
            table.delegate_mut().socket_path = socket.clone();
        });
        self.targets_table.update(cx, |table, _| {
            table.delegate_mut().egresses = egresses.clone();
            table.delegate_mut().proxies = proxies.clone();
            table.delegate_mut().state_weak = weak.clone();
        });
        self.routing_table.update(cx, |table, _| {
            table.delegate_mut().rules = route_rules;
            table.delegate_mut().all_rules = all_route_rules;
            table.delegate_mut().egresses = egresses.clone();
            table.delegate_mut().rule_sets = rule_sets;
            table.delegate_mut().proxies = proxies.clone();
            table.delegate_mut().state_weak = weak.clone();
            table.delegate_mut().socket_path = socket.clone();
        });
        self.proxy_table.update(cx, |table, _| {
            table.delegate_mut().proxies = proxies;
            table.delegate_mut().state_weak = weak.clone();
            table.delegate_mut().socket_path = socket.clone();
        });
    }

    /// Handle rules table events — double-click opens edit form.
    fn on_rules_table_event(
        &mut self,
        _table: &Entity<TableState<RulesDelegate>>,
        event: &TableEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let TableEvent::DoubleClickedRow(row_ix) = event {
            // The table renders the *filtered* view — index it, not raw state.
            let filtered = self
                .state
                .read(cx)
                .rules_filter
                .apply(&self.state.read(cx).rules);
            if let Some(rule) = filtered.get(*row_ix) {
                let rule = rule.clone();
                self.open_rule_form_dialog(Some(rule), window, cx);
            }
        }
    }

    /// Open the rule form dialog for adding (existing = None) or editing (existing = Some).
    fn open_rule_form_dialog(
        &mut self,
        existing: Option<Rule>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let state_weak = self.state.downgrade();
        let socket_path = self.state.read(cx).socket_path.clone();

        let is_edit = existing.is_some();
        let existing_id = existing.as_ref().map(|r| r.id.clone());

        let init_process = existing
            .as_ref()
            .and_then(|r| r.process_name.clone())
            .unwrap_or_default();
        let init_action = existing
            .as_ref()
            .map(|r| r.action.clone())
            .unwrap_or(RuleAction::Allow);
        let init_duration = existing
            .as_ref()
            .map(|r| r.duration)
            .unwrap_or(RuleDuration::Permanent);
        let (init_dest_type, init_dest_value) = match existing.as_ref().map(|r| &r.destination) {
            Some(DestinationMatcher::IpExact(v)) => ("ip", v.clone()),
            Some(DestinationMatcher::Cidr(v)) => ("cidr", v.clone()),
            Some(DestinationMatcher::DomainExact(v)) => ("domain", v.clone()),
            Some(DestinationMatcher::DomainWildcard(v)) => ("wildcard", v.clone()),
            Some(DestinationMatcher::RuleSet { set_id }) => ("ruleset", set_id.clone()),
            Some(DestinationMatcher::Any) | None => ("any", String::new()),
        };
        // For an existing process+Any rule, infer the tier from its stored
        // priority (base 7 = High, base 2 = Low). New rules default to High.
        let init_proc_priority = existing
            .as_ref()
            .filter(|r| {
                matches!(r.destination, DestinationMatcher::Any)
                    && (r.process_name.is_some() || r.process_exe.is_some())
            })
            .map(|r| {
                if r.priority >= 7.0 {
                    ProcessPriority::High
                } else {
                    ProcessPriority::Low
                }
            })
            .unwrap_or(ProcessPriority::High);

        let process_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_process.clone(), window, cx);
            s
        });
        let dest_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_dest_value.clone(), window, cx);
            s
        });
        // Imported sets available for a RuleSet destination (id + loaded).
        let set_options_c: Vec<(String, bool)> = self
            .state
            .read(cx)
            .rule_sets
            .iter()
            .map(|r| (r.meta.id.clone(), r.status == "loaded"))
            .collect();

        // Interior-mutable route selection — replaces the old free-text InputState.

        // Interior-mutable shared state for radio-group selections inside Fn closure.
        let selected_action: Arc<Mutex<RuleAction>> = Arc::new(Mutex::new(init_action));
        let selected_duration: Arc<Mutex<RuleDuration>> = Arc::new(Mutex::new(init_duration));
        let selected_dest_type: Arc<Mutex<String>> =
            Arc::new(Mutex::new(init_dest_type.to_string()));
        let selected_proc_priority: Arc<Mutex<ProcessPriority>> =
            Arc::new(Mutex::new(init_proc_priority));

        let proc_c = process_input.clone();
        let dest_c = dest_input.clone();
        let action_c = selected_action.clone();
        let dur_c = selected_duration.clone();
        let dtype_c = selected_dest_type.clone();
        let pprio_c = selected_proc_priority.clone();

        let hdr_icon = if is_edit { "✏" } else { "⊕" };
        let hdr_title = if is_edit { "EDIT RULE" } else { "ADD RULE" };
        let ok_label = if is_edit { "Save" } else { "Add Rule" };

        window.open_dialog(cx, move |dialog, _, _cx| {
            let cur_action = action_c.lock().unwrap().clone();
            let cur_duration = *dur_c.lock().unwrap();
            let cur_dtype = dtype_c.lock().unwrap().clone();
            let cur_pprio = *pprio_c.lock().unwrap();

            // Action button colors
            let (ac_allow, ac_deny, ac_ask) = match cur_action {
                RuleAction::Allow => (colors::green(), colors::muted(), colors::muted()),
                RuleAction::Deny => (colors::muted(), colors::error(), colors::muted()),
                RuleAction::Ask => (colors::muted(), colors::muted(), colors::orange()),
            };
            // Duration button colors
            let (dc_perm, dc_sess) = match cur_duration {
                RuleDuration::Permanent => (colors::primary(), colors::muted()),
                RuleDuration::UntilRestart => (colors::muted(), colors::orange()),
            };
            // Dest type button colors
            let dtype_color = |t: &str| {
                if cur_dtype == t {
                    colors::primary()
                } else {
                    colors::muted()
                }
            };
            let (dtc_ip, dtc_cidr, dtc_dom, dtc_wild, dtc_set, dtc_any) = (
                dtype_color("ip"),
                dtype_color("cidr"),
                dtype_color("domain"),
                dtype_color("wildcard"),
                dtype_color("ruleset"),
                dtype_color("any"),
            );
            let set_options = set_options_c.clone();

            let show_dest_input = cur_dtype != "any";
            // Process priority selector is only relevant for process+Any rules
            //: a rule matching by process with no destination
            // constraint has no specificity to rank by, so the user picks a
            // High/Low slot. Hidden whenever a destination is set, since the
            // ladder ranks those by destination specificity regardless.
            let show_proc_priority = cur_dtype == "any";
            // Priority button colors
            let (pc_high, pc_low) = match cur_pprio {
                ProcessPriority::High => (colors::primary(), colors::muted()),
                ProcessPriority::Low => (colors::muted(), colors::orange()),
            };

            // Clones for on_ok
            let proc_i = proc_c.clone();
            let dest_i = dest_c.clone();
            let action_ok = action_c.clone();
            let dur_ok = dur_c.clone();
            let dtype_ok = dtype_c.clone();
            let pprio_ok = selected_proc_priority.clone();
            let state_w = state_weak.clone();
            let sock = socket_path.clone();
            let eid = existing_id.clone();

            let do_save: Rc<dyn Fn(&mut gpui::App) -> bool> = {
                Rc::new(move |cx: &mut gpui::App| -> bool {
                    let process_raw = proc_i.read(cx).value().to_string();
                    let process_name = if process_raw.trim().is_empty() {
                        None
                    } else {
                        Some(process_raw.trim().to_string())
                    };
                    let dest_val = dest_i.read(cx).value().trim().to_string();
                    let action = action_ok.lock().unwrap().clone();
                    let duration = *dur_ok.lock().unwrap();
                    let dest_type = dtype_ok.lock().unwrap().clone();
                    let destination = match dest_type.as_str() {
                        "cidr" => DestinationMatcher::Cidr(dest_val),
                        "domain" => DestinationMatcher::DomainExact(dest_val),
                        "wildcard" => DestinationMatcher::DomainWildcard(
                            dest_val.strip_prefix("*.").unwrap_or(&dest_val).to_string(),
                        ),
                        "ruleset" => DestinationMatcher::RuleSet {
                            set_id: dest_val.clone(),
                        },
                        "any" => DestinationMatcher::Any,
                        _ => DestinationMatcher::IpExact(dest_val),
                    };
                    let id = eid
                        .clone()
                        .unwrap_or_else(|| format!("ui-{}", crate::daemon::unix_now()));
                    // Decide whether this is a process+Any rule *before* moving
                    // the fields into the Rule struct.
                    let is_proc_any =
                        matches!(destination, DestinationMatcher::Any) && process_name.is_some();
                    let rule = Rule {
                        id,
                        enabled: true,
                        action,
                        duration,
                        process_name,
                        process_exe: None,
                        destination,
                        priority: 0.0,
                    };
                    let to_send = rule.clone();
                    let sock_c = sock.clone();
                    let state_wc = state_w.clone();
                    let editing = eid.is_some();
                    // For process+Any rules, send the chosen ProcessPriority so
                    // the daemon seeds the correct ladder slot.
                    // Other combos are ranked by destination specificity, so
                    // plain AddRule (which seeds High) is fine.
                    let proc_prio = *pprio_ok.lock().unwrap();
                    cx.spawn(async move |cx| {
                        let res = cx
                            .background_executor()
                            .spawn(async move {
                                let req = if is_proc_any {
                                    ControlRequest::AddRuleWithProcessPriority {
                                        rule: to_send,
                                        process_priority: proc_prio,
                                    }
                                } else {
                                    ControlRequest::AddRule(to_send)
                                };
                                crate::daemon::send_request(&sock_c, &req)
                            })
                            .await;
                        if let Some(st) = state_wc.upgrade() {
                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                match res {
                                    Ok(ControlResponse::Ok) => {
                                        if editing {
                                            if let Some(r) =
                                                s.rules.iter_mut().find(|r| r.id == rule.id)
                                            {
                                                *r = rule;
                                            }
                                            s.status = Some("Rule updated.".into());
                                        } else {
                                            s.rules.push(rule);
                                            s.status = Some("Rule added.".into());
                                        }
                                        s.load_generation = s.load_generation.saturating_add(1);
                                    }
                                    Ok(ControlResponse::Error(msg)) => {
                                        s.status = Some(format!("save failed: {msg}"));
                                    }
                                    Err(e) => {
                                        s.status = Some(format!("save failed: {e}"));
                                    }
                                    _ => {
                                        s.status = Some("unexpected response".into());
                                    }
                                }
                                cx.notify();
                            });
                        }
                    })
                    .detach();
                    true
                })
            };
            let do_save_btn = do_save.clone();

            // Clones for buttons
            let act_allow = selected_action.clone();
            let act_deny = selected_action.clone();
            let act_ask = selected_action.clone();
            let dur_perm = selected_duration.clone();
            let dur_sess = selected_duration.clone();
            let dt_ip = selected_dest_type.clone();
            let dt_cidr = selected_dest_type.clone();
            let dt_dom = selected_dest_type.clone();
            let dt_wild = selected_dest_type.clone();
            let dt_set = selected_dest_type.clone();
            let dt_any = selected_dest_type.clone();
            let pp_high = selected_proc_priority.clone();
            let pp_low = selected_proc_priority.clone();

            dialog
                .p(px(0.))
                // The footer already has a Cancel exit; disable the Dialog's
                // built-in ✕ so the modal does not show two exit controls.
                .close_button(false)
                .title(modal_header(hdr_icon, hdr_title))
                .w(px(480.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text(ok_label)
                        .cancel_text("Cancel"),
                )
                .footer(
                    h_flex()
                        .px(px(16.))
                        .py(px(8.))
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            action_btn("dialog-cancel", "Cancel", crate::colors::muted()).on_click(
                                |_, win, cx| {
                                    win.close_dialog(cx);
                                },
                            ),
                        )
                        .child(
                            action_btn("dialog-ok", ok_label, crate::colors::primary()).on_click(
                                move |_, win, cx| {
                                    do_save_btn(cx);
                                    win.close_dialog(cx);
                                },
                            ),
                        ),
                )
                .child(
                    v_flex()
                        .px(px(16.))
                        .py(px(16.))
                        .gap(px(16.))
                        // Process
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .child(field_label("PROCESS  (leave empty to match all)"))
                                .child(Input::new(&proc_c)),
                        )
                        // Process priority — only for process+Any rules.
                        // A process rule with no destination has no specificity to
                        // rank by, so the user picks a High/Low slot.
                        .when(show_proc_priority, |el| {
                            el.child(
                                v_flex()
                                    .gap(px(4.))
                                    .child(field_label(
                                        "PROCESS PRIORITY  (where this process rule ranks)",
                                    ))
                                    .child(
                                        h_flex()
                                            .gap(px(8.))
                                            .child(proto_btn(
                                                "HIGH",
                                                pc_high,
                                                pc_high,
                                                move |_, _, _| {
                                                    *pp_high.lock().unwrap() =
                                                        ProcessPriority::High;
                                                },
                                            ))
                                            .child(proto_btn(
                                                "LOW",
                                                pc_low,
                                                pc_low,
                                                move |_, _, _| {
                                                    *pp_low.lock().unwrap() = ProcessPriority::Low;
                                                },
                                            )),
                                    ),
                            )
                        })
                        // Action
                        .child(
                            v_flex().gap(px(4.)).child(field_label("ACTION")).child(
                                h_flex()
                                    .gap(px(8.))
                                    .child(proto_btn(
                                        "ALLOW",
                                        ac_allow,
                                        ac_allow,
                                        move |_, _, _| {
                                            *act_allow.lock().unwrap() = RuleAction::Allow;
                                        },
                                    ))
                                    .child(proto_btn("DENY", ac_deny, ac_deny, move |_, _, _| {
                                        *act_deny.lock().unwrap() = RuleAction::Deny;
                                    }))
                                    .child(proto_btn("ASK", ac_ask, ac_ask, move |_, _, _| {
                                        *act_ask.lock().unwrap() = RuleAction::Ask;
                                    })),
                            ),
                        )
                        // Destination type
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .child(field_label("DESTINATION TYPE"))
                                .child(
                                    h_flex()
                                        .gap(px(6.))
                                        .child(proto_btn("IP", dtc_ip, dtc_ip, move |_, _, _| {
                                            *dt_ip.lock().unwrap() = "ip".into();
                                        }))
                                        .child(proto_btn(
                                            "CIDR",
                                            dtc_cidr,
                                            dtc_cidr,
                                            move |_, _, _| {
                                                *dt_cidr.lock().unwrap() = "cidr".into();
                                            },
                                        ))
                                        .child(proto_btn(
                                            "DOMAIN",
                                            dtc_dom,
                                            dtc_dom,
                                            move |_, _, _| {
                                                *dt_dom.lock().unwrap() = "domain".into();
                                            },
                                        ))
                                        .child(proto_btn(
                                            "WILDCARD",
                                            dtc_wild,
                                            dtc_wild,
                                            move |_, _, _| {
                                                *dt_wild.lock().unwrap() = "wildcard".into();
                                            },
                                        ))
                                        .child(proto_btn(
                                            "SET",
                                            dtc_set,
                                            dtc_set,
                                            move |_, _, _| {
                                                *dt_set.lock().unwrap() = "ruleset".into();
                                            },
                                        ))
                                        .child(proto_btn(
                                            "ANY",
                                            dtc_any,
                                            dtc_any,
                                            move |_, _, _| {
                                                *dt_any.lock().unwrap() = "any".into();
                                            },
                                        )),
                                ),
                        )
                        // Destination value. A RuleSet picks one of the
                        // imported sets; the free-text input would accept a
                        // typo'd set id. Hidden for Any.
                        .when(show_dest_input && cur_dtype != "ruleset", |el| {
                            el.child(
                                v_flex()
                                    .gap(px(4.))
                                    .child(field_label("DESTINATION VALUE"))
                                    .child(Input::new(&dest_c)),
                            )
                        })
                        .when(cur_dtype == "ruleset", |el| {
                            if set_options.is_empty() {
                                el.child(
                                    Label::new(
                                        "No rule sets imported. Open Settings → Rule sets, \
                                         download geoip.dat or dlc.dat (geosite), and \
                                         import the set you need.",
                                    )
                                    .text_size(px(11.))
                                    .text_color(colors::muted()),
                                )
                            } else {
                                let cur_set = dest_c.read(_cx).value().to_string();
                                let set_btns: Vec<gpui::AnyElement> = set_options
                                    .iter()
                                    .map(|(id, loaded)| {
                                        let selected = cur_set == *id;
                                        let color = if selected {
                                            colors::primary()
                                        } else {
                                            colors::muted()
                                        };
                                        let id_c = id.clone();
                                        let dest_arc = dest_c.clone();
                                        let label = if *loaded {
                                            id_c.clone()
                                        } else {
                                            format!("{id_c} (unavailable)")
                                        };
                                        div()
                                            .id(gpui::ElementId::Name(
                                                format!("set-sel-{id_c}").into(),
                                            ))
                                            .flex()
                                            .items_center()
                                            .px(px(10.))
                                            .py(px(5.))
                                            .rounded(px(4.))
                                            .border_1()
                                            .border_color(color)
                                            .text_color(color)
                                            .text_size(px(10.))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .cursor_pointer()
                                            .on_click(move |_, window, cx| {
                                                dest_arc.update(cx, |input, cx| {
                                                    input.set_value(id_c.clone(), window, cx);
                                                });
                                            })
                                            .child(label)
                                            .into_any_element()
                                    })
                                    .collect();
                                el.child(
                                    v_flex().gap(px(4.)).child(field_label("RULE SET")).child(
                                        div().flex().flex_wrap().gap(px(6.)).children(set_btns),
                                    ),
                                )
                            }
                        })
                        // Duration
                        .child(
                            v_flex().gap(px(4.)).child(field_label("DURATION")).child(
                                h_flex()
                                    .gap(px(8.))
                                    .child(proto_btn(
                                        "PERMANENT",
                                        dc_perm,
                                        dc_perm,
                                        move |_, _, _| {
                                            *dur_perm.lock().unwrap() = RuleDuration::Permanent;
                                        },
                                    ))
                                    .child(proto_btn(
                                        "SESSION",
                                        dc_sess,
                                        dc_sess,
                                        move |_, _, _| {
                                            *dur_sess.lock().unwrap() = RuleDuration::UntilRestart;
                                        },
                                    )),
                            ),
                        ),
                )
                .on_ok(move |_, _, cx| do_save(cx))
        });
    }

    /// Handle egress table events — double-click opens edit form.
    fn on_egress_table_event(
        &mut self,
        _table: &Entity<TableState<EgressDelegate>>,
        event: &TableEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let TableEvent::DoubleClickedRow(row_ix) = event {
            let egresses = &self.state.read(cx).egresses;
            if let Some(egress) = egresses.get(*row_ix) {
                // The system-default egress has no output, but its DNS list is
                // the configurable fallback resolver; keep it editable.
                let egress = egress.clone();
                self.open_egress_form_dialog(Some(egress), window, cx);
            }
        }
    }

    /// Handle proxy table events — double-click opens edit form.
    fn on_proxy_table_event(
        &mut self,
        _table: &Entity<TableState<ProxiesDelegate>>,
        event: &TableEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let TableEvent::DoubleClickedRow(row_ix) = event {
            let proxies = &self.state.read(cx).proxies;
            if let Some(proxy) = proxies.get(*row_ix) {
                let proxy = proxy.clone();
                self.open_proxy_form_dialog(Some(proxy), window, cx);
            }
        }
    }

    /// Open the egress form dialog for adding (existing = None) or editing (existing = Some).
    fn open_egress_form_dialog(
        &mut self,
        existing: Option<Egress>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let state_weak = self.state.downgrade();
        let socket_path = self.state.read(cx).socket_path.clone();

        let is_edit = existing.is_some();
        let is_default = existing
            .as_ref()
            .map(|e| e.is_system_default)
            .unwrap_or(false);
        let existing_id = existing.as_ref().map(|e| e.id.clone());
        let init_name = existing
            .as_ref()
            .map(|e| e.name.as_str())
            .unwrap_or("New Egress")
            .to_string();
        let init_color = existing
            .as_ref()
            .map(|e| e.color.as_str())
            .unwrap_or("#3b82f6")
            .to_string();
        let init_targets_vec: Vec<String> = existing
            .as_ref()
            .map(|e| e.targets.iter().map(helpers::route_summary).collect())
            .unwrap_or_default();
        let init_dns = existing
            .as_ref()
            .map(|e| e.dns_servers.join(", "))
            .unwrap_or_default();
        let init_fake_ranges = existing
            .as_ref()
            .map(|e| e.fake_ip_ranges.join(", "))
            .unwrap_or_default();
        let init_dns_egress = existing.as_ref().and_then(|e| e.dns_egress_id.clone());
        // Non-default egresses do not show the DNS-path/forged-range fields,
        // so their stored values must survive an edit untouched.
        let stored_dns_target = existing.as_ref().and_then(|e| e.dns_target.clone());
        let stored_fake_ranges = existing
            .as_ref()
            .map(|e| e.fake_ip_ranges.clone())
            .unwrap_or_default();

        let name_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_name.clone(), window, cx);
            s
        });
        let color_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_color.clone(), window, cx);
            s
        });
        let dns_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_dns.clone(), window, cx);
            s
        });
        let fake_ranges_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_fake_ranges.clone(), window, cx);
            s
        });
        // The default DNS path is chosen by egress id, not by a target
        // snapshot: the egress decides its own target and resolvers.
        let dns_egress_choice: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(init_dns_egress));
        // Collect available interfaces and proxy options for the add-target selector.
        let (tun_ifaces, dev_ifaces) = crate::daemon::list_net_interfaces();
        let proxy_options: Vec<(String, String)> = self
            .state
            .read(cx)
            .proxies
            .iter()
            .map(|p| (p.id.clone(), p.name.clone()))
            .collect();
        // Egresses that can carry the default DNS: everything except the
        // default row itself, and only rows with a target to route through.
        let dns_egress_options: Vec<(String, String)> = self
            .state
            .read(cx)
            .egresses
            .iter()
            .filter(|e| !e.is_system_default && !e.targets.is_empty())
            .map(|e| (e.id.clone(), e.name.clone()))
            .collect();
        let egress_snapshot: Vec<Egress> = self.state.read(cx).egresses.clone();
        let tun_ifaces = Arc::new(tun_ifaces);
        let dev_ifaces = Arc::new(dev_ifaces);
        let proxy_options = Arc::new(proxy_options);
        let dns_egress_options = Arc::new(dns_egress_options);
        let egress_snapshot = Arc::new(egress_snapshot);

        // Reactive list of "type:name" target strings; shared with add/remove buttons.
        let targets_list = Arc::new(Mutex::new(egress_form::TargetDraft::new(init_targets_vec)));
        let form_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        // Currently-selected type for the add-target inline form.
        let new_tgt_type = Arc::new(Mutex::new("tun".to_string()));
        // Currently-selected interface value for the add-target form.
        let selected_iface: Arc<Mutex<String>> =
            Arc::new(Mutex::new(tun_ifaces.first().cloned().unwrap_or_default()));

        let name_c = name_input.clone();
        let color_c = color_input.clone();
        let dns_c = dns_input.clone();
        let fake_ranges_c = fake_ranges_input.clone();

        let hdr_icon = if is_edit { "✏" } else { "⊕" };
        let hdr_title = if is_default {
            "EDIT DEFAULT DNS"
        } else if is_edit {
            "EDIT EGRESS"
        } else {
            "ADD EGRESS"
        };
        let ok_label = if is_edit { "Save" } else { "Add Egress" };

        window.open_dialog(cx, move |dialog, window, _cx| {
            // The form outgrew the window once the DNS path and fake-IP
            // ranges landed. The dialog is clipped by the window and has no
            // scroll container of its own, so the body gets a bounded height
            // and a scrollbar; without it the last fields are unreachable.
            let body_max_height = (window.viewport_size().height - px(200.)).max(px(240.));
            // ── Snapshot shared state for this render ───────────────────
            let cur_targets = targets_list.lock().unwrap().targets().to_vec();
            let current_error = form_error.lock().unwrap().clone();
            let cur_tgt_type = new_tgt_type.lock().unwrap().clone();
            let current_color = color_c.read(_cx).value().to_string();
            let color_swatch = colors::hex_to_hsla(&current_color);

            // ── Default DNS path: egress chips (default egress only) ────
            // The choice is an egress, not a target snapshot: the egress
            // decides its own first available target and resolvers, so a
            // tunnel change needs no edit here.
            let cur_dns_egress = dns_egress_choice.lock().unwrap().clone();
            let mut egress_choices: Vec<(Option<String>, String)> =
                vec![(None, "Direct (system path)".to_string())];
            egress_choices.extend(
                dns_egress_options
                    .iter()
                    .map(|(id, name)| (Some(id.clone()), name.clone())),
            );
            let dns_path_chips: Vec<gpui::AnyElement> = egress_choices
                .iter()
                .map(|(id, label)| {
                    let is_selected = cur_dns_egress == *id;
                    let color = if is_selected {
                        colors::primary()
                    } else {
                        colors::muted()
                    };
                    let choice = dns_egress_choice.clone();
                    let picked = id.clone();
                    div()
                        .id(gpui::ElementId::Name(
                            format!("dns-egress-{}", id.as_deref().unwrap_or("direct")).into(),
                        ))
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(3.))
                        .border_1()
                        .border_color(color)
                        .text_color(color)
                        .text_size(px(10.))
                        .cursor_pointer()
                        .on_click(move |_, win, _| {
                            *choice.lock().unwrap() = picked.clone();
                            win.refresh();
                        })
                        .child(label.clone())
                        .into_any_element()
                })
                .collect();

            // Target label for the resolved-path line: proxy ids become names.
            let target_label = |target: &core_types::RouteTarget| -> String {
                match target {
                    core_types::RouteTarget::Tun(name) => format!("tun:{name}"),
                    core_types::RouteTarget::Device(name) => format!("dev:{name}"),
                    core_types::RouteTarget::Proxy(id) => format!(
                        "proxy:{}",
                        proxy_options
                            .iter()
                            .find(|(pid, _)| pid == id)
                            .map(|(_, name)| name.clone())
                            .unwrap_or_else(|| id.clone())
                    ),
                }
            };

            // What the current choice resolves to right now.
            let dns_path_summary = match cur_dns_egress
                .as_ref()
                .and_then(|id| egress_snapshot.iter().find(|e| e.id == *id))
            {
                None => match stored_dns_target.as_ref() {
                    Some(target) => format!(
                        "Pinned target: {} (set outside this form; choosing an egress replaces it)",
                        target_label(target)
                    ),
                    None => "Direct system path".to_string(),
                },
                Some(egress) => {
                    let target = egress
                        .targets
                        .iter()
                        .zip(egress.target_states.iter())
                        .find(|(_, state)| state.is_available())
                        .map(|(target, _)| target.clone());
                    match target {
                        None => format!("{} has no target up right now", egress.name),
                        Some(target) => {
                            let resolvers = if egress.dns_servers.is_empty() {
                                "no servers on it (add them above or on the egress)".to_string()
                            } else {
                                egress.dns_servers.join(", ")
                            };
                            format!(
                                "{} → {} → {}",
                                egress.name,
                                target_label(&target),
                                resolvers
                            )
                        }
                    }
                }
            };

            // ── Fake-IP range presets (default egress only) ─────────────
            // Research-backed starting points, offered as one-click chips.
            // Nothing is enabled until the user picks it: `198.18.0.0/15` and
            // `127.0.0.1` are also real LAN/service addresses somewhere.
            const FAKE_RANGE_PRESETS: &[(&str, &str)] = &[
                ("Iran block page", "10.10.34.0/24"),
                ("Proxy fake-IP", "198.18.0.0/15"),
                ("Sinkhole", "0.0.0.0/32,127.0.0.1/32"),
            ];
            let fake_range_chips: Vec<gpui::AnyElement> = FAKE_RANGE_PRESETS
                .iter()
                .map(|(label, cidrs)| {
                    let input = fake_ranges_c.clone();
                    let preset = cidrs.to_string();
                    div()
                        .id(gpui::ElementId::Name(
                            format!("fake-preset-{label}").into(),
                        ))
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(3.))
                        .border_1()
                        .border_color(colors::muted())
                        .text_color(colors::muted())
                        .text_size(px(10.))
                        .cursor_pointer()
                        .on_click(move |_, win, cx| {
                            input.update(cx, |state, cx| {
                                let current = state.value().to_string();
                                let present: Vec<&str> =
                                    current.split(',').map(str::trim).collect();
                                let missing: Vec<&str> = preset
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|cidr| !present.contains(cidr))
                                    .collect();
                                if missing.is_empty() {
                                    return;
                                }
                                let mut parts: Vec<String> = current
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|part| !part.is_empty())
                                    .map(str::to_string)
                                    .collect();
                                parts.extend(missing.into_iter().map(str::to_string));
                                state.set_value(parts.join(", "), win, cx);
                            });
                        })
                        .child(label.to_string())
                        .into_any_element()
                })
                .collect();

            // ── Preset color swatches ────────────────────────────────────
            const PRESET_COLORS: &[(&str, u32)] = &[
                ("#22c55e", 0x22c55e),
                ("#3b82f6", 0x3b82f6),
                ("#f59e0b", 0xf59e0b),
                ("#ef4444", 0xef4444),
                ("#8b5cf6", 0x8b5cf6),
                ("#06b6d4", 0x06b6d4),
            ];
            let preset_swatches: Vec<gpui::AnyElement> = PRESET_COLORS
                .iter()
                .map(|(hex_str, hex_u32)| {
                    let is_selected = current_color.trim_start_matches('#').eq_ignore_ascii_case(
                        &format!("{:06x}", hex_u32),
                    );
                    let color_ent = color_c.clone();
                    let hex = hex_str.to_string();
                    div()
                        .id(gpui::ElementId::Name(format!("swatch-{hex_str}").into()))
                        .w(px(22.))
                        .h(px(22.))
                        .rounded_full()
                        .bg(gpui::rgb(*hex_u32))
                        .cursor_pointer()
                        .when(is_selected, |el| {
                            el.border_2().border_color(colors::text())
                        })
                        .when(!is_selected, |el| {
                            el.border_1().border_color(colors::border())
                        })
                        .on_click(move |_, win, cx| {
                            color_ent.update(cx, |state, ictx| {
                                state.set_value(hex.clone(), win, ictx);
                            });
                        })
                        .into_any_element()
                })
                .collect();

            // ── Per-target rows (each has a remove button) ──────────────
            let target_rows: Vec<gpui::AnyElement> = cur_targets
                .iter()
                .enumerate()
                .map(|(i, tgt)| {
                    let tl = targets_list.clone();
                    let remove_target = tgt.clone();
                    let error = form_error.clone();
                    let (badge, badge_color): (&str, gpui::Hsla) =
                        if tgt.starts_with("tun:") {
                            ("TUN", colors::green())
                        } else if tgt.starts_with("proxy:") {
                            ("PROXY", colors::primary())
                        } else {
                            ("DEV", colors::muted())
                        };
                    // Resolve the display name. For proxy targets, look up the
                    // human-readable name from the ID; for tun/dev the ID itself
                    // is already a usable interface name.
                    let tgt_name = if let Some(proxy_id) = tgt.strip_prefix("proxy:") {
                        proxy_options
                            .iter()
                            .find(|(id, _)| id == proxy_id)
                            .map(|(_, name)| name.clone())
                            .unwrap_or_else(|| proxy_id.to_string())
                    } else {
                        tgt.split_once(':')
                            .map(|(_, n)| n)
                            .unwrap_or(tgt.as_str())
                            .to_string()
                    };
                    div()
                        .id(gpui::ElementId::Name(format!("tgt-row-{i}").into()))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(10.))
                        .py(px(5.))
                        .border_b_1()
                        .border_color(colors::border())
                        .child(
                            div()
                                .text_size(px(9.))
                                .text_color(badge_color)
                                .border_1()
                                .border_color(badge_color)
                                .px(px(4.))
                                .py(px(1.))
                                .rounded(px(2.))
                                .font_weight(gpui::FontWeight::BOLD)
                                .child(badge),
                        )
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(12.))
                                .text_color(colors::text())
                                .child(tgt_name),
                        )
                        .child(
                            div()
                                .id(gpui::ElementId::Name(format!("tgt-rm-{i}").into()))
                                .text_size(px(11.))
                                .text_color(colors::muted())
                                .cursor_pointer()
                                .px(px(4.))
                                .on_click(move |_, win, _| {
                                    tl.lock().unwrap().remove(&remove_target);
                                    *error.lock().unwrap() = None;
                                    win.refresh();
                                })
                                .child("✕"),
                        )
                        .into_any_element()
                })
                .collect();

            // ── Type-button active colors for add-target form ───────────
            let (tc_tun, tc_dev, tc_prx) = match cur_tgt_type.as_str() {
                "tun" => (colors::green(), colors::muted(), colors::muted()),
                "dev" => (colors::muted(), colors::primary(), colors::muted()),
                _ => (colors::muted(), colors::muted(), colors::teal()),
            };
            // ── Snapshot selected_iface for this render ──────────────────
            let cur_sel_iface = selected_iface.lock().unwrap().clone();

            // ── Interface options based on current type ──────────────────
            let (iface_vals, iface_labels): (Vec<String>, Vec<String>) =
                match cur_tgt_type.as_str() {
                    "tun" => (tun_ifaces.as_ref().clone(), tun_ifaces.as_ref().clone()),
                    "dev" => (dev_ifaces.as_ref().clone(), dev_ifaces.as_ref().clone()),
                    _ => proxy_options
                        .iter()
                        .map(|(id, name)| (id.clone(), name.clone()))
                        .unzip(),
                };

            let iface_sel_btns: Vec<gpui::AnyElement> = iface_vals
                .iter()
                .zip(iface_labels.iter())
                .map(|(val, label)| {
                    let is_sel = *val == cur_sel_iface;
                    let color = if is_sel { colors::primary() } else { colors::muted() };
                    let si = selected_iface.clone();
                    let draft = targets_list.clone();
                    let kind = cur_tgt_type.clone();
                    let error = form_error.clone();
                    let v = val.clone();
                    div()
                        .id(gpui::ElementId::Name(format!("iface-sel-{val}").into()))
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(3.))
                        .border_1()
                        .border_color(color)
                        .text_color(color)
                        .text_size(px(11.))
                        .cursor_pointer()
                        .on_click(move |_, win, _| {
                            *si.lock().unwrap() = v.clone();
                            draft.lock().unwrap().select(&kind, &v);
                            *error.lock().unwrap() = None;
                            win.refresh();
                        })
                        .child(label.clone())
                        .into_any_element()
                })
                .collect();

            let tt_tun = new_tgt_type.clone();
            let si_tun = selected_iface.clone();
            let draft_tun = targets_list.clone();
            let error_tun = form_error.clone();
            let tun_first = tun_ifaces.first().cloned().unwrap_or_default();
            let tt_dev = new_tgt_type.clone();
            let si_dev = selected_iface.clone();
            let draft_dev = targets_list.clone();
            let error_dev = form_error.clone();
            let dev_first = dev_ifaces.first().cloned().unwrap_or_default();
            let tt_prx = new_tgt_type.clone();
            let si_prx = selected_iface.clone();
            let draft_prx = targets_list.clone();
            let error_prx = form_error.clone();
            let prx_first = proxy_options.first().map(|(id, _)| id.clone()).unwrap_or_default();
            let tl_add = targets_list.clone();
            let tt_add = new_tgt_type.clone();
            let si_add = selected_iface.clone();
            let error_add = form_error.clone();

            // ── Clones consumed by on_ok ────────────────────────────────
            let name_i = name_c.clone();
            let color_i = color_c.clone();
            let dns_i = dns_c.clone();
            let fake_ranges_i = fake_ranges_c.clone();
            let dns_egress_i = dns_egress_choice.clone();
            let tl_ok = targets_list.clone();
            let error_ok = form_error.clone();
            let state_w = state_weak.clone();
            let sock = socket_path.clone();
            let eid = existing_id.clone();
            let stored_dns_target = stored_dns_target.clone();
            let stored_fake_ranges = stored_fake_ranges.clone();

            let do_save: Rc<dyn Fn(&mut gpui::App) -> bool> = {
                Rc::new(move |cx: &mut gpui::App| -> bool {
                    let name = name_i.read(cx).value().to_string();
                    let color = color_i.read(cx).value().to_string();
                    let dns_s = dns_i.read(cx).value().to_string();
                    // The default route deliberately has no output; only its
                    // DNS list is configurable. Every other egress must keep
                    // at least one output, or saving would silently detach it
                    // from the network.
                    let targets = if is_default {
                        Vec::new()
                    } else {
                        let targets_vec = match tl_ok.lock().unwrap().targets_for_save() {
                            Ok(targets) => targets,
                            Err(message) => {
                                *error_ok.lock().unwrap() = Some(message.into());
                                cx.refresh_windows();
                                return false;
                            }
                        };
                        helpers::parse_targets_csv(&targets_vec.join(","))
                    };
                    let dns = helpers::parse_dns_csv(&dns_s);
                    // The DNS path and forged-answer ranges describe the
                    // machine's DNS, so they are edited on the default row
                    // only. An ordinary egress keeps whatever it stored.
                    let (dns_egress_id, dns_target, fake_ip_ranges) = if is_default {
                        let egress_id = dns_egress_i.lock().unwrap().clone();
                        // Choosing an egress replaces a raw pinned target;
                        // with no egress chosen, the pinned target (if any)
                        // is what "Direct" still uses, and the form says so.
                        let target = if egress_id.is_some() {
                            None
                        } else {
                            stored_dns_target.clone()
                        };
                        let ranges =
                            helpers::parse_dns_csv(fake_ranges_i.read(cx).value().as_ref());
                        (egress_id, target, ranges)
                    } else {
                        (
                            None,
                            stored_dns_target.clone(),
                            stored_fake_ranges.clone(),
                        )
                    };
                    let id = eid
                        .clone()
                        .unwrap_or_else(|| format!("eg-{}", crate::daemon::unix_now()));
                    let egress = Egress {
                        id,
                        name: if name.trim().is_empty() {
                            "New Egress".into()
                        } else {
                            name
                        },
                        color: if color.trim().is_empty() {
                            "#3b82f6".into()
                        } else {
                            color
                        },
                        targets,
                        dns_servers: dns,
                        dns_target,
                        dns_egress_id,
                        fake_ip_ranges,
                        is_system_default: is_default,
                        is_available: is_default,
                        target_states: Vec::new(),
                    };
                    let to_send = egress.clone();
                    let sock_c = sock.clone();
                    let state_wc = state_w.clone();
                    let editing = eid.is_some();
                    cx.spawn(async move |cx| {
                        let res = cx
                            .background_executor()
                            .spawn(async move {
                                crate::daemon::send_request(
                                    &sock_c,
                                    &ControlRequest::UpsertEgress(to_send),
                                )
                            })
                            .await;
                        if let Some(st) = state_wc.upgrade() {
                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                match res {
                                    Ok(ControlResponse::Ok) => {
                                        if editing {
                                            if let Some(e) =
                                                s.egresses.iter_mut().find(|e| e.id == egress.id)
                                            {
                                                *e = egress;
                                            }
                                            s.status = Some("Egress updated.".into());
                                        } else {
                                            s.egresses.push(egress);
                                            s.status = Some("Egress added.".into());
                                        }
                                        s.load_generation = s.load_generation.saturating_add(1);
                                    }
                                    Ok(ControlResponse::Error(msg)) => {
                                        s.status = Some(format!("save failed: {msg}"));
                                    }
                                    Err(e) => {
                                        s.status = Some(format!("save failed: {e}"));
                                    }
                                    _ => {
                                        s.status = Some("unexpected response".into());
                                    }
                                }
                                cx.notify();
                            });
                        }
                    })
                    .detach();
                    true
                })
            };
            let do_save_btn = do_save.clone();

            dialog
                .p(px(0.))
                // The footer already has a Cancel exit; disable the Dialog's
                // built-in ✕ so the modal does not show two exit controls.
                .close_button(false)
                .title(modal_header(hdr_icon, hdr_title))
                .w(px(520.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text(ok_label)
                        .cancel_text("Cancel"),
                )
                .footer(
                    h_flex()
                        .px(px(16.)).py(px(8.))
                        .gap(px(8.)).justify_end()
                        .child(
                            action_btn("dialog-cancel", "Cancel", crate::colors::muted())
                                .on_click(|_, win, cx| { win.close_dialog(cx); })
                        )
                        .child(
                            action_btn("dialog-ok", ok_label, crate::colors::primary())
                                .on_click(move |_, win, cx| {
                                    if do_save_btn(cx) {
                                        win.close_dialog(cx);
                                    }
                                })
                        )
                )
                .child(
                    v_flex()
                        .id("egress-form-body")
                        .max_h(body_max_height)
                        .overflow_y_scrollbar()
                        .px(px(16.))
                        .py(px(16.))
                        .gap(px(16.))
                        // Name
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .child(field_label("NAME"))
                                .child(Input::new(&name_c)),
                        )
                        // Color with preset swatches and live preview
                        .child(
                            v_flex()
                                .gap(px(6.))
                                .child(field_label("COLOR"))
                                .child(
                                    h_flex()
                                        .gap(px(6.))
                                        .items_center()
                                        .children(preset_swatches),
                                )
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(Input::new(&color_c))
                                        .child(
                                            div()
                                                .w(px(28.))
                                                .h(px(28.))
                                                .rounded(px(4.))
                                                .border_1()
                                                .border_color(colors::border())
                                                .bg(color_swatch)
                                                .flex_shrink_0(),
                                        ),
                                ),
                        )
                        // Routing Targets. The system-default egress has no
                        // output; only its fallback DNS list is configurable.
                        .when(!is_default, |el| {
                            el.child(
                                v_flex()
                                    .gap(px(6.))
                                    .child(field_label("ROUTING TARGETS"))
                                // Current target list
                                .child(
                                    div()
                                        .border_1()
                                        .border_color(colors::border())
                                        .rounded(px(4.))
                                        .overflow_hidden()
                                        .when(cur_targets.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .px(px(10.))
                                                    .py(px(8.))
                                                    .text_size(px(11.))
                                                    .text_color(colors::muted())
                                                    .child(
                                                        "No outputs selected. Choose an output below.",
                                                    ),
                                            )
                                        })
                                        .children(target_rows),
                                )
                                // Add-target inline form
                                .child(
                                    v_flex()
                                        .gap(px(6.))
                                        .border_1()
                                        .border_color(colors::border())
                                        .rounded(px(4.))
                                        .px(px(10.))
                                        .py(px(8.))
                                        .child(field_label("ADD TARGET"))
                                        .child(
                                            h_flex()
                                                .gap(px(6.))
                                                .items_center()
                                                // TUN / DEV / PROXY type buttons
                                                .child(
                                                    h_flex()
                                                        .gap(px(4.))
                                                        .child(
                                                            div()
                                                                .id(gpui::ElementId::Name(
                                                                    "tgt-type-tun".into(),
                                                                ))
                                                                .px(px(8.))
                                                                .py(px(4.))
                                                                .rounded(px(3.))
                                                                .border_1()
                                                                .border_color(tc_tun)
                                                                .text_color(tc_tun)
                                                                .text_size(px(9.))
                                                                .font_weight(
                                                                    gpui::FontWeight::BOLD,
                                                                )
                                                                .cursor_pointer()
                                                                .on_click(move |_, win, _| {
                                                                    *tt_tun.lock().unwrap() = "tun".into();
                                                                    *si_tun.lock().unwrap() = tun_first.clone();
                                                                    draft_tun.lock().unwrap().select("tun", &tun_first);
                                                                    *error_tun.lock().unwrap() = None;
                                                                    win.refresh();
                                                                })
                                                                .child("TUN"),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(gpui::ElementId::Name(
                                                                    "tgt-type-dev".into(),
                                                                ))
                                                                .px(px(8.))
                                                                .py(px(4.))
                                                                .rounded(px(3.))
                                                                .border_1()
                                                                .border_color(tc_dev)
                                                                .text_color(tc_dev)
                                                                .text_size(px(9.))
                                                                .font_weight(
                                                                    gpui::FontWeight::BOLD,
                                                                )
                                                                .cursor_pointer()
                                                                .on_click(move |_, win, _| {
                                                                    *tt_dev.lock().unwrap() = "dev".into();
                                                                    *si_dev.lock().unwrap() = dev_first.clone();
                                                                    draft_dev.lock().unwrap().select("dev", &dev_first);
                                                                    *error_dev.lock().unwrap() = None;
                                                                    win.refresh();
                                                                })
                                                                .child("DEV"),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(gpui::ElementId::Name(
                                                                    "tgt-type-proxy".into(),
                                                                ))
                                                                .px(px(8.))
                                                                .py(px(4.))
                                                                .rounded(px(3.))
                                                                .border_1()
                                                                .border_color(tc_prx)
                                                                .text_color(tc_prx)
                                                                .text_size(px(9.))
                                                                .font_weight(
                                                                    gpui::FontWeight::BOLD,
                                                                )
                                                                .cursor_pointer()
                                                                .on_click(move |_, win, _| {
                                                                    *tt_prx.lock().unwrap() = "proxy".into();
                                                                    *si_prx.lock().unwrap() = prx_first.clone();
                                                                    draft_prx.lock().unwrap().select("proxy", &prx_first);
                                                                    *error_prx.lock().unwrap() = None;
                                                                    win.refresh();
                                                                })
                                                                .child("PROXY"),
                                                        ),
                                                ),
                                        )
                                        // Interface / proxy selector
                                        .child(
                                            div()
                                                .when(iface_sel_btns.is_empty(), |el| {
                                                    el.child(
                                                        div()
                                                            .text_size(px(11.))
                                                            .text_color(colors::muted())
                                                            .child("No options — add via the Proxies tab."),
                                                    )
                                                })
                                                .when(!iface_sel_btns.is_empty(), |el| {
                                                    el.child(
                                                        div()
                                                            .flex()
                                                            .flex_wrap()
                                                            .gap(px(6.))
                                                            .children(iface_sel_btns),
                                                    )
                                                }),
                                        )
                                        // ADD button
                                        .child(
                                            h_flex()
                                                .justify_end()
                                                .child(
                                                    div()
                                                        .id(gpui::ElementId::Name(
                                                            "tgt-add-btn".into(),
                                                        ))
                                                        .px(px(10.))
                                                        .py(px(5.))
                                                        .rounded(px(3.))
                                                        .border_1()
                                                        .border_color(colors::primary())
                                                        .text_color(colors::primary())
                                                        .text_size(px(10.))
                                                        .font_weight(gpui::FontWeight::BOLD)
                                                        .cursor_pointer()
                                                        .on_click(move |_, win, _| {
                                                            let type_s = tt_add.lock().unwrap().clone();
                                                            let iface = si_add.lock().unwrap().clone();
                                                            let error = tl_add.lock().unwrap()
                                                                .add(&type_s, &iface).err().map(str::to_string);
                                                            *error_add.lock().unwrap() = error;
                                                            win.refresh();
                                                        })
                                                        .child("ADD"),
                                                ),
                                        )
                                        .child(
                                            div().text_size(px(11.)).text_color(colors::muted())
                                                .child("Choose an output, then Add or Save."),
                                        ),
                                )
                                .when_some(current_error.clone(), |el, message| {
                                    el.child(div().text_size(px(12.)).text_color(colors::error()).child(message))
                                }),
                            )
                        })
                        .when(is_default, |el| {
                            el.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(colors::muted())
                                    .child("The default route has no output. Its DNS servers are used when no egress DNS is configured."),
                            )
                        })
                        // DNS
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .child(field_label(if is_default {
                                    "DEFAULT DNS SERVERS  (comma-separated, empty = system)"
                                } else {
                                    "DNS SERVERS  (comma-separated, empty = system)"
                                }))
                                .child(Input::new(&dns_c)),
                        )
                        // Default DNS path and forged-answer ranges. Both
                        // belong to the machine-wide DNS, so only the default
                        // row edits them.
                        .when(is_default, |el| {
                            el.child(
                                v_flex()
                                    .gap(px(6.))
                                    .child(field_label("RESOLVE DEFAULT DNS THROUGH"))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(6.))
                                            .children(dns_path_chips),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(colors::muted())
                                            .child(dns_path_summary),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(colors::muted())
                                            .child(
                                                "Direct asks the resolvers over the system route. Choosing \
                                                 an egress asks them through that egress's first available \
                                                 target, using the egress's own DNS servers when it has \
                                                 any, so a censored network's resolver list cannot answer \
                                                 with a block page.",
                                            ),
                                    ),
                            )
                        })
                        .when(is_default, |el| {
                            el.child(
                                v_flex()
                                    .gap(px(6.))
                                    .child(field_label("FAKE-IP RANGES  (CIDR, COMMA-SEPARATED)"))
                                    .child(Input::new(&fake_ranges_c))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(6.))
                                            .children(fake_range_chips),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(colors::muted())
                                            .child(
                                                "An answer whose A/AAAA records all fall inside one of \
                                                 these ranges is treated as forged: Netkeep retries it \
                                                 through the default DNS target or the first available \
                                                 tunnel egress, and reports both in the activity log. \
                                                 Leave empty to only get a hint when an answer looks \
                                                 like a block page.",
                                            ),
                                    ),
                            )
                        }),
                )
                .on_ok(move |_, _, cx| do_save(cx))
        });
    }

    /// Open the proxy form dialog for adding (existing = None) or editing (existing = Some).
    fn open_proxy_form_dialog(
        &mut self,
        existing: Option<ProxyConfig>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let state_weak = self.state.downgrade();
        let socket_path = self.state.read(cx).socket_path.clone();

        let is_edit = existing.is_some();
        let existing_id = existing.as_ref().map(|p| p.id.clone());
        let init_name = existing
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or("New Proxy")
            .to_string();
        let init_host = existing
            .as_ref()
            .map(|p| p.host.as_str())
            .unwrap_or("127.0.0.1")
            .to_string();
        let init_port = existing
            .as_ref()
            .map(|p| p.port)
            .unwrap_or(1080)
            .to_string();
        let init_proto = existing
            .as_ref()
            .map(|p| p.protocol.clone())
            .unwrap_or(ProxyProtocol::Socks5);
        let init_auth = existing.map(|p| p.auth.clone()).unwrap_or(ProxyAuth::None);

        // Snapshot existing proxy names for client-side uniqueness validation.
        // Excludes the proxy being edited (if any) so renaming in-place is allowed.
        let existing_names: Vec<String> = self
            .state
            .read(cx)
            .proxies
            .iter()
            .filter(|p| existing_id.as_deref() != Some(&p.id))
            .map(|p| p.name.clone())
            .collect();

        // Create input entities before the Fn dialog closure.
        let name_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_name.clone(), window, cx);
            s
        });
        let host_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_host.clone(), window, cx);
            s
        });
        let port_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_port.clone(), window, cx);
            s
        });

        // Shared protocol — interior mutability because dialog closure is Fn.
        let selected_proto: Arc<Mutex<ProxyProtocol>> = Arc::new(Mutex::new(init_proto));

        let name_input_c = name_input.clone();
        let host_input_c = host_input.clone();
        let port_input_c = port_input.clone();
        let proto_c = selected_proto.clone();

        let hdr_icon = if is_edit { "✏" } else { "⊕" };
        let hdr_title = if is_edit { "EDIT PROXY" } else { "ADD PROXY" };
        let ok_label = if is_edit { "Save" } else { "Add Proxy" };

        window.open_dialog(cx, move |dialog, _, _cx| {
            let cur_proto = proto_c.lock().unwrap().clone();

            let proto_socks5 = selected_proto.clone();
            let proto_http = selected_proto.clone();
            let proto_ss = selected_proto.clone();
            let proto_for_ok = proto_c.clone();

            let (sc, hc, sc2) = match cur_proto {
                ProxyProtocol::Socks5 => (colors::green(), colors::muted(), colors::muted()),
                ProxyProtocol::Http => (colors::muted(), colors::primary(), colors::muted()),
                ProxyProtocol::Shadowsocks => (colors::muted(), colors::muted(), colors::teal()),
            };

            let name_i = name_input_c.clone();
            let host_i = host_input_c.clone();
            let port_i = port_input_c.clone();
            let state_w = state_weak.clone();
            let sock = socket_path.clone();
            let eid = existing_id.clone();
            let auth_val = init_auth.clone();

            let do_save: Rc<dyn Fn(&mut gpui::App) -> bool> = {
                let existing_names = existing_names.clone();
                Rc::new(move |cx: &mut gpui::App| -> bool {
                    let name = name_i.read(cx).value().to_string();
                    let host = host_i.read(cx).value().to_string();
                    let port_str = port_i.read(cx).value().to_string();
                    let port: u16 = port_str.trim().parse().unwrap_or(1080);
                    let proto = proto_for_ok.lock().unwrap().clone();

                    // Client-side uniqueness check: pre-emptively reject duplicate
                    // names so the dialog can stay open and show the error. The
                    // server enforces this too (control-service).
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        if let Some(st) = state_w.upgrade() {
                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                s.status = Some("proxy name must not be empty".into());
                                cx.notify();
                            });
                        }
                        return false;
                    }
                    if existing_names.iter().any(|n| n == trimmed) {
                        if let Some(st) = state_w.upgrade() {
                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                s.status =
                                    Some(format!("proxy name '{trimmed}' is already in use"));
                                cx.notify();
                            });
                        }
                        return false;
                    }

                    let id = eid
                        .clone()
                        .unwrap_or_else(|| format!("px-{}", crate::daemon::unix_now()));
                    let proxy = ProxyConfig {
                        id,
                        name: if name.trim().is_empty() {
                            "New Proxy".into()
                        } else {
                            name
                        },
                        protocol: proto,
                        host: if host.trim().is_empty() {
                            "127.0.0.1".into()
                        } else {
                            host
                        },
                        port,
                        auth: auth_val.clone(),
                        enabled: true,
                    };
                    let to_send = proxy.clone();
                    let sock_c = sock.clone();
                    let state_wc = state_w.clone();
                    let editing = eid.is_some();
                    cx.spawn(async move |cx| {
                        let res = cx
                            .background_executor()
                            .spawn(async move {
                                crate::daemon::send_request(
                                    &sock_c,
                                    &ControlRequest::UpsertProxy(to_send),
                                )
                            })
                            .await;
                        if let Some(st) = state_wc.upgrade() {
                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                match res {
                                    Ok(ControlResponse::Ok) => {
                                        if editing {
                                            if let Some(p) =
                                                s.proxies.iter_mut().find(|p| p.id == proxy.id)
                                            {
                                                *p = proxy;
                                            }
                                            s.status = Some("Proxy updated.".into());
                                        } else {
                                            s.proxies.push(proxy);
                                            s.status = Some("Proxy added.".into());
                                        }
                                        s.load_generation = s.load_generation.saturating_add(1);
                                    }
                                    Ok(ControlResponse::Error(msg)) => {
                                        s.status = Some(format!("save failed: {msg}"));
                                    }
                                    Err(e) => {
                                        s.status = Some(format!("save failed: {e}"));
                                    }
                                    _ => {
                                        s.status = Some("unexpected response".into());
                                    }
                                }
                                cx.notify();
                            });
                        }
                    })
                    .detach();
                    true
                })
            };
            let do_save_btn = do_save.clone();

            dialog
                .p(px(0.))
                .title(modal_header(hdr_icon, hdr_title))
                .w(px(480.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text(ok_label)
                        .cancel_text("Cancel"),
                )
                .footer(
                    h_flex()
                        .px(px(16.))
                        .py(px(8.))
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            action_btn("dialog-cancel", "Cancel", crate::colors::muted()).on_click(
                                |_, win, cx| {
                                    win.close_dialog(cx);
                                },
                            ),
                        )
                        .child(
                            action_btn("dialog-ok", ok_label, crate::colors::primary()).on_click(
                                move |_, win, cx| {
                                    if do_save_btn(cx) {
                                        win.close_dialog(cx);
                                    }
                                },
                            ),
                        ),
                )
                .child(
                    v_flex()
                        .px(px(16.))
                        .py(px(16.))
                        .gap(px(16.))
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .child(field_label("NAME"))
                                .child(Input::new(&name_input_c)),
                        )
                        .child(
                            v_flex().gap(px(4.)).child(field_label("PROTOCOL")).child(
                                h_flex()
                                    .gap(px(8.))
                                    .child(proto_btn("SOCKS5", sc, sc, move |_, _, _| {
                                        *proto_socks5.lock().unwrap() = ProxyProtocol::Socks5;
                                    }))
                                    .child(proto_btn("HTTP", hc, hc, move |_, _, _| {
                                        *proto_http.lock().unwrap() = ProxyProtocol::Http;
                                    }))
                                    .child(proto_btn("SS", sc2, sc2, move |_, _, _| {
                                        *proto_ss.lock().unwrap() = ProxyProtocol::Shadowsocks;
                                    })),
                            ),
                        )
                        .child(
                            h_flex()
                                .gap(px(12.))
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .gap(px(4.))
                                        .child(field_label("HOST"))
                                        .child(Input::new(&host_input_c)),
                                )
                                .child(
                                    v_flex()
                                        .w(px(96.))
                                        .gap(px(4.))
                                        .child(field_label("PORT"))
                                        .child(Input::new(&port_input_c)),
                                ),
                        ),
                )
                .on_ok(move |_, _, cx| do_save(cx))
        });
    }
    /// Open the proxy connectivity test dialog.
    /// Connectivity test dialog for a single Device/Tun/Proxy target. Sends
    /// `TestRouteTarget` and renders success (latency) or the error text.
    /// A Proxy failure also updates the daemon's target health, so the
    /// egress skips it on the next decision without a restart.
    fn open_target_test_dialog(
        &mut self,
        target: core_types::RouteTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let socket_path = self.state.read(cx).socket_path.clone();
        let state_weak = self.state.downgrade();

        let host_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value("1.1.1.1".to_string(), window, cx);
            s
        });
        let port_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value("443".to_string(), window, cx);
            s
        });

        let result: Arc<Mutex<Option<(bool, u64, String)>>> = Arc::new(Mutex::new(None));
        let loading: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));

        let target_label = targets_tab_label(&target);
        let target_c = target.clone();
        let host_c = host_input.clone();
        let port_c = port_input.clone();
        let result_c = result.clone();
        let loading_c = loading.clone();

        window.open_dialog(cx, move |dialog, _, _cx| {
            let cur = result_c.lock().unwrap().clone();
            let is_loading = *loading_c.lock().unwrap();

            let display = if is_loading {
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(colors::primary())
                            .child("\u{23f3}"),
                    )
                    .child(
                        div()
                            .text_color(colors::primary())
                            .text_size(px(11.))
                            .child("Testing..."),
                    )
                    .into_any_element()
            } else {
                match &cur {
                    None => div()
                        .text_color(colors::muted())
                        .text_size(px(11.))
                        .child("Not tested yet")
                        .into_any_element(),
                    Some((true, ms, _)) => div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(colors::green())
                                .child("✓"),
                        )
                        .child(
                            div()
                                .text_color(colors::green())
                                .text_size(px(12.))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child(format!("{ms} ms")),
                        )
                        .child(
                            div()
                                .text_color(colors::muted())
                                .text_size(px(11.))
                                .child("TCP connection OK"),
                        )
                        .into_any_element(),
                    Some((false, _, err)) => div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(colors::error())
                                .child("✗"),
                        )
                        .child(
                            div()
                                .text_color(colors::error())
                                .text_size(px(11.))
                                .child(err.clone()),
                        )
                        .into_any_element(),
                }
            };

            let target_btn = target_c.clone();
            let host_btn = host_c.clone();
            let port_btn = port_c.clone();
            let result_btn = result_c.clone();
            let loading_btn = loading_c.clone();
            let sock_btn = socket_path.clone();
            let state_btn = state_weak.clone();

            dialog
                .p(px(0.))
                .title(modal_header("🔍", "TARGET CONNECTIVITY TEST"))
                .w(px(480.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text("Close")
                        .cancel_text(""),
                )
                .footer(
                    h_flex()
                        .px(px(16.))
                        .py(px(8.))
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            action_btn("target-test-close", "Close", crate::colors::muted())
                                .on_click(|_, win, cx| {
                                    win.close_dialog(cx);
                                }),
                        ),
                )
                .child(
                    v_flex()
                        .px(px(16.))
                        .py(px(16.))
                        .gap(px(16.))
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .pb(px(12.))
                                .border_b_1()
                                .border_color(colors::border())
                                .child(
                                    h_flex().items_center().gap(px(8.)).child(
                                        div()
                                            .text_color(colors::text())
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_size(px(13.))
                                            .child(target_label.clone()),
                                    ),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap(px(8.))
                                .child(field_label("DESTINATION HOST AND PORT"))
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(
                                            v_flex()
                                                .flex_1()
                                                .gap(px(4.))
                                                .child(Input::new(&host_c)),
                                        )
                                        .child(
                                            v_flex()
                                                .w(px(80.))
                                                .gap(px(4.))
                                                .child(Input::new(&port_c)),
                                        )
                                        .child(
                                            action_btn(
                                                "target-test-btn",
                                                "Test",
                                                colors::primary(),
                                            )
                                            .on_click(
                                                move |_, _, cx| {
                                                    let host =
                                                        host_btn.read(cx).value().to_string();
                                                    let port = port_btn
                                                        .read(cx)
                                                        .value()
                                                        .trim()
                                                        .parse::<u16>()
                                                        .unwrap_or(0);
                                                    if port == 0 {
                                                        *result_btn.lock().unwrap() = Some((
                                                            false,
                                                            0,
                                                            "port must be 1-65535".into(),
                                                        ));
                                                        if let Some(st) = state_btn.upgrade() {
                                                            cx.update_entity(&st, |_, cx| {
                                                                cx.notify();
                                                            });
                                                        }
                                                        return;
                                                    }
                                                    let target = target_btn.clone();
                                                    let r = result_btn.clone();
                                                    let l = loading_btn.clone();
                                                    let sock = sock_btn.clone();
                                                    let sw = state_btn.clone();
                                                    *l.lock().unwrap() = true;
                                                    if let Some(st) = sw.upgrade() {
                                                        cx.update_entity(&st, |_, cx| {
                                                            cx.notify();
                                                        });
                                                    }
                                                    cx.spawn(async move |cx| {
                                                        let sock_for_fetch = sock.clone();
                                                        let res = cx
                                                            .background_executor()
                                                            .spawn(async move {
                                                                targets_tab::send_target_test(
                                                                    &sock, &target, &host, port,
                                                                )
                                                            })
                                                            .await;
                                                        *r.lock().unwrap() = Some(res);
                                                        *l.lock().unwrap() = false;
                                                        if let Some(st) = sw.upgrade() {
                                                            cx.update_entity(&st, |_, cx| {
                                                                cx.notify();
                                                            });
                                                        }
                                                        // Re-fetch egress rows so a proxy
                                                        // test result is visible at once.
                                                        fetch_and_apply(sw, &sock_for_fetch, cx)
                                                            .await;
                                                    })
                                                    .detach();
                                                },
                                            ),
                                        ),
                                )
                                .child(display),
                        ),
                )
                .on_ok(|_, win, cx| {
                    win.close_dialog(cx);
                    false
                })
        });
    }

    fn open_proxy_test_dialog(
        &mut self,
        proxy: ProxyConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let socket_path = self.state.read(cx).socket_path.clone();
        let state_weak = self.state.downgrade();

        let url_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value("http://www.google.com".to_string(), window, cx);
            s
        });
        let domain_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value("google.com".to_string(), window, cx);
            s
        });

        // Shared test result state (interior-mutable for Fn closure)
        let http_result: Arc<Mutex<Option<(bool, u64, String)>>> = Arc::new(Mutex::new(None));
        let dns_result: Arc<Mutex<Option<(bool, u64, String)>>> = Arc::new(Mutex::new(None));
        // Loading flags
        let http_loading: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let dns_loading: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));

        let proxy_name = proxy.name.clone();
        let proxy_addr = format!("{}:{}", proxy.host, proxy.port);
        let proxy_id = proxy.id.clone();
        let proto_label = match proxy.protocol {
            ProxyProtocol::Socks5 => "SOCKS5",
            ProxyProtocol::Http => "HTTP",
            ProxyProtocol::Shadowsocks => "Shadowsocks",
        };

        let url_c = url_input.clone();
        let domain_c = domain_input.clone();
        let http_r = http_result.clone();
        let dns_r = dns_result.clone();
        let http_loading_c = http_loading.clone();
        let dns_loading_c = dns_loading.clone();

        window.open_dialog(cx, move |dialog, _, _cx| {
            let cur_http = http_r.lock().unwrap().clone();
            let cur_dns = dns_r.lock().unwrap().clone();

            // HTTP result display
            let http_loading_val = *http_loading_c.lock().unwrap();
            let http_display = if http_loading_val {
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(colors::primary())
                            .child("\u{23f3}"),
                    )
                    .child(
                        div()
                            .text_color(colors::primary())
                            .text_size(px(11.))
                            .child("Testing..."),
                    )
                    .into_any_element()
            } else {
                match &cur_http {
                    None => div()
                        .text_color(colors::muted())
                        .text_size(px(11.))
                        .child("Not tested yet")
                        .into_any_element(),
                    Some((true, ms, _)) => div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(colors::green())
                                .child("✓"),
                        )
                        .child(
                            div()
                                .text_color(colors::green())
                                .text_size(px(12.))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child(format!("{ms} ms")),
                        )
                        .child(
                            div()
                                .text_color(colors::muted())
                                .text_size(px(11.))
                                .child("HTTP connection OK"),
                        )
                        .into_any_element(),
                    Some((false, _, err)) => div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(colors::error())
                                .child("✗"),
                        )
                        .child(
                            div()
                                .text_color(colors::error())
                                .text_size(px(11.))
                                .child(err.clone()),
                        )
                        .into_any_element(),
                }
            };

            // DNS result display
            let dns_loading_val = *dns_loading_c.lock().unwrap();
            let dns_display = if dns_loading_val {
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .text_color(colors::primary())
                            .child("\u{23f3}"),
                    )
                    .child(
                        div()
                            .text_color(colors::primary())
                            .text_size(px(11.))
                            .child("Testing..."),
                    )
                    .into_any_element()
            } else {
                match &cur_dns {
                    None => div()
                        .text_color(colors::muted())
                        .text_size(px(11.))
                        .child("Not tested yet")
                        .into_any_element(),
                    Some((true, ms, _)) => div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(colors::green())
                                .child("✓"),
                        )
                        .child(
                            div()
                                .text_color(colors::green())
                                .text_size(px(12.))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child(format!("{ms} ms")),
                        )
                        .child(
                            div()
                                .text_color(colors::muted())
                                .text_size(px(11.))
                                .child("DNS resolution OK"),
                        )
                        .into_any_element(),
                    Some((false, _, err)) => div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .text_color(colors::error())
                                .child("✗"),
                        )
                        .child(
                            div()
                                .text_color(colors::error())
                                .text_size(px(11.))
                                .child(err.clone()),
                        )
                        .into_any_element(),
                }
            };

            // Clones for async test callbacks
            let url_http = url_c.clone();
            let domain_dns = domain_c.clone();
            let http_r_btn = http_r.clone();
            let dns_r_btn = dns_r.clone();
            let http_loading_btn = http_loading_c.clone();
            let dns_loading_btn = dns_loading_c.clone();
            let sock_http = socket_path.clone();
            let sock_dns = socket_path.clone();
            let pid_http = proxy_id.clone();
            let pid_dns = proxy_id.clone();
            let state_w_http = state_weak.clone();
            let state_w_dns = state_weak.clone();

            dialog
                .p(px(0.))
                .title(modal_header("🔍", "PROXY CONNECTIVITY TEST"))
                .w(px(480.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text("Close")
                        .cancel_text(""),
                )
                .footer(
                    h_flex()
                        .px(px(16.))
                        .py(px(8.))
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            action_btn("test-dialog-close", "Close", crate::colors::muted())
                                .on_click(|_, win, cx| {
                                    win.close_dialog(cx);
                                }),
                        ),
                )
                .child(
                    v_flex()
                        .px(px(16.))
                        .py(px(16.))
                        .gap(px(16.))
                        // Proxy info header
                        .child(
                            v_flex()
                                .gap(px(4.))
                                .pb(px(12.))
                                .border_b_1()
                                .border_color(colors::border())
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(
                                            div()
                                                .text_color(colors::text())
                                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                                .text_size(px(13.))
                                                .child(proxy_name.clone()),
                                        )
                                        .child(table_badge(proto_label, colors::teal()))
                                        .child(
                                            div()
                                                .text_color(colors::muted())
                                                .text_size(px(11.))
                                                .child(proxy_addr.clone()),
                                        ),
                                ),
                        )
                        // HTTP test section
                        .child(
                            v_flex()
                                .gap(px(8.))
                                .child(field_label("HTTP/HTTPS CONNECTIVITY TEST"))
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(
                                            v_flex().flex_1().gap(px(4.)).child(Input::new(&url_c)),
                                        )
                                        .child(
                                            action_btn(
                                                "test-http-btn",
                                                "Test HTTP",
                                                colors::primary(),
                                            )
                                            .on_click(
                                                move |_, _, cx| {
                                                    let url = url_http.read(cx).value().to_string();
                                                    let hr = http_r_btn.clone();
                                                    let hl = http_loading_btn.clone();
                                                    let sock = sock_http.clone();
                                                    let pid = pid_http.clone();
                                                    let sw = state_w_http.clone();
                                                    *hl.lock().unwrap() = true;
                                                    if let Some(st) = sw.upgrade() {
                                                        cx.update_entity(&st, |_, cx| {
                                                            cx.notify();
                                                        });
                                                    }
                                                    cx.spawn(async move |cx| {
                                                        let res = cx
                                                            .background_executor()
                                                            .spawn(async move {
                                                                crate::daemon::send_request(
                                                                &sock,
                                                                &ControlRequest::TestProxyHttp {
                                                                    proxy_id: pid,
                                                                    url,
                                                                },
                                                            )
                                                            })
                                                            .await;
                                                        let result = match res {
                                                            Ok(
                                                                ControlResponse::ProxyTestResult {
                                                                    success,
                                                                    latency_ms,
                                                                    error,
                                                                },
                                                            ) => (
                                                                success,
                                                                latency_ms,
                                                                error.unwrap_or_default(),
                                                            ),
                                                            Ok(ControlResponse::Error(msg)) => {
                                                                (false, 0, msg)
                                                            }
                                                            Err(e) => (false, 0, e.to_string()),
                                                            _ => (
                                                                false,
                                                                0,
                                                                "unexpected response".into(),
                                                            ),
                                                        };
                                                        *hr.lock().unwrap() = Some(result);
                                                        *hl.lock().unwrap() = false;
                                                        if let Some(st) = sw.upgrade() {
                                                            cx.update_entity(&st, |_, cx| {
                                                                cx.notify();
                                                            });
                                                        }
                                                    })
                                                    .detach();
                                                },
                                            ),
                                        ),
                                )
                                .child(http_display),
                        )
                        // DNS test section
                        .child(
                            v_flex()
                                .gap(px(8.))
                                .child(field_label("DNS RESOLUTION TEST  (via 8.8.8.8:53)"))
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(
                                            v_flex()
                                                .flex_1()
                                                .gap(px(4.))
                                                .child(Input::new(&domain_c)),
                                        )
                                        .child(
                                            action_btn(
                                                "test-dns-btn",
                                                "Test DNS",
                                                colors::primary(),
                                            )
                                            .on_click(
                                                move |_, _, cx| {
                                                    let domain =
                                                        domain_dns.read(cx).value().to_string();
                                                    let dr = dns_r_btn.clone();
                                                    let dl = dns_loading_btn.clone();
                                                    let sock = sock_dns.clone();
                                                    let pid = pid_dns.clone();
                                                    let sw = state_w_dns.clone();
                                                    *dl.lock().unwrap() = true;
                                                    if let Some(st) = sw.upgrade() {
                                                        cx.update_entity(&st, |_, cx| {
                                                            cx.notify();
                                                        });
                                                    }
                                                    cx.spawn(async move |cx| {
                                                        let res = cx
                                                            .background_executor()
                                                            .spawn(async move {
                                                                crate::daemon::send_request(
                                                                    &sock,
                                                                    &ControlRequest::TestProxyDns {
                                                                        proxy_id: pid,
                                                                        domain,
                                                                    },
                                                                )
                                                            })
                                                            .await;
                                                        let result = match res {
                                                            Ok(
                                                                ControlResponse::ProxyTestResult {
                                                                    success,
                                                                    latency_ms,
                                                                    error,
                                                                },
                                                            ) => (
                                                                success,
                                                                latency_ms,
                                                                error.unwrap_or_default(),
                                                            ),
                                                            Ok(ControlResponse::Error(msg)) => {
                                                                (false, 0, msg)
                                                            }
                                                            Err(e) => (false, 0, e.to_string()),
                                                            _ => (
                                                                false,
                                                                0,
                                                                "unexpected response".into(),
                                                            ),
                                                        };
                                                        *dr.lock().unwrap() = Some(result);
                                                        *dl.lock().unwrap() = false;
                                                        if let Some(st) = sw.upgrade() {
                                                            cx.update_entity(&st, |_, cx| {
                                                                cx.notify();
                                                            });
                                                        }
                                                    })
                                                    .detach();
                                                },
                                            ),
                                        ),
                                )
                                .child(dns_display),
                        ),
                )
                .on_ok(|_, win, cx| {
                    win.close_dialog(cx);
                    false
                })
        });
    }

    // ── Rule sets tab ──────────────────────────────────────────────────────

    /// Confirmation dialog before removing a set: names the rules that use it
    /// so the user knows what starts failing closed.
    fn open_ruleset_remove_dialog(
        &mut self,
        set_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (access_uses, routing_uses) =
            rule_sets_tab::rules_using_set(self.state.read(cx), &set_id);
        let socket_path = self.state.read(cx).socket_path.clone();
        let state_weak = self.state.downgrade();
        let id_for_ui = set_id.clone();
        window.open_dialog(cx, move |dialog, _, _cx| {
            let id_send = set_id.clone();
            let sock = socket_path.clone();
            let weak = state_weak.clone();
            dialog
                .p(px(0.))
                .close_button(false)
                .title(modal_header("🗑", "REMOVE RULE SET"))
                .w(px(520.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text("Remove")
                        .cancel_text("Cancel"),
                )
                .footer(
                    h_flex()
                        .px(px(16.))
                        .py(px(8.))
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            action_btn("ruleset-remove-cancel", "Cancel", colors::muted())
                                .on_click(|_, win, cx| {
                                    win.close_dialog(cx);
                                }),
                        )
                        .child(
                            action_btn(
                                format!("ruleset-remove-confirm-{id_for_ui}"),
                                "Remove",
                                colors::error(),
                            )
                            .on_click(move |_, win, cx| {
                                win.close_dialog(cx);
                                let id_send = id_send.clone();
                                let sock = sock.clone();
                                let sock_after = sock.clone();
                                let weak = weak.clone();
                                cx.spawn(async move |cx| {
                                    let res = cx
                                        .background_executor()
                                        .spawn(async move {
                                            daemon::send_request(
                                                &sock,
                                                &ControlRequest::DeleteRuleSet { name: id_send },
                                            )
                                        })
                                        .await;
                                    weak.update(cx, |s, cx| {
                                        if let Ok(ControlResponse::Error(msg)) = &res {
                                            s.status =
                                                Some(format!("remove rule set failed: {msg}"));
                                        }
                                        cx.notify();
                                    })
                                    .ok();
                                    fetch_and_apply(weak, &sock_after, cx).await;
                                })
                                .detach();
                            }),
                        ),
                )
                .child(
                    v_flex()
                        .px(px(16.))
                        .py(px(14.))
                        .gap(px(8.))
                        .child(Label::new(format!("Remove {id_for_ui}?")).text_size(px(13.)))
                        .when(access_uses + routing_uses > 0, |el| {
                            el.child(
                                Label::new(format!(
                                    "It is used by {access_uses} access rule(s) and \
                                     {routing_uses} routing rule(s). After removal those \
                                     rules match nothing: access rules fail closed (Deny) \
                                     and routing rules fall through to the next rule or the \
                                     default exit."
                                ))
                                .text_size(px(11.))
                                .text_color(colors::error()),
                            )
                        })
                        .child(
                            Label::new(
                                "The file the daemon copied under its data directory is \
                                 removed as well.",
                            )
                            .text_size(px(11.))
                            .text_color(colors::muted()),
                        ),
                )
        });
    }

    // ── Explain tab ────────────────────────────────────────────────────────

    /// Send `ControlRequest::Explain` for the values in the Explain tab's
    /// inputs and store the answer on the state entity.
    fn run_explain(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let app = self.explain_app_input.read(cx).value().to_string();
        let destination = self.explain_dest_input.read(cx).value().to_string();
        let flow = match helpers::build_explain_flow(&app, &destination) {
            Ok(flow) => flow,
            Err(msg) => {
                cx.update_entity(&self.state, |s, cx| {
                    s.explain_error = Some(msg);
                    s.explain_result = None;
                    cx.notify();
                });
                return;
            }
        };
        let socket = self.state.read(cx).socket_path.clone();
        let weak = self.state.downgrade();
        cx.update_entity(&self.state, |s, cx| {
            s.explain_error = None;
            cx.notify();
        });
        cx.spawn(async move |_this, cx| {
            let res = cx
                .background_executor()
                .spawn(
                    async move { daemon::send_request(&socket, &ControlRequest::Explain { flow }) },
                )
                .await;
            if let Some(st) = weak.upgrade() {
                cx.update_entity(&st, |s: &mut SettingsState, cx| {
                    match res {
                        Ok(ControlResponse::Explain(result)) => {
                            s.explain_result = Some(result);
                            s.explain_error = None;
                        }
                        Ok(ControlResponse::Error(msg)) => {
                            s.explain_result = None;
                            s.explain_error = Some(msg);
                        }
                        Ok(other) => {
                            s.explain_result = None;
                            s.explain_error = Some(format!("unexpected response: {other:?}"));
                        }
                        Err(e) => {
                            s.explain_result = None;
                            s.explain_error = Some(e.to_string());
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    // ── Routing rule dialog ────────────────────────────────────────────────

    /// Open the add/edit routing-rule dialog. Condition (app + destination)
    /// on the left, exit on the right — the same builder as Access rules,
    /// minus Allow/Deny/Ask and plus the exit selector.
    fn open_routing_form_dialog(
        &mut self,
        existing: Option<core_types::RouteRule>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let state_weak = self.state.downgrade();
        let socket_path = self.state.read(cx).socket_path.clone();
        let is_edit = existing.is_some();
        let existing_id = existing.as_ref().map(|r| r.id.clone());

        let init_process = existing
            .as_ref()
            .and_then(|r| r.process_name.clone())
            .unwrap_or_default();
        let init_egress = existing
            .as_ref()
            .map(|r| r.egress_id.clone())
            .unwrap_or_default();
        let init_duration = existing
            .as_ref()
            .map(|r| r.duration)
            .unwrap_or(RuleDuration::Permanent);
        let init_enabled = existing.as_ref().map(|r| r.enabled).unwrap_or(true);
        let (init_dest_type, init_dest_value) = match existing.as_ref().map(|r| &r.destination) {
            Some(DestinationMatcher::IpExact(v)) => ("ip", v.clone()),
            Some(DestinationMatcher::Cidr(v)) => ("cidr", v.clone()),
            Some(DestinationMatcher::DomainExact(v)) => ("domain", v.clone()),
            Some(DestinationMatcher::DomainWildcard(v)) => ("wildcard", v.clone()),
            Some(DestinationMatcher::RuleSet { set_id }) => ("ruleset", set_id.clone()),
            Some(DestinationMatcher::Any) | None => ("any", String::new()),
        };

        // Egress choices: the system route is not a valid route-rule exit
        // (a route rule names an egress id), so only named egresses are
        // offered. A disabled/offline egress stays pickable: the packet path
        // fails closed on it, and the user may be fixing it right now.
        let egress_options: Vec<(String, String)> = self
            .state
            .read(cx)
            .egresses
            .iter()
            .filter(|e| !e.is_system_default)
            .map(|e| {
                (
                    e.id.clone(),
                    routing_tab::egress_option_label(e, &self.state.read(cx).proxies),
                )
            })
            .collect();
        let set_options: Vec<(String, bool)> = self
            .state
            .read(cx)
            .rule_sets
            .iter()
            .map(|r| (r.meta.id.clone(), r.status == "loaded"))
            .collect();
        let rule_sets_meta: Vec<(String, u64)> = self
            .state
            .read(cx)
            .rule_sets
            .iter()
            .map(|r| (r.meta.id.clone(), r.meta.entry_count))
            .collect();

        let process_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_process.clone(), window, cx);
            s
        });
        let dest_input = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_value(init_dest_value.clone(), window, cx);
            s
        });

        let selected_dest_type: Arc<Mutex<String>> =
            Arc::new(Mutex::new(init_dest_type.to_string()));
        let selected_duration: Arc<Mutex<RuleDuration>> = Arc::new(Mutex::new(init_duration));
        let selected_egress: Arc<Mutex<String>> = Arc::new(Mutex::new(init_egress));
        let selected_enabled: Arc<Mutex<bool>> = Arc::new(Mutex::new(init_enabled));
        let form_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let proc_c = process_input.clone();
        let dest_c = dest_input.clone();
        let dtype_c = selected_dest_type.clone();
        let dur_c = selected_duration.clone();
        let egress_c = selected_egress.clone();
        let enabled_c = selected_enabled.clone();
        let error_c = form_error.clone();

        let hdr_icon = if is_edit { "✏" } else { "⊕" };
        let hdr_title = if is_edit {
            "EDIT ROUTING RULE"
        } else {
            "ADD ROUTING RULE"
        };
        let ok_label = if is_edit { "Save" } else { "Add Rule" };

        window.open_dialog(cx, move |dialog, window, _cx| {
            let body_max_height = (window.viewport_size().height - px(220.)).max(px(240.));
            let cur_dtype = dtype_c.lock().unwrap().clone();
            let cur_duration = *dur_c.lock().unwrap();
            let cur_egress = egress_c.lock().unwrap().clone();
            let cur_enabled = *enabled_c.lock().unwrap();
            let current_error = error_c.lock().unwrap().clone();

            let dtype_color = |t: &str| {
                if cur_dtype == t {
                    colors::primary()
                } else {
                    colors::muted()
                }
            };
            let (dt_any, dt_dom, dt_wild, dt_cidr, dt_set, dt_ip) = (
                dtype_color("any"),
                dtype_color("domain"),
                dtype_color("wildcard"),
                dtype_color("cidr"),
                dtype_color("ruleset"),
                dtype_color("ip"),
            );
            let (dc_perm, dc_sess) = match cur_duration {
                RuleDuration::Permanent => (colors::primary(), colors::muted()),
                RuleDuration::UntilRestart => (colors::muted(), colors::orange()),
            };
            let (ec_on, ec_off) = if cur_enabled {
                (colors::primary(), colors::muted())
            } else {
                (colors::muted(), colors::orange())
            };

            let set_options = set_options.clone();
            let set_meta = rule_sets_meta.clone();
            let egress_options_v = egress_options.clone();

            let proc_i = proc_c.clone();
            let dest_i = dest_c.clone();
            let dtype_ok = dtype_c.clone();
            let dur_ok = dur_c.clone();
            let egress_ok = egress_c.clone();
            let enabled_ok = enabled_c.clone();
            let error_ok = error_c.clone();
            let state_w = state_weak.clone();
            let sock = socket_path.clone();
            let eid = existing_id.clone();

            let do_save: Rc<dyn Fn(&mut gpui::App) -> bool> = Rc::new(move |cx| {
                let process_raw = proc_i.read(cx).value().trim().to_string();
                let process_name = (!process_raw.is_empty()).then_some(process_raw);
                let dest_val = dest_i.read(cx).value().trim().to_string();
                let dest_type = dtype_ok.lock().unwrap().clone();
                let destination = match dest_type.as_str() {
                    "cidr" => DestinationMatcher::Cidr(dest_val),
                    "domain" => DestinationMatcher::DomainExact(dest_val),
                    "wildcard" => DestinationMatcher::DomainWildcard(
                        dest_val.strip_prefix("*.").unwrap_or(&dest_val).to_string(),
                    ),
                    "ruleset" => DestinationMatcher::RuleSet {
                        set_id: dest_val.clone(),
                    },
                    "any" => DestinationMatcher::Any,
                    _ => DestinationMatcher::IpExact(dest_val),
                };
                let egress_id = egress_ok.lock().unwrap().clone();
                if egress_id.trim().is_empty() {
                    *error_ok.lock().unwrap() = Some("Pick an exit for this rule.".into());
                    return false;
                }
                let id = eid
                    .clone()
                    .unwrap_or_else(|| format!("ui-{}", crate::daemon::unix_now()));
                let rule = core_types::RouteRule {
                    id,
                    enabled: *enabled_ok.lock().unwrap(),
                    process_name,
                    process_exe: None,
                    destination,
                    egress_id,
                    duration: *dur_ok.lock().unwrap(),
                    // 0.0 = "new rule / keep stored position": the daemon
                    // seeds a new rule from the ladder and keeps an edit's
                    // existing priority (AddRouteRule handler).
                    priority: 0.0,
                };
                let to_send = rule.clone();
                let sock_c = sock.clone();
                let state_wc = state_w.clone();
                let editing = eid.is_some();
                let err_c = error_ok.clone();
                cx.spawn(async move |cx| {
                    let sock_send = sock_c.clone();
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            daemon::send_request(&sock_send, &ControlRequest::AddRouteRule(to_send))
                        })
                        .await;
                    if let Some(st) = state_wc.upgrade() {
                        cx.update_entity(&st, |s: &mut SettingsState, cx| {
                            match res {
                                Ok(ControlResponse::Ok) => {
                                    *err_c.lock().unwrap() = None;
                                    if editing {
                                        s.status = Some("Routing rule updated.".into());
                                    } else {
                                        s.status = Some("Routing rule added.".into());
                                    }
                                    // Re-fetch so the new row has the priority
                                    // the daemon seeded (the local copy has 0.0).
                                    s.load_generation = s.load_generation.saturating_add(1);
                                    cx.notify();
                                }
                                Ok(ControlResponse::Error(msg)) => {
                                    *err_c.lock().unwrap() = Some(msg.clone());
                                    s.status = Some(format!("save routing rule failed: {msg}"));
                                    cx.notify();
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    *err_c.lock().unwrap() = Some(msg.clone());
                                    s.status = Some(format!("save routing rule failed: {msg}"));
                                    cx.notify();
                                }
                                _ => {
                                    let msg = "unexpected response from daemon".to_string();
                                    *err_c.lock().unwrap() = Some(msg.clone());
                                    s.status = Some(format!("save routing rule failed: {msg}"));
                                    cx.notify();
                                }
                            }
                        });
                    }
                    // Refresh the list from the daemon (both success and
                    // failure: the daemon is the source of truth).
                    fetch_and_apply(state_wc, &sock_c, cx).await;
                })
                .detach();
                true
            });
            let do_save_btn = do_save.clone();

            let dt_any_c = dtype_c.clone();
            let dt_dom_c = dtype_c.clone();
            let dt_wild_c = dtype_c.clone();
            let dt_cidr_c = dtype_c.clone();
            let dt_set_c = dtype_c.clone();
            let dt_ip_c = dtype_c.clone();
            let dur_perm = dur_c.clone();
            let dur_sess = dur_c.clone();
            let en_on = enabled_c.clone();
            let en_off = enabled_c.clone();

            // Live sentence under the form: condition → exit.
            let live_process = proc_c.read(_cx).value().trim().to_string();
            let live_dest_val = dest_c.read(_cx).value().trim().to_string();
            let live_dest = match cur_dtype.as_str() {
                "cidr" => DestinationMatcher::Cidr(live_dest_val.clone()),
                "domain" => DestinationMatcher::DomainExact(live_dest_val.clone()),
                "wildcard" => DestinationMatcher::DomainWildcard(
                    live_dest_val
                        .strip_prefix("*.")
                        .unwrap_or(&live_dest_val)
                        .to_string(),
                ),
                "ruleset" => DestinationMatcher::RuleSet {
                    set_id: live_dest_val.clone(),
                },
                "any" => DestinationMatcher::Any,
                _ => DestinationMatcher::IpExact(live_dest_val.clone()),
            };
            let live_exit_name = egress_options_v
                .iter()
                .find(|(id, _)| id == &cur_egress)
                .map(|(_, label)| label.clone());
            let sentence = routing_tab::route_rule_sentence(
                (!live_process.is_empty()).then_some(live_process.as_str()),
                &live_dest,
                live_exit_name.as_deref(),
            );

            // Rule-set picker: one chip per imported set, disabled unless the
            // set loaded — a missing set would make the rule match nothing.
            let set_chips: Vec<gpui::AnyElement> = set_options
                .iter()
                .map(|(id, loaded)| {
                    let selected = live_dest_val == *id;
                    let color = if selected {
                        colors::primary()
                    } else if *loaded {
                        colors::muted()
                    } else {
                        colors::error()
                    };
                    let count = set_meta
                        .iter()
                        .find(|(sid, _)| sid == id)
                        .map(|(_, n)| *n)
                        .unwrap_or(0);
                    let label = if *loaded {
                        format!("{id} ({count})")
                    } else {
                        format!("{id} — missing, import first")
                    };
                    let id_c = id.clone();
                    let dest_arc = dest_c.clone();
                    let error_arc = error_c.clone();
                    let usable = *loaded;
                    div()
                        .id(gpui::ElementId::Name(
                            format!("route-set-sel-{id_c}").into(),
                        ))
                        .flex()
                        .items_center()
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(4.))
                        .border_1()
                        .border_color(color)
                        .text_color(color)
                        .text_size(px(10.))
                        .font_weight(gpui::FontWeight::BOLD)
                        .when(usable, |el| el.cursor_pointer())
                        .on_click(move |_, window, cx| {
                            if !usable {
                                return;
                            }
                            *error_arc.lock().unwrap() = None;
                            dest_arc.update(cx, |input, cx| {
                                input.set_value(id_c.clone(), window, cx);
                            });
                        })
                        .child(label)
                        .into_any_element()
                })
                .collect();

            // Exit picker: one chip per named egress (chips wrap; a long list
            // scrolls inside the dialog body).
            let exit_chips: Vec<gpui::AnyElement> = egress_options_v
                .iter()
                .map(|(id, label)| {
                    let selected = cur_egress == *id;
                    let color = if selected {
                        colors::primary()
                    } else {
                        colors::muted()
                    };
                    let id_c = id.clone();
                    let egress_arc = egress_c.clone();
                    let error_arc = error_c.clone();
                    div()
                        .id(gpui::ElementId::Name(format!("route-exit-{id_c}").into()))
                        .flex()
                        .items_center()
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(4.))
                        .border_1()
                        .border_color(color)
                        .text_color(color)
                        .text_size(px(11.))
                        .cursor_pointer()
                        .on_click(move |_, window, _| {
                            *egress_arc.lock().unwrap() = id_c.clone();
                            *error_arc.lock().unwrap() = None;
                            window.refresh();
                        })
                        .child(label.clone())
                        .into_any_element()
                })
                .collect();

            dialog
                .p(px(0.))
                .close_button(false)
                .title(modal_header(hdr_icon, hdr_title))
                .w(px(560.))
                .button_props(
                    gpui_component::dialog::DialogButtonProps::default()
                        .ok_text(ok_label)
                        .cancel_text("Cancel"),
                )
                .footer(
                    h_flex()
                        .px(px(16.))
                        .py(px(8.))
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            action_btn("route-dialog-cancel", "Cancel", colors::muted()).on_click(
                                |_, win, cx| {
                                    win.close_dialog(cx);
                                },
                            ),
                        )
                        .child(
                            action_btn("route-dialog-ok", ok_label, colors::primary()).on_click(
                                move |_, win, cx| {
                                    if do_save_btn(cx) {
                                        win.close_dialog(cx);
                                    }
                                },
                            ),
                        ),
                )
                .child(
                    v_flex()
                        .id("route-form-body")
                        .max_h(body_max_height)
                        .overflow_y_scrollbar()
                        .px(px(16.))
                        .py(px(14.))
                        .gap(px(12.))
                        .when(current_error.is_some(), |el| {
                            el.child(
                                Label::new(current_error.clone().unwrap_or_default())
                                    .text_size(px(11.))
                                    .text_color(colors::error()),
                            )
                        })
                        // IF — condition
                        .child(field_label("IF"))
                        .child(
                            v_flex()
                                .gap(px(8.))
                                .p(px(10.))
                                .rounded(px(4.))
                                .border_1()
                                .border_color(colors::border())
                                .bg(colors::bg())
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(
                                            div()
                                                .w(px(84.))
                                                .text_size(px(11.))
                                                .text_color(colors::muted())
                                                .child("App"),
                                        )
                                        .child(div().flex_1().child(Input::new(&proc_c))),
                                )
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_start()
                                        .child(
                                            div()
                                                .w(px(84.))
                                                .pt(px(4.))
                                                .text_size(px(11.))
                                                .text_color(colors::muted())
                                                .child("Destination"),
                                        )
                                        .child(
                                            v_flex()
                                                .flex_1()
                                                .gap(px(6.))
                                                .child(
                                                    h_flex()
                                                        .gap(px(4.))
                                                        .flex_wrap()
                                                        .child(proto_btn(
                                                            "ANY",
                                                            dt_any,
                                                            dt_any,
                                                            move |_, _, _| {
                                                                *dt_any_c.lock().unwrap() =
                                                                    "any".into();
                                                            },
                                                        ))
                                                        .child(proto_btn(
                                                            "DOMAIN",
                                                            dt_dom,
                                                            dt_dom,
                                                            move |_, _, _| {
                                                                *dt_dom_c.lock().unwrap() =
                                                                    "domain".into();
                                                            },
                                                        ))
                                                        .child(proto_btn(
                                                            "WILDCARD",
                                                            dt_wild,
                                                            dt_wild,
                                                            move |_, _, _| {
                                                                *dt_wild_c.lock().unwrap() =
                                                                    "wildcard".into();
                                                            },
                                                        ))
                                                        .child(proto_btn(
                                                            "CIDR",
                                                            dt_cidr,
                                                            dt_cidr,
                                                            move |_, _, _| {
                                                                *dt_cidr_c.lock().unwrap() =
                                                                    "cidr".into();
                                                            },
                                                        ))
                                                        .child(proto_btn(
                                                            "IP",
                                                            dt_ip,
                                                            dt_ip,
                                                            move |_, _, _| {
                                                                *dt_ip_c.lock().unwrap() =
                                                                    "ip".into();
                                                            },
                                                        ))
                                                        .child(proto_btn(
                                                            "RULE SET",
                                                            dt_set,
                                                            dt_set,
                                                            move |_, _, _| {
                                                                *dt_set_c.lock().unwrap() =
                                                                    "ruleset".into();
                                                            },
                                                        )),
                                                )
                                                .when(cur_dtype == "ruleset", |el| {
                                                    if set_chips.is_empty() {
                                                        el.child(
                                                            Label::new(
                                                                "No rule sets imported. Open \
                                                             Settings → Rule sets, download \
                                                             geoip.dat or dlc.dat (geosite), \
                                                             and import the set you need.",
                                                            )
                                                            .text_size(px(11.))
                                                            .text_color(colors::muted()),
                                                        )
                                                    } else {
                                                        el.child(
                                                            div()
                                                                .flex()
                                                                .flex_wrap()
                                                                .gap(px(6.))
                                                                .children(set_chips),
                                                        )
                                                    }
                                                })
                                                .when(
                                                    cur_dtype != "any" && cur_dtype != "ruleset",
                                                    |el| el.child(Input::new(&dest_c)),
                                                ),
                                        ),
                                ),
                        )
                        // THEN — exit
                        .child(field_label("THEN"))
                        .child(
                            v_flex()
                                .gap(px(8.))
                                .p(px(10.))
                                .rounded(px(4.))
                                .border_1()
                                .border_color(colors::border())
                                .bg(colors::bg())
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_start()
                                        .child(
                                            div()
                                                .w(px(84.))
                                                .pt(px(4.))
                                                .text_size(px(11.))
                                                .text_color(colors::muted())
                                                .child("Exit"),
                                        )
                                        .child(if exit_chips.is_empty() {
                                            div()
                                                .flex_1()
                                                .text_size(px(11.))
                                                .text_color(colors::muted())
                                                .child(
                                                    "No named egresses yet. Add one in the \
                                                     Egress tab first.",
                                                )
                                                .into_any_element()
                                        } else {
                                            div()
                                                .flex_1()
                                                .flex()
                                                .flex_wrap()
                                                .gap(px(4.))
                                                .children(exit_chips)
                                                .into_any_element()
                                        }),
                                )
                                .child(
                                    h_flex()
                                        .gap(px(8.))
                                        .items_center()
                                        .child(
                                            div()
                                                .w(px(84.))
                                                .text_size(px(11.))
                                                .text_color(colors::muted())
                                                .child("Duration"),
                                        )
                                        .child(proto_btn(
                                            "PERMANENT",
                                            dc_perm,
                                            dc_perm,
                                            move |_, _, _| {
                                                *dur_perm.lock().unwrap() = RuleDuration::Permanent;
                                            },
                                        ))
                                        .child(proto_btn(
                                            "THIS SESSION",
                                            dc_sess,
                                            dc_sess,
                                            move |_, _, _| {
                                                *dur_sess.lock().unwrap() =
                                                    RuleDuration::UntilRestart;
                                            },
                                        ))
                                        .child(div().flex_1())
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(colors::muted())
                                                .child("Enabled"),
                                        )
                                        .child(proto_btn("ON", ec_on, ec_on, move |_, _, _| {
                                            *en_on.lock().unwrap() = true;
                                        }))
                                        .child(proto_btn("OFF", ec_off, ec_off, move |_, _, _| {
                                            *en_off.lock().unwrap() = false;
                                        })),
                                ),
                        )
                        // Live sentence
                        .child(
                            h_flex()
                                .gap(px(8.))
                                .p(px(10.))
                                .rounded(px(4.))
                                .border_1()
                                .border_color(colors::green_dim())
                                .child(
                                    Label::new(sentence)
                                        .text_size(px(11.))
                                        .text_color(colors::text()),
                                ),
                        )
                        .child(
                            Label::new(
                                "Routing rules never allow or deny anything — access rules \
                                 decide that. First matching rule wins; the default exit \
                                 applies when none matches.",
                            )
                            .text_size(px(10.))
                            .text_color(colors::muted()),
                        ),
                )
                .on_ok(move |_, _, cx| do_save(cx))
        });
    }

    // ── Render ─────────────────────────────────────────────────────────────
}

impl Render for SettingsApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_tables(window, cx);

        let (status, socket_path, active_tab, preferences) = {
            let state = self.state.read(cx);
            (
                state.status.clone(),
                state.socket_path.clone(),
                state.active_tab,
                state.preferences.clone(),
            )
        };

        let weak = self.state.downgrade();
        let weak_refresh = weak.clone();
        let socket_for_refresh = socket_path.clone();

        let selected_index = match active_tab {
            SettingsTab::Rules => 0,
            SettingsTab::Routing => 1,
            SettingsTab::Explain => 2,
            SettingsTab::Egress => 3,
            SettingsTab::Targets => 4,
            SettingsTab::Proxies => 5,
            SettingsTab::RuleSets => 6,
            SettingsTab::General => 7,
        };

        let tab_bar = TabBar::new("settings-tabs")
            .selected_index(selected_index)
            .on_click(cx.listener(|this, index: &usize, _, cx| {
                let tab = match index {
                    0 => SettingsTab::Rules,
                    1 => SettingsTab::Routing,
                    2 => SettingsTab::Explain,
                    3 => SettingsTab::Egress,
                    4 => SettingsTab::Targets,
                    5 => SettingsTab::Proxies,
                    6 => SettingsTab::RuleSets,
                    _ => SettingsTab::General,
                };
                cx.update_entity(&this.state, |s, cx| {
                    s.active_tab = tab;
                    cx.notify();
                });
                if tab == SettingsTab::RuleSets {
                    let weak = this.state.downgrade();
                    rule_sets_tab::load_catalog_cache(
                        weak.clone(),
                        core_types::RuleSetFormat::Geoip,
                        cx,
                    );
                    rule_sets_tab::load_catalog_cache(weak, core_types::RuleSetFormat::Geosite, cx);
                }
            }))
            .child(Tab::new().label("Access"))
            .child(Tab::new().label("Routing"))
            .child(Tab::new().label("Explain"))
            .child(Tab::new().label("Egress"))
            .child(Tab::new().label("Targets"))
            .child(Tab::new().label("Proxies"))
            .child(Tab::new().label("Rule sets"))
            .child(Tab::new().label("General"));

        // Table content for the active tab
        let table_content = match active_tab {
            SettingsTab::Rules => {
                let filter: rules_filter::RulesFilter = self.state.read(cx).rules_filter.clone();
                let (shown, total) = {
                    let t = &self.state.read(cx).rules;
                    let s = self.state.read(cx).rules_filter.apply(t).len();
                    (s, t.len())
                };
                // CLEAR resets filter state; the selects and search input
                // are re-synced on the next render via the reconciliation
                // above + explicit resets here.
                let state_entity = self.state.clone();
                let search_input = self.rules_search_input.clone();
                let facets = self.rules_facets.clone();
                let on_clear = Rc::new(move |window: &mut gpui::Window, cx: &mut gpui::App| {
                    state_entity.update(cx, |s, cx| {
                        s.rules_filter.clear();
                        cx.notify();
                    });
                    search_input.update(cx, |input, cx| {
                        input.set_value("", window, cx);
                    });
                    for st in [&facets.action, &facets.duration, &facets.status] {
                        st.update(cx, |st, cx| {
                            st.set_selected_index(None, window, cx);
                        });
                    }
                });

                let toolbar = rules_toolbar::RulesToolbar {
                    search_input: &self.rules_search_input,
                    facets: vec![
                        rules_toolbar::ToolbarFacet {
                            state: &self.rules_facets.action,
                            id: "filter-action",
                            placeholder: "Action",
                            width: 104.,
                        },
                        rules_toolbar::ToolbarFacet {
                            state: &self.rules_facets.duration,
                            id: "filter-duration",
                            placeholder: "Duration",
                            width: 104.,
                        },
                        rules_toolbar::ToolbarFacet {
                            state: &self.rules_facets.status,
                            id: "filter-status",
                            placeholder: "Status",
                            width: 104.,
                        },
                    ],
                    shown,
                    total,
                    active: filter.is_active(),
                    on_clear: on_clear.clone(),
                }
                .render();

                // CLEAR in the empty state resets the same things as the
                // toolbar's CLEAR (search text, facets, filter state).
                let on_clear_empty = Rc::new(
                    move |_this: &mut SettingsApp,
                          window: &mut gpui::Window,
                          cx: &mut Context<SettingsApp>| {
                        let state_entity = _this.state.clone();
                        let search_input = _this.rules_search_input.clone();
                        let facets = _this.rules_facets.clone();
                        state_entity.update(cx, |s, cx| {
                            s.rules_filter.clear();
                            cx.notify();
                        });
                        search_input.update(cx, |input, cx| {
                            input.set_value("", window, cx);
                        });
                        for st in [&facets.action, &facets.duration, &facets.status] {
                            st.update(cx, |st, cx| {
                                st.set_selected_index(None, window, cx);
                            });
                        }
                    },
                );
                let on_clear_empty = Rc::new(on_clear_empty);

                let table = gpui_component::table::DataTable::new(&self.rules_table)
                    .stripe(true)
                    .bordered(true);

                let inner = if shown == 0 && filter.is_active() {
                    // Empty state — filters match nothing
                    v_flex()
                        .id("rules-empty")
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .gap(px(8.))
                        .py(px(40.))
                        .child(
                            Label::new("No rules match your filters")
                                .text_size(px(12.))
                                .text_color(colors::muted()),
                        )
                        .child(
                            div()
                                .id("rules-empty-clear")
                                .flex()
                                .items_center()
                                .px(px(10.))
                                .py(px(4.))
                                .rounded(px(4.))
                                .border_1()
                                .border_color(colors::primary())
                                .text_color(colors::primary())
                                .text_size(px(10.))
                                .font_weight(gpui::FontWeight::BOLD)
                                .cursor_pointer()
                                .child("CLEAR FILTERS")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    on_clear_empty(this, window, cx);
                                })),
                        )
                        .into_any_element()
                } else {
                    table.into_any_element()
                };

                v_flex()
                    .flex_1()
                    .min_h_0()
                    .gap(px(6.))
                    .child(toolbar)
                    .child(inner)
                    .into_any_element()
            }
            SettingsTab::Routing => {
                let (all_rules, rules, default_id, egresses, proxies, rule_sets, socket, filter) = {
                    let st = self.state.read(cx);
                    (
                        st.route_rules.clone(),
                        st.routing_filter.apply(&st.route_rules, &st.egresses),
                        st.default_egress_id.clone(),
                        st.egresses.clone(),
                        st.proxies.clone(),
                        st.rule_sets.clone(),
                        st.socket_path.clone(),
                        st.routing_filter.clone(),
                    )
                };
                let summary =
                    routing_tab::routing_summary_line(&all_rules, default_id.as_deref(), &egresses);
                let missing_sets: Vec<String> = all_rules
                    .iter()
                    .filter_map(|r| routing_tab::rule_set_unavailable(r, &rule_sets))
                    .collect();

                // CLEAR resets the routing filter state, the search input and
                // every facet select.
                let state_entity = self.state.clone();
                let search_input = self.routing_search_input.clone();
                let facets = self.routing_facets.clone();
                let on_clear = Rc::new(move |window: &mut gpui::Window, cx: &mut gpui::App| {
                    state_entity.update(cx, |s, cx| {
                        s.routing_filter.clear();
                        cx.notify();
                    });
                    search_input.update(cx, |input, cx| {
                        input.set_value("", window, cx);
                    });
                    for st in [&facets.exit, &facets.duration, &facets.status] {
                        st.update(cx, |st, cx| {
                            st.set_selected_index(None, window, cx);
                        });
                    }
                });

                let toolbar = rules_toolbar::RulesToolbar {
                    search_input: &self.routing_search_input,
                    facets: vec![
                        rules_toolbar::ToolbarFacet {
                            state: &self.routing_facets.exit,
                            id: "route-filter-exit",
                            placeholder: "Exit",
                            width: 130.,
                        },
                        rules_toolbar::ToolbarFacet {
                            state: &self.routing_facets.duration,
                            id: "route-filter-duration",
                            placeholder: "Duration",
                            width: 104.,
                        },
                        rules_toolbar::ToolbarFacet {
                            state: &self.routing_facets.status,
                            id: "route-filter-status",
                            placeholder: "Status",
                            width: 104.,
                        },
                    ],
                    shown: rules.len(),
                    total: all_rules.len(),
                    active: filter.is_active(),
                    on_clear: on_clear.clone(),
                }
                .render();

                let body: gpui::AnyElement = if all_rules.is_empty() {
                    h_flex()
                        .gap(px(8.))
                        .p(px(10.))
                        .rounded(px(4.))
                        .border_1()
                        .border_color(colors::border())
                        .child(
                            Label::new(
                                "No routing rules yet. Every allowed connection follows \
                                 the default exit below. Add a rule to send an app or a \
                                 destination somewhere else.",
                            )
                            .text_size(px(11.))
                            .text_color(colors::muted()),
                        )
                        .into_any_element()
                } else if rules.is_empty() {
                    // Filters hide every row — keep the table out of the way
                    // and offer the same reset as the toolbar.
                    v_flex()
                        .id("routing-empty")
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .gap(px(8.))
                        .py(px(40.))
                        .child(
                            Label::new("No routing rules match your filters")
                                .text_size(px(12.))
                                .text_color(colors::muted()),
                        )
                        .child(
                            div()
                                .id("routing-empty-clear")
                                .flex()
                                .items_center()
                                .px(px(10.))
                                .py(px(4.))
                                .rounded(px(4.))
                                .border_1()
                                .border_color(colors::primary())
                                .text_color(colors::primary())
                                .text_size(px(10.))
                                .font_weight(gpui::FontWeight::BOLD)
                                .cursor_pointer()
                                .child("CLEAR FILTERS")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    cx.update_entity(&this.state, |s, cx| {
                                        s.routing_filter.clear();
                                        cx.notify();
                                    });
                                    this.routing_search_input.update(cx, |input, cx| {
                                        input.set_value("", window, cx);
                                    });
                                    let facets = this.routing_facets.clone();
                                    for st in [&facets.exit, &facets.duration, &facets.status] {
                                        st.update(cx, |st, cx| {
                                            st.set_selected_index(None, window, cx);
                                        });
                                    }
                                })),
                        )
                        .into_any_element()
                } else {
                    div()
                        .flex_1()
                        .min_h(px(120.))
                        .child(
                            gpui_component::table::DataTable::new(&self.routing_table)
                                .stripe(true)
                                .bordered(true),
                        )
                        .into_any_element()
                };

                let mut col = v_flex()
                    .id("routing-tab")
                    .flex_1()
                    .min_h_0()
                    .gap(px(8.))
                    .child(
                        h_flex()
                            .justify_between()
                            .items_center()
                            .child(
                                Label::new("ROUTING RULES")
                                    .text_size(px(12.))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(colors::text()),
                            )
                            .child(
                                Label::new(format!(
                                    "first match wins · {} {}",
                                    all_rules.len(),
                                    if all_rules.len() == 1 {
                                        "rule"
                                    } else {
                                        "rules"
                                    }
                                ))
                                .text_size(px(10.))
                                .text_color(colors::muted()),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap(px(6.))
                            .items_center()
                            .child(
                                Label::new("i")
                                    .text_size(px(11.))
                                    .text_color(colors::primary()),
                            )
                            .child(
                                Label::new(
                                    "Routing rules pick the exit for connections that were \
                                     already allowed. They never allow or deny anything.",
                                )
                                .text_size(px(11.))
                                .text_color(colors::muted()),
                            ),
                    )
                    .child(toolbar)
                    .child(body);

                for msg in missing_sets.iter().take(3) {
                    col = col.child(
                        h_flex().gap(px(6.)).items_center().child(
                            Label::new(format!(
                                "{msg}. That routing rule matches nothing and traffic \
                                     falls through to the next rule or the default exit."
                            ))
                            .text_size(px(11.))
                            .text_color(colors::error()),
                        ),
                    );
                }

                // Pinned default exit row: system route + each named egress.
                col = col.child(routing_default_row(
                    &egresses,
                    &proxies,
                    default_id.as_deref(),
                    &socket,
                    self.state.downgrade(),
                ));

                col = col.child(
                    h_flex()
                        .items_start()
                        .gap(px(8.))
                        .p(px(8.))
                        .rounded(px(4.))
                        .border_1()
                        .border_color(colors::green_dim())
                        .child(
                            Label::new("IF ALLOWED")
                                .text_size(px(10.))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(colors::muted()),
                        )
                        .child(
                            div().flex_1().min_w_0().child(
                                Label::new(summary)
                                    .text_size(px(11.))
                                    .text_color(colors::text()),
                            ),
                        ),
                );
                col.into_any_element()
            }
            SettingsTab::Explain => {
                let (res, err, egresses, rule_sets) = {
                    let st = self.state.read(cx);
                    (
                        st.explain_result.clone(),
                        st.explain_error.clone(),
                        st.egresses.clone(),
                        st.rule_sets.clone(),
                    )
                };
                let app_input = self.explain_app_input.clone();
                let dest_input = self.explain_dest_input.clone();
                explain_panel(
                    res.as_ref(),
                    err.as_deref(),
                    &app_input,
                    &dest_input,
                    &egresses,
                    &rule_sets,
                    cx.listener(|this, _, window, cx| this.run_explain(window, cx)),
                    cx.listener(|this, _, window, cx| {
                        // Example chips fill both fields and run.
                        this.explain_app_input.update(cx, |input, cx| {
                            input.set_value("firefox", window, cx);
                        });
                        this.explain_dest_input.update(cx, |input, cx| {
                            input.set_value("accounts.google.com", window, cx);
                        });
                        this.run_explain(window, cx);
                    }),
                )
            }
            SettingsTab::Egress => gpui_component::table::DataTable::new(&self.egress_table)
                .stripe(true)
                .bordered(true)
                .into_any_element(),
            SettingsTab::Targets => gpui_component::table::DataTable::new(&self.targets_table)
                .stripe(true)
                .bordered(true)
                .into_any_element(),
            SettingsTab::Proxies => gpui_component::table::DataTable::new(&self.proxy_table)
                .stripe(true)
                .bordered(true)
                .into_any_element(),
            SettingsTab::RuleSets => {
                let (rows, geoip_filter, geosite_filter) = {
                    let st = self.state.read(cx);
                    (
                        st.rule_sets.clone(),
                        st.catalog_filter_geoip.clone(),
                        st.catalog_filter_geosite.clone(),
                    )
                };
                let weak = self.state.downgrade();
                let (geoip_catalog, geosite_catalog, loading_geoip, loading_geosite) = {
                    let st = self.state.read(cx);
                    (
                        st.catalog_geoip.clone(),
                        st.catalog_geosite.clone(),
                        st.catalog_loading_geoip,
                        st.catalog_loading_geosite,
                    )
                };
                v_flex()
                    .id("settings-rule-sets")
                    .flex_1()
                    .min_h_0()
                    .gap(px(8.))
                    .p(px(12.))
                    .overflow_y_scrollbar()
                    .child(rule_sets_tab::rule_sets_callout())
                    .child(
                        Label::new(format!(
                            "IMPORTED · {} {}",
                            rows.len(),
                            if rows.len() == 1 { "set" } else { "sets" }
                        ))
                        .text_size(px(11.))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(colors::text()),
                    )
                    .child(rule_sets_tab::imported_sets_section(&rows, weak.clone()))
                    .child(
                        Label::new("AVAILABLE FROM V2FLY")
                            .text_size(px(11.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(colors::text()),
                    )
                    .child(rule_sets_tab::catalog_source_section(
                        core_types::RuleSetFormat::Geoip,
                        geoip_catalog.as_ref(),
                        loading_geoip,
                        &rows,
                        &self.catalog_geoip_filter,
                        &geoip_filter,
                        weak.clone(),
                    ))
                    .child(rule_sets_tab::catalog_source_section(
                        core_types::RuleSetFormat::Geosite,
                        geosite_catalog.as_ref(),
                        loading_geosite,
                        &rows,
                        &self.catalog_geosite_filter,
                        &geosite_filter,
                        weak,
                    ))
                    .into_any_element()
            }
            SettingsTab::General => {
                let lookup_toggle = Switch::new("network-lookup-toggle")
                    .checked(preferences.network_lookup)
                    .label("Look up the network that owns an IP address")
                    .on_click(cx.listener(|this, checked, _, cx| {
                        let enabled = *checked;
                        cx.update_entity(&this.state, |s, cx| {
                            s.preferences.network_lookup = enabled;
                            match s.preferences.save() {
                                Ok(()) => s.status = None,
                                Err(e) => {
                                    s.status = Some(format!("Could not save preferences: {e}"))
                                }
                            }
                            cx.notify();
                        });
                    }));

                v_flex()
                    .id("settings-general")
                    .flex_1()
                    .gap(px(12.))
                    .p(px(12.))
                    .child(
                        Label::new("Network lookup")
                            .text_size(px(13.))
                            .font_weight(gpui::FontWeight::SEMIBOLD),
                    )
                    .child(
                        Label::new(
                            "For an IP-only destination, Netkeep can ask the registry (RDAP) \
                             which network block owns that address. The dialog then offers \
                             the whole block as one rule instead of a single IP.",
                        )
                        .text_size(px(11.))
                        .text_color(colors::muted()),
                    )
                    .child(lookup_toggle)
                    .child(
                        Label::new(
                            "The lookup sends the destination IP address to rdap.org. It is \
                             off by default, and a failed or slow lookup never delays the \
                             decision dialog.",
                        )
                        .text_size(px(11.))
                        .text_color(colors::muted()),
                    )
                    .into_any_element()
            }
        };

        // Add button for all tabs
        let add_button: Option<gpui::AnyElement> = match active_tab {
            SettingsTab::Rules => Some(
                div()
                    .id(gpui::ElementId::Name("add-rule-btn".into()))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .bg(colors::primary())
                    .text_color(colors::bg())
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(4.))
                    .cursor_pointer()
                    .text_size(px(10.))
                    .font_weight(gpui::FontWeight::BOLD)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_rule_form_dialog(None, window, cx);
                    }))
                    .child("+ ADD RULE")
                    .into_any_element(),
            ),
            SettingsTab::Egress => Some(
                div()
                    .id(gpui::ElementId::Name("add-egress-btn".into()))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .bg(colors::primary())
                    .text_color(colors::bg())
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(4.))
                    .cursor_pointer()
                    .text_size(px(10.))
                    .font_weight(gpui::FontWeight::BOLD)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_egress_form_dialog(None, window, cx);
                    }))
                    .child("+ ADD EGRESS")
                    .into_any_element(),
            ),
            SettingsTab::Proxies => Some(
                div()
                    .id(gpui::ElementId::Name("add-proxy-btn".into()))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .bg(colors::primary())
                    .text_color(colors::bg())
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(4.))
                    .cursor_pointer()
                    .text_size(px(10.))
                    .font_weight(gpui::FontWeight::BOLD)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_proxy_form_dialog(None, window, cx);
                    }))
                    .child("+ ADD PROXY")
                    .into_any_element(),
            ),
            SettingsTab::Routing => Some(
                div()
                    .id(gpui::ElementId::Name("add-route-rule-btn".into()))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .bg(colors::primary())
                    .text_color(colors::bg())
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(4.))
                    .cursor_pointer()
                    .text_size(px(10.))
                    .font_weight(gpui::FontWeight::BOLD)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_routing_form_dialog(None, window, cx);
                    }))
                    .child("+ ADD ROUTING RULE")
                    .into_any_element(),
            ),
            SettingsTab::Explain
            | SettingsTab::Targets
            | SettingsTab::RuleSets
            | SettingsTab::General => None,
        };

        let status_el: Option<gpui::AnyElement> = status.map(|msg| {
            div()
                .w_full()
                .px(px(16.))
                .py(px(8.))
                .bg(colors::surface_container())
                .text_color(colors::error())
                .text_size(px(12.))
                .child(msg)
                .into_any_element()
        });

        let footer_el: Option<gpui::AnyElement> = add_button.map(|btn| {
            div()
                .px(px(12.))
                .py(px(8.))
                .border_t_1()
                .border_color(colors::border())
                .bg(colors::surface_container_high())
                .child(btn)
                .into_any_element()
        });

        v_flex()
            .size_full()
            .bg(colors::bg())
            .text_color(colors::text())
            // Title bar with drag, close button, icon, title, and refresh
            .child(
                TitleBar::new()
                    .on_close_window(|_, window, _| {
                        window.remove_window();
                    })
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .text_color(colors::primary())
                                    .child("⚙"),
                            )
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_size(px(13.))
                                    .child("Settings"),
                            )
                            .child(
                                div()
                                    .id(gpui::ElementId::Name("settings-refresh".into()))
                                    .text_size(px(11.))
                                    .text_color(colors::primary())
                                    .cursor_pointer()
                                    .px(px(6.))
                                    .py(px(2.))
                                    .rounded(px(3.))
                                    .border_1()
                                    .border_color(colors::border())
                                    .on_click({
                                        let weak_refresh = weak_refresh.clone();
                                        let socket_for_refresh = socket_for_refresh.clone();
                                        move |_, _, cx| {
                                            let wr = weak_refresh.clone();
                                            let sp = socket_for_refresh.clone();
                                            cx.spawn(async move |cx| {
                                                fetch_and_apply(wr, &sp, cx).await;
                                            })
                                            .detach();
                                        }
                                    })
                                    .child("Refresh"),
                            ),
                    ),
            )
            // Tab bar
            .child(tab_bar)
            // Status message
            .children(status_el)
            // Table content (flex-1 to fill remaining space)
            .child(
                v_flex()
                    .flex_1()
                    .px(px(12.))
                    .py(px(8.))
                    .child(table_content),
            )
            // Footer with add button
            .children(footer_el)
            // Dialog layer — must be rendered here or dialogs never appear
            .children(gpui_component::Root::render_dialog_layer(window, cx))
            .into_any_element()
    }
}

/// Pinned default exit row under the routing table: the choice applied to
/// every allowed connection no routing rule matched. `System route` (`None`)
/// leaves the exit to the OS routing table.
fn routing_default_row(
    egresses: &[Egress],
    proxies: &[ProxyConfig],
    default_id: Option<&str>,
    socket_path: &str,
    state_weak: gpui::WeakEntity<SettingsState>,
) -> gpui::AnyElement {
    let mut choices: Vec<(Option<String>, String)> = vec![(None, "System route".to_string())];
    choices.extend(egresses.iter().filter(|e| !e.is_system_default).map(|e| {
        (
            Some(e.id.clone()),
            routing_tab::egress_option_label(e, proxies),
        )
    }));
    let chips: Vec<gpui::AnyElement> = choices
        .iter()
        .map(|(id, label)| {
            let selected = default_id == id.as_deref();
            let color = if selected {
                colors::primary()
            } else {
                colors::muted()
            };
            let id_c = id.clone();
            let sock = socket_path.to_string();
            let sw = state_weak.clone();
            let chip_id = format!("default-exit-{}", id.as_deref().unwrap_or("system"));
            div()
                .id(gpui::ElementId::Name(chip_id.into()))
                .flex()
                .items_center()
                .px(px(8.))
                .py(px(4.))
                .rounded(px(4.))
                .border_1()
                .border_color(color)
                .text_color(color)
                .text_size(px(11.))
                .cursor_pointer()
                .on_click(move |_, _, cx| {
                    let id_c = id_c.clone();
                    let sock = sock.clone();
                    let sw = sw.clone();
                    cx.spawn(async move |cx| {
                        let egress_for_req = id_c.clone();
                        let res = cx
                            .background_executor()
                            .spawn(async move {
                                daemon::send_request(
                                    &sock,
                                    &ControlRequest::SetDefaultRoute {
                                        egress_id: egress_for_req,
                                    },
                                )
                            })
                            .await;
                        if let Some(st) = sw.upgrade() {
                            cx.update_entity(&st, |s: &mut SettingsState, cx| {
                                match res {
                                    Ok(ControlResponse::Ok) => {
                                        s.default_egress_id = id_c.clone();
                                        s.status = None;
                                    }
                                    Ok(ControlResponse::Error(msg)) => {
                                        s.status =
                                            Some(format!("Could not set default exit: {msg}"));
                                    }
                                    Err(e) => {
                                        s.status = Some(format!("Could not set default exit: {e}"));
                                    }
                                    _ => {
                                        s.status = Some("unexpected response from daemon".into());
                                    }
                                }
                                cx.notify();
                            });
                        }
                    })
                    .detach();
                })
                .child(label.clone())
                .into_any_element()
        })
        .collect();

    let current = match default_id {
        Some(id) => egresses
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.name.clone())
            .unwrap_or_else(|| format!("{id} (missing)")),
        None => "System route".to_string(),
    };

    v_flex()
        .id("routing-default-row")
        .gap(px(6.))
        .p(px(8.))
        .rounded(px(4.))
        .border_1()
        .border_color(colors::primary_container())
        .child(
            h_flex()
                .gap(px(8.))
                .items_center()
                .child(
                    Label::new("DEFAULT EXIT")
                        .text_size(px(10.))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(colors::primary()),
                )
                .child(
                    Label::new("any app · everything else")
                        .text_size(px(11.))
                        .text_color(colors::muted()),
                )
                .child(div().flex_1())
                .child(
                    Label::new(format!("→ {current}"))
                        .text_size(px(11.))
                        .text_color(colors::text()),
                ),
        )
        .child(h_flex().gap(px(4.)).flex_wrap().children(chips))
        .into_any_element()
}

/// Explain tab: inputs (app + destination) and the daemon's answer, laid out
/// as Access → Routing → one-line result. The answer comes from
/// `ControlRequest::Explain`, the same code path live traffic uses.
#[allow(clippy::too_many_arguments)]
fn explain_panel(
    result: Option<&control_api::ExplainResult>,
    error: Option<&str>,
    app_input: &Entity<InputState>,
    dest_input: &Entity<InputState>,
    egresses: &[Egress],
    rule_sets: &[control_api::RuleSetStatusRecord],
    on_run: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
    on_example: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> gpui::AnyElement {
    let mut col = v_flex()
        .id("explain-panel")
        .gap(px(10.))
        .child(
            h_flex()
                .justify_between()
                .items_center()
                .child(
                    Label::new("EXPLAIN A CONNECTION")
                        .text_size(px(12.))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(colors::text()),
                )
                .child(
                    Label::new("asks the daemon — same code path as live traffic")
                        .text_size(px(10.))
                        .text_color(colors::muted()),
                ),
        )
        .child(
            v_flex()
                .gap(px(8.))
                .p(px(10.))
                .rounded(px(4.))
                .border_1()
                .border_color(colors::border())
                .bg(colors::surface())
                .child(
                    h_flex()
                        .gap(px(8.))
                        .items_end()
                        .child(
                            v_flex()
                                .w(px(170.))
                                .gap(px(4.))
                                .child(field_label("APP"))
                                .child(Input::new(app_input)),
                        )
                        .child(
                            v_flex()
                                .flex_1()
                                .gap(px(4.))
                                .child(field_label("DESTINATION — DOMAIN OR IP"))
                                .child(Input::new(dest_input)),
                        )
                        .child(
                            div()
                                .id("explain-run-btn")
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .px(px(12.))
                                .py(px(6.))
                                .rounded(px(4.))
                                .bg(colors::primary())
                                .text_color(colors::on_primary())
                                .text_size(px(11.))
                                .font_weight(gpui::FontWeight::BOLD)
                                .cursor_pointer()
                                .on_click(on_run)
                                .child("EXPLAIN"),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(6.))
                        .items_center()
                        .child(
                            Label::new("TRY")
                                .text_size(px(10.))
                                .text_color(colors::muted()),
                        )
                        .child(
                            div()
                                .id("explain-example")
                                .px(px(8.))
                                .py(px(3.))
                                .rounded(px(10.))
                                .border_1()
                                .border_color(colors::border())
                                .text_size(px(11.))
                                .text_color(colors::muted())
                                .cursor_pointer()
                                .on_click(on_example)
                                .child("firefox → accounts.google.com"),
                        ),
                ),
        );

    if let Some(err) = error {
        col = col.child(
            div()
                .p(px(10.))
                .rounded(px(4.))
                .border_1()
                .border_color(colors::error())
                .child(
                    Label::new(err.to_string())
                        .text_size(px(11.))
                        .text_color(colors::error()),
                ),
        );
    }

    if let Some(r) = result {
        // ── Stage 1: Access ──────────────────────────────────────────────
        let (action_label, action_color) = match r.access.action {
            RuleAction::Allow => ("ALLOW", colors::green()),
            RuleAction::Deny => ("DENY", colors::error()),
            RuleAction::Ask => ("ASK", colors::orange()),
        };
        let mut access_col = v_flex()
            .gap(px(6.))
            .p(px(10.))
            .rounded(px(4.))
            .border_1()
            .border_color(colors::border())
            .bg(colors::surface())
            .child(
                h_flex()
                    .gap(px(8.))
                    .items_center()
                    .child(
                        Label::new("1 · ACCESS")
                            .text_size(px(10.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(colors::muted()),
                    )
                    .child(div().flex_1())
                    .child(
                        Label::new(action_label)
                            .text_size(px(16.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(action_color),
                    ),
            )
            .child(match &r.access.rule_id {
                Some(id) => Label::new(format!("Matched access rule {id} → {}", action_label))
                    .text_size(px(12.))
                    .text_color(colors::text()),
                None => Label::new(format!(
                    "No access rule matched → default access: {}",
                    match r.access.action {
                        RuleAction::Allow => "Allow",
                        RuleAction::Deny => "Deny",
                        RuleAction::Ask => "Ask",
                    }
                ))
                .text_size(px(12.))
                .text_color(colors::text()),
            });

        if !r.access_checks.is_empty() {
            access_col = access_col.child(
                Label::new("RULES CHECKED IN ORDER")
                    .text_size(px(9.))
                    .text_color(colors::muted()),
            );
            for (ix, check) in r.access_checks.iter().enumerate() {
                let action_text = match check.action {
                    RuleAction::Allow => "ALLOW",
                    RuleAction::Deny => "DENY",
                    RuleAction::Ask => "ASK",
                };
                let why = if check.matched {
                    if check.set_unavailable {
                        "matched — rule set unavailable → DENY (fail closed)".to_string()
                    } else {
                        "matched".to_string()
                    }
                } else {
                    check
                        .reason
                        .clone()
                        .unwrap_or_else(|| "matched below a higher-priority rule".to_string())
                };
                access_col =
                    access_col.child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .when(check.matched, |el| el.bg(colors::surface_container_high()))
                            .px(px(4.))
                            .py(px(2.))
                            .rounded(px(3.))
                            .child(
                                Label::new(format!("#{}", ix + 1))
                                    .text_size(px(10.))
                                    .text_color(colors::muted()),
                            )
                            .child(
                                Label::new(check.rule_id.clone())
                                    .text_size(px(10.))
                                    .text_color(colors::muted()),
                            )
                            .child(Label::new(action_text).text_size(px(10.)).text_color(
                                if check.matched {
                                    action_color
                                } else {
                                    colors::muted()
                                },
                            ))
                            .child(Label::new(why).text_size(px(10.)).text_color(
                                if check.matched {
                                    colors::primary()
                                } else {
                                    colors::muted()
                                },
                            )),
                    );
            }
        }
        if r.access.is_default {
            access_col = access_col.child(
                h_flex()
                    .gap(px(8.))
                    .px(px(4.))
                    .py(px(2.))
                    .child(
                        Label::new("—")
                            .text_size(px(10.))
                            .text_color(colors::muted()),
                    )
                    .child(
                        Label::new("default")
                            .text_size(px(10.))
                            .text_color(colors::muted()),
                    )
                    .child(
                        Label::new(format!("no rule matched → {action_label}"))
                            .text_size(px(10.))
                            .text_color(colors::primary()),
                    ),
            );
        }
        col = col.child(access_col);

        // ── Stage 2: Routing ─────────────────────────────────────────────
        let denied = r.access.action == RuleAction::Deny;
        let connector = if denied {
            "NOT CONSULTED — CONNECTION DENIED"
        } else if r.access.action == RuleAction::Ask {
            "IF ALLOWED, ROUTING RETURNS"
        } else {
            "ALLOWED → ROUTING RETURNS"
        };
        col = col.child(
            h_flex()
                .gap(px(8.))
                .items_center()
                .child(div().flex_1().h(px(1.)).bg(colors::border()))
                .child(
                    Label::new(connector)
                        .text_size(px(9.))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(colors::muted()),
                )
                .child(div().flex_1().h(px(1.)).bg(colors::border())),
        );

        let mut routing_col = v_flex()
            .gap(px(6.))
            .p(px(10.))
            .rounded(px(4.))
            .border_1()
            .border_color(colors::border())
            .bg(colors::surface())
            .when(denied, |el| el.opacity(0.6))
            .child(
                h_flex()
                    .gap(px(8.))
                    .items_center()
                    .child(
                        Label::new("2 · ROUTING")
                            .text_size(px(10.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(colors::muted()),
                    )
                    .child(div().flex_1())
                    .child(match &r.routing {
                        Some(routing) => {
                            let exit_name = routing
                                .egress_name
                                .clone()
                                .or_else(|| routing.egress_id.clone())
                                .unwrap_or_else(|| "System route".to_string());
                            let (badge_text, badge_color) = if routing.egress_missing {
                                ("MISSING", colors::error())
                            } else if routing.no_available_target {
                                ("NO TARGET", colors::error())
                            } else if routing.egress_id.is_some() {
                                ("UP", colors::green())
                            } else {
                                ("SYSTEM", colors::muted())
                            };
                            h_flex()
                                .gap(px(6.))
                                .items_center()
                                .child(
                                    Label::new(exit_name)
                                        .text_size(px(14.))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(colors::primary()),
                                )
                                .child(table_badge(badge_text, badge_color))
                                .into_any_element()
                        }
                        None => {
                            if denied {
                                Label::new("no exit")
                                    .text_size(px(11.))
                                    .text_color(colors::muted())
                                    .into_any_element()
                            } else {
                                Label::new("not consulted")
                                    .text_size(px(11.))
                                    .text_color(colors::muted())
                                    .into_any_element()
                            }
                        }
                    }),
            );

        if denied {
            routing_col = routing_col.child(
                Label::new(
                    "Access said Deny, so routing rules are never evaluated. This connection \
                     is dropped.",
                )
                .text_size(px(11.))
                .text_color(colors::muted()),
            );
        } else if let Some(routing) = &r.routing {
            let exit_name = routing
                .egress_name
                .clone()
                .or_else(|| routing.egress_id.clone())
                .unwrap_or_else(|| "System route".to_string());
            let matched_line = match &routing.rule_id {
                Some(id) => format!("Matched routing rule {id} → {exit_name}"),
                None => format!("No routing rule matched → default exit: {exit_name}"),
            };
            routing_col = routing_col.child(
                Label::new(matched_line)
                    .text_size(px(12.))
                    .text_color(colors::text()),
            );
            if let Some(target) = &routing.target {
                routing_col = routing_col.child(
                    Label::new(format!(
                        "This connection uses: {}",
                        helpers::route_summary(target)
                    ))
                    .text_size(px(10.))
                    .text_color(colors::muted()),
                );
            }
            if routing.egress_missing {
                routing_col = routing_col.child(
                    Label::new("The exit no longer exists — the connection is dropped.")
                        .text_size(px(11.))
                        .text_color(colors::error()),
                );
            } else if routing.no_available_target {
                routing_col = routing_col.child(
                    Label::new(
                        "The exit has no available target right now — the connection is dropped.",
                    )
                    .text_size(px(11.))
                    .text_color(colors::error()),
                );
            }
            // Skipped rules with a missing/corrupt set stand out.
            for check in r.route_checks.iter().filter(|c| !c.matched) {
                if let Some(reason) = &check.reason {
                    if reason.starts_with("set ") {
                        let egress_name = egresses
                            .iter()
                            .find(|e| e.id == check.egress_id)
                            .map(|e| e.name.clone())
                            .unwrap_or_else(|| check.egress_id.clone());
                        routing_col = routing_col.child(
                            Label::new(format!(
                                "Rule {} (→ {egress_name}) was skipped: {reason}. It matches \
                                 nothing until the set is imported or reloaded.",
                                check.rule_id
                            ))
                            .text_size(px(10.))
                            .text_color(colors::error()),
                        );
                    }
                }
            }
            if !r.route_checks.is_empty() {
                routing_col = routing_col.child(
                    Label::new("RULES CHECKED IN ORDER")
                        .text_size(px(9.))
                        .text_color(colors::muted()),
                );
                for (ix, check) in r.route_checks.iter().enumerate() {
                    let egress_name = egresses
                        .iter()
                        .find(|e| e.id == check.egress_id)
                        .map(|e| e.name.clone())
                        .unwrap_or_else(|| check.egress_id.clone());
                    let why = if check.matched {
                        "matched".to_string()
                    } else {
                        check
                            .reason
                            .clone()
                            .unwrap_or_else(|| "matched below a higher-priority rule".to_string())
                    };
                    routing_col = routing_col.child(
                        h_flex()
                            .gap(px(8.))
                            .items_center()
                            .when(check.matched, |el| el.bg(colors::surface_container_high()))
                            .px(px(4.))
                            .py(px(2.))
                            .rounded(px(3.))
                            .child(
                                Label::new(format!("#{}", ix + 1))
                                    .text_size(px(10.))
                                    .text_color(colors::muted()),
                            )
                            .child(
                                Label::new(check.rule_id.clone())
                                    .text_size(px(10.))
                                    .text_color(colors::muted()),
                            )
                            .child(
                                Label::new(format!("→ {egress_name}"))
                                    .text_size(px(10.))
                                    .text_color(if check.matched {
                                        colors::primary()
                                    } else {
                                        colors::muted()
                                    }),
                            )
                            .child(Label::new(why).text_size(px(10.)).text_color(
                                if check.matched {
                                    colors::primary()
                                } else {
                                    colors::muted()
                                },
                            )),
                    );
                }
            }
            if routing.rule_id.is_none() {
                routing_col = routing_col.child(
                    h_flex()
                        .gap(px(8.))
                        .px(px(4.))
                        .py(px(2.))
                        .child(
                            Label::new("—")
                                .text_size(px(10.))
                                .text_color(colors::muted()),
                        )
                        .child(
                            Label::new("default")
                                .text_size(px(10.))
                                .text_color(colors::muted()),
                        )
                        .child(
                            Label::new(format!("no rule matched → {exit_name}"))
                                .text_size(px(10.))
                                .text_color(colors::primary()),
                        ),
                );
            }
        }
        col = col.child(routing_col);

        // Mention imported sets that are not loaded so the user can jump to
        // the Rule sets tab; shown only when the answer did not already
        // explain a skipped set rule.
        let broken_sets: Vec<String> = rule_sets
            .iter()
            .filter(|row| row.status != "loaded")
            .map(|row| format!("{} ({})", row.meta.id, row.status))
            .collect();
        if !broken_sets.is_empty() && !denied {
            col = col.child(
                Label::new(format!(
                    "Unavailable rule sets: {}. Rules that name them match nothing.",
                    broken_sets.join(", ")
                ))
                .text_size(px(10.))
                .text_color(colors::muted()),
            );
        }

        // ── Final result ─────────────────────────────────────────────────
        let final_color = if denied {
            colors::error()
        } else if r.access.action == RuleAction::Ask {
            colors::orange()
        } else {
            colors::green()
        };
        col = col.child(
            h_flex()
                .gap(px(8.))
                .items_center()
                .p(px(10.))
                .rounded(px(4.))
                .border_1()
                .border_color(final_color)
                .child(
                    Label::new(r.summary.clone())
                        .text_size(px(13.))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(final_color),
                ),
        );
    }

    v_flex()
        .id("explain-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scrollbar()
        .child(col)
        .into_any_element()
}
