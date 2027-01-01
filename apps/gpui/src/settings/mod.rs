//! Settings window (opened from the tray menu).
//!
//! Uses gpui-component `Table` (DataTable) for each tab and `Dialog` for
//! editing/viewing details of egress and proxy items.

mod egress_form;
mod egress_tab;
mod helpers;
mod proxies_tab;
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
use crate::preferences::Preferences;

use egress_tab::EgressDelegate;
use proxies_tab::ProxiesDelegate;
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
        "Route" => Some(ActionFilter::Route),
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

// ── Tab enum ───────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
pub enum SettingsTab {
    Rules,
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

    /// Rules table filter state — survives tab switches, resets on restart.
    pub rules_filter: rules_filter::RulesFilter,
    /// Set by Test button in proxy table rows; drained by SettingsApp observer.
    pub proxy_test_request: Option<ProxyConfig>,
    /// Set by Test button in egress table rows; drained by SettingsApp observer.
    pub egress_test_request: Option<Egress>,
    /// Set by Test button in the Targets tab; drained by SettingsApp observer.
    pub target_test_request: Option<core_types::RouteTarget>,
    /// GUI-only preferences (not daemon policy), loaded once at window open.
    pub preferences: Preferences,
}

impl SettingsState {
    pub fn new(socket_path: String) -> Self {
        Self {
            rules: Vec::new(),
            rules_filter: rules_filter::RulesFilter::default(),
            egresses: Vec::new(),
            proxies: Vec::new(),
            rule_sets: Vec::new(),
            status: None,
            load_generation: 0,
            socket_path,
            active_tab: SettingsTab::Rules,
            egress_edit_request: None,
            proxy_edit_request: None,
            rule_edit_request: None,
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
    /// Egress (id, name) snapshot the Route select was last built from;
    /// items are only rebuilt when this changes.
    route_items_key: Vec<(String, String)>,
    rules_table: Entity<TableState<RulesDelegate>>,
    egress_table: Entity<TableState<EgressDelegate>>,
    targets_table: Entity<TableState<TargetsDelegate>>,
    proxy_table: Entity<TableState<ProxiesDelegate>>,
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
                    facet_items(&["Any", "Allow", "Deny", "Ask", "Route"]),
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
            route: cx.new(|cx| SelectState::new(vec!["Any".into()], None, window, cx)),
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
        subscriptions.push(cx.subscribe_in(
            &rules_facets.route,
            window,
            |this, _, event: &SelectEvent<Vec<String>>, _, cx| {
                if let SelectEvent::Confirm(Some(label)) = event {
                    let label = label.clone();
                    cx.update_entity(&this.state, |s, cx| {
                        s.rules_filter.route = match label.as_str() {
                            "Any" => None,
                            "Unrouted" => Some(rules_filter::RouteFilter::Unrouted),
                            name => s
                                .egresses
                                .iter()
                                .find(|e| e.name == name)
                                .map(|e| rules_filter::RouteFilter::Egress(e.id.clone())),
                        };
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

        // Subscribe to table events (double-click opens dialog)
        subscriptions.push(cx.subscribe_in(&rules_table, window, Self::on_rules_table_event));
        subscriptions.push(cx.subscribe_in(&egress_table, window, Self::on_egress_table_event));
        subscriptions.push(cx.subscribe_in(&proxy_table, window, Self::on_proxy_table_event));

        // Observe state changes: refresh tables, handle edit requests, re-render.
        // Note: do NOT call cx.notify() when clearing request fields — that would re-trigger this observer.
        cx.observe_in(&state, window, |this, _, window, cx| {
            this.sync_tables(cx);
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

        // Initial fetch
        let weak_refresh = weak.clone();
        let socket_for_refresh = socket_path.clone();
        cx.spawn(async move |_this, cx| {
            fetch_and_apply(weak_refresh, &socket_for_refresh, cx).await;
        })
        .detach();

        Self {
            state,
            rules_search_input,
            rules_facets,
            route_items_key: Vec::new(),
            rules_table,
            egress_table,
            targets_table,
            proxy_table,
            _subscriptions: subscriptions,
        }
    }

    /// Sync table delegate data from the shared state entity.
    fn sync_tables(&mut self, cx: &mut Context<Self>) {
        let state = self.state.read(cx);
        let rules = state.rules_filter.apply(&state.rules);
        let egresses = state.egresses.clone();
        let proxies = state.proxies.clone();
        let weak = self.state.downgrade();
        let socket = state.socket_path.clone();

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
            table.delegate_mut().egresses = egresses;
            table.delegate_mut().proxies = proxies.clone();
            table.delegate_mut().state_weak = weak.clone();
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
        let init_route = existing
            .as_ref()
            .and_then(|r| r.egress_id.clone())
            .unwrap_or_default();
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
        // Available egresses for the route-target selector (id, display name).
        let available_egresses: Vec<(String, String)> = self
            .state
            .read(cx)
            .egresses
            .iter()
            .map(|e| (e.id.clone(), e.name.clone()))
            .collect();
        // Imported sets available for a RuleSet destination (id + loaded).
        let set_options_c: Vec<(String, bool)> = self
            .state
            .read(cx)
            .rule_sets
            .iter()
            .map(|r| (r.meta.id.clone(), r.status == "loaded"))
            .collect();

        // Interior-mutable route selection — replaces the old free-text InputState.
        let selected_route: Arc<Mutex<String>> = Arc::new(Mutex::new(init_route.clone()));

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
            let (ac_allow, ac_deny, ac_ask, ac_route) = match cur_action {
                RuleAction::Allow => (
                    colors::green(),
                    colors::muted(),
                    colors::muted(),
                    colors::muted(),
                ),
                RuleAction::Deny => (
                    colors::muted(),
                    colors::error(),
                    colors::muted(),
                    colors::muted(),
                ),
                RuleAction::Ask => (
                    colors::muted(),
                    colors::muted(),
                    colors::orange(),
                    colors::muted(),
                ),
                RuleAction::Route => (
                    colors::muted(),
                    colors::muted(),
                    colors::muted(),
                    colors::primary(),
                ),
            };
            let is_route_action = matches!(cur_action, RuleAction::Route);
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
            let route_ok = selected_route.clone();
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
                    let route_raw = route_ok.lock().unwrap().clone();
                    let (action, egress_id) = if action == RuleAction::Route {
                        if route_raw.is_empty() {
                            (RuleAction::Allow, None)
                        } else {
                            (RuleAction::Route, Some(route_raw))
                        }
                    } else {
                        (action, None)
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
                        egress_id,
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
            let act_route = selected_action.clone();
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
                                    }))
                                    .child(proto_btn(
                                        "ROUTE",
                                        ac_route,
                                        ac_route,
                                        move |_, _, _| {
                                            *act_route.lock().unwrap() = RuleAction::Route;
                                        },
                                    )),
                            ),
                        )
                        // Route target egress selector — shown only when action is ROUTE
                        .when(is_route_action, |el| {
                            let cur_route = selected_route.lock().unwrap().clone();
                            let route_arc = selected_route.clone();
                            let egress_btns: Vec<gpui::AnyElement> = available_egresses
                                .iter()
                                .map(|(eid, ename)| {
                                    let is_sel = cur_route == *eid;
                                    let color = if is_sel {
                                        colors::primary()
                                    } else {
                                        colors::muted()
                                    };
                                    let eid_c = eid.clone();
                                    let rt = route_arc.clone();
                                    div()
                                        .id(gpui::ElementId::Name(format!("eg-sel-{eid_c}").into()))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .px(px(10.))
                                        .py(px(5.))
                                        .rounded(px(4.))
                                        .border_1()
                                        .border_color(color)
                                        .text_color(color)
                                        .text_size(px(10.))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .cursor_pointer()
                                        .on_click(move |_, _, _| {
                                            *rt.lock().unwrap() = eid_c.clone();
                                        })
                                        .child(ename.clone())
                                        .into_any_element()
                                })
                                .collect();
                            if egress_btns.is_empty() {
                                el.child(
                                    div().text_color(colors::muted()).text_size(px(11.)).child(
                                        "No egresses configured — add one in the Egress tab.",
                                    ),
                                )
                            } else {
                                el.child(
                                    v_flex().gap(px(4.)).child(field_label("ROUTE VIA")).child(
                                        div().flex().flex_wrap().gap(px(6.)).children(egress_btns),
                                    ),
                                )
                            }
                        })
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
                                        "No rule sets imported. Run `netkeep-cli ruleset \
                                         update --kind geoip|geosite --name <id> --file <path>`.",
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

    // ── Render ─────────────────────────────────────────────────────────────
}

/// Read-only list of imported rule sets for the Settings → Rule sets tab.
fn rule_sets_list(rows: &[control_api::RuleSetStatusRecord]) -> gpui::AnyElement {
    if rows.is_empty() {
        return Label::new("No rule sets imported yet.")
            .text_size(px(12.))
            .text_color(colors::muted())
            .into_any_element();
    }
    let mut list = v_flex().gap(px(4.));
    for row in rows {
        let digest: String = row.meta.digest.chars().take(12).collect();
        let status_color = match row.status.as_str() {
            "loaded" => colors::primary(),
            _ => colors::error(),
        };
        let detail = row
            .detail
            .clone()
            .map(|d| format!(" — {d}"))
            .unwrap_or_default();
        list = list.child(
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .child(Label::new(row.meta.id.clone()).text_size(px(12.)))
                .child(
                    Label::new(format!(
                        "{} · {} entries",
                        row.meta.format.as_str(),
                        row.meta.entry_count
                    ))
                    .text_size(px(11.))
                    .text_color(colors::muted()),
                )
                .child(
                    Label::new(format!("digest {digest}"))
                        .text_size(px(11.))
                        .text_color(colors::muted()),
                )
                .child(
                    Label::new(format!(
                        "updated {} · {}{detail}",
                        row.meta.updated_at_secs, row.status
                    ))
                    .text_size(px(11.))
                    .text_color(status_color),
                ),
        );
    }
    list.into_any_element()
}

impl Render for SettingsApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_tables(cx);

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
            SettingsTab::Egress => 1,
            SettingsTab::Targets => 2,
            SettingsTab::Proxies => 3,
            SettingsTab::RuleSets => 4,
            SettingsTab::General => 5,
        };

        let tab_bar = TabBar::new("settings-tabs")
            .selected_index(selected_index)
            .on_click(cx.listener(|this, index: &usize, _, cx| {
                let tab = match index {
                    0 => SettingsTab::Rules,
                    1 => SettingsTab::Egress,
                    2 => SettingsTab::Targets,
                    3 => SettingsTab::Proxies,
                    4 => SettingsTab::RuleSets,
                    _ => SettingsTab::General,
                };
                cx.update_entity(&this.state, |s, cx| {
                    s.active_tab = tab;
                    cx.notify();
                });
            }))
            .child(Tab::new().label("Rules"))
            .child(Tab::new().label("Egress"))
            .child(Tab::new().label("Targets"))
            .child(Tab::new().label("Proxies"))
            .child(Tab::new().label("Rule sets"))
            .child(Tab::new().label("General"));

        // Table content for the active tab
        let table_content = match active_tab {
            SettingsTab::Rules => {
                let (filter, egresses_snapshot): (rules_filter::RulesFilter, Vec<Egress>) = {
                    let s = self.state.read(cx);
                    (s.rules_filter.clone(), s.egresses.clone())
                };
                let egress_names: Vec<String> =
                    egresses_snapshot.iter().map(|e| e.name.clone()).collect();
                let (shown, total) = {
                    let t = &self.state.read(cx).rules;
                    let s = self.state.read(cx).rules_filter.apply(t).len();
                    (s, t.len())
                };
                // Rebuild Route select items only when the egress list
                // actually changes. Selection is NOT touched during render —
                // the SelectState owns it; CLEAR resets it explicitly.
                {
                    let egress_key: Vec<(String, String)> = egresses_snapshot
                        .iter()
                        .map(|e| (e.id.clone(), e.name.clone()))
                        .collect();
                    if self.route_items_key != egress_key {
                        let route_items: Vec<String> = std::iter::once("Any".to_string())
                            .chain(std::iter::once("Unrouted".to_string()))
                            .chain(egress_names)
                            .collect();
                        self.rules_facets.route.update(cx, |st, cx| {
                            st.set_items(route_items, window, cx);
                        });
                        self.route_items_key = egress_key;
                    }
                }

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
                    for st in [
                        &facets.action,
                        &facets.duration,
                        &facets.status,
                        &facets.route,
                    ] {
                        st.update(cx, |st, cx| {
                            st.set_selected_index(None, window, cx);
                        });
                    }
                });

                let toolbar = rules_toolbar::RulesToolbar {
                    filter: &filter,
                    search_input: &self.rules_search_input,
                    facets: &self.rules_facets,
                    shown,
                    total,
                    on_clear,
                }
                .render();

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
                                .on_click(cx.listener(|this, _, window, cx| {
                                    cx.update_entity(&this.state, |s, cx| {
                                        s.rules_filter.clear();
                                        cx.notify();
                                    });
                                    this.rules_search_input.update(cx, |input, cx| {
                                        input.set_value("", window, cx);
                                    });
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
                let rows = self.state.read(cx).rule_sets.clone();
                v_flex()
                    .id("settings-rule-sets")
                    .flex_1()
                    .gap(px(8.))
                    .p(px(12.))
                    .child(
                        Label::new(
                            "netkeep does not download rule sets. Import a v2ray geoip.dat or \
                             geosite.dat file with `netkeep-cli ruleset update --kind geoip|geosite \
                             --name <id> --file <path>`; the daemon copies it here and records its \
                             digest, date and entry count.",
                        )
                        .text_size(px(11.))
                        .text_color(colors::muted()),
                    )
                    .child(rule_sets_list(&rows))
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
            SettingsTab::Targets | SettingsTab::RuleSets | SettingsTab::General => None,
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
