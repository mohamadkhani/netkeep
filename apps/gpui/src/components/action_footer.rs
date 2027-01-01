use gpui::{
    div, prelude::FluentBuilder as _, px, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, WeakEntity,
};
use gpui_component::h_flex;

use control_api::ControlRequest;
use core_types::{DestinationMatcher, Egress, FlowContext, Rule, RuleAction, RuleDuration};

use crate::colors;
use crate::components::ds;
use crate::daemon::{self, SOCKET_PATH};
use crate::rdap::NetworkOwner;
use crate::state::{AppState, DestScope, ExitChoice, ProcessScope};

pub struct ActionFooterProps {
    pub pending_id: String,
    pub flow: FlowContext,
    pub make_permanent: bool,
    pub egresses: Vec<Egress>,
    pub exit_choice: ExitChoice,
    pub process_scope: ProcessScope,
    pub dest_scope: DestScope,
    pub network_owner: Option<NetworkOwner>,
    pub state: WeakEntity<AppState>,
    /// Matched loaded sets (display-only, from the pending decision).
    pub matched_sets: Vec<core_types::SetMatch>,
    /// Exit picker when there are more than `EXIT_NAMED_CHIPS_UP_TO` named
    /// exits; `None` renders the wrapped chip row.
    pub exit_picker: Option<gpui::Entity<crate::components::option_picker::OptionPicker>>,
    /// Whole-set picker when more than `SET_CHIPS_UP_TO` sets match.
    pub set_picker: Option<gpui::Entity<crate::components::option_picker::OptionPicker>>,
}

pub fn action_footer(props: ActionFooterProps) -> gpui::AnyElement {
    let ActionFooterProps {
        pending_id,
        flow,
        make_permanent,
        egresses,
        exit_choice,
        process_scope,
        dest_scope,
        network_owner,
        state: state_weak,
        matched_sets,
        exit_picker,
        set_picker,
    } = props;

    let is_too_broad = is_too_broad(&process_scope, &dest_scope);

    // Compute the DestinationMatcher for the current scope selection
    let dest_matcher = build_dest_matcher(&flow, &dest_scope);

    // Process_name/exe for the rule (only set when Specific scope)
    let rule_process_name = match &process_scope {
        ProcessScope::Specific => flow.process_name.clone(),
        ProcessScope::All => None,
    };
    let rule_process_exe = match &process_scope {
        ProcessScope::Specific => flow.process_exe.clone(),
        ProcessScope::All => None,
    };

    let pid_deny = pending_id.clone();
    let pid_allow = pending_id.clone();
    let dest_allow = dest_matcher.clone();
    let dest_deny = dest_matcher.clone();
    let proc_allow = rule_process_name.clone();
    let proc_deny = rule_process_name.clone();
    let proc_exe_allow = rule_process_exe.clone();
    let proc_exe_deny = rule_process_exe.clone();

    let state_weak_pill = state_weak.clone();
    let session_selected = !make_permanent;
    let permanent_selected = make_permanent;

    h_flex()
        .w_full()
        .flex_col()
        .px(px(16.))
        .pt(px(12.))
        .pb(px(16.))
        .gap(px(8.))
        // Rule Scope section
        .child(rule_scope_section(
            &flow,
            &process_scope,
            &dest_scope,
            network_owner.as_ref(),
            matched_sets.clone(),
            set_picker,
            state_weak.clone(),
        ))
        // Divider
        .child(div().w_full().h(px(1.)).bg(colors::border()))
        // Duration row
        .child(
            h_flex()
                .w_full()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(colors::muted())
                        .w(px(72.))
                        .child("Duration"),
                )
                .child(scope_toggle(
                    state_weak_pill,
                    session_selected,
                    permanent_selected,
                )),
        )
        // Egress row
        .child(
            h_flex()
                .w_full()
                .items_center()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(colors::muted())
                        .w(px(72.))
                        .child("Exit"),
                )
                .child(exit_selector(
                    state_weak.clone(),
                    &egresses,
                    &exit_choice,
                    exit_picker,
                )),
        )
        // Allow + Deny buttons
        .child(
            h_flex()
                .w_full()
                .gap(px(10.))
                .child(allow_button(
                    ActionButton {
                        pid: pid_allow,
                        make_permanent,
                        dest_matcher: dest_allow,
                        rule_process_name: proc_allow,
                        rule_process_exe: proc_exe_allow,
                        disabled: is_too_broad,
                        state: state_weak.clone(),
                    },
                    exit_choice.clone(),
                ))
                .child(deny_button(ActionButton {
                    pid: pid_deny,
                    make_permanent,
                    dest_matcher: dest_deny,
                    rule_process_name: proc_deny,
                    rule_process_exe: proc_exe_deny,
                    disabled: is_too_broad,
                    state: state_weak.clone(),
                })),
        )
        .into_any_element()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns the apex domain to use for wildcard scope.
///
/// `google.com`          → `google.com`   (1 dot — already the apex)
/// `accounts.google.com` → `google.com`   (2+ dots — strip the leftmost label)
fn domain_apex(domain: &str) -> String {
    let dot_count = domain.chars().filter(|&c| c == '.').count();
    if dot_count >= 2 {
        domain
            .split_once('.')
            .map(|x| x.1)
            .unwrap_or(domain)
            .to_string()
    } else {
        domain.to_string()
    }
}

// ---------------------------------------------------------------------------
// Rule scope section
// ---------------------------------------------------------------------------

fn rule_scope_section(
    flow: &FlowContext,
    process_scope: &ProcessScope,
    dest_scope: &DestScope,
    network_owner: Option<&NetworkOwner>,
    matched_sets: Vec<core_types::SetMatch>,
    set_picker: Option<gpui::Entity<crate::components::option_picker::OptionPicker>>,
    state_weak: WeakEntity<AppState>,
) -> gpui::AnyElement {
    let process_name = flow.process_name.clone();
    let has_domain = flow.destination_domain.is_some();
    let process_known = process_name.is_some();
    // Warning banner: both process and dest unknown — process is locked, any option hidden
    let show_warning = !process_known && flow.destination_domain.is_none();

    let mut col = h_flex().w_full().flex_col().gap(px(8.));

    // A rule made from an unattributed flow stores no process, so it matches
    // every app that reaches the destination. When the destination is unknown
    // too there is nothing to scope at all. Both cases need a warning; which
    // one depends on what the dialog can show.
    let warning = if show_warning {
        Some("Unable to identify this connection. Specify a destination to create a rule.")
    } else if !process_known {
        Some(
            "The process could not be identified. This rule will apply to every app \
             that reaches this destination.",
        )
    } else {
        None
    };
    if let Some(text) = warning {
        col = col.child(
            div()
                .w_full()
                .px(px(10.))
                .py(px(6.))
                .rounded(px(4.))
                .bg(gpui::hsla(0.07, 0.80, 0.20, 0.40))
                .border_1()
                .border_color(gpui::hsla(0.07, 0.80, 0.50, 0.50))
                .child(
                    div()
                        .text_size(px(10.))
                        .text_color(gpui::hsla(0.07, 0.70, 0.80, 1.))
                        .child(text),
                ),
        );
    }

    // Process toggle row
    col = col.child(process_scope_row(
        process_name.clone(),
        process_scope,
        process_known,
        state_weak.clone(),
    ));

    // Matched loaded sets ("In set: ..."): display only, from the pending.
    if !matched_sets.is_empty() {
        let text = matched_sets
            .iter()
            .map(|m| format!("{} · {}", m.set_id, m.entry_count))
            .collect::<Vec<_>>()
            .join(" · ");
        col = col.child(
            div()
                .text_size(px(11.))
                .text_color(colors::muted())
                .child(format!("In set: {text}")),
        );
    }

    // Destination scope row
    col = col.child(dest_scope_row(
        flow,
        dest_scope,
        has_domain,
        show_warning,
        network_owner,
        state_weak.clone(),
    ));

    // Whole-set chips: only loaded sets the flow belongs to. Picking one
    // replaces the per-destination scope with the whole set.
    if !matched_sets.is_empty() {
        let selected_set = match dest_scope {
            DestScope::RuleSet(id) => Some(id.clone()),
            _ => None,
        };
        let options: Vec<(String, String)> = matched_sets
            .iter()
            .map(|m| {
                let kind = match m.set_type {
                    core_types::RuleSetFormat::Geoip => "networks",
                    core_types::RuleSetFormat::Geosite => "domains",
                };
                (
                    m.set_id.clone(),
                    format!("{} · {} {kind}", m.set_id, m.entry_count),
                )
            })
            .collect();
        let sw = state_weak.clone();
        if let Some(picker) = set_picker {
            col = col.child(ds::label_row("Whole set", picker.into_any_element()));
        } else {
            let mut row = h_flex().gap(px(4.)).flex_wrap();
            for (ix, (set_id, label)) in options.into_iter().enumerate() {
                let is_sel = selected_set.as_deref() == Some(set_id.as_str());
                let sw_c = sw.clone();
                row = row.child(ds::chip(
                    format!("set-chip-{ix}"),
                    label,
                    is_sel,
                    move |_, _, cx| {
                        if let Some(s) = sw_c.upgrade() {
                            let id = set_id.clone();
                            s.update(cx, |st, cx| {
                                st.dest_scope = DestScope::RuleSet(id);
                                cx.notify();
                            });
                        }
                    },
                ));
            }
            col = col.child(ds::label_row("Whole set", row.into_any_element()));
        }
        if let Some(DestScope::RuleSet(set_id)) = Some(dest_scope) {
            let count = matched_sets
                .iter()
                .find(|m| &m.set_id == set_id)
                .map(|m| m.entry_count)
                .unwrap_or(0);
            let kind = matched_sets
                .iter()
                .find(|m| &m.set_id == set_id)
                .map(|m| match m.set_type {
                    core_types::RuleSetFormat::Geoip => "networks",
                    core_types::RuleSetFormat::Geosite => "domains",
                })
                .unwrap_or("entries");
            col =
                col.child(
                    div()
                        .w_full()
                        .px(px(10.))
                        .py(px(6.))
                        .rounded(px(4.))
                        .bg(gpui::hsla(0.11, 0.80, 0.20, 0.40))
                        .border_1()
                        .border_color(gpui::hsla(0.11, 0.80, 0.50, 0.50))
                        .child(div().text_size(px(10.)).text_color(colors::orange()).child(
                            format!(
                                "Allow allows every connection to any of {count} {kind} \
                                 in {set_id}. Deny blocks every connection to any of them."
                            ),
                        )),
                );
        }
    }

    // Rule summary line
    col = col.child(rule_summary_line(
        process_name.as_deref(),
        process_scope,
        dest_scope,
        flow,
        &matched_sets,
    ));

    col.into_any_element()
}

fn process_scope_row(
    process_name: Option<String>,
    scope: &ProcessScope,
    process_known: bool,
    state_weak: WeakEntity<AppState>,
) -> gpui::AnyElement {
    let display_name = process_name
        .clone()
        // "unknown" reads like a name. The scope chip has to say what the
        // rule will actually do: match every app.
        .unwrap_or_else(|| "any app (unidentified)".to_string());
    let is_specific = *scope == ProcessScope::Specific;
    let sw1 = state_weak.clone();
    let sw2 = state_weak.clone();

    let chips = h_flex()
        .gap(px(4.))
        .child(ds::chip(
            "proc-specific",
            display_name,
            is_specific,
            move |_, _, cx| {
                if let Some(s) = sw1.upgrade() {
                    s.update(cx, |st, cx| {
                        st.process_scope = ProcessScope::Specific;
                        cx.notify();
                    });
                }
            },
        ))
        .when(process_known, |el| {
            el.child(ds::chip(
                "proc-all",
                "all processes",
                !is_specific,
                move |_, _, cx| {
                    if let Some(s) = sw2.upgrade() {
                        s.update(cx, |st, cx| {
                            st.process_scope = ProcessScope::All;
                            cx.notify();
                        });
                    }
                },
            ))
        });

    ds::label_row("Process", chips.into_any_element())
}

#[allow(clippy::too_many_arguments)]
fn dest_scope_row(
    flow: &FlowContext,
    dest_scope: &DestScope,
    has_domain: bool,
    hide_any: bool,
    network_owner: Option<&NetworkOwner>,
    state_weak: WeakEntity<AppState>,
) -> gpui::AnyElement {
    let sw_exact = state_weak.clone();
    let sw_wild = state_weak.clone();
    let sw_any = state_weak.clone();
    let sw_network = state_weak.clone();

    let content: gpui::AnyElement = if has_domain {
        let domain = flow.destination_domain.clone().unwrap_or_default();
        let apex = domain_apex(&domain);
        let wildcard_label = format!("*.{apex}");
        let is_exact = *dest_scope == DestScope::DomainExact;
        let is_wild = *dest_scope == DestScope::DomainWildcard;
        let is_any = *dest_scope == DestScope::Any;

        h_flex()
            .gap(px(4.))
            .child(ds::chip(
                "dest-exact",
                domain.clone(),
                is_exact,
                move |_, _, cx| {
                    if let Some(s) = sw_exact.upgrade() {
                        s.update(cx, |st, cx| {
                            st.dest_scope = DestScope::DomainExact;
                            cx.notify();
                        });
                    }
                },
            ))
            .child(ds::chip(
                "dest-wild",
                wildcard_label,
                is_wild,
                move |_, _, cx| {
                    if let Some(s) = sw_wild.upgrade() {
                        s.update(cx, |st, cx| {
                            st.dest_scope = DestScope::DomainWildcard;
                            cx.notify();
                        });
                    }
                },
            ))
            .when(!hide_any, |el| {
                el.child(ds::chip("dest-any", "any", is_any, move |_, _, cx| {
                    if let Some(s) = sw_any.upgrade() {
                        s.update(cx, |st, cx| {
                            st.dest_scope = DestScope::Any;
                            cx.notify();
                        });
                    }
                }))
            })
            .into_any_element()
    } else {
        let active_octets = match dest_scope {
            DestScope::IpCidr(n) => *n,
            DestScope::RuleSet(_) => 0,
            // No octet is part of the rule when the whole registry block is
            // selected; the octet chips are an alternative, not a summary.
            DestScope::NetworkPrefix(_) => 0,
            _ => 4,
        };
        h_flex()
            .gap(px(6.))
            .flex_wrap()
            .child(ds::cidr_picker(
                &flow.destination_ip,
                active_octets,
                state_weak.clone(),
            ))
            .when_some(network_owner, |el, owner| {
                let prefix = owner.prefix.clone();
                let is_network = matches!(
                    dest_scope,
                    DestScope::NetworkPrefix(selected) if selected == &owner.prefix
                );
                let label = format!("all of {} — {}", owner.org, owner.prefix);
                el.child(ds::chip(
                    "dest-network",
                    label,
                    is_network,
                    move |_, _, cx| {
                        if let Some(s) = sw_network.upgrade() {
                            s.update(cx, |st, cx| {
                                st.dest_scope = DestScope::NetworkPrefix(prefix.clone());
                                cx.notify();
                            });
                        }
                    },
                ))
            })
            .when(!hide_any, |el| {
                el.child(ds::chip("dest-ip-any", "any", false, move |_, _, cx| {
                    if let Some(s) = sw_any.upgrade() {
                        s.update(cx, |st, cx| {
                            st.dest_scope = DestScope::Any;
                            cx.notify();
                        });
                    }
                }))
            })
            .into_any_element()
    };

    ds::label_row("Destination", content)
}

fn rule_summary_line(
    process_name: Option<&str>,
    process_scope: &ProcessScope,
    dest_scope: &DestScope,
    flow: &FlowContext,
    matched_sets: &[core_types::SetMatch],
) -> gpui::AnyElement {
    let proc_label = match process_scope {
        // A rule created from an unattributed flow carries no process, so it
        // matches every app. The summary must not name a process that was
        // never identified.
        ProcessScope::Specific => process_name.unwrap_or("any app (unidentified)").to_string(),
        ProcessScope::All => "any process".to_string(),
    };

    let dest_label = match dest_scope {
        DestScope::DomainExact => flow
            .destination_domain
            .clone()
            .unwrap_or_else(|| flow.destination_ip.clone()),
        DestScope::DomainWildcard => {
            let domain = flow.destination_domain.clone().unwrap_or_default();
            format!("*.{}", domain_apex(&domain))
        }
        DestScope::Any => "any destination".to_string(),
        DestScope::RuleSet(set_id) => {
            let count = matched_sets
                .iter()
                .find(|m| &m.set_id == set_id)
                .map(|m| m.entry_count)
                .unwrap_or(0);
            let kind = matched_sets
                .iter()
                .find(|m| &m.set_id == set_id)
                .map(|m| match m.set_type {
                    core_types::RuleSetFormat::Geoip => "networks",
                    core_types::RuleSetFormat::Geosite => "domains",
                })
                .unwrap_or("entries");
            format!("{set_id} (whole set, {count} {kind})")
        }
        DestScope::NetworkPrefix(prefix) => prefix.clone(),
        DestScope::IpCidr(n) => {
            let parts: Vec<&str> = flow.destination_ip.splitn(4, '.').collect();
            let mut octets: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
            while octets.len() < 4 {
                octets.push("0".to_string());
            }
            let start = (*n as usize).min(octets.len());
            for octet in &mut octets[start..] {
                *octet = "0".to_string();
            }
            let prefix = n * 8;
            if *n == 4 {
                octets.join(".")
            } else {
                format!("{}/{prefix}", octets.join("."))
            }
        }
    };

    div()
        .w_full()
        .py(px(4.))
        .px(px(8.))
        .rounded(px(4.))
        .bg(colors::surface())
        .border_1()
        .border_color(colors::border())
        .child(
            div()
                .text_size(px(11.))
                .text_color(colors::muted())
                .child(format!("Rule: {proc_label} → {dest_label}")),
        )
        .into_any_element()
}

// ---------------------------------------------------------------------------
// Duration scope toggle (session / permanent)
// ---------------------------------------------------------------------------

fn scope_toggle(
    state_weak: WeakEntity<AppState>,
    session_selected: bool,
    permanent_selected: bool,
) -> gpui::AnyElement {
    let state_weak_session = state_weak.clone();
    let state_weak_permanent = state_weak.clone();

    h_flex()
        .items_center()
        .bg(colors::surface())
        .px(px(6.))
        .py(px(4.))
        .rounded(px(4.))
        .border_1()
        .border_color(colors::border())
        .gap(px(2.))
        .child(pill_segment(
            "pill-session",
            "SESSION",
            session_selected,
            false,
            state_weak_session,
        ))
        .child(pill_segment(
            "pill-permanent",
            "PERMANENT",
            permanent_selected,
            true,
            state_weak_permanent,
        ))
        .into_any_element()
}

fn pill_segment(
    id: &'static str,
    label: &str,
    selected: bool,
    is_permanent: bool,
    state_weak: WeakEntity<AppState>,
) -> gpui::AnyElement {
    let label_text = gpui::SharedString::from(label.to_string());
    div()
        .id(id)
        .px(px(8.))
        .py(px(2.))
        .rounded(px(4.))
        .cursor_pointer()
        .when(selected, |el| el.bg(colors::primary()))
        .when(!selected, |el| el.bg(gpui::hsla(0., 0., 0., 0.)))
        .on_click(move |_, _, cx| {
            if let Some(state) = state_weak.upgrade() {
                state.update(cx, |s, cx| {
                    s.make_permanent = is_permanent;
                    cx.notify();
                });
            }
        })
        .child(
            div()
                .text_color(if selected {
                    colors::on_primary()
                } else {
                    colors::muted()
                })
                .font_weight(gpui::FontWeight::BOLD)
                .text_size(px(10.))
                .child(label_text),
        )
        .into_any_element()
}

// ---------------------------------------------------------------------------
// Exit selector — Automatic + named exits, chips up to the threshold
// ---------------------------------------------------------------------------

pub fn exit_picker_items(egresses: &[Egress]) -> Vec<crate::components::option_picker::PickerItem> {
    let mut items = vec![crate::components::option_picker::PickerItem::new(
        "automatic",
        "Automatic (follow routing rules)",
    )];
    for eg in egresses.iter().filter(|e| !e.is_system_default) {
        let label = if eg.is_available {
            eg.name.clone()
        } else {
            format!("{} (offline)", eg.name)
        };
        items.push(
            crate::components::option_picker::PickerItem::new(eg.id.clone(), label)
                .disabled(!eg.is_available),
        );
    }
    items
}

fn exit_selector(
    state_weak: WeakEntity<AppState>,
    egresses: &[Egress],
    exit_choice: &ExitChoice,
    picker: Option<gpui::Entity<crate::components::option_picker::OptionPicker>>,
) -> gpui::AnyElement {
    let named: Vec<&Egress> = egresses.iter().filter(|e| !e.is_system_default).collect();
    let use_dropdown =
        named.len() > crate::components::option_picker::EXIT_NAMED_CHIPS_UP_TO && picker.is_some();
    if use_dropdown {
        let current = match exit_choice {
            ExitChoice::Automatic => "Automatic (follow routing rules)".to_string(),
            ExitChoice::Pinned(id) => named
                .iter()
                .find(|e| &e.id == id)
                .map(|e| e.name.clone())
                .unwrap_or_else(|| id.clone()),
        };
        return picker
            .map(|p| {
                gpui::IntoElement::into_any_element(
                    div().flex_1().child(format!("Exit: {current} ▾")).child(p),
                )
            })
            .unwrap_or_else(|| div().into_any_element());
    }
    let sw_auto = state_weak.clone();
    let is_auto = matches!(exit_choice, ExitChoice::Automatic);
    let mut row = h_flex().flex_1().flex_wrap().gap(px(4.)).child(ds::chip(
        "exit-auto",
        "Automatic (follow routing rules)",
        is_auto,
        move |_, _, cx| {
            if let Some(s) = sw_auto.upgrade() {
                s.update(cx, |st, cx| {
                    st.exit_choice = ExitChoice::Automatic;
                    cx.notify();
                });
            }
        },
    ));
    for (i, eg) in named.iter().enumerate() {
        let is_sel = matches!(exit_choice, ExitChoice::Pinned(id) if id == &eg.id);
        let label = if eg.is_available {
            eg.name.clone()
        } else {
            format!("{} (offline)", eg.name)
        };
        let sw = state_weak.clone();
        let eid = eg.id.clone();
        let available = eg.is_available;
        row = row.child(ds::chip(
            format!("exit-{i}"),
            label,
            is_sel,
            move |_, _, cx| {
                if !available {
                    return;
                }
                if let Some(s) = sw.upgrade() {
                    let eid = eid.clone();
                    s.update(cx, |st, cx| {
                        st.exit_choice = ExitChoice::Pinned(eid);
                        cx.notify();
                    });
                }
            },
        ));
    }
    row.into_any_element()
}

// ---------------------------------------------------------------------------
// Allow / Deny buttons
// ---------------------------------------------------------------------------

pub fn build_dest_matcher(flow: &FlowContext, dest_scope: &DestScope) -> DestinationMatcher {
    match dest_scope {
        DestScope::DomainExact => {
            if let Some(d) = &flow.destination_domain {
                DestinationMatcher::DomainExact(d.clone())
            } else {
                DestinationMatcher::IpExact(flow.destination_ip.clone())
            }
        }
        DestScope::DomainWildcard => {
            let domain = flow.destination_domain.clone().unwrap_or_default();
            DestinationMatcher::DomainWildcard(domain_apex(&domain))
        }
        DestScope::Any => DestinationMatcher::Any,
        DestScope::RuleSet(set_id) => DestinationMatcher::RuleSet {
            set_id: set_id.clone(),
        },
        DestScope::NetworkPrefix(prefix) => DestinationMatcher::Cidr(prefix.clone()),
        DestScope::IpCidr(n) => {
            let parts: Vec<&str> = flow.destination_ip.splitn(4, '.').collect();
            let mut octets: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
            while octets.len() < 4 {
                octets.push("0".to_string());
            }
            let start = (*n as usize).min(octets.len());
            for octet in &mut octets[start..] {
                *octet = "0".to_string();
            }
            let prefix = n * 8;
            if *n == 4 {
                DestinationMatcher::IpExact(flow.destination_ip.clone())
            } else {
                DestinationMatcher::Cidr(format!("{}/{prefix}", octets.join(".")))
            }
        }
    }
}

/// A rule scope that is too broad to offer: any app + any destination, or
/// any app + a whole rule set (the ladder requires a process constraint for
/// `RuleSet`).
pub fn is_too_broad(process_scope: &ProcessScope, dest_scope: &DestScope) -> bool {
    process_scope == &ProcessScope::All
        && matches!(dest_scope, DestScope::Any | DestScope::RuleSet(_))
}

/// Shared arguments for the ALLOW and DENY action buttons.
struct ActionButton {
    pid: String,
    make_permanent: bool,
    dest_matcher: DestinationMatcher,
    rule_process_name: Option<String>,
    rule_process_exe: Option<String>,
    disabled: bool,
    state: WeakEntity<AppState>,
}

fn allow_button(button: ActionButton, exit_choice: ExitChoice) -> gpui::AnyElement {
    let ActionButton {
        pid,
        make_permanent,
        dest_matcher,
        rule_process_name,
        rule_process_exe,
        disabled,
        state,
    } = button;
    let pinned_egress = match exit_choice {
        ExitChoice::Automatic => None,
        ExitChoice::Pinned(id) => Some(id),
    };
    let is_automatic = pinned_egress.is_none();

    div()
        .id("allow-btn")
        .flex_1()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .py(px(8.))
        .px(px(16.))
        .rounded(px(4.))
        .bg(colors::surface_container_highest())
        .border_1()
        .border_color(if disabled {
            colors::border()
        } else {
            colors::green_dim()
        })
        .when(!disabled, |el| el.cursor_pointer())
        .when(disabled, |el| el.opacity(0.35))
        .when(!disabled, |el| {
            el.on_click({
                move |_, _, cx| {
                    // Mark closing synchronously: repeats are ignored and the
                    // render loop switches to the fade-out animations.
                    let already_closing = state
                        .update(cx, |s, cx| {
                            let was = s.closing;
                            s.closing = true;
                            cx.notify();
                            was
                        })
                        .unwrap_or(true);
                    if already_closing {
                        return;
                    }
                    let pid = pid.clone();
                    let mk_perm = make_permanent;
                    let eid = pinned_egress.clone();
                    let dest = dest_matcher.clone();
                    let proc = rule_process_name.clone();
                    let proc_exe = rule_process_exe.clone();
                    cx.spawn(async move |cx| {
                        let action = RuleAction::Allow;
                        let duration = if mk_perm {
                            RuleDuration::Permanent
                        } else {
                            RuleDuration::UntilRestart
                        };
                        let rule = Rule {
                            id: format!("ui-{}", daemon::unix_now()),
                            enabled: true,
                            action: action.clone(),
                            duration,
                            process_name: proc.clone(),
                            process_exe: proc_exe.clone(),
                            destination: dest.clone(),
                            priority: 0.0,
                        };
                        let route_rule = eid.map(|egress_id| core_types::RouteRule {
                            id: format!("ui-route-{}", daemon::unix_now()),
                            enabled: true,
                            process_name: proc,
                            process_exe: proc_exe,
                            destination: dest,
                            egress_id,
                            duration,
                            priority: 0.0,
                        });
                        let socket = std::env::var("NETKEEP_SOCKET_PATH")
                            .unwrap_or_else(|_| SOCKET_PATH.to_string());
                        let _ = cx
                            .background_executor()
                            .spawn(async move {
                                daemon::send_request(
                                    &socket,
                                    &ControlRequest::ResolvePendingWithRule {
                                        pending_id: pid,
                                        action,
                                        rule,
                                        route_rule,
                                    },
                                )
                            })
                            .await;
                        // Let the ~1s scrim fade-out finish, then quit.
                        cx.background_executor()
                            .timer(std::time::Duration::from_millis(1050))
                            .await;
                        std::process::exit(0);
                    })
                    .detach();
                }
            })
        })
        .child(
            div()
                .text_color(if disabled {
                    colors::muted()
                } else {
                    colors::green()
                })
                .text_size(px(18.))
                .child(if is_automatic {
                    "\u{1F6E1}"
                } else {
                    "\u{1F5A7}"
                }),
        )
        .child(
            div()
                .text_color(if disabled {
                    colors::muted()
                } else {
                    colors::green()
                })
                .font_weight(gpui::FontWeight::BOLD)
                .text_size(px(11.))
                .child(if is_automatic {
                    "ALLOW"
                } else {
                    "ALLOW + PIN EXIT"
                }),
        )
        .into_any_element()
}

fn deny_button(button: ActionButton) -> gpui::AnyElement {
    let ActionButton {
        pid,
        make_permanent,
        dest_matcher,
        rule_process_name,
        rule_process_exe,
        disabled,
        state,
    } = button;
    div()
        .id("deny-btn")
        .flex_1()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .py(px(8.))
        .px(px(16.))
        .rounded(px(4.))
        .bg(colors::surface_container_highest())
        .border_1()
        .border_color(if disabled {
            colors::border()
        } else {
            gpui::hsla(0., 0.80, 0.65, 0.50)
        })
        .when(!disabled, |el| el.cursor_pointer())
        .when(disabled, |el| el.opacity(0.35))
        .when(!disabled, |el| {
            el.on_click({
                move |_, _, cx| {
                    // Mark closing synchronously: repeats are ignored and the
                    // render loop switches to the fade-out animations.
                    let already_closing = state
                        .update(cx, |s, cx| {
                            let was = s.closing;
                            s.closing = true;
                            cx.notify();
                            was
                        })
                        .unwrap_or(true);
                    if already_closing {
                        return;
                    }
                    let pid = pid.clone();
                    let mk_perm = make_permanent;
                    let dest = dest_matcher.clone();
                    let proc = rule_process_name.clone();
                    let proc_exe = rule_process_exe.clone();
                    cx.spawn(async move |cx| {
                        let rule = Rule {
                            id: format!("ui-{}", daemon::unix_now()),
                            enabled: true,
                            action: RuleAction::Deny,
                            duration: if mk_perm {
                                RuleDuration::Permanent
                            } else {
                                RuleDuration::UntilRestart
                            },
                            process_name: proc,
                            process_exe: proc_exe,
                            destination: dest,
                            // Daemon re-seeds priority at AddRule time from
                            // the restriction ladder; this value is ignored.
                            priority: 0.0,
                        };
                        let socket = std::env::var("NETKEEP_SOCKET_PATH")
                            .unwrap_or_else(|_| SOCKET_PATH.to_string());
                        let _ = cx
                            .background_executor()
                            .spawn(async move {
                                daemon::send_request(
                                    &socket,
                                    &ControlRequest::ResolvePendingWithRule {
                                        pending_id: pid,
                                        action: RuleAction::Deny,
                                        rule,
                                        route_rule: None,
                                    },
                                )
                            })
                            .await;
                        // Let the ~1s scrim fade-out finish, then quit.
                        cx.background_executor()
                            .timer(std::time::Duration::from_millis(1050))
                            .await;
                        std::process::exit(0);
                    })
                    .detach();
                }
            })
        })
        .child(
            div()
                .text_color(if disabled {
                    colors::muted()
                } else {
                    colors::error()
                })
                .text_size(px(18.))
                .child("\u{1F6AB}"),
        )
        .child(
            div()
                .text_color(if disabled {
                    colors::muted()
                } else {
                    colors::error()
                })
                .font_weight(gpui::FontWeight::BOLD)
                .text_size(px(11.))
                .child("DENY"),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{FlowDirection, TransportProtocol};

    fn flow() -> FlowContext {
        FlowContext {
            process_name: Some("ssh".into()),
            process_origin: core_types::ProcessOrigin::Proved,
            process_exe: Some("/usr/bin/ssh".into()),
            app_name: None,
            source_ip: "192.168.1.10".into(),
            source_port: 51000,
            destination_ip: "140.82.121.4".into(),
            destination_port: 22,
            destination_domain: None,
            reverse_dns: None,
            domain_source: core_types::DomainSource::None,
            protocol: TransportProtocol::Tcp,
            direction: FlowDirection::Outbound,
            device_label: None,
            tcp_syn: false,
        }
    }

    #[test]
    fn whole_registry_network_becomes_one_cidr_rule() {
        let scope = DestScope::NetworkPrefix("140.82.112.0/20".into());
        assert_eq!(
            build_dest_matcher(&flow(), &scope),
            DestinationMatcher::Cidr("140.82.112.0/20".into())
        );
    }

    #[test]
    fn octet_scope_still_masks_inside_the_address() {
        assert_eq!(
            build_dest_matcher(&flow(), &DestScope::IpCidr(3)),
            DestinationMatcher::Cidr("140.82.121.0/24".into())
        );
        assert_eq!(
            build_dest_matcher(&flow(), &DestScope::IpCidr(4)),
            DestinationMatcher::IpExact("140.82.121.4".into())
        );
    }

    #[test]
    fn build_dest_matcher_returns_rule_set_for_a_set_chip() {
        assert_eq!(
            build_dest_matcher(&flow(), &DestScope::RuleSet("geoip:ir".into())),
            DestinationMatcher::RuleSet {
                set_id: "geoip:ir".into()
            }
        );
    }

    #[test]
    fn is_too_broad_blocks_processless_whole_set_allow() {
        assert!(is_too_broad(
            &ProcessScope::All,
            &DestScope::RuleSet("geoip:ir".into())
        ));
        assert!(!is_too_broad(
            &ProcessScope::Specific,
            &DestScope::RuleSet("geoip:ir".into())
        ));
        assert!(is_too_broad(&ProcessScope::All, &DestScope::Any));
    }
}
