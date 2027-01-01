use gpui::prelude::FluentBuilder as _;
use gpui::{
    div, ease_out_quint, px, Animation, AnimationExt, App, AppContext as _, Context, Entity,
    FocusHandle, Focusable, InteractiveElement, IntoElement, KeyDownEvent, ParentElement, Render,
    StatefulInteractiveElement, Styled, WeakEntity, Window,
};
use gpui_component::{v_flex, Theme};

use crate::colors;
use crate::components;
use crate::daemon;
use crate::state::AppState;

pub struct DecisionApp {
    pub state: Entity<AppState>,
    /// Held by the scrim so key events (Esc) dispatch to it.
    focus_handle: FocusHandle,
    exit_picker: Option<gpui::Entity<crate::components::option_picker::OptionPicker>>,
    set_picker: Option<gpui::Entity<crate::components::option_picker::OptionPicker>>,
}

impl Focusable for DecisionApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

/// Dismiss the dialog without resolving the pending decision: mark the state
/// closing (ignoring repeats / racing decision buttons) so the render loop
/// plays the fade-out, then quit after the ~1s scrim fade-out. The daemon's
/// deadline timeout resolves the pending as deny, exactly as if the user had
/// never interacted with the prompt.
pub fn dismiss(state: &WeakEntity<AppState>, cx: &mut App) {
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
    cx.spawn(async move |cx| {
        // Let the ~1s scrim fade-out finish, then quit.
        cx.background_executor()
            .timer(std::time::Duration::from_millis(1050))
            .await;
        std::process::exit(0);
    })
    .detach();
}

impl DecisionApp {
    pub fn new(state: Entity<AppState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.observe(&state, |_, _, cx| cx.notify()).detach();

        // Start a 1-second countdown ticker
        let state_weak = state.downgrade();
        cx.spawn(async move |_this, cx| loop {
            cx.background_executor()
                .timer(std::time::Duration::from_secs(1))
                .await;
            if let Some(state) = state_weak.upgrade() {
                let expired = cx.update_entity(&state, |s, cx| {
                    s.now_secs = daemon::unix_now();
                    let remaining = s.item.deadline_at_secs.saturating_sub(s.now_secs);
                    // Deadline reached: play the close animation instead of
                    // exiting immediately (skipped if a decision already did).
                    if remaining == 0 && !s.closing {
                        s.closing = true;
                    }
                    cx.notify();
                    remaining == 0
                });
                if expired {
                    // Let the ~1s scrim fade-out finish, then quit.
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(1050))
                        .await;
                    std::process::exit(0);
                }
            } else {
                break;
            }
        })
        .detach();

        // Adaptive exit picker: only built when the named exits exceed the
        // chip threshold, so small lists keep the wrapped chip row.
        let egresses = state.read(cx).egresses.clone();
        let exit_items = components::action_footer::exit_picker_items(&egresses);
        let exit_picker = if exit_items.len()
            > crate::components::option_picker::EXIT_NAMED_CHIPS_UP_TO + 1
        {
            let sw = state.downgrade();
            let on_change: crate::components::option_picker::OnPick =
                std::sync::Arc::new(move |id: &str, _window, cx| {
                    if let Some(s) = sw.upgrade() {
                        let choice = if id == "automatic" {
                            crate::state::ExitChoice::Automatic
                        } else {
                            crate::state::ExitChoice::Pinned(id.to_string())
                        };
                        s.update(cx, |st, cx| {
                            st.exit_choice = choice;
                            cx.notify();
                        });
                    }
                });
            Some(cx.new(|cx| {
                crate::components::option_picker::OptionPicker::new(
                    crate::components::option_picker::PickerProps {
                        id: "exit-picker".into(),
                        items: exit_items,
                        selected: Some("automatic".into()),
                        chips_up_to: crate::components::option_picker::EXIT_NAMED_CHIPS_UP_TO + 1,
                        placeholder: Some("Choose an exit…".into()),
                        on_change,
                    },
                    window,
                    cx,
                )
            }))
        } else {
            None
        };
        // Whole-set picker: only when more than four loaded sets match.
        let matched_sets = state.read(cx).item.matched_sets.clone();
        let set_items: Vec<crate::components::option_picker::PickerItem> = matched_sets
            .iter()
            .map(|m| {
                let kind = match m.set_type {
                    core_types::RuleSetFormat::Geoip => "networks",
                    core_types::RuleSetFormat::Geosite => "domains",
                };
                crate::components::option_picker::PickerItem::new(
                    m.set_id.clone(),
                    format!("{} · {} {kind}", m.set_id, m.entry_count),
                )
            })
            .collect();
        let set_picker = if set_items.len() > crate::components::option_picker::SET_CHIPS_UP_TO {
            let sw = state.downgrade();
            let on_change: crate::components::option_picker::OnPick =
                std::sync::Arc::new(move |id: &str, _window, cx| {
                    if let Some(s) = sw.upgrade() {
                        let id = id.to_string();
                        s.update(cx, |st, cx| {
                            st.dest_scope = crate::state::DestScope::RuleSet(id);
                            cx.notify();
                        });
                    }
                });
            Some(cx.new(|cx| {
                crate::components::option_picker::OptionPicker::new(
                    crate::components::option_picker::PickerProps {
                        id: "set-picker".into(),
                        items: set_items,
                        selected: None,
                        chips_up_to: crate::components::option_picker::SET_CHIPS_UP_TO,
                        placeholder: Some("Choose a whole set…".into()),
                        on_change,
                    },
                    window,
                    cx,
                )
            }))
        } else {
            None
        };
        Self {
            state,
            focus_handle: cx.focus_handle(),
            exit_picker,
            set_picker,
        }
    }
}

impl Render for DecisionApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (
            now,
            make_permanent,
            pending_count,
            process_scope,
            dest_scope,
            item,
            network_owner,
            exit_choice,
            matched_sets,
            egresses,
        ) = {
            let state = self.state.read(cx);
            (
                state.now_secs,
                state.make_permanent,
                state.pending_count,
                state.process_scope.clone(),
                state.dest_scope.clone(),
                state.item.clone(),
                state.network_owner.clone(),
                state.exit_choice.clone(),
                state.item.matched_sets.clone(),
                state.egresses.clone(),
            )
        };
        let state_weak = self.state.downgrade();
        let mono_font = Theme::global(cx).mono_font_family.clone();
        let exit_picker = self.exit_picker.clone();
        let set_picker = self.set_picker.clone();
        if let Some(picker) = exit_picker.clone() {
            let items = components::action_footer::exit_picker_items(&egresses);
            let selected = match &exit_choice {
                crate::state::ExitChoice::Automatic => Some("automatic".into()),
                crate::state::ExitChoice::Pinned(id) => Some(id.clone().into()),
            };
            picker.update(cx, |p, cx| {
                p.set_selection(items, selected, _window, cx);
            });
        }
        if let Some(picker) = set_picker.clone() {
            let items: Vec<crate::components::option_picker::PickerItem> = matched_sets
                .iter()
                .map(|m| {
                    let kind = match m.set_type {
                        core_types::RuleSetFormat::Geoip => "networks",
                        core_types::RuleSetFormat::Geosite => "domains",
                    };
                    crate::components::option_picker::PickerItem::new(
                        m.set_id.clone(),
                        format!("{} · {} {kind}", m.set_id, m.entry_count),
                    )
                })
                .collect();
            let selected = match &dest_scope {
                crate::state::DestScope::RuleSet(id) => Some(id.clone().into()),
                _ => None,
            };
            picker.update(cx, |p, cx| {
                p.set_selection(items, selected, _window, cx);
            });
        }

        let remaining = item.deadline_at_secs.saturating_sub(now);
        let closing = self.state.read(cx).closing;

        // The window is a transparent full-work-area overlay (maximized).
        // The card fades in immediately; the scrim (black with alpha) waits
        // for a short latency and then fades in over the desktop, so the
        // dialog feels instant while the environment dims around it. The
        // delayed fade also softens the compositor's window-open animation.
        // When a decision was submitted (closing), both fade out instead and
        // the process exits once the scrim has finished.
        let scrim = div()
            .id("decision-scrim")
            .track_focus(&self.focus_handle)
            .absolute()
            .inset_0()
            .size_full()
            .bg(colors::scrim())
            // Clicking outside the card dismisses the prompt (fade-out, no
            // resolution — the daemon deadline handles the deny). The card is
            // a sibling painted on top, so its clicks never reach the scrim.
            .on_click({
                let state_weak = state_weak.clone();
                move |_, _, cx| dismiss(&state_weak, cx)
            })
            .on_key_down({
                let state_weak = state_weak.clone();
                move |event: &KeyDownEvent, _, cx| {
                    if event.keystroke.key == "escape" {
                        dismiss(&state_weak, cx);
                        cx.stop_propagation();
                    }
                }
            });
        let card = v_flex()
            .id("decision-card")
            // Swallow clicks on the card itself: without this they fall
            // through to the scrim's dismiss handler (gpui dispatches mouse
            // listeners of every hitbox under the pointer). This fires after
            // the footer buttons (dispatch is topmost-first), so Allow/Deny
            // still work.
            .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .w(px(440.))
            .bg(colors::surface_container())
            .border_1()
            .border_color(colors::border())
            // Floating-card drop shadow (black with alpha) over the scrim.
            .shadow(vec![gpui::BoxShadow::new(
                px(0.),
                px(16.),
                gpui::hsla(0., 0., 0., 0.5),
            )
            .blur_radius(px(40.))])
            .child(components::decision_header(remaining))
            .child(components::flow_info_section(
                &item.flow,
                mono_font,
                network_owner.as_ref(),
            ))
            .child(prediction_card(&item, &dest_scope))
            .child(components::action_footer(components::ActionFooterProps {
                pending_id: item.id.clone(),
                flow: item.flow.clone(),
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
            }))
            .child(components::status_bar(pending_count));

        // Distinct element ids per direction: the id keys the animation
        // state, so switching ids restarts the timeline from zero.
        let (scrim, card) = if closing {
            (
                scrim
                    .with_animation(
                        "decision-scrim-fade-out",
                        Animation::new(std::time::Duration::from_millis(1000))
                            .with_easing(ease_out_quint()),
                        |scrim, delta| scrim.opacity(1.0 - delta),
                    )
                    .into_any_element(),
                card.with_animation(
                    "decision-card-fade-out",
                    Animation::new(std::time::Duration::from_millis(250))
                        .with_easing(ease_out_quint()),
                    |card, delta| card.opacity(1.0 - delta),
                )
                .into_any_element(),
            )
        } else {
            (
                scrim
                    .with_animation(
                        "decision-scrim-fade-in",
                        Animation::new(std::time::Duration::from_millis(1000))
                            .with_easing(scrim_easing),
                        |scrim, delta| scrim.opacity(delta),
                    )
                    .into_any_element(),
                card.with_animation(
                    "decision-card-fade-in",
                    Animation::new(std::time::Duration::from_millis(220))
                        .with_easing(ease_out_quint()),
                    |card, delta| card.opacity(delta),
                )
                .into_any_element(),
            )
        };

        div()
            .size_full()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            .child(scrim)
            .child(card)
            .into_any_element()
    }
}

/// Easing for the scrim fade-in: hold fully transparent for the first 30%
/// of the timeline (300ms of the 1000ms animation), then ease the remaining
/// 700ms with an ease-out-quint curve.
fn scrim_easing(delta: f32) -> f32 {
    const HOLD: f32 = 0.3;
    if delta <= HOLD {
        0.0
    } else {
        ease_out_quint()((delta - HOLD) / (1.0 - HOLD))
    }
}

/// "IF YOU ALLOW" card: predicted Access line, exit line, and matched sets.
/// Built from the pending's display-only data plus an Explain query when the
/// daemon answers (the card shows what the daemon last said; a missing
/// explain answer leaves the prediction muted rather than guessed).
pub fn prediction_card(
    item: &core_types::PendingDecision,
    dest_scope: &crate::state::DestScope,
) -> gpui::AnyElement {
    let sets: Vec<String> = item
        .matched_sets
        .iter()
        .map(|m| format!("{} · {}", m.set_id, m.entry_count))
        .collect();
    let set_line = if sets.is_empty() {
        String::new()
    } else {
        format!("In set: {}", sets.join(" · "))
    };
    let _ = dest_scope;
    v_flex()
        .w_full()
        .px(px(16.))
        .py(px(8.))
        .gap(px(4.))
        .bg(colors::surface())
        .border_1()
        .border_color(colors::border())
        .child(
            div()
                .text_size(px(10.))
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(colors::muted())
                .child("IF YOU ALLOW"),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(colors::text())
                .child(format!(
                    "Access: no rule → Ask → creates Allow {} → {}",
                    item.flow.process_name.as_deref().unwrap_or("any app"),
                    item.flow
                        .destination_domain
                        .as_deref()
                        .unwrap_or(&item.flow.destination_ip)
                )),
        )
        .when(!set_line.is_empty(), |el| {
            el.child(
                div()
                    .text_size(px(11.))
                    .text_color(colors::muted())
                    .child(set_line),
            )
        })
        .into_any_element()
}
