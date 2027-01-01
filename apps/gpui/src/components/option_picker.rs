//! An adaptive option picker: chips while the list is small, a searchable
//! overlay dropdown once it is not.
//!
//! Adapted from dicto's `OptionPicker` (same gpui-component rev): a wrapped
//! chip row for lists of up to `chips_up_to` options, a dropdown beyond that
//! never grows the host dialog. The dropdown is a `deferred(anchored())`
//! popover with a search box, a keyboard cursor (↑/↓/Enter/Escape) and a
//! visible scrollbar, closed by an outside click.

use std::sync::Arc;

use gpui::{
    anchored, deferred, div, point, prelude::FluentBuilder as _, px, AppContext as _, Context,
    Entity, Focusable as _, InteractiveElement, IntoElement, ParentElement, Render, ScrollHandle,
    SharedString, StatefulInteractiveElement, Styled, Window,
};
use gpui_component::{
    h_flex,
    input::{Enter as InputEnter, Escape as InputEscape, Input, InputState, MoveDown, MoveUp},
    scroll::Scrollbar,
    v_flex,
};

use crate::colors;

/// Exit picker: "Automatic" always takes one chip, so up to four named exits
/// still render as chips (five chips incl. Automatic); five or more named
/// exits switch to the dropdown.
pub const EXIT_NAMED_CHIPS_UP_TO: usize = 4;
/// Whole-set picker: up to four matching sets wrap as chips.
pub const SET_CHIPS_UP_TO: usize = 4;

/// One option: `id` is the machine value handed to `on_change`, `label` is
/// what the user reads. `disabled` options stay listed but cannot be picked
/// (an offline exit is labelled `(offline)` in its label).
#[derive(Clone, PartialEq)]
pub struct PickerItem {
    pub id: SharedString,
    pub label: SharedString,
    pub disabled: bool,
}

impl PickerItem {
    pub fn new(id: impl Into<SharedString>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            disabled: false,
        }
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// Callback invoked with the picked item's id.
pub type OnPick = Arc<dyn Fn(&str, &mut Window, &mut gpui::App) + 'static>;

pub struct PickerProps {
    pub id: SharedString,
    pub items: Vec<PickerItem>,
    pub selected: Option<SharedString>,
    /// Chips for lists of up to this many options; a dropdown beyond it.
    pub chips_up_to: usize,
    pub placeholder: Option<SharedString>,
    pub on_change: OnPick,
}

const ROW_H: f32 = 26.0;
const CONTROL_H: f32 = 28.0;
const MENU_H: f32 = 312.0;

/// The adaptive picker entity.
pub struct OptionPicker {
    id: SharedString,
    items: Vec<PickerItem>,
    selected: Option<SharedString>,
    chips_up_to: usize,
    placeholder: Option<SharedString>,
    on_change: OnPick,
    open: bool,
    out_dismiss: bool,
    query: Entity<InputState>,
    filtered: Vec<PickerItem>,
    cursor: Option<usize>,
    scroll: ScrollHandle,
}

impl OptionPicker {
    pub fn new(props: PickerProps, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let PickerProps {
            id,
            items,
            selected,
            chips_up_to,
            placeholder,
            on_change,
        } = props;
        let query = cx.new(|cx| {
            let mut s = InputState::new(window, cx);
            s.set_placeholder("Search…", window, cx);
            s
        });
        cx.observe(&query, |this, input, cx| {
            let q = input.read(cx).value().to_string();
            this.refilter(&q);
            cx.notify();
        })
        .detach();
        let mut this = Self {
            id,
            items,
            selected,
            chips_up_to,
            placeholder,
            on_change,
            open: false,
            out_dismiss: false,
            query,
            filtered: Vec::new(),
            cursor: None,
            scroll: ScrollHandle::new(),
        };
        this.refilter("");
        this
    }

    /// Reconcile items + selection with new backing data. Returns early when
    /// nothing changed so in-progress search text is not wiped each render.
    pub fn set_selection(
        &mut self,
        items: Vec<PickerItem>,
        selected: Option<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.items == items && self.selected == selected {
            return;
        }
        self.items = items;
        self.selected = selected;
        self.query
            .update(cx, |s, cx| s.set_value(String::new(), window, cx));
        self.refilter("");
        cx.notify();
    }

    #[allow(dead_code)]
    pub fn selected(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    fn uses_dropdown(&self) -> bool {
        self.items.len() > self.chips_up_to
    }

    fn refilter(&mut self, query: &str) {
        let q = query.to_lowercase();
        self.filtered = if q.is_empty() {
            self.items.clone()
        } else {
            self.items
                .iter()
                .filter(|item| {
                    item.label.to_lowercase().contains(&q) || item.id.to_lowercase().contains(&q)
                })
                .cloned()
                .collect()
        };
        self.cursor = match &self.selected {
            Some(sel) => self
                .filtered
                .iter()
                .position(|item| item.id == *sel)
                .or_else(|| (!self.filtered.is_empty()).then_some(0)),
            None if self.filtered.is_empty() => None,
            None => Some(0),
        };
    }

    fn set_open(&mut self, open: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.open == open {
            return;
        }
        self.open = open;
        if open {
            self.query
                .update(cx, |s, cx| s.focus_handle(cx).focus(window, cx));
        } else {
            self.query
                .update(cx, |s, cx| s.set_value(String::new(), window, cx));
            self.refilter("");
        }
        cx.notify();
    }

    fn move_cursor(&mut self, delta: isize, cx: &mut Context<Self>) {
        let len = self.filtered.len();
        if len == 0 {
            return;
        }
        let current = self.cursor.unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(len as isize) as usize;
        self.cursor = Some(next);
        self.scroll_cursor_into_view();
        cx.notify();
    }

    fn scroll_cursor_into_view(&mut self) {
        let Some(ix) = self.cursor else {
            return;
        };
        let top = self.scroll.offset().y;
        let y = px(ix as f32 * ROW_H);
        let mut new_top = top;
        if y < top {
            new_top = y;
        } else if y + px(ROW_H) > top + px(MENU_H) {
            new_top = y + px(ROW_H) - px(MENU_H);
        }
        if new_top != top {
            self.scroll.set_offset(point(px(0.), new_top));
        }
    }

    fn confirm_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.open {
            self.set_open(true, window, cx);
            return;
        }
        let Some(ix) = self.cursor else {
            return;
        };
        let Some(item) = self.filtered.get(ix) else {
            return;
        };
        if item.disabled {
            return;
        }
        let id = item.id.clone();
        self.selected = Some(id.clone());
        self.set_open(false, window, cx);
        (self.on_change)(id.as_ref(), window, cx);
        cx.notify();
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.open {
            self.set_open(false, window, cx);
        }
    }

    fn on_input_up(&mut self, _: &MoveUp, _: &mut Window, cx: &mut Context<Self>) {
        self.move_cursor(-1, cx);
    }
    fn on_input_down(&mut self, _: &MoveDown, _: &mut Window, cx: &mut Context<Self>) {
        self.move_cursor(1, cx);
    }
    fn on_input_enter(&mut self, _: &InputEnter, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_cursor(window, cx);
    }
    fn on_input_escape(&mut self, _: &InputEscape, window: &mut Window, cx: &mut Context<Self>) {
        self.close(window, cx);
    }
}

impl Render for OptionPicker {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.uses_dropdown() {
            let mut row = h_flex().gap(px(4.)).flex_wrap();
            for (ix, item) in self.items.iter().enumerate() {
                let selected = Some(item.id.as_ref()) == self.selected.as_deref();
                row = row.child(chip(
                    format!("{}-chip-{ix}", self.id),
                    item.label.clone(),
                    item.disabled,
                    selected,
                    item.id.clone(),
                    self.on_change.clone(),
                ));
            }
            return row.into_any_element();
        }

        if self.open {
            let query_handle = self.query.read(cx).focus_handle(cx);
            if !query_handle.is_focused(window) {
                query_handle.focus(window, cx);
            }
        }

        let trigger_label = self
            .selected
            .as_ref()
            .and_then(|sel| self.items.iter().find(|i| &i.id == sel))
            .map(|item| item.label.clone())
            .or_else(|| self.placeholder.clone())
            .unwrap_or_else(|| SharedString::from("Select…"));

        let trigger = h_flex()
            .id(SharedString::from(format!("{}-trigger", self.id)))
            .items_center()
            .gap(px(6.))
            .w_full()
            .h(px(CONTROL_H))
            .px(px(8.))
            .rounded(px(4.))
            .cursor_pointer()
            .line_height(px(16.))
            .text_size(px(12.))
            .bg(colors::surface())
            .text_color(colors::text())
            .border_1()
            .border_color(colors::border())
            .child(div().flex_1().overflow_hidden().child(trigger_label))
            .child(
                div()
                    .text_color(colors::muted())
                    .child(SharedString::from(if self.open { "▴" } else { "▾" })),
            )
            .on_click(cx.listener(|this, _, window, cx| {
                if this.out_dismiss {
                    this.out_dismiss = false;
                    return;
                }
                this.set_open(!this.open, window, cx);
            }));

        let root = div()
            .on_action(cx.listener(Self::on_input_up))
            .on_action(cx.listener(Self::on_input_down))
            .on_action(cx.listener(Self::on_input_enter))
            .on_action(cx.listener(Self::on_input_escape))
            .w_full()
            .child(trigger);

        if !self.open {
            return root.into_any_element();
        }

        let rows: Vec<_> = self
            .filtered
            .iter()
            .enumerate()
            .map(|(ix, item)| {
                let is_cursor = self.cursor == Some(ix);
                let is_selected = Some(item.id.as_ref()) == self.selected.as_deref();
                let disabled = item.disabled;
                div()
                    .id(SharedString::from(format!("{}-row-{ix}", self.id)))
                    .flex()
                    .items_center()
                    .w_full()
                    .h(px(ROW_H))
                    .px(px(8.))
                    .when(!disabled, |s| s.cursor_pointer())
                    .text_size(px(12.))
                    .when(disabled, |s| s.text_color(colors::muted()))
                    .when(!disabled && is_selected, |s| {
                        s.text_color(colors::primary())
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                    })
                    .when(is_cursor, |s| s.bg(colors::surface_container_high()))
                    .child(div().overflow_hidden().child(item.label.clone()))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if disabled {
                            return;
                        }
                        this.cursor = Some(ix);
                        this.confirm_cursor(window, cx);
                    }))
            })
            .collect();

        let dropdown = v_flex()
            .occlude()
            .on_mouse_down_out(cx.listener(|this, _, window, cx| {
                if this.open {
                    this.out_dismiss = true;
                    this.close(window, cx);
                }
            }))
            .w(px(300.))
            .mt(px(6.))
            .bg(colors::surface_container())
            .border_1()
            .border_color(colors::border())
            .rounded(px(6.))
            .child(
                div().px(px(6.)).pt(px(6.)).pb(px(4.)).child(
                    Input::new(&self.query)
                        .appearance(true)
                        .w_full()
                        .text_size(px(12.))
                        .py(px(2.))
                        .bg(colors::bg())
                        .border_color(colors::border())
                        .rounded(px(4.)),
                ),
            )
            .child(
                div()
                    .relative()
                    .child(
                        div()
                            .id(SharedString::from(format!("{}-scroll", self.id)))
                            .max_h(px(MENU_H))
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll)
                            .py(px(4.))
                            .when(self.filtered.is_empty(), |s| {
                                s.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .justify_center()
                                        .py(px(12.))
                                        .text_size(px(12.))
                                        .text_color(colors::muted())
                                        .child(SharedString::from("No matches")),
                                )
                            })
                            .children(rows),
                    )
                    .child(Scrollbar::vertical(&self.scroll)),
            );

        root.child(
            deferred(
                anchored()
                    .snap_to_window_with_margin(px(8.))
                    .child(dropdown),
            )
            .with_priority(1),
        )
        .into_any_element()
    }
}

/// One compact chip of the chip mode; disabled chips stay visible (an offline
/// exit) but ignore clicks.
fn chip(
    id: String,
    label: SharedString,
    disabled: bool,
    selected: bool,
    value: SharedString,
    on_change: OnPick,
) -> gpui::AnyElement {
    let base = div()
        .id(id)
        .flex()
        .items_center()
        .h(px(CONTROL_H - 2.0))
        .px(px(10.))
        .rounded(px(4.))
        .when(!disabled, |s| s.cursor_pointer())
        .line_height(px(16.))
        .text_size(px(12.))
        .border_1()
        .on_click(move |_, window, cx| {
            if !disabled {
                on_change(value.as_ref(), window, cx);
            }
        });

    if disabled {
        base.bg(colors::surface())
            .text_color(colors::muted())
            .border_color(colors::border())
            .child(label)
            .into_any_element()
    } else if selected {
        base.bg(colors::primary())
            .text_color(colors::on_primary())
            .border_color(colors::primary())
            .child(label)
            .into_any_element()
    } else {
        base.bg(colors::surface())
            .text_color(colors::muted())
            .border_color(colors::border())
            .child(label)
            .into_any_element()
    }
}
