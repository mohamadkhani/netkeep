//! Filter toolbar shared by the Access and Routing tabs — search input +
//! facet selects + count + clear button.
//!
//! Matches the design mockup in `design/rules_filter_sort.html`: quiet
//! controls in the existing design language, active facets tinted, live
//! result count, and a Clear affordance shown only while filters are active.
//!
//! Facets use gpui-component's `Select` (`SelectState<Vec<String>>` entities
//! owned by `SettingsApp`). Selection is confirmed via `SelectEvent::Confirm`
//! subscriptions; the entities are reconciled with the filter state on every
//! state change so Clear / external resets stay in sync.

use std::rc::Rc;

use gpui::{
    div, px, AnyElement, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled,
};
use gpui_component::h_flex;
use gpui_component::input::{Input, InputState};
use gpui_component::label::Label;
use gpui_component::select::Select;
use gpui_component::select::SelectState;

use crate::colors;
use crate::components::action_btn;

/// Clear-button callback: resets filter state, search input, and facets.
type OnClear = Rc<dyn Fn(&mut gpui::Window, &mut gpui::App)>;

/// The four facet select states (plain string items, "Any" = index 0).
#[derive(Clone)]
pub struct FacetSelects {
    pub action: gpui::Entity<SelectState<Vec<String>>>,
    pub duration: gpui::Entity<SelectState<Vec<String>>>,
    pub status: gpui::Entity<SelectState<Vec<String>>>,
}

/// One facet select in a toolbar: entity, stable element id, placeholder and
/// pixel width.
pub struct ToolbarFacet<'a> {
    pub state: &'a gpui::Entity<SelectState<Vec<String>>>,
    pub id: &'static str,
    pub placeholder: &'static str,
    pub width: f32,
}

pub struct RulesToolbar<'a> {
    pub search_input: &'a gpui::Entity<InputState>,
    pub facets: Vec<ToolbarFacet<'a>>,
    /// "34 of 217 rules"
    pub shown: usize,
    pub total: usize,
    /// Active filter → CLEAR button is shown.
    pub active: bool,
    /// Called with (window, cx) when CLEAR is clicked — resets filter state,
    /// search input, and facet selects.
    pub on_clear: OnClear,
}

impl<'a> RulesToolbar<'a> {
    pub fn render(self) -> AnyElement {
        let mut row = h_flex().gap(px(6.)).items_center();

        row = row.child(Input::new(self.search_input).h(px(28.)).w(px(220.)));

        // `Select` hardcodes `.size_full()` on its wrapper in this
        // gpui-component rev, so its own width styles are ignored —
        // constrain the parent div instead.
        for facet in &self.facets {
            row = row.child(
                div()
                    .id(facet.id)
                    .w(px(facet.width))
                    .h(px(28.))
                    .child(Select::new(facet.state).placeholder(facet.placeholder)),
            );
        }

        row = row.child(
            Label::new(format!("{} of {} rules", self.shown, self.total))
                .text_size(px(10.))
                .text_color(colors::muted())
                .ml(px(4.)),
        );

        if self.active {
            let on_clear = self.on_clear.clone();
            row = row.child(
                action_btn("filter-clear", "CLEAR", colors::primary())
                    .on_click(move |_, window, cx| on_clear(window, cx)),
            );
        }

        row.into_any_element()
    }
}
