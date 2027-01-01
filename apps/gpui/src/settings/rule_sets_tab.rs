//! Rule sets tab — imported sets (with Reload / Remove) and a browse list of
//! the v2fly upstream files (geoip.dat, dc.dat).
//!
//! The Settings process downloads the upstream file into the user cache and
//! verifies its SHA-256 against the release's `.sha256sum` before showing
//! any set. Import sends `UpdateRuleSet` with that cached local path; the
//! daemon copies the file under its data directory and never downloads.

use control_api::{ControlRequest, ControlResponse, RuleSetStatusRecord};
use core_types::RuleSetFormat;
use gpui::{
    div, prelude::FluentBuilder as _, px, AnyElement, App, Entity, InteractiveElement, IntoElement,
    ParentElement, StatefulInteractiveElement, Styled, WeakEntity,
};

use gpui_component::h_flex;
use gpui_component::input::{Input, InputState};
use gpui_component::label::Label;
use gpui_component::scroll::ScrollableElement as _;
use gpui_component::v_flex;

use crate::colors;
use crate::components::{action_btn, table_badge};
use crate::daemon;
use crate::rule_set_catalog::{self, CatalogSet};

use super::{fetch_and_apply, SettingsState};

/// Normalize a set id for comparison; falls back to lowercase.
fn norm_id(id: &str) -> String {
    core_types::normalize_set_id(id).unwrap_or_else(|| id.trim().to_ascii_lowercase())
}

/// Does any rule (access or routing) name this set?
pub fn rules_using_set(state: &SettingsState, set_id: &str) -> (usize, usize) {
    let want = norm_id(set_id);
    let access = state
        .rules
        .iter()
        .filter(|r| dest_is_set(&r.destination, &want))
        .count();
    let routing = state
        .route_rules
        .iter()
        .filter(|r| dest_is_set(&r.destination, &want))
        .count();
    (access, routing)
}

fn dest_is_set(dest: &core_types::DestinationMatcher, want_norm: &str) -> bool {
    match dest {
        core_types::DestinationMatcher::RuleSet { set_id } => norm_id(set_id) == want_norm,
        _ => false,
    }
}

// ── Background actions (App-level so list rows can start them) ─────────────

/// Download (or refresh) the upstream `.dat` for `format`, verify it, and
/// store the catalog on the state entity. Work runs on the background
/// executor; the UI shows "Downloading…" meanwhile.
pub fn spawn_download_catalog(
    state: WeakEntity<SettingsState>,
    format: RuleSetFormat,
    refresh: bool,
    cx: &mut App,
) {
    let Some(dir) = rule_set_catalog::cache_dir() else {
        state
            .update(cx, |s, cx| {
                let msg = Some(Err("no cache directory available".to_string()));
                match format {
                    RuleSetFormat::Geoip => s.catalog_geoip = msg,
                    RuleSetFormat::Geosite => s.catalog_geosite = msg,
                }
                cx.notify();
            })
            .ok();
        return;
    };
    {
        let busy = state
            .read_with(cx, |s, _| match format {
                RuleSetFormat::Geoip => s.catalog_loading_geoip,
                RuleSetFormat::Geosite => s.catalog_loading_geosite,
            })
            .unwrap_or(true);
        if busy {
            return;
        }
    }
    let set_loading = move |s: &mut SettingsState, on: bool| match format {
        RuleSetFormat::Geoip => s.catalog_loading_geoip = on,
        RuleSetFormat::Geosite => s.catalog_loading_geosite = on,
    };
    state
        .update(cx, |s, cx| {
            set_loading(s, true);
            cx.notify();
        })
        .ok();
    let weak = state.clone();
    cx.spawn(async move |cx| {
        let now = daemon::unix_now();
        let res = cx
            .background_executor()
            .spawn(async move {
                rule_set_catalog::load_or_fetch(format, &dir, refresh, now, |source| {
                    rule_set_catalog::fetch_source(source)
                })
            })
            .await;
        weak.update(cx, |s, cx| {
            set_loading(s, false);
            match format {
                RuleSetFormat::Geoip => s.catalog_geoip = Some(res),
                RuleSetFormat::Geosite => s.catalog_geosite = Some(res),
            }
            cx.notify();
        })
        .ok();
    })
    .detach();
}

/// Import one set from the verified cached file via `UpdateRuleSet` (local
/// path). Refreshes the imported list afterwards.
pub fn spawn_import_set(state: WeakEntity<SettingsState>, set: CatalogSet, cx: &mut App) {
    let (cached, socket_path) = match state.read_with(cx, |s, _| {
        let c = match set.format {
            RuleSetFormat::Geoip => s.catalog_geoip.clone(),
            RuleSetFormat::Geosite => s.catalog_geosite.clone(),
        };
        (c, s.socket_path.clone())
    }) {
        Ok(v) => v,
        Err(_) => return,
    };
    let Some(Ok(catalog)) = cached else {
        state
            .update(cx, |s, cx| {
                s.status = Some("Download the file before importing a set.".into());
                cx.notify();
            })
            .ok();
        return;
    };
    let name = set.id();
    let kind = set.format.as_str().to_string();
    let source_path = catalog.path.to_string_lossy().to_string();
    state
        .update(cx, |s, cx| {
            s.status = Some(format!("Importing {name}…"));
            cx.notify();
        })
        .ok();
    let weak = state.clone();
    cx.spawn(async move |cx| {
        let sock_send = socket_path.clone();
        let res = cx
            .background_executor()
            .spawn(async move {
                daemon::send_request(
                    &sock_send,
                    &ControlRequest::UpdateRuleSet {
                        name,
                        kind,
                        source_path,
                    },
                )
            })
            .await;
        weak.update(cx, |s, cx| {
            match res {
                Ok(ControlResponse::RuleSetStatus(record)) => {
                    s.status = Some(format!(
                        "Rule set {} imported: {} entries, sha256 {}.",
                        record.meta.id,
                        record.meta.entry_count,
                        rule_set_catalog::short_digest(&record.meta.digest)
                    ));
                }
                Ok(ControlResponse::Error(msg)) => {
                    s.status = Some(format!("import rule set failed: {msg}"));
                }
                Err(e) => {
                    s.status = Some(format!("import rule set failed: {e}"));
                }
                _ => {
                    s.status = Some("unexpected response from daemon".into());
                }
            }
            cx.notify();
        })
        .ok();
        fetch_and_apply(weak, &socket_path, cx).await;
    })
    .detach();
}

/// Re-read a set's stored file (after the user replaced it on disk).
pub fn spawn_reload_set(state: WeakEntity<SettingsState>, set_id: String, cx: &mut App) {
    let Some(sock) = state.read_with(cx, |s, _| s.socket_path.clone()).ok() else {
        return;
    };
    let weak = state.clone();
    cx.spawn(async move |cx| {
        let sock_send = sock.clone();
        let res = cx
            .background_executor()
            .spawn(async move {
                daemon::send_request(&sock_send, &ControlRequest::ReloadRuleSet { name: set_id })
            })
            .await;
        weak.update(cx, |s, cx| {
            match &res {
                Ok(ControlResponse::Error(msg)) => {
                    s.status = Some(format!("reload rule set failed: {msg}"));
                }
                Err(e) => {
                    s.status = Some(format!("reload rule set failed: {e}"));
                }
                _ => {}
            }
            cx.notify();
        })
        .ok();
        fetch_and_apply(weak, &sock, cx).await;
    })
    .detach();
}

/// Ask the Settings window to open the Remove confirmation for `set_id`.
/// The observer in `SettingsApp` drains the request and opens the dialog
/// with a window context (dialogs need one).
pub fn request_remove_set(state: WeakEntity<SettingsState>, set_id: String, cx: &mut App) {
    state
        .update(cx, |s, cx| {
            s.ruleset_remove_request = Some(set_id);
            cx.notify();
        })
        .ok();
}

// ── Rendering ──────────────────────────────────────────────────────────────

/// Shown on the tab above the lists.
pub fn rule_sets_callout() -> AnyElement {
    h_flex()
        .gap(px(8.))
        .items_start()
        .p(px(8.))
        .rounded(px(4.))
        .border_1()
        .border_color(colors::border())
        .bg(colors::surface_container())
        .child(
            Label::new("i")
                .text_size(px(11.))
                .text_color(colors::primary()),
        )
        .child(
            div().flex_1().child(
                Label::new(
                    "Rule sets come from the v2fly releases on GitHub (geoip.dat and \
                     dlc.dat for geosite). Download fetches the file into the cache and \
                     checks it against the release's published SHA-256 before listing its \
                     sets. Import hands that local file to the daemon, which copies it, \
                     records its digest and date, and loads it. The daemon never downloads \
                     anything; it only reads the file.",
                )
                .text_size(px(11.))
                .text_color(colors::muted()),
            ),
        )
        .into_any_element()
}

/// The imported-sets list with status, Reload and Remove.
pub fn imported_sets_section(
    rows: &[RuleSetStatusRecord],
    state_weak: WeakEntity<SettingsState>,
) -> AnyElement {
    let mut list = v_flex().gap(px(2.));
    let header = h_flex()
        .items_center()
        .gap(px(10.))
        .px(px(6.))
        .py(px(3.))
        .child(
            div()
                .w(px(130.))
                .child(crate::components::field_label("NAME")),
        )
        .child(
            div()
                .w(px(78.))
                .child(crate::components::field_label("TYPE")),
        )
        .child(
            div()
                .w(px(86.))
                .child(crate::components::field_label("ENTRIES")),
        )
        .child(
            div()
                .w(px(112.))
                .child(crate::components::field_label("DIGEST")),
        )
        .child(
            div()
                .w(px(88.))
                .child(crate::components::field_label("UPDATED")),
        )
        .child(
            div()
                .w(px(92.))
                .child(crate::components::field_label("STATUS")),
        )
        .child(div().flex_1());
    list = list.child(header);
    if rows.is_empty() {
        list = list.child(
            Label::new(
                "No rule sets imported yet. Download a file below and import one of its sets.",
            )
            .text_size(px(11.))
            .text_color(colors::muted()),
        );
    }
    for row in rows {
        let loaded = row.status == "loaded";
        let (status_label, status_color) = match row.status.as_str() {
            "loaded" => ("LOADED", colors::green()),
            "unloaded" => ("UNLOADED", colors::muted()),
            other => (other, colors::error()),
        };
        let status_label = status_label.to_uppercase();
        let detail = row.detail.clone().unwrap_or_default();
        let digest = rule_set_catalog::short_digest(&row.meta.digest);
        let date = rule_set_catalog::format_utc_date(row.meta.updated_at_secs);
        let type_color = match row.meta.format {
            RuleSetFormat::Geoip => colors::teal(),
            RuleSetFormat::Geosite => colors::primary(),
        };

        let id_reload = row.meta.id.clone();
        let sw_reload = state_weak.clone();
        let id_remove = row.meta.id.clone();
        let sw_remove = state_weak.clone();

        list = list.child(
            h_flex()
                .items_center()
                .gap(px(10.))
                .px(px(6.))
                .py(px(5.))
                .rounded(px(3.))
                .when(!loaded, |el| el.bg(colors::error().opacity(0.05)))
                .child(
                    div()
                        .w(px(130.))
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(
                            Label::new(row.meta.id.clone())
                                .text_size(px(12.))
                                .text_color(if loaded {
                                    colors::text()
                                } else {
                                    colors::muted()
                                }),
                        ),
                )
                .child(div().w(px(78.)).child(table_badge(
                    row.meta.format.as_str().to_uppercase().as_str(),
                    type_color,
                )))
                .child(
                    div().w(px(86.)).child(
                        Label::new(format!("{}", row.meta.entry_count))
                            .text_size(px(11.))
                            .text_color(colors::muted()),
                    ),
                )
                .child(
                    div().w(px(112.)).child(
                        Label::new(digest)
                            .text_size(px(10.))
                            .text_color(colors::muted()),
                    ),
                )
                .child(
                    div().w(px(88.)).child(
                        Label::new(date)
                            .text_size(px(10.))
                            .text_color(colors::muted()),
                    ),
                )
                .child(
                    div()
                        .w(px(92.))
                        .child(table_badge(&status_label, status_color)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(
                            Label::new(detail)
                                .text_size(px(10.))
                                .text_color(colors::error()),
                        ),
                )
                .child(
                    h_flex()
                        .gap(px(4.))
                        .child(
                            action_btn(
                                format!("ruleset-reload-{}", row.meta.id),
                                "Reload",
                                colors::muted(),
                            )
                            .on_click(move |_, _, cx| {
                                spawn_reload_set(sw_reload.clone(), id_reload.clone(), cx);
                            }),
                        )
                        .child(
                            action_btn(
                                format!("ruleset-remove-{}", row.meta.id),
                                "Remove",
                                colors::error(),
                            )
                            .on_click(move |_, _, cx| {
                                request_remove_set(sw_remove.clone(), id_remove.clone(), cx);
                            }),
                        ),
                ),
        );
    }
    list.into_any_element()
}

/// Read-only summary for one upstream file plus its verified set list.
pub fn catalog_source_section(
    format: RuleSetFormat,
    catalog: Option<&Result<rule_set_catalog::Catalog, String>>,
    loading: bool,
    imported: &[RuleSetStatusRecord],
    filter_input: &Entity<InputState>,
    filter: &str,
    state_weak: WeakEntity<SettingsState>,
) -> AnyElement {
    let source = rule_set_catalog::source_for(format);
    let imported_ids: Vec<String> = imported.iter().map(|r| norm_id(&r.meta.id)).collect();
    let filter = filter.trim().to_ascii_lowercase();

    let heading = match format {
        RuleSetFormat::Geoip => format!("geoip.dat  ·  v2fly/geoip  ·  ~{} MB", source.approx_mb),
        RuleSetFormat::Geosite => format!(
            "dlc.dat (geosite)  ·  v2fly/domain-list-community  ·  ~{} MB",
            source.approx_mb
        ),
    };
    let note = match format {
        RuleSetFormat::Geoip => "Sets are country codes (geoip:ir, geoip:cn, …).",
        RuleSetFormat::Geosite => "Sets are category names (geosite:ads, geosite:cn, …).",
    };

    let has_cache = matches!(catalog, Some(Ok(_)));
    let button_label = if loading {
        "Downloading…"
    } else if has_cache {
        "Refresh"
    } else {
        "Download"
    };
    let weak_btn = state_weak.clone();
    let dl_button = div()
        .id(gpui::ElementId::Name(
            format!("catalog-dl-{}", source.file_name).into(),
        ))
        .text_size(px(10.))
        .font_weight(gpui::FontWeight::BOLD)
        .px(px(8.))
        .py(px(3.))
        .rounded(px(3.))
        .border_1()
        .border_color(if loading {
            colors::border()
        } else {
            colors::primary()
        })
        .text_color(if loading {
            colors::muted()
        } else {
            colors::primary()
        })
        .when(!loading, |el| el.cursor_pointer())
        .on_click(move |_, _, cx| {
            if loading {
                return;
            }
            spawn_download_catalog(weak_btn.clone(), format, has_cache, cx);
        })
        .child(button_label.to_string());

    let mut block = v_flex()
        .gap(px(6.))
        .p(px(10.))
        .rounded(px(4.))
        .border_1()
        .border_color(colors::border())
        .bg(colors::bg())
        .child(
            h_flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div().flex_1().child(
                        Label::new(heading)
                            .text_size(px(11.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(colors::text()),
                    ),
                )
                .child(dl_button),
        )
        .child(
            Label::new(note)
                .text_size(px(10.))
                .text_color(colors::muted()),
        );

    match catalog {
        None => {
            block = block.child(
                Label::new(format!(
                    "Not downloaded yet. Download fetches {} from the latest v2fly \
                     release and checks it against the release's published SHA-256.",
                    source.file_name
                ))
                .text_size(px(11.))
                .text_color(colors::muted()),
            );
        }
        Some(Err(err)) => {
            block = block.child(
                Label::new(format!("Download failed: {err}"))
                    .text_size(px(11.))
                    .text_color(colors::error()),
            );
        }
        Some(Ok(cat)) => {
            let date = rule_set_catalog::format_utc_date(cat.fetched_at_secs);
            block = block.child(
                h_flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Label::new(format!(
                            "Cached {date} · {} · {} sets · sha256 {}",
                            rule_set_catalog::format_bytes(cat.byte_len),
                            cat.sets.len(),
                            rule_set_catalog::short_digest(&cat.digest)
                        ))
                        .text_size(px(10.))
                        .text_color(colors::muted()),
                    )
                    .child(div().flex_1().child(Input::new(filter_input).h(px(26.)))),
            );
            let shown: Vec<&CatalogSet> = cat
                .sets
                .iter()
                .filter(|s| {
                    filter.is_empty() || s.code.contains(&filter) || s.id().contains(&filter)
                })
                .collect();
            if shown.is_empty() {
                block = block.child(
                    Label::new(format!(
                        "No sets match \u{201c}{filter}\u{201d} in this file."
                    ))
                    .text_size(px(11.))
                    .text_color(colors::muted()),
                );
            } else {
                let total_shown = shown.len();
                let mut list = v_flex().gap(px(2.));
                for set in shown.into_iter().take(400) {
                    let id = set.id();
                    let already = imported_ids.contains(&norm_id(&id));
                    let set_c = set.clone();
                    let weak_imp = state_weak.clone();
                    let action: AnyElement = if already {
                        table_badge("IMPORTED", colors::green())
                    } else {
                        action_btn(
                            format!("catalog-import-{}", set.id()),
                            "Import",
                            colors::primary(),
                        )
                        .on_click(move |_, _, cx| {
                            spawn_import_set(weak_imp.clone(), set_c.clone(), cx);
                        })
                        .into_any_element()
                    };
                    list = list.child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .px(px(4.))
                            .py(px(2.))
                            .child(
                                div()
                                    .w(px(240.))
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(
                                        Label::new(id)
                                            .text_size(px(11.))
                                            .text_color(colors::text()),
                                    ),
                            )
                            .child(
                                div().w(px(120.)).child(
                                    Label::new(set.count_label())
                                        .text_size(px(10.))
                                        .text_color(colors::muted()),
                                ),
                            )
                            .child(div().flex_1())
                            .child(action),
                    );
                }
                block = block.child(
                    v_flex()
                        .id(gpui::ElementId::Name(
                            format!("catalog-list-{}", source.file_name).into(),
                        ))
                        .max_h(px(240.))
                        .overflow_y_scrollbar()
                        .child(list),
                );
                if total_shown > 400 {
                    block = block.child(
                        Label::new(format!(
                            "Showing the first 400 of {total_shown} matches — type a filter to narrow."
                        ))
                        .text_size(px(10.))
                        .text_color(colors::muted()),
                    );
                }
            }
        }
    }
    block.into_any_element()
}

/// Load the cached catalog (no network) once when the Rule sets tab opens.
pub fn load_catalog_cache(state: WeakEntity<SettingsState>, format: RuleSetFormat, cx: &mut App) {
    let Some(dir) = rule_set_catalog::cache_dir() else {
        return;
    };
    let now = daemon::unix_now();
    let cached = match rule_set_catalog::load_or_fetch(format, &dir, false, now, |_| {
        Err("not downloaded".to_string())
    }) {
        Ok(c) => Some(Ok(c)),
        Err(e) if e.contains("no cached") || e.contains("not downloaded") => None,
        Err(e) => Some(Err(e)),
    };
    state
        .update(cx, |s, cx| {
            match format {
                RuleSetFormat::Geoip if s.catalog_geoip.is_none() => s.catalog_geoip = cached,
                RuleSetFormat::Geosite if s.catalog_geosite.is_none() => s.catalog_geosite = cached,
                _ => {}
            }
            cx.notify();
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::{DestinationMatcher, RouteRule, Rule, RuleAction, RuleDuration};

    fn rule_with_set(id: &str, set_id: &str) -> Rule {
        Rule {
            id: id.into(),
            enabled: true,
            process_name: Some("firefox".into()),
            process_exe: None,
            destination: DestinationMatcher::RuleSet {
                set_id: set_id.into(),
            },
            action: RuleAction::Deny,
            duration: RuleDuration::Permanent,
            priority: 1.0,
        }
    }

    fn route_with_set(id: &str, set_id: &str) -> RouteRule {
        RouteRule {
            id: id.into(),
            enabled: true,
            process_name: Some("steam".into()),
            process_exe: None,
            destination: DestinationMatcher::RuleSet {
                set_id: set_id.into(),
            },
            egress_id: "eg-vpn".into(),
            duration: RuleDuration::Permanent,
            priority: 1.0,
        }
    }

    #[test]
    fn counts_rules_that_use_a_set_case_insensitively() {
        let mut state = SettingsState::new("/tmp/none.sock".into());
        state.rules = vec![
            rule_with_set("a1", "geoip:IR"),
            rule_with_set("a2", "geosite:ads"),
        ];
        state.route_rules = vec![route_with_set("r1", "geoip:ir")];
        assert_eq!(rules_using_set(&state, "geoip:ir"), (1, 1));
        assert_eq!(rules_using_set(&state, "geosite:cn"), (0, 0));
    }
}
