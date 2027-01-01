# Settings Window Architecture Guide

Complete guide to the Netkeep settings window implementation using gpui-component Table and Dialog.

## Overview

The settings window runs **in the same GPUI process** as the tray icon (the earlier `--settings` subprocess was removed when the tray was migrated to ksni). It manages firewall rules, egress routes, and proxy configurations using gpui-component's `Table` component with custom `TableDelegate` implementations for each tab, and `Dialog` for detail/edit views.

**Window size:** 960×720 pixels  
**Entry point:** [`main.rs::run_tray_monitor()`](../apps/gpui/src/main.rs) (opens the window on first "Settings…" tray action; raises it on subsequent clicks)  
**Module:** [`settings/`](../apps/gpui/src/settings/)

## Architecture

### Process Model

```
netkeep-gpui (single process)
  │
  ├── Tray icon (ksni SNI service on a dedicated tokio-runtime thread)
  │   - menu actions → std::mpsc channel → GPUI main loop
  │   - "Settings…" → cx.open_window() if no window, else window.activate_with_token(token)
  │
  ├── Monitor mode: polls daemon, spawns `--pending-id` dialog per pending decision
  │
  └── Settings window (opened in-process, raised on re-click)
       │
       ├── gpui_component::init(cx)
       ├── Theme::change(ThemeMode::Dark, None, cx)
       ├── fonts::apply_design_fonts(cx)
       │
       └── cx.open_window(...)
            │ WindowOptions { size: 960×720, titlebar }
            │
            └── Root::new(SettingsApp, window, cx)  // Required for Dialog
```


### Component Hierarchy

```
Root
└── SettingsApp (Render)
    ├── TitleBar (drag, close, settings icon)
    ├── TabBar (Rules / Egress / Targets / Proxies / General)
    └── Table content area
        ├── Table<RulesDelegate>     (when Rules tab active)
        ├── Table<EgressDelegate>    (when Egress tab active)
        ├── Table<TargetsDelegate>   (when Targets tab active)
        └── Table<ProxiesDelegate>   (when Proxies tab active)
```

### Data Flow

```
Daemon (Unix socket)
  │ ControlRequest::ListRules / ListEgresses / ListProxies
  │
  └──→ fetch_and_apply() [async, helpers.rs]
       │
       └──→ SettingsState entity update
            │
            └──→ cx.observe() triggers sync_tables()
                 │
                 ├── rules_table.update() → RulesDelegate.rules = ...
                 ├── egress_table.update() → EgressDelegate.egresses = ..., EgressDelegate.proxies = ...
                 ├── targets_table.update() → TargetsDelegate.egresses = ..., TargetsDelegate.proxies = ...
                 └── proxy_table.update() → ProxiesDelegate.proxies = ...
```

## File Structure

```
apps/gpui/src/settings/
├── mod.rs           # SettingsApp, SettingsState, tab switching, dialog handlers, Render
├── rules_tab.rs     # RulesDelegate (TableDelegate for firewall rules)
├── egress_tab.rs    # EgressDelegate (TableDelegate for egress routes)
├── targets_tab.rs   # TargetsDelegate (one row per target: state + Test)
├── proxies_tab.rs   # ProxiesDelegate (TableDelegate for proxy configs)
├── routing_tab.rs   # RoutingDelegate, routing summary line, egress option labels
├── rule_sets_tab.rs # Rule sets tab: imported sets (Reload / Remove), v2fly catalog, Import
└── helpers.rs       # fetch_and_apply(), parse_dns_csv(), parse_targets_csv(), route_summary(), route_summary_with_proxy_lookup()

apps/gpui/src/
├── rule_set_catalog.rs  # v2fly download into user cache, SHA-256 check against release .sha256sum, set list
└── https.rs             # shared HTTPS GET (rustls, https-only, redirects, body cap) for RDAP and the catalog

apps/gpui/src/components/
├── mod.rs           # re-exports all design-system primitives
└── modal.rs         # modal_header, modal_footer, field_label, table_badge, action_btn, proto_btn
```

## Key Types

### SettingsState

Shared state entity holding all data:

```rust
pub struct SettingsState {
    pub rules: Vec<core_types::Rule>,
    pub egresses: Vec<Egress>,
    pub proxies: Vec<ProxyConfig>,
    pub status: Option<String>,
    pub load_generation: u64,
    pub socket_path: String,
    pub active_tab: SettingsTab,
    /// Set by Edit button in proxy table rows; drained by SettingsApp observer.
    pub proxy_edit_request: Option<ProxyConfig>,
    /// Set by Edit button in egress table rows; drained by SettingsApp observer.
    pub egress_edit_request: Option<Egress>,
}
```

### SettingsApp

Main view holding table entities:

```rust
pub struct SettingsApp {
    state: Entity<SettingsState>,
    rules_table: Entity<TableState<RulesDelegate>>,
    egress_table: Entity<TableState<EgressDelegate>>,
    proxy_table: Entity<TableState<ProxiesDelegate>>,
    _subscriptions: Vec<Subscription>,  // Must keep alive!
}
```

## General Tab (GUI preferences)

The fourth tab holds settings that belong to the GUI process, not to daemon
policy. It currently has one switch: **Network lookup**, the opt-in RDAP lookup
described in [`decision-dialog-ux.md`](decision-dialog-ux.md#rdap-network-owner-opt-in).

- State lives in `SettingsState.preferences` (`apps/gpui/src/preferences.rs`).
- The switch saves immediately to `$XDG_CONFIG_HOME/netkeep/gui.json`
  (`NETKEEP_GUI_CONFIG` overrides the path). A save failure is shown in the
  existing status strip; the in-memory value stays changed so the user can
  retry.
- The decision dialog runs as a separate process, so it reads this file at
  startup. A toggle therefore applies to the next dialog that opens, not to
  one already on screen.
- Unknown keys and a missing file are tolerated; a missing file means every
  preference keeps its safe default (`network_lookup: false`).

## TableDelegate Implementations### RulesDelegate

**Columns:** ID (90px) | Process (110px) | Destination (180px) | Action (80px) | Duration (80px) | Route (90px) | Priority (56px, not resizable) | Controls (190px, not resizable)

Rows are shown in daemon-returned order (priority-descending); do not re-sort client-side. See [`docs/architecture.md`](architecture.md) → policy-engine for the ladder.

**Cell rendering:**
- ID: green/red dot (enabled/disabled) + short rule id
- Process: process name or "—" when unconstrained
- Destination: destination value (domain, IP, CIDR, wildcard, or "any")
- Action: color-coded badge (Allow=green, Deny=red, Ask=amber, Route=teal)
- Duration: PERM / SESSION badge
- Route: egress display name or "—"
- Priority: a 4px color strip encoding the rule's restriction level (teal=least restricted → red=most restricted); no number is shown. The color reflects the ladder rung, not the dragged position, so it stays truthful after reorder.
- Controls: Enable/Disable · Delete · ↑/↓ (reorder via `MoveRule`, which re-fetches the table)

### EgressDelegate

**Columns:** Name (140px) | Type (80px) | Targets (200px) | DNS (140px) | Status (80px) | Controls (160px, not resizable)

**Cell rendering:**
- Col 0: Egress name (bold) + ID in parentheses (muted, 10px)
- Col 1: `table_badge` — SYSTEM/PROXY/VPN/DIRECT
- Col 2: Comma-separated target list (via `route_summary_with_proxy_lookup` — displays proxy names, not IDs), each followed by its daemon-reported state in parentheses (`(up)`, `(down)`, `(disabled)`, …) from `Egress.target_states`
- Col 3: DNS servers (or `—`)
- Col 4: `table_badge` — ACTIVE when the daemon reports an available target, `NO TARGET` (red) when the egress has targets but none is usable, `UNROUTED` when it has none; `egress_status()` in `egress_tab.rs`
- Col 5: Edit button + Delete button (`action_btn`). The system-default egress shows Edit only, because its DNS list is the machine-wide default resolver and it has no output to delete.

**Proxy name resolution:** `EgressDelegate` holds a `proxies: Vec<ProxyConfig>` field (synced alongside egresses in `sync_tables`) so the Targets column can resolve proxy IDs to human-readable names.

### TargetsDelegate

**Columns:** Target (200px) | Kind (70px) | State (100px) | Egresses (180px) | Controls (90px, not resizable)

One row per unique `RouteTarget` across all egresses (`build_target_rows`); the same interface listed by several egresses appears once and the Egresses column names them all.

**Cell rendering:**
- Col 0: target name via `route_summary_with_proxy_lookup`
- Col 1: `table_badge` — TUN=green, DEV=primary, PROXY=teal
- Col 2: `table_badge` from `TargetState` — UP=green, DOWN=orange, ABSENT/UNREACHABLE=error, DISABLED=muted. State comes from the daemon's `Egress.target_states`; without it the row falls back to a local proxy-enabled/sysfs check.
- Col 3: Egress names that list the target
- Col 4: **Test** button → `SettingsState.target_test_request` → `open_target_test_dialog` → `ControlRequest::TestRouteTarget`. For a Proxy the result also updates the daemon's target health (a failed test makes the egress skip the proxy on the next decision); for Device/Tun the result is shown only, because the kernel listener owns that state.

### ProxiesDelegate

**Columns:** Name (140px) | Protocol (80px) | Address (160px) | Auth (120px) | Status (80px) | Controls (180px, not resizable)

**Cell rendering:**
- Col 0: Proxy name
- Col 1: `table_badge` — SOCKS5=green, HTTP=primary, SS=teal
- Col 2: host:port
- Col 3: Auth summary (None / user:*** / cipher-method)
- Col 4: `table_badge` — ACTIVE/INACTIVE
- Col 5: Edit button + Toggle button (`.border_color` override for toggle state) + Delete button (`action_btn`)

## Dialog Usage

### ⚠ render_dialog_layer — Required in Your Render Impl

**This is the most common mistake.** `window.open_dialog(...)` registers a dialog in `Root::active_dialogs`, but `Root::render` does **not** display it. You must call `Root::render_dialog_layer` at the end of your own `render()`:

```rust
impl Render for SettingsApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .child(/* title bar, tabs, table ... */)
            .children(footer_el)
            // ← REQUIRED or all open_dialog() calls are silent no-ops
            .children(Root::render_dialog_layer(window, &mut **cx))
            .into_any_element()
    }
}
```

`&mut **cx` is needed because `render_dialog_layer` expects `&mut App` but `cx` is `&mut Context<Self>`. Rust's auto-coercion works for method calls but not free-function call position — explicit double-deref is required.

### ⚠ `.confirm()` Is Required for Buttons to Appear

`on_ok` sets a callback but renders **no buttons**. You must call `.confirm()` (OK + Cancel) or `.alert()` (OK only):

```rust
// ❌ Dialog opens but has no buttons — can never be confirmed
dialog.on_ok(|_, _, _| true)

// ✅ Correct — footer with OK + Cancel
dialog
    .button_props(DialogButtonProps::default().ok_text("Save").cancel_text("Cancel"))
    .confirm()
    .on_ok(|_, _, _| true)
```

### Opening a Dialog on Button Click

Use `cx.listener` in `render()` — the callback receives `&mut Window`:

```rust
div()
    .id("add-proxy-btn")
    .on_click(cx.listener(|this, _, window, cx| {
        this.open_proxy_form_dialog(None, window, cx);
    }))
    .child("+ ADD PROXY")
```

### Opening a Dialog from a Table Row (Edit Button)

`TableDelegate::render_td` has no `&mut Window`, so you cannot call `open_dialog` directly. Instead, write a request into `SettingsState` and drain it from `observe_in`:

```rust
// In proxies_tab.rs render_td (controls column):
.on_click(move |_, _, cx| {
    if let Some(st) = state_edit.upgrade() {
        let _ = cx.update_entity(&st, |s: &mut SettingsState, cx| {
            s.proxy_edit_request = Some(proxy_edit.clone());
            cx.notify();   // triggers the observe_in below
        });
    }
})

// In SettingsApp::new():
cx.observe_in(&state, window, |this, _, window, cx| {
    this.sync_tables(cx);

    let edit = this.state.read(cx).proxy_edit_request.clone();
    if let Some(proxy) = edit {
        let _ = cx.update_entity(&this.state, |s, _cx| {
            s.proxy_edit_request = None;
            // ⚠ Do NOT call cx.notify() here — would re-trigger this observer
        });
        this.open_proxy_form_dialog(Some(proxy), window, cx);
        return;
    }

    cx.notify();
})
.detach();
```

### Double-Click on Row Opens Dialog

```rust
fn on_proxy_table_event(
    &mut self,
    _table: &Entity<TableState<ProxiesDelegate>>,
    event: &TableEvent,
    window: &mut Window,
    cx: &mut Context<Self>,
) {
    if let TableEvent::DoubleClickedRow(row_ix) = event {
        if let Some(proxy) = self.state.read(cx).proxies.get(*row_ix) {
            let proxy = proxy.clone();
            self.open_proxy_form_dialog(Some(proxy), window, cx);
        }
    }
}
```

### Form Dialog with Custom Header/Footer and Input Fields

All form dialogs use the `modal_header` / `modal_footer` pattern for a full-bleed title bar matching the design system. Create `InputState` entities **before** the dialog closure (closure is `Fn`, entities must exist before capture):

```rust
use crate::components::{field_label, modal_footer, modal_header, proto_btn};

fn open_proxy_form_dialog(
    &mut self,
    existing: Option<ProxyConfig>,
    window: &mut Window,
    cx: &mut Context<Self>,
) {
    let is_edit = existing.is_some();
    let (hdr_icon, hdr_title) = if is_edit { ("✏", "EDIT PROXY") } else { ("⊕", "ADD PROXY") };
    let ok_label = if is_edit { "Update" } else { "Add" };

    let init_name = existing.as_ref().map(|p| p.name.as_str()).unwrap_or("New Proxy");
    let name_input = cx.new(|cx| {
        let mut s = InputState::new(window, cx);
        s.set_value(init_name, window, cx);
        s
    });
    let name_c = name_input.clone();

    // Arc<Mutex<T>> for shared mutable state across Fn closure
    let selected_proto = Arc::new(Mutex::new(
        existing.as_ref().map(|p| p.protocol.clone()).unwrap_or(ProxyProtocol::Socks5)
    ));
    let proto_c = selected_proto.clone();

    window.open_dialog(cx, move |dialog, _, _cx| {
        let proto_for_ok = proto_c.clone();
        let name_for_ok = name_c.clone();

        dialog
            .p(px(0.))                  // zero padding → full-bleed title bar
            .close_button(false)        // modal_header provides ✕ button
            .title(modal_header(hdr_icon, hdr_title))
            .w(px(480.))
            .button_props(DialogButtonProps::default().ok_text(ok_label).cancel_text("Cancel"))
            .footer(|ok, cancel, w, cx| vec![modal_footer(cancel(w, cx), ok(w, cx))])
            .child(
                v_flex().px(px(16.)).py(px(16.)).gap(px(16.))
                    .child(v_flex().gap(px(4.))
                        .child(field_label("NAME"))
                        .child(Input::new(&name_c))
                    )
            )
            .on_ok(move |_, _, cx| {
                let name = name_for_ok.read(cx).value().to_string();
                let proto = proto_for_ok.lock().unwrap().clone();
                // ... create/update proxy ...
                true
            })
    });
}
```

**Pattern for egress form** (`open_egress_form_dialog`) is identical for user egresses — fields differ (Name, Color, Targets CSV, DNS CSV). The `parse_targets_csv` helper converts the targets text field into `Vec<RouteTarget>`.

**Default DNS** lives on the system-default egress (`eg-default`, the "Default Route" row). Its form hides the routing-target picker and keeps Name/Color/DNS, and adds two DNS-only fields:

- **Resolve default DNS through** — chips for `Direct (system path)` plus every egress that has a target (the default row itself excluded). Stored as `Egress.dns_egress_id`, not as a target snapshot: the daemon resolves the egress's first available target and its own `dns_servers` at query time. A muted line under the chips shows what the choice resolves to now, e.g. `VPN → proxy: Wireproxy → 1.1.1.1`, or `VPN has no target up right now`. A raw target set from the CLI (`Egress.dns_target`) is shown as a pinned-target note and is honoured while no egress is chosen.
- **Fake-IP ranges** — comma-separated CIDRs whose answers count as forged, with one-click research-backed presets (Iran block page, proxy fake-IP, sinkhole). Stored as `Egress.fake_ip_ranges`. The field is empty until a preset is clicked; presets are suggestions, not stored defaults.

Both save in the same `UpsertEgress` request as the DNS list; choosing an egress clears a pinned `dns_target`. The daemon rejects an unparseable range with the offending text, so a typo cannot silently disable detection. An ordinary egress hides both fields and keeps whatever it had stored. Those defaults are used for queries with no matching rule and for a matched egress with no resolvers of its own, before the system resolver. See [`docs/dns-forwarder.md`](dns-forwarder.md#default-dns) for the precedence and [`#forged-answer-detection-fake-ips`](dns-forwarder.md#forged-answer-detection-fake-ips) for the retry.

```mermaid
flowchart LR
    A["Egress form (Default Route)<br/>DNS · path · fake-IP ranges"] --> B["UpsertEgress(eg-default)"]
    B --> C{"Every CIDR parses?"}
    C -->|no| D["Error: fake-IP range rejected<br/>nothing written"]
    C -->|yes| E[(egresses: dns_egress_id<br/>egress_dns_servers<br/>egress_fake_ip_ranges)]
    E --> F["Shared DefaultDns cell<br/>(no restart)"]
    F --> G["DNS forwarder:<br/>default plan + forged-answer guard"]
```

**Rule form** (`open_rule_form_dialog`) adds one conditional field: a **PROCESS PRIORITY** HIGH/LOW selector, shown only when destination type is `Any` (a `process + Any` rule). This is the ladder slot choice — `High` (base 7) or `Low` (base 2). The selector is hidden for every other destination, since those are ranked by destination specificity and the choice does not apply.

- On **create**, the form sends `AddRuleWithProcessPriority` for `process + Any` rules and plain `AddRule` otherwise.
- On **edit**, the initial tier is inferred from the stored priority (`>= 7.0` → High, else Low) since `Rule` persists only the float, not the enum. Flipping the tier re-seeds the priority; leaving it unchanged carries the stored priority over (so a process-name typo fix does not disturb a manual reorder position). The form still sends `priority: 0.0` — the daemon owns priority assignment; see the [`control-api`](architecture.md#control-api) notes.

### `parse_targets_csv` — Egress Targets Field

Parses a comma-separated string like `"dev:eth0, tun:wg0, proxy:my-id"` into `Vec<RouteTarget>`:

```
tun:<name>   → RouteTarget::Tun(name)
proxy:<id>   → RouteTarget::Proxy(id)
dev:<name>   → RouteTarget::Device(name)
<bare>       → RouteTarget::Device(bare)     // fallback
```

Located in `settings/helpers.rs`.

### Critical: Fn vs FnOnce Closures

The dialog closure is `Fn` (called on every render frame while open). All captured values must support repeated use:

```rust
// ❌ BROKEN: moves dns, can't render again
.child(if dns.is_empty() { "—".to_string() } else { dns })

// ✅ CORRECT: clone in the branch that would consume
.child(if dns.is_empty() { "—".to_string() } else { dns.clone() })
```

## Common Patterns

### Async Delete with Daemon Call

```rust
// In render_td (Controls column):
let socket_path = self.socket_path.clone();
let weak = self.state_weak.clone();
let id_to_delete = item.id.clone();
let id_for_closure = id_to_delete.clone();

div()
    .child(
        Button::new(format!("delete-{id_to_delete}"))
            .label("✕")
            .on_click(move |_, _, cx| {
                let socket = socket_path.clone();
                let weak = weak.clone();
                let pid = id_for_closure.clone();
                cx.spawn(async move |_this, cx| {
                    let res = cx.background_executor().spawn(async move {
                        daemon::send_request(&socket, &ControlRequest::DeleteEgress { id: pid })
                    }).await;
                    if let Ok(ControlResponse::Ok) = res {
                        fetch_and_apply(weak, &socket, cx).await;
                    }
                }).detach();
            })
    )
```

### Toggle Enabled State

```rust
let new_enabled = !item.enabled;
let socket = self.socket_path.clone();
let weak = self.state_weak.clone();
let id = item.id.clone();

div()
    .child(
        div()
            .cursor_pointer()
            .on_click(move |_, _, cx| {
                let socket = socket.clone();
                let weak = weak.clone();
                let id = id.clone();
                cx.spawn(async move |_this, cx| {
                    let mut updated = item.clone();
                    updated.enabled = new_enabled;
                    let res = cx.background_executor().spawn(async move {
                        daemon::send_request(&socket, &ControlRequest::UpsertProxy(updated))
                    }).await;
                    if let Ok(ControlResponse::Ok) = res {
                        fetch_and_apply(weak, &socket, cx).await;
                    }
                }).detach();
            })
    )
```

### Design System Helpers (`components/modal.rs`)

All table and dialog primitives live in `apps/gpui/src/components/modal.rs` and are re-exported from `crate::components`:

```rust
use crate::components::{action_btn, field_label, modal_footer, modal_header, proto_btn, table_badge};
```

- `table_badge(label, color)` — inline bordered badge for Status/Type/Protocol columns
- `action_btn(id, label, color) -> Stateful<Div>` — small outline button; chain `.on_click(...)` directly
- `field_label(text)` — 10px bold muted uppercase label for form fields
- `modal_header(icon, title)` — full-bleed dialog title bar with ✕ close button
- `modal_footer(cancel, ok)` — styled footer bar accepting rendered button elements
- `proto_btn(label, text_color, border_color, on_click)` — protocol selector button for proxy form

## Gotchas and Lessons Learned

### 1. `subscribe_in` Returns `Subscription`, Not `()`

```rust
// ❌ BROKEN: .detach() doesn't exist on Subscription
cx.subscribe_in(&table, window, handler).detach();

// ✅ CORRECT: Store Subscription in Vec
let sub = cx.subscribe_in(&table, window, handler);
subscriptions.push(sub);
```

### 2. `column()` Returns `&Column`, Not `Column`

Store columns as `Vec<Column>` and return a reference:

```rust
struct MyDelegate {
    columns: Vec<Column>,
}

impl TableDelegate for MyDelegate {
    fn column(&self, col_ix: usize, _cx: &App) -> &Column {
        &self.columns[col_ix]
    }
}
```

### 3. `SettingsApp::new()` Needs `window` Parameter

```rust
// In main.rs open_window callback:
|window, cx| {
    let view = cx.new(|cx| SettingsApp::new(state, window, cx));
    cx.new(|cx| Root::new(view, window, cx))
}
```

### 4. `Context<Self>` Deref-Coercion to `App`

Methods like `state.read(cx)` expect `&App`, but `cx` is `&mut Context<Self>`. This works because `Context` derefs to `App`. Rust-analyzer may show false-positive errors here.

### 5. `window.open_dialog(cx, ...)` Signature

```rust
// cx is &mut Context<Self>, but open_dialog expects &mut App
// This works via deref coercion
window.open_dialog(cx, |dialog, _, _| { ... });
```

### 6. Borrow-After-Move in Closures

When using a value both in a request and a comparison, clone it before the closure:

```rust
let pid_req = proxy.id.clone();  // For the request
let pid_cmp = proxy.id.clone();  // For the comparison in retain()
cx.spawn(async move |_this, cx| {
    // Use pid_req for request, pid_cmp for retain
});
```

### 7. A Tall Form Needs a Bounded Scroll Body

`Dialog` clips its children to the window; it does not make them scrollable on its own (its internal scroll area has no height to work with when the content drives the dialog's height). A form that grows past the window — the egress form did once DNS path chips and fake-IP ranges were added — silently loses its last fields.

Wrap the form body in a container with an explicit maximum height and a scrollbar:

```rust
use gpui_component::scroll::ScrollableElement as _;

let body_max_height = (window.viewport_size().height - px(200.)).max(px(240.));

dialog.child(
    v_flex()
        .id("egress-form-body")
        .max_h(body_max_height)
        .overflow_y_scrollbar()
        .px(px(16.))
        .py(px(16.))
        .gap(px(16.))
        .child(/* fields */),
)
```

The dialog's header and footer live outside this container, so they stay visible while the middle scrolls. `overflow_y_scrollbar` (from gpui-component, not the plain gpui `overflow_y_scroll`) also renders the scrollbar; the plain method scrolls but gives the user no visible handle.

## Dependencies

```toml
# apps/gpui/Cargo.toml
[dependencies]
gpui = "0.2"
gpui-component = "0.5"
core-types.path = "../crates/core-types"
control-api.path = "../crates/control-api"
```

## Reference Files

The key files to understand are:

| File | Purpose |
|------|---------|
| [`settings/mod.rs`](../apps/gpui/src/settings/mod.rs) | Main settings app, tab switching, dialog handlers, render |
| [`settings/rules_tab.rs`](../apps/gpui/src/settings/rules_tab.rs) | RulesDelegate — rule table with toggle/delete |
| [`settings/egress_tab.rs`](../apps/gpui/src/settings/egress_tab.rs) | EgressDelegate — egress table with type badges |
| [`settings/proxies_tab.rs`](../apps/gpui/src/settings/proxies_tab.rs) | ProxiesDelegate — proxy table with protocol badges |
| [`settings/helpers.rs`](../apps/gpui/src/settings/helpers.rs) | Async data fetch, DNS parsing, route summary |
| [`main.rs`](../apps/gpui/src/main.rs) | Entry point, `run_settings()` function |
| [`colors.rs`](../apps/gpui/src/colors.rs) | Material Design 3 dark theme colors |
| [`daemon.rs`](../apps/gpui/src/daemon.rs) | Unix socket IPC helpers |

## Next Steps

- [x] Add proxy form dialog (name, protocol, host, port) — Add + Edit
- [x] Add egress form dialog (name, color, targets CSV, DNS CSV) — Add + Edit
- [x] Custom design-system modal header/footer — full-bleed title bar with ✕ button
- [x] Reusable `table_badge`, `action_btn`, `field_label`, `proto_btn` components in `components/modal.rs`
- [x] Egress target ordering persisted (`egress_targets.position`) — the Settings editor has no reorder controls yet; the tray "Egress routes" submenu (targets and Add target…) and `netkeep-cli egress move-target` / `add-target` do this today
- [ ] Auth fields in proxy form dialog (Basic / Shadowsocks)
- [ ] Drag-and-drop (or arrow) reordering in the Egress edit dialog — the storage and daemon side are done; only the controls are missing
- [ ] Search/filter for rules table
- [ ] Bulk actions (enable/disable multiple rules)
