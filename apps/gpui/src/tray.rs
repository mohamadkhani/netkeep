//! System tray via the StatusNotifierItem (SNI) protocol.
//!
//! Uses our vendored `ksni` fork (crates/ksni) which adds the
//! `ProvideXdgActivationToken` SNI method. The GNOME AppIndicator shell
//! extension mints an xdg-activation token **inside the compositor** and
//! delivers it to us via that method immediately before activating/clicking;
//! we stash it and forward it to the GPUI window so Mutter honors the raise
//! (instead of falling back to a demand-attention notification).
//!
//! See docs/tray-window-focus-wayland.md and the
//! gnome-appindicator-provide-xdg-activation-token memory.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use core_types::{Egress, ProxyConfig, RouteTarget};
use ksni::{
    menu::{MenuItem, StandardItem, SubMenu},
    Category, Icon, Tray,
};

/// How long the icon blinks after a sustained-failure episode starts. After
/// this window the icon returns to its normal state even while failures
/// continue; the tooltip keeps listing them.
const ALERT_BLINK_SECS: u64 = 10;
/// Half-period of the blink (one on/off step).
const ALERT_BLINK_INTERVAL_MS: u64 = 500;

/// The last compositor-provided activation token, shared between the SNI
/// service thread (which receives it) and the menu-item click handlers.
pub type SharedToken = Arc<Mutex<Option<String>>>;

/// Actions the tray requests the GPUI main loop to perform.
pub enum TrayAction {
    /// Toggle NFQUEUE interception on.
    NfqueueEnable,
    /// Toggle NFQUEUE interception off.
    NfqueueDisable,
    /// Open or raise the settings window. The optional token is the
    /// compositor-minted xdg-activation token to feed `activate_with_token`.
    Settings { token: Option<String> },
    /// Open or raise the activity log viewer window.
    LogViewer { token: Option<String> },
    /// Route this egress's traffic through `target` while it stays up: the
    /// target is moved to the front of the egress's list.
    MoveEgressTarget {
        egress_id: String,
        target: RouteTarget,
    },
    /// Add `target` to this egress as its last fallback.
    AddEgressTarget {
        egress_id: String,
        target: RouteTarget,
    },
    /// Remove `target` from this egress's list.
    RemoveEgressTarget {
        egress_id: String,
        target: RouteTarget,
    },
    /// Quit the whole app.
    Quit,
}

/// State updates the tray applies to its icon and tooltip.
#[derive(Debug, Clone)]
pub enum TrayUpdate {
    /// Interception was switched on or off.
    Nfqueue(bool),
    /// A data-path failure was reported recently; `tips` are the newest ones.
    Alerts { active: bool, tips: Vec<String> },
    /// Egresses and proxies changed (edited in Settings, or a target was
    /// chosen or added here), so the submenus are rebuilt.
    Egresses {
        egresses: Vec<Egress>,
        proxies: Vec<ProxyConfig>,
        interfaces: Vec<(RouteTarget, String)>,
    },
}

/// Transient blink state for a sustained-failure episode.
///
/// Amber is shown only while the blink is in its on phase. When the window
/// expires, `until` clears and the icon returns to the normal colour even if
/// `active` stays true; the tooltip still reports the failures.
#[derive(Debug, Default)]
struct AlertBlink {
    active: bool,
    until: Option<Instant>,
    on: bool,
}

impl AlertBlink {
    /// Start a blink when the episode transitions from quiet to active.
    /// Repeated `active` updates do not restart an ongoing or finished blink.
    fn apply(&mut self, active: bool, now: Instant) {
        if active && !self.active {
            self.until = Some(now + Duration::from_secs(ALERT_BLINK_SECS));
            self.on = true;
        } else if !active {
            self.until = None;
            self.on = false;
        }
        self.active = active;
    }

    /// Advance the animation. Returns true when the visible state changed.
    fn tick(&mut self, now: Instant) -> bool {
        let Some(until) = self.until else {
            return false;
        };
        if now >= until {
            self.until = None;
            self.on = false;
            true
        } else {
            self.on = !self.on;
            true
        }
    }

    fn amber(&self) -> bool {
        self.active && self.until.is_some() && self.on
    }
}

/// Netkeep's SNI tray.
pub struct LogiTray {
    /// Last token delivered by the host before a click; consumed by menu handlers.
    pub token: SharedToken,
    /// Where menu actions are sent (to the GPUI main loop).
    pub action_tx: std::sync::mpsc::Sender<TrayAction>,
    /// Whether network interception is currently enabled (drives the icon).
    pub nfqueue_enabled: bool,
    /// A proxy or egress failed repeatedly in the recent window. Starts a
    /// short amber blink and keeps the failures in the tooltip: interception
    /// can be "on" while connections are silently breaking.
    pub alert_active: bool,
    /// Newest failures, one line each, shown in the tooltip.
    pub alert_tips: Vec<String>,
    /// Egresses shown as submenus. The order of each egress's targets is the
    /// routing order, so the first one is the one traffic uses while it is up.
    pub egresses: Vec<Egress>,
    /// Proxies, for naming `Proxy` targets by their human name.
    pub proxies: Vec<ProxyConfig>,
    /// Network interfaces an egress can be given as a target, as
    /// `(RouteTarget, label)` in the same order the Settings dialog lists them.
    /// Mixed with `proxies` this is the candidate set for "Add target…".
    pub interfaces: Vec<(RouteTarget, String)>,
    /// Transient amber blink for a new sustained-failure episode.
    blink: AlertBlink,
}

impl LogiTray {
    pub fn new(
        action_tx: std::sync::mpsc::Sender<TrayAction>,
        token: SharedToken,
        nfqueue_enabled: bool,
    ) -> Self {
        Self {
            token,
            action_tx,
            nfqueue_enabled,
            alert_active: false,
            alert_tips: Vec::new(),
            egresses: Vec::new(),
            proxies: Vec::new(),
            interfaces: Vec::new(),
            blink: AlertBlink::default(),
        }
    }
}

impl Tray for LogiTray {
    fn id(&self) -> String {
        "netkeep".into()
    }
    fn title(&self) -> String {
        "Netkeep".into()
    }
    fn category(&self) -> Category {
        Category::SystemServices
    }
    fn icon_name(&self) -> String {
        // Deliberately empty. GNOME's AppIndicator extension prefers
        // `IconName` over `IconPixmap` whenever the name resolves in the icon
        // theme (see appIndicator.js `_createIcon`: `if (name) { ...; if (gicon)
        // return gicon; }`). A real name like "security-high" shadows our
        // pixmap, so the color would never change. Returning "" forces the
        // extension to render our `icon_pixmap`, which is the only thing we
        // can color dynamically.
        String::new()
    }
    fn icon_pixmap(&self) -> Vec<Icon> {
        // `blink.amber()` is true only during the short on-phase of a new
        // alert episode. A long-running failure leaves `alert_active` true so
        // the tooltip stays honest, but the icon returns to its normal colour.
        let color = if self.blink.amber() {
            crate::colors::TRAY_ALERT
        } else if self.nfqueue_enabled {
            crate::colors::TRAY_ACTIVE
        } else {
            crate::colors::TRAY_IDLE
        };
        vec![shield_icon(color)]
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        let mut description = if self.nfqueue_enabled {
            "Network interception enabled".to_string()
        } else {
            "Network interception disabled".to_string()
        };
        if self.alert_active {
            description.push_str("\nConnection problems detected:");
            for tip in self.alert_tips.iter().take(3) {
                description.push_str("\n· ");
                description.push_str(tip);
            }
        }
        ksni::ToolTip {
            title: "Netkeep".into(),
            description,
            ..Default::default()
        }
    }

    fn on_activation_token(&mut self, token: String) {
        crate::diag_log(&format!(
            "tray: ProvideXdgActivationToken received ({} chars)",
            token.len()
        ));
        if let Ok(mut g) = self.token.lock() {
            *g = Some(token);
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let token = self.token.clone();
        let tx_manage = self.action_tx.clone();
        let token_for_manage = token.clone();

        let tx_log = self.action_tx.clone();
        let token_for_log = token.clone();

        let tx_enable = self.action_tx.clone();
        let tx_disable = self.action_tx.clone();
        let tx_quit = self.action_tx.clone();

        vec![
            MenuItem::Standard(StandardItem {
                label: "Enable Network Interception".into(),
                activate: Box::new(move |_this| {
                    let _ = tx_enable.send(TrayAction::NfqueueEnable);
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: "Disable Network Interception".into(),
                activate: Box::new(move |_this| {
                    let _ = tx_disable.send(TrayAction::NfqueueDisable);
                }),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Activity Log…".into(),
                activate: Box::new(move |_this| {
                    let token = token_for_log.lock().ok().and_then(|mut g| g.take());
                    let _ = tx_log.send(TrayAction::LogViewer { token });
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: "Settings…".into(),
                activate: Box::new(move |_this| {
                    // The host delivered the token (if it supports
                    // ProvideXdgActivationToken) just before this click.
                    let token = token_for_manage.lock().ok().and_then(|mut g| g.take());
                    let _ = tx_manage.send(TrayAction::Settings { token });
                }),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::SubMenu(SubMenu {
                label: "Egress routes".into(),
                submenu: self.egress_menu_items(),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Quit".into(),
                activate: Box::new(move |_this| {
                    let _ = tx_quit.send(TrayAction::Quit);
                }),
                ..Default::default()
            }),
        ]
    }
}

impl LogiTray {
    /// One submenu per egress, each listing that egress's targets in routing
    /// order with the front one marked. Picking a target moves it to the front
    /// — the only way to steer an egress without editing it in Settings.
    ///
    /// This mirrors what the daemon does, not a second policy: a target that
    /// is down cannot be picked, because `first_available_target()` would skip
    /// it anyway, and marking one that is up as selected would claim a route
    /// the packet path is not using.
    fn egress_menu_items(&self) -> Vec<MenuItem<LogiTray>> {
        if self.egresses.is_empty() {
            return vec![MenuItem::Standard(StandardItem {
                label: "No egresses configured".into(),
                enabled: false,
                ..Default::default()
            })];
        }
        self.egresses
            .iter()
            .map(|egress| {
                MenuItem::SubMenu(SubMenu {
                    label: egress_submenu_label(egress),
                    submenu: self.target_menu_items(egress),
                    ..Default::default()
                })
            })
            .collect()
    }

    fn target_menu_items(&self, egress: &Egress) -> Vec<MenuItem<LogiTray>> {
        let mut items: Vec<MenuItem<LogiTray>> = Vec::new();
        if egress.targets.is_empty() {
            items.push(MenuItem::Standard(StandardItem {
                label: "System routing — no targets".into(),
                enabled: false,
                ..Default::default()
            }));
        } else {
            // One submenu per target, not a radio list. Clicking a target
            // used to switch the route on the spot, which made a misclick
            // expensive; the actions are now an explicit choice inside the
            // target's own submenu.
            items.extend(self.target_submenus(egress));
        }

        // Adding is offered for every egress, including one with no targets:
        // that is the case where the user has nothing to pick and needs one.
        // `eg-default` is the exception — its empty list *is* the system
        // routing table, and the daemon refuses to give it outputs.
        let add_items = if egress.is_system_default {
            Vec::new()
        } else {
            self.add_target_menu_items(egress)
        };
        items.extend(add_items);
        items
    }

    /// The target traffic is using right now: the first one that is up, which
    /// is what `first_available_target()` picks. `None` when every target is
    /// down (the daemon drops those flows — fail-close).
    fn active_target_index(available: &[bool]) -> Option<usize> {
        available.iter().position(|is_up| *is_up)
    }

    fn target_submenus(&self, egress: &Egress) -> Vec<MenuItem<LogiTray>> {
        let available: Vec<bool> = egress
            .targets
            .iter()
            .enumerate()
            .map(|(i, t)| {
                // Prefer the daemon's per-target state: it is what
                // `first_available_target()` used for the decision, including
                // proxy test results the local operstate scan does not see.
                match egress.target_states.get(i) {
                    Some(state) => state.is_available(),
                    None => self.target_is_available(t),
                }
            })
            .collect();
        let active = Self::active_target_index(&available);
        let can_remove = egress.targets.len() > 1;

        egress
            .targets
            .iter()
            .zip(available.iter())
            .enumerate()
            .map(|(index, (target, is_up))| {
                let is_active = Some(index) == active;
                let mut label = self.target_label(target);
                if is_active {
                    label.push_str(" ✓");
                } else if !is_up {
                    label.push_str(" — unavailable");
                }
                MenuItem::SubMenu(SubMenu {
                    label,
                    submenu: self
                        .target_action_items(egress, target, *is_up, is_active, can_remove),
                    ..Default::default()
                })
            })
            .collect()
    }

    fn target_action_items(
        &self,
        egress: &Egress,
        target: &RouteTarget,
        is_up: bool,
        is_active: bool,
        can_remove: bool,
    ) -> Vec<MenuItem<LogiTray>> {
        let label = self.target_label(target);
        let egress_id = egress.id.clone();

        let use_item = {
            let tx = self.action_tx.clone();
            let egress_id = egress_id.clone();
            let target = target.clone();
            MenuItem::Standard(StandardItem {
                label: if is_active {
                    "In use".into()
                } else {
                    "Move to top".into()
                },
                // The daemon would skip a target that is down, and it is
                // already in use when it is the active one.
                enabled: is_up && !is_active,
                activate: Box::new(move |_this: &mut LogiTray| {
                    let _ = tx.send(TrayAction::MoveEgressTarget {
                        egress_id: egress_id.clone(),
                        target: target.clone(),
                    });
                }),
                ..Default::default()
            })
        };

        let remove_item = {
            let tx = self.action_tx.clone();
            let target = target.clone();
            MenuItem::Standard(StandardItem {
                label: format!("Remove {label}"),
                // The last target cannot go: an egress with no targets means
                // system routing, so that would silently detach it. The
                // daemon refuses it too; this keeps the menu honest.
                enabled: can_remove,
                activate: Box::new(move |_this: &mut LogiTray| {
                    let _ = tx.send(TrayAction::RemoveEgressTarget {
                        egress_id: egress_id.clone(),
                        target: target.clone(),
                    });
                }),
                ..Default::default()
            })
        };

        vec![use_item, remove_item]
    }

    /// "Add target…" listing every output the egress does not already have.
    ///
    /// The candidates are the same set the Settings dialog offers — TUN and
    /// device interfaces from `/sys/class/net`, plus every configured proxy —
    /// so the tray cannot add something Settings could not.
    fn add_target_menu_items(&self, egress: &Egress) -> Vec<MenuItem<LogiTray>> {
        let mut candidates: Vec<RouteTarget> = self
            .interfaces
            .iter()
            .map(|(target, _)| target.clone())
            .collect();
        candidates.extend(
            self.proxies
                .iter()
                .map(|p| RouteTarget::Proxy(p.id.clone())),
        );
        candidates.retain(|candidate| !egress.targets.contains(candidate));

        let submenu: Vec<MenuItem<LogiTray>> = if candidates.is_empty() {
            vec![MenuItem::Standard(StandardItem {
                label: "Every output is already a target".into(),
                enabled: false,
                ..Default::default()
            })]
        } else {
            candidates
                .into_iter()
                .map(|target| {
                    let label = self.target_label(&target);
                    // A target that is down can still be added: it is a
                    // fallback for later, and `first_available_target()`
                    // skips it while it is down.
                    let egress_id = egress.id.clone();
                    let action_tx = self.action_tx.clone();
                    MenuItem::Standard(StandardItem {
                        label,
                        activate: Box::new(move |_this: &mut LogiTray| {
                            let _ = action_tx.send(TrayAction::AddEgressTarget {
                                egress_id: egress_id.clone(),
                                target: target.clone(),
                            });
                        }),
                        ..Default::default()
                    })
                })
                .collect()
        };
        vec![MenuItem::SubMenu(SubMenu {
            label: "Add target…".into(),
            submenu,
            ..Default::default()
        })]
    }

    /// Fallback used only when the egress row carries no per-target states
    /// (an older daemon or a hand-built test row). The daemon's
    /// `target_states` takes precedence when present.
    fn target_is_available(&self, target: &RouteTarget) -> bool {
        match target {
            RouteTarget::Tun(_) | RouteTarget::Device(_) => target
                .interface_operstate()
                .is_some_and(|state| RouteTarget::interface_is_up(&state)),
            RouteTarget::Proxy(id) => self
                .proxies
                .iter()
                .find(|p| p.id == *id)
                .map(|p| p.enabled)
                .unwrap_or(false),
        }
    }

    /// Human name for a target, the same words Settings shows: interface
    /// name, or the proxy's name rather than its id.
    fn target_label(&self, target: &RouteTarget) -> String {
        match target {
            RouteTarget::Tun(name) => format!("TUN: {name}"),
            RouteTarget::Device(name) => format!("DEV: {name}"),
            RouteTarget::Proxy(id) => {
                let name = self
                    .proxies
                    .iter()
                    .find(|p| p.id == *id)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| id.clone());
                format!("PROXY: {name}")
            }
        }
    }
}

/// Submenu title for an egress. The name is what Settings shows; the list
/// below it says which target is in use.
fn egress_submenu_label(egress: &Egress) -> String {
    egress.name.clone()
}

/// Render a clean shield-with-check security icon as ARGB32 (network byte order).
///
/// Distinct from GNOME's network indicators. The shield is filled with
/// `color_rgb` (teal when interception is on, gray when off) with a white
/// checkmark. Rendered at 4× then box-downsampled for anti-aliased edges;
/// background is transparent so it blends into any panel.
fn shield_icon(color_rgb: u32) -> Icon {
    const OUT: i32 = 64; // final icon size
    const SS: i32 = 4; // supersample factor (working resolution = OUT*SS)

    let (r0, g0, b0) = (
        ((color_rgb >> 16) & 0xff) as f32,
        ((color_rgb >> 8) & 0xff) as f32,
        (color_rgb & 0xff) as f32,
    );

    // Shield silhouette on the HI×HI canvas (classic heraldic shield).
    // Geometry: flat top with rounded corners, near-straight upper sides, a
    // smooth belly curving in to a point at the bottom.
    let in_shield = |x: f32, y: f32| -> bool {
        let cx = 128.0_f32;
        let top = 24.0_f32;
        let bottom = 236.0;
        let corner_end = 52.0; // y where rounded top corners end
        let side_end = 150.0; // y where straight sides end, belly begins
        let half_top = 100.0; // half-width across the flat top
        let corner_r = 28.0; // top-corner radius

        if y < top || y > bottom {
            return false;
        }

        if y <= corner_end {
            // Rounded top corners: at y=top the width is half_top - corner_r
            // (flat segment), widening to half_top by y=corner_end.
            let dy = y - top; // 0..corner_r
            if dy < corner_r {
                let flat_half = half_top - corner_r;
                let ax = flat_half; // distance from center to arc center
                let local_x = (x - cx).abs();
                if local_x <= ax {
                    return true; // inside the flat top segment
                }
                // quarter-circle corner: (local_x - ax)^2 + (corner_r - dy)^2 <= corner_r^2
                let dxc = local_x - ax;
                let dyc = corner_r - dy;
                return dxc * dxc + dyc * dyc <= corner_r * corner_r;
            }
            return (x - cx).abs() <= half_top;
        }

        let half_w = if y <= side_end {
            // Very slight inward taper on the upper sides.
            let t = (y - corner_end) / (side_end - corner_end);
            half_top - t * 4.0
        } else {
            // Belly: smooth curve to a point at the bottom.
            let t = (y - side_end) / (bottom - side_end); // 0..1
            let e = t * t * (3.0 - 2.0 * t); // smoothstep
            (half_top - 4.0) * (1.0 - e)
        };
        (x - cx).abs() <= half_w
    };

    // Checkmark: a thick, rounded polyline (white), centered in the shield.
    let on_check = |x: f32, y: f32| -> bool {
        let pts = [(84.0_f32, 130.0), (118.0, 164.0), (178.0, 96.0)];
        let stroke = 13.0; // half-thickness
        let mut min_d = f32::MAX;
        for w in pts.windows(2) {
            let (ax, ay) = w[0];
            let (bx, by) = w[1];
            let vx = bx - ax;
            let vy = by - ay;
            let len2 = vx * vx + vy * vy;
            let t = if len2 > 0.0 {
                ((x - ax) * vx + (y - ay) * vy) / len2
            } else {
                0.0
            };
            let t = t.clamp(0.0, 1.0);
            let px = ax + t * vx;
            let py = ay + t * vy;
            let d = ((x - px).powi(2) + (y - py).powi(2)).sqrt();
            if d < min_d {
                min_d = d;
            }
        }
        min_d <= stroke
    };

    // Render at HI resolution: count coverage over the SS×SS block per output px.
    let mut data = Vec::with_capacity((OUT * OUT * 4) as usize);
    for oy in 0..OUT {
        for ox in 0..OUT {
            let mut sh_hits = 0u32; // shield-covered supersamples
            let mut ck_hits = 0u32; // check-covered supersamples
            let mut n = 0u32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let hx = (ox * SS + sx) as f32 + 0.5;
                    let hy = (oy * SS + sy) as f32 + 0.5;
                    n += 1;
                    if in_shield(hx, hy) {
                        sh_hits += 1;
                        if on_check(hx, hy) {
                            ck_hits += 1;
                        }
                    }
                }
            }
            let sh = sh_hits as f32 / n as f32; // shield alpha 0..1
            let ck_cov = if sh_hits > 0 {
                ck_hits as f32 / sh_hits as f32
            } else {
                0.0
            }; // fraction of the shield covered by the check

            let a = sh;
            // Blend toward white where the check is.
            let wr = r0 + (255.0 - r0) * ck_cov;
            let wg = g0 + (255.0 - g0) * ck_cov;
            let wb = b0 + (255.0 - b0) * ck_cov;

            data.push((a * 255.0).round() as u8);
            data.push(wr.round() as u8);
            data.push(wg.round() as u8);
            data.push(wb.round() as u8);
        }
    }
    Icon {
        width: OUT,
        height: OUT,
        data,
    }
}

/// Spawn the SNI tray service on a dedicated tokio runtime thread.
///
/// `egresses` and `proxies` are the first snapshot of the Egress routes
/// submenus; later changes arrive as [`TrayUpdate::Egresses`].
///
/// Returns the receiver for tray actions plus:
///
/// - `state_tx`: send [`TrayUpdate`] values to refresh the tray icon.
/// - `stop_tx`: signal the tray service to shut down.
///
/// The thread lives until `stop_tx` is dropped or signalled.
pub fn spawn_tray(
    nfqueue_enabled: bool,
    egresses: Vec<Egress>,
    proxies: Vec<ProxyConfig>,
    interfaces: Vec<(RouteTarget, String)>,
) -> (
    std::sync::mpsc::Receiver<TrayAction>,
    tokio::sync::mpsc::UnboundedSender<TrayUpdate>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (action_tx, action_rx) = std::sync::mpsc::channel::<TrayAction>();
    let token: SharedToken = Arc::new(Mutex::new(None));

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    // State updates from the GPUI loop → ksni thread (to refresh the icon).
    let (state_tx, mut state_rx) = tokio::sync::mpsc::unbounded_channel::<TrayUpdate>();

    let mut tray = LogiTray::new(action_tx, token, nfqueue_enabled);
    tray.egresses = egresses;
    tray.proxies = proxies;
    tray.interfaces = interfaces;
    std::thread::Builder::new()
        .name("ksni-tray".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime for ksni");
            runtime.block_on(async move {
                // Build + spawn the service. Keep the Handle alive (it owns the
                // background D-Bus task) until the stop signal fires.
                let handle = ksni::TrayMethods::assume_sni_available(tray, true)
                    .spawn()
                    .await;
                match handle {
                    Ok(handle) => {
                        crate::diag_log("tray: ksni service spawned");
                        // Half-period timer for the transient amber blink.
                        // ksni only re-emits properties that actually changed,
                        // so ticking outside a blink is a cheap no-op.
                        let mut blink_tick =
                            tokio::time::interval(Duration::from_millis(ALERT_BLINK_INTERVAL_MS));
                        blink_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        // Hold the handle until stopped. Meanwhile, apply any
                        // incoming NFQUEUE-state updates so the icon refreshes.
                        loop {
                            tokio::select! {
                                biased;
                                _ = &mut stop_rx => break,
                                Some(update) = state_rx.recv() => {
                                    // Update the tray field and let ksni
                                    // re-emit the changed Icon/ToolTip props.
                                    handle
                                        .update(|t| match update {
                                            TrayUpdate::Nfqueue(enabled) => {
                                                t.nfqueue_enabled = enabled
                                            }
                                            TrayUpdate::Alerts { active, tips } => {
                                                t.alert_active = active;
                                                t.alert_tips = tips;
                                                t.blink.apply(active, Instant::now());
                                            }
                                            TrayUpdate::Egresses {
                                                egresses,
                                                proxies,
                                                interfaces,
                                            } => {
                                                // `menu()` is rebuilt from these
                                                // fields, and ksni diffs the new
                                                // tree against the old one.
                                                t.egresses = egresses;
                                                t.proxies = proxies;
                                                t.interfaces = interfaces;
                                            }
                                        })
                                        .await;
                                }
                                _ = blink_tick.tick() => {
                                    handle
                                        .update(|t| {
                                            t.blink.tick(Instant::now());
                                        })
                                        .await;
                                }
                            }
                        }
                        drop(handle);
                    }
                    Err(e) => {
                        crate::diag_log(&format!("tray: ksni spawn failed: {e}"));
                    }
                }
            });
        })
        .expect("spawn ksni thread");

    (action_rx, state_tx, stop_tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_blink_starts_only_on_a_new_episode() {
        let t0 = Instant::now();
        let mut blink = AlertBlink::default();

        blink.apply(true, t0);
        assert!(blink.amber(), "a fresh episode starts in the amber phase");
        let first_until = blink.until.expect("blink window set");

        // Repeated active updates must not extend or restart the window.
        blink.apply(true, t0 + Duration::from_secs(1));
        assert_eq!(blink.until, Some(first_until));
    }

    #[test]
    fn alert_blink_toggles_and_then_returns_to_normal() {
        let t0 = Instant::now();
        let mut blink = AlertBlink::default();
        blink.apply(true, t0);

        // Both phases are visible within the window.
        assert!(blink.tick(t0 + Duration::from_millis(500)));
        assert!(!blink.amber());
        assert!(blink.tick(t0 + Duration::from_millis(1000)));
        assert!(blink.amber());

        // After the window the icon is normal even though the episode is live.
        assert!(blink.tick(t0 + Duration::from_secs(ALERT_BLINK_SECS + 1)));
        assert!(!blink.amber());
        assert!(blink.active);
        assert_eq!(blink.until, None);

        // A still-active update does not start a second blink.
        blink.apply(true, t0 + Duration::from_secs(ALERT_BLINK_SECS + 2));
        assert!(!blink.amber());
    }

    #[test]
    fn alert_blink_clears_when_the_episode_ends() {
        let t0 = Instant::now();
        let mut blink = AlertBlink::default();
        blink.apply(true, t0);
        assert!(blink.amber());

        blink.apply(false, t0 + Duration::from_millis(100));
        assert!(!blink.amber());
        assert!(!blink.active);
        assert_eq!(blink.until, None);
    }

    // -------------------------------------------------------------------
    // Egress routes submenu
    // -------------------------------------------------------------------

    fn tray_with(egresses: Vec<Egress>, proxies: Vec<ProxyConfig>) -> LogiTray {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut tray = LogiTray::new(tx, Arc::new(Mutex::new(None)), false);
        tray.egresses = egresses;
        tray.proxies = proxies;
        tray.interfaces = vec![
            (RouteTarget::Tun("wg0".into()), "TUN: wg0".to_string()),
            (RouteTarget::Device("eth0".into()), "DEV: eth0".to_string()),
        ];
        tray
    }

    fn egress(id: &str, targets: Vec<RouteTarget>) -> Egress {
        Egress {
            id: id.into(),
            name: format!("name-{id}"),
            color: "#22c55e".into(),
            targets,
            dns_servers: Vec::new(),
            dns_target: None,
            dns_egress_id: None,
            fake_ip_ranges: Vec::new(),
            is_system_default: false,
            is_available: true,
            target_states: Vec::new(),
        }
    }

    fn proxy(id: &str, enabled: bool) -> ProxyConfig {
        ProxyConfig {
            id: id.into(),
            name: format!("proxy-name-{id}"),
            protocol: core_types::ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            auth: core_types::ProxyAuth::None,
            enabled,
        }
    }

    /// The per-target submenus as `(label, items)`, in target order (the
    /// "Add target…" submenu is filtered out here).
    fn target_submenus_of(
        tray: &LogiTray,
        egress: &Egress,
    ) -> Vec<(String, Vec<MenuItem<LogiTray>>)> {
        tray.target_menu_items(egress)
            .into_iter()
            .filter_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label != "Add target…" => {
                    Some((sub.label, sub.submenu))
                }
                _ => None,
            })
            .collect()
    }

    fn target_submenu_labels(tray: &LogiTray, egress: &Egress) -> Vec<String> {
        target_submenus_of(tray, egress)
            .into_iter()
            .map(|(label, _)| label)
            .collect()
    }

    /// The action items inside one target's submenu: "Move to top" and
    /// "Remove …".
    fn actions_of(
        items: Vec<MenuItem<LogiTray>>,
    ) -> (StandardItem<LogiTray>, StandardItem<LogiTray>) {
        let mut standards: Vec<StandardItem<LogiTray>> = items
            .into_iter()
            .filter_map(|item| match item {
                MenuItem::Standard(standard) => Some(standard),
                _ => None,
            })
            .collect();
        assert_eq!(standards.len(), 2, "use + remove");
        let remove = standards.pop().expect("remove item");
        let use_item = standards.pop().expect("use item");
        (use_item, remove)
    }

    /// The two action items of the target at `index`.
    fn actions_at(
        tray: &LogiTray,
        egress: &Egress,
        index: usize,
    ) -> (StandardItem<LogiTray>, StandardItem<LogiTray>) {
        let subs = target_submenus_of(tray, egress);
        let (_, items) = subs
            .into_iter()
            .nth(index)
            .unwrap_or_else(|| panic!("no target submenu at index {index}"));
        actions_of(items)
    }

    /// The submenu that lets the user append a new target.
    fn add_submenu_of(tray: &LogiTray, egress: &Egress) -> Option<Vec<MenuItem<LogiTray>>> {
        tray.target_menu_items(egress)
            .into_iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Add target…" => Some(sub.submenu),
                _ => None,
            })
    }

    fn add_candidate_labels(tray: &LogiTray, egress: &Egress) -> Vec<String> {
        add_submenu_of(tray, egress)
            .expect("every non-default egress offers Add target…")
            .into_iter()
            .filter_map(|item| match item {
                MenuItem::Standard(standard) => Some(standard.label),
                _ => None,
            })
            .collect()
    }

    /// The daemon walks the target list in order, so the menu must mark the
    /// first *available* target, not simply the first one.
    #[test]
    fn submenu_marks_the_first_available_target_as_in_use() {
        let tray = tray_with(Vec::new(), vec![proxy("down", false), proxy("up", true)]);
        let eg = egress(
            "eg-proxy",
            vec![
                RouteTarget::Proxy("down".into()),
                RouteTarget::Proxy("up".into()),
            ],
        );
        let labels = target_submenu_labels(&tray, &eg);
        assert!(!labels[0].ends_with('✓'), "a disabled proxy is not in use");
        assert!(
            labels[1].ends_with('✓'),
            "the first available target is the one in use, got {labels:?}"
        );

        let (down_use, _) = actions_at(&tray, &eg, 0);
        assert!(!down_use.enabled, "a disabled proxy cannot be switched to");
        let (up_use, _) = actions_at(&tray, &eg, 1);
        assert!(
            !up_use.enabled,
            "the target already in use has nothing to do"
        );
        assert_eq!(up_use.label, "In use");
    }

    /// A disabled target is visible so the user can see it exists and why it
    /// is not in use — the same thing Settings does with INACTIVE rows.
    #[test]
    fn unavailable_target_is_listed_but_labelled() {
        let tray = tray_with(Vec::new(), vec![proxy("down", false)]);
        let eg = egress("eg-proxy", vec![RouteTarget::Proxy("down".into())]);
        assert_eq!(
            target_submenu_labels(&tray, &eg),
            vec!["PROXY: proxy-name-down — unavailable"]
        );
    }

    #[test]
    fn proxy_targets_are_named_by_their_human_name() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let eg = egress("eg-proxy", vec![RouteTarget::Proxy("px1".into())]);
        assert_eq!(
            target_submenu_labels(&tray, &eg),
            vec!["PROXY: proxy-name-px1 ✓"]
        );
    }

    /// A proxy the tray has no record of must not be assumed usable: the
    /// daemon's `first_available_target()` treats it as disabled.
    #[test]
    fn unknown_proxy_is_not_offered() {
        let tray = tray_with(Vec::new(), Vec::new());
        let eg = egress("eg-proxy", vec![RouteTarget::Proxy("ghost".into())]);
        let (use_item, _) = actions_at(&tray, &eg, 0);
        assert!(!use_item.enabled);
    }

    /// `eg-default` has no targets by design — the submenu says so instead of
    /// showing an empty list the user would read as a bug.
    #[test]
    fn targetless_egress_explains_system_routing() {
        let tray = tray_with(Vec::new(), Vec::new());
        let eg = egress("eg-default", Vec::new());
        let items = tray.target_menu_items(&eg);
        match items.into_iter().next() {
            Some(MenuItem::Standard(item)) => {
                assert!(!item.enabled);
                assert!(item.label.contains("System routing"));
            }
            _ => panic!("expected a disabled explanation item"),
        }
    }

    #[test]
    fn no_egresses_yields_a_disabled_explanation() {
        let tray = tray_with(Vec::new(), Vec::new());
        let items = tray.egress_menu_items();
        assert_eq!(items.len(), 1);
        match items.into_iter().next() {
            Some(MenuItem::Standard(item)) => assert!(!item.enabled),
            _ => panic!("expected a disabled explanation item"),
        }
    }

    /// DBusMenu delivers `clicked` even for an item marked hidden or disabled
    /// (observed with `gdbus ... Event 13 clicked` while px-b was down). The
    /// handler must drop it, or the menu reorders to a target the daemon skips.
    /// An item that is already in use has nothing to do either.
    #[test]
    fn clicking_an_unavailable_target_sends_nothing() {
        let tray = tray_with(Vec::new(), vec![proxy("down", false), proxy("up", true)]);
        let eg = egress(
            "eg-proxy",
            vec![
                RouteTarget::Proxy("down".into()),
                RouteTarget::Proxy("up".into()),
            ],
        );
        let (down_use, _) = actions_at(&tray, &eg, 0);
        assert!(
            !down_use.enabled,
            "an unavailable target has no switch action"
        );

        // The first available target is already the one in use, so switching
        // to it is meaningless and must not be offered.
        let (up_use, _) = actions_at(&tray, &eg, 1);
        assert_eq!(up_use.label, "In use");
        assert!(!up_use.enabled);
    }

    /// Moving a later target to the front only changes the route when an
    /// earlier target is also up — that is exactly when "Move to top" is
    /// enabled.
    #[test]
    fn choosing_another_up_target_sends_a_move_request() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut tray = LogiTray::new(tx, Arc::new(Mutex::new(None)), false);
        tray.proxies = vec![proxy("px1", true), proxy("px2", true)];
        let eg = egress(
            "eg-proxy",
            vec![
                RouteTarget::Proxy("px1".into()),
                RouteTarget::Proxy("px2".into()),
            ],
        );
        let (first_use, _) = actions_at(&tray, &eg, 0);
        assert_eq!(first_use.label, "In use");

        let (second_use, _) = actions_at(&tray, &eg, 1);
        assert_eq!(second_use.label, "Move to top");
        assert!(second_use.enabled);
        (second_use.activate)(&mut tray);
        match rx.try_recv() {
            Ok(TrayAction::MoveEgressTarget { egress_id, target }) => {
                assert_eq!(egress_id, "eg-proxy");
                assert_eq!(target, RouteTarget::Proxy("px2".into()));
            }
            _ => panic!("an available target must send the move request"),
        }
    }

    /// With every target down the daemon drops the flow (fail-close). No
    /// target may be marked in use, or the user would read traffic as going
    /// through the active-looking one.
    #[test]
    fn nothing_is_marked_when_no_target_is_available() {
        let tray = tray_with(Vec::new(), vec![proxy("down", false)]);
        let eg = egress(
            "eg-proxy",
            vec![
                RouteTarget::Proxy("down".into()),
                RouteTarget::Proxy("ghost".into()),
            ],
        );
        let labels = target_submenu_labels(&tray, &eg);
        assert!(
            labels.iter().all(|label| !label.ends_with('✓')),
            "no target may be marked in use, got {labels:?}"
        );
        for (_, items) in target_submenus_of(&tray, &eg) {
            let (use_item, _) = actions_of(items);
            assert_eq!(use_item.label, "Move to top");
            assert!(!use_item.enabled);
        }
    }

    /// Each target's own submenu carries Remove, so a misclick on the target
    /// itself never removes anything.
    #[test]
    fn removing_a_target_sends_a_remove_request() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut tray = LogiTray::new(tx, Arc::new(Mutex::new(None)), false);
        tray.proxies = vec![proxy("px1", true), proxy("px2", true)];
        let eg = egress(
            "eg-proxy",
            vec![
                RouteTarget::Proxy("px1".into()),
                RouteTarget::Proxy("px2".into()),
            ],
        );

        let (_, remove) = actions_at(&tray, &eg, 1);
        assert_eq!(remove.label, "Remove PROXY: proxy-name-px2");
        assert!(remove.enabled);
        (remove.activate)(&mut tray);
        match rx.try_recv() {
            Ok(TrayAction::RemoveEgressTarget { egress_id, target }) => {
                assert_eq!(egress_id, "eg-proxy");
                assert_eq!(target, RouteTarget::Proxy("px2".into()));
            }
            _ => panic!("expected a remove request"),
        }
    }

    /// An egress with no targets means system routing, so removing the last
    /// one would silently change what the egress does. The daemon refuses it;
    /// the menu must not offer it.
    #[test]
    fn removing_the_only_target_is_disabled() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let eg = egress("eg-proxy", vec![RouteTarget::Proxy("px1".into())]);
        let (_, remove) = actions_at(&tray, &eg, 0);
        assert!(!remove.enabled);
    }

    #[test]
    fn every_egress_gets_its_own_submenu() {
        let tray = tray_with(
            vec![
                egress("eg-a", vec![RouteTarget::Proxy("px1".into())]),
                egress("eg-b", vec![RouteTarget::Proxy("px1".into())]),
            ],
            vec![proxy("px1", true)],
        );
        let items = tray.egress_menu_items();
        assert_eq!(items.len(), 2);
        let labels: Vec<String> = items
            .into_iter()
            .map(|item| match item {
                MenuItem::SubMenu(sub) => sub.label,
                _ => panic!("expected a submenu per egress"),
            })
            .collect();
        assert_eq!(labels, vec!["name-eg-a", "name-eg-b"]);
    }

    // -------------------------------------------------------------------
    // Add target
    // -------------------------------------------------------------------

    /// The motivating case: an egress with one target has nothing to pick
    /// between, so the submenu has to let the user add a second one.
    #[test]
    fn single_target_egress_offers_the_outputs_it_does_not_have() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let eg = egress("eg-wifi", vec![RouteTarget::Device("wlan0".into())]);
        assert_eq!(
            add_candidate_labels(&tray, &eg),
            vec!["TUN: wg0", "DEV: eth0", "PROXY: proxy-name-px1"]
        );
    }

    #[test]
    fn targets_the_egress_already_has_are_not_offered_again() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let eg = egress(
            "eg-vpn",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Proxy("px1".into()),
            ],
        );
        assert_eq!(add_candidate_labels(&tray, &eg), vec!["DEV: eth0"]);
    }

    /// Adding is also how an egress with no targets gets its first one — that
    /// is the only way out of "System routing — no targets" from the tray.
    #[test]
    fn targetless_egress_can_still_add_a_first_target() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let eg = egress("eg-empty", Vec::new());
        assert_eq!(
            add_candidate_labels(&tray, &eg),
            vec!["TUN: wg0", "DEV: eth0", "PROXY: proxy-name-px1"]
        );
    }

    /// `eg-default`'s empty target list *is* the system routing table; the
    /// daemon refuses to give it outputs, so the tray must not offer any.
    #[test]
    fn system_default_egress_offers_no_add_menu() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let mut eg = egress("eg-default", Vec::new());
        eg.is_system_default = true;
        assert!(add_submenu_of(&tray, &eg).is_none());
    }

    #[test]
    fn add_submenu_says_so_when_nothing_is_left_to_add() {
        let tray = tray_with(Vec::new(), vec![proxy("px1", true)]);
        let eg = egress(
            "eg-all",
            vec![
                RouteTarget::Tun("wg0".into()),
                RouteTarget::Device("eth0".into()),
                RouteTarget::Proxy("px1".into()),
            ],
        );
        let items = add_submenu_of(&tray, &eg).expect("submenu is present");
        match items.into_iter().next() {
            Some(MenuItem::Standard(item)) => {
                assert!(!item.enabled);
                assert!(item.label.contains("already a target"));
            }
            _ => panic!("expected a disabled explanation item"),
        }
    }

    #[test]
    fn choosing_a_candidate_sends_an_add_request() {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut tray = LogiTray::new(tx, Arc::new(Mutex::new(None)), false);
        tray.proxies = vec![proxy("px1", true)];
        tray.interfaces = vec![(RouteTarget::Tun("wg0".into()), "TUN: wg0".into())];
        let eg = egress("eg-wifi", vec![RouteTarget::Device("wlan0".into())]);
        // Rebuild with this tray's channel: the helpers above build a
        // different tray, so take the items straight from `tray`.
        let items = tray.target_menu_items(&eg);
        let mut candidate = items
            .into_iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Add target…" => {
                    sub.submenu.into_iter().next()
                }
                _ => None,
            })
            .expect("a candidate");
        match &mut candidate {
            MenuItem::Standard(standard) => (standard.activate)(&mut tray),
            _ => panic!("expected a standard item"),
        }
        match rx.try_recv() {
            Ok(TrayAction::AddEgressTarget { egress_id, target }) => {
                assert_eq!(egress_id, "eg-wifi");
                assert_eq!(target, RouteTarget::Tun("wg0".into()));
            }
            _ => panic!("expected an add request"),
        }
    }
}
