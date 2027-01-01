# Access and routing split — design notes

Approved product decision (2027-01-01): netkeep policy is two independent ordered
lists, each with one pinned default row.

- **Access rules** — Allow / Deny / Ask. Answers "is this connection allowed?"
  Route is no longer an access action.
- **Routing rules** — condition → exit (egress). Answers "where does an allowed
  connection go?" First match wins; consulted only after Access = Allow; never
  allows or denies.

The mockups are static HTML. State variants sit side by side as a "state board"
so they can be reviewed without clicking; small scripts only switch views,
change the decision-dialog scenario, and drive the Explain examples.

| File | What it shows |
|---|---|
| `access_routing_settings.html` | Settings: Access tab, Routing tab + Add/Edit routing rule dialog, Rule sets tab, import/remove dialogs, Explain tab pointer. Deep-links: `#access`, `#routing`, `#sets`, `#explain`. |
| `decision_dialog_exit.html` | Decision dialog with the "If you allow" prediction card and the Exit selector. Scenario switcher at the top. |
| `explain_flow.html` | Explain a connection (app + destination → Access result → Routing result → one-line outcome). |
| `access_routing.css` | Shared stylesheet; every colour is a token from `apps/gpui/src/colors.rs` (plus the amber/egress swatch colours the existing `design/` mockups already use). |

## Screens

### 1. Access rules tab (`access_routing_settings.html` → `#access`)

- Columns: rank, ID, App, Destination, Duration, Action, Controls. Same table
  recipe as today (`rules_filter_sort.html`); the Route column is gone.
- Action values are Allow (green), Deny (error), Ask (orange). The four states
  used in the mockup (1A) cover each value and a disabled rule.
- The colour strip keeps its current meaning: the priority-ladder rung from
  `colors::priority_color()` (teal = least specific, red = most specific),
  drawn at the values that function computes for the ladder bases. The rank
  number is what defines precedence; the strip still shows where the ladder
  seeded the rule (and looks stale after a manual reorder). See "Open
  questions" item 1.
- **Pinned default row** is always the last row, separated by a 2px
  `primary-container` line. It shows `DEFAULT · any app · any destination` and
  a single Allow / Deny / Ask selector. Wording: "used when nothing above
  matches".
- Controls per row: ↑ ↓ (as today), Disable/Enable, Delete. Drag handle is
  mentioned in the legend; the existing table uses arrow buttons and we keep
  them as the primary control.
- Empty state (1B): only the default row remains, with a one-line explanation.
- Changing the default to Deny while Ask rules exist gets a one-line confirm
  (1C).

### 2. Routing rules tab (`access_routing_settings.html` → `#routing`)

- Columns: rank, ID, App, Destination, Exit, Controls. No Action column.
- Exit cell: coloured dot (egress colour from the Egress tab), name, device or
  target, and a small UP badge from target health.
- Destination cell: a `SET` badge for rule sets (`geoip:ir`, `geosite:ir`), the
  literal matcher for domain / wildcard / CIDR, `any` for app-only rules.
- **Pinned default row**: `DEFAULT EXIT · any app · everything else` with an
  egress picker showing name · target — health (e.g. `VPN · wg0 — up`).
- The one-line "If allowed" summary bar under the table reads the current
  configuration left to right, ending in the default. It answers the geo
  scenario ("geoip:ir and geosite:ir go Direct, everything else VPN") at a
  glance without opening Explain.
- Empty state (2B): no rules → the default exit applies; the selector is still
  editable.
- Missing-set edge (2C): the row keeps the `SET` badge and adds a `MISSING`
  badge; a warning under the table says the rule matches nothing and traffic
  falls through to the next rule or the default exit. Routing never grants
  access, so fall-through is the right semantic (unlike Access, where an
  ambiguous result must fail closed).

### 3. Add / Edit routing rule dialog (same file, below 2A)

- Two blocks: **IF** (App picker incl. "Any app"; Destination type: Any /
  Domain / Wildcard / CIDR / Rule set) and **THEN** (Exit picker with health,
  Duration, Enabled).
- Rule set picker: type select (`geoip` / `geosite`) + set select. Each option
  carries the name, a plain-language gloss and the entry count. Missing sets
  are listed disabled with "missing, import first" (state C).
- Live sentence at the bottom: "Connections to destinations in **geoip:ir** from
  **any app** exit via **Direct**."
- State B (route one app) shows an ordering hint when the new rule would sit
  above existing geo rules, because order is the only precedence.
- Access rule dialog reuses the same IF block, Duration and Enabled, and swaps
  THEN for the three-way Allow / Deny / Ask selector. Route is removed.

### 4. Rule sets tab (same file → `#sets`)

- Columns: Name, Type, Entries, Digest, Updated, Status, Actions.
- Status: LOADED (green), MISSING (error), CORRUPT (error). A small icon
  beside the badge carries a short reason on hover (file not found / read
  error at byte N).
- Digest is shown truncated with the full value in the tooltip; it is the
  digest of the file the daemon actually loaded.
- Actions: Reload, Remove. Footer: Import rule set, Open data folder.
- The info callout states plainly that **netkeep does not download rule sets**;
  update = replace the file, then Reload.
- Import dialog: name (e.g. `geoip:ru`), type, entries (CIDR lines for geoip,
  domains / `*.domain` for geosite, `#` comments), with a warning if a rule
  already references the name.
- Remove dialog warns when a routing rule uses the set and shows which rule
  (it will start matching nothing).

### 5. Decision dialog (`decision_dialog_exit.html`)

**Layout rules (the height problem).** The dialog is a fixed 512px frame with
`max-height: min(86vh, 720px)`. Three regions:

| Region | Behaviour |
|---|---|
| Header (title + countdown ring + AUTO-DENY) | Pinned at the top; never scrolls. |
| Middle (`.dialog-body`) | The only scrollable region (`overflow-y: auto`). A 16px fade at the top and bottom appears only while there is more content in that direction. |
| Footer (`.dialog-actions`: summary sentence, ALLOW / DENY, status line) | Pinned at the bottom; never scrolls. The summary sits directly above the buttons so the consequence is always visible at the moment of the click. |

- The middle content was compacted so the normal states fit without scrolling:
  - Flow details: one card, Process and Destination side by side (labels 66px),
    then IP, Protocol and Direction on one inline row of chips.
  - "IF YOU ALLOW": Access line, Exit line, one "In set" line, optional note.
  - "Rule will match": App, Destination options, the whole-set picker, optional
    warning.
  - Duration row; Exit row with the adaptive Exit picker.
  - **No horizontal scrolling.** The Exit and whole-set pickers reuse dicto's
    adaptive `OptionPicker` (`/home/mohamad/Projects/dicto/gpui/src/components/option_picker.rs`;
    `chips_up_to = 4` in `quick_translate_panel.rs`). Short list → wrapped chip
    row (`h_flex().gap(px(4.)).flex_wrap()`, selected chip tinted primary).
    Long list → a 28px dropdown trigger (current selection + ▾) that opens an
    overlay popover: search box, rows with a keyboard cursor, wheel scroll with
    a visible scrollbar, closes on outside click, ↑/↓/Enter/Escape. The popover
    occludes and is `position: fixed`, so it never grows the dialog.
    - Exit: “Automatic (follow routing rules)” is always a chip; the threshold
      is **named exits ≤ 4** (5 chips incl. Automatic wrap; 5+ named exits use
      the dropdown labelled `Exit: <current> ▾`). Offline exits stay listed but
      disabled with `(offline)`. The hint for “Automatic” is the info icon next
      to the Exit label.
    - Whole set: up to **4 matching sets** wrap as chips; 5+ use the dropdown
      (`Whole set: <current> ▾` / `Choose a whole set… ▾`). The last chip is
      never clipped because long lists switch mode instead of overflowing.
    - The long-content preview opens the Exit dropdown (11 exits) to show the
      popover overlaying the dialog while the height stays capped.
- Measured with headless Chromium against the mockup, `dialog#dialog.offsetHeight`
  (viewport 1100 px wide, 1000 px tall; in a 768 px viewport the `set`
  scenario is 598 px and the rest are unchanged):

  | Scenario | Before | After | Scrolls? |
  |---|---:|---:|---|
  | New connection (domain) | 820 | 560 | no |
  | Set match | 942 | 657 | no (fits 720 cap) |
  | Routing rule matches (steam) | 837 | 562 | no |
  | Set missing | 874 | 606 | no |
  | IP only | 834 | 583 | no |
  | Both unknown | 894 | 637 | no |
  | Long content (preview, 560 px frame) | — | 560 | yes (mid-scroll; Exit popover open, overlays) |

  At a 650 px viewport (86vh = 559) the cap engages and the `set`, `missing`,
  `ip`, `unknown` and `long` states scroll; header, countdown ring, summary and
  ALLOW / DENY stay inside the viewport in every case (verified in the same run).
- **Long-content preview** (seventh state, `#long`): a 560px frame showing
  eleven loaded sets, a selected set (`geosite:ads`, 18,422 domains, warning),
  a pinned exit (`Work SOCKS5`) and a skipped-set note, scrolled midway so both
  edge fades and the pinned regions are visible.
- **GPUI implementation for the pickers**: reuse the dicto `OptionPicker`
  design (source: `/home/mohamad/Projects/dicto/gpui/src/components/option_picker.rs`)
  rather than a horizontal scroll list. Chips wrap with `h_flex().gap(px(4.)).flex_wrap()`;
  the dropdown is a `deferred(anchored()...)` popover with a search `Input`,
  `.overflow_y_scroll().track_scroll(...)` and `Scrollbar::vertical`, sized
  `w(px(300.))` with `max_h(px(312.))`.
- **GPUI implementation of the frame**: render the dialog as a fixed-height column with
  `max_h(min(86vh, 720px))` (or the window height minus margin). Put the
  header and the footer (summary + buttons) as siblings outside the scroll
  container; the middle is a `v_flex` with `.id(...)`, `.overflow_y_scroll()`
  and `.flex_1().min_h(0)` so it takes the remaining height and scrolls
  internally. Track the scroll offset with `.track_scroll(...)` (gpui) and
  overlay two small gradient divs at the top and bottom, shown only when
  `offset.y > 0` and `offset.y + viewport < content height`. The countdown
  ring stays in the header, so it stays visible while scrolling.

**Content of the dialog.**

- New **"IF YOU ALLOW"** card directly below the flow details:
  - Line 1 — Access: `Access: no rule → Ask (default)` or
    `Access: rule d94a1b0e (steam → any) → Ask`.
  - Line 2 — Exit: `If allowed: exit via VPN (default exit)` or
    `… (routing rule e4b10c88)`; when the winning routing rule routes by a
    set, its condition is spelled out: `… (routing rule 5a7d3f12 · geoip:ir → Direct)`.
  - Line 3 — **In set**: one line listing every *loaded* set the flow belongs
    to: `In set: GEOIP geoip:ir · 1,748 networks · GEOSITE geosite:ir · 2,214
    domains`. geoip sets match the IP, geosite sets match the domain. When the
    list is longer than the line it ends with an ellipsis and the full list is
    in the tooltip. Hidden when the flow is in no loaded set; missing/corrupt
    sets never appear here.
  - Optional warning line when a routing rule was skipped because its set is
    missing (scenario "Set missing") — unchanged.
- Existing scope toggles are preserved: App (specific / all apps), Destination
  (exact / wildcard / any, or the CIDR octet picker, or the unknown flow with
  destination required). The old Route row becomes the **Exit** row.
- **Whole-set chips** sit on their own line under the Destination options in a
  single horizontally scrollable row prefixed `or whole set`. Only loaded sets
  the flow actually belongs to get a chip: `geoip:ir · 1,748 networks` (GEOIP
  tag) or `geosite:ir · 2,214 domains` (GEOSITE tag). No chip when nothing
  matches. Picking one replaces the per-destination scope (exact / wildcard /
  any / CIDR) with the whole set, so the rule's destination becomes `geoip:ir`
  / `geosite:ir`; the octet picker dims and "destination required" clears.
  Picking the chip again, or any scope option, returns to the single
  destination. Shown for all flow kinds (domain, IP only, unknown).
- **Whole-set warning** under the chips while a set is selected (amber
  callout): "Allow allows every connection to any of 1,748 networks in
  geoip:ir — not only digikala.com. Deny blocks every connection to any of
  those 1,748 networks." (domains for geosite).
- Exit selector: `Automatic (follow routing rules)` is the default chip; named
  exits follow as chips with the egress colour dot. Offline exits are disabled
  and labelled `(offline)`.
- Summary (in the pinned footer) names the Access rule Allow/Deny creates,
  including the whole set: `Allow adds: Allow firefox → geoip:ir (whole set,
  1,748 networks) (this session). Exit follows your routing rules.` and `Deny
  adds: Deny firefox → geoip:ir (whole set, 1,748 networks). No exit involved.`
  With a pinned exit, both the Allow and the Routing rule use the same
  whole-set scope; Deny adds only the Deny rule and ignores the pinned exit.
- Scenarios (`#set`, `#missing`, `#ip`, `#unknown`, `#long`, or
  `#<scenario>=<set>` to preselect a set chip): new connection; **set match**
  (firefox → digikala.com at 2.144.1.5: no access rule → Ask; routing rule
  5a7d3f12 `geoip:ir → Direct`; `In set: geoip:ir · geosite:ir`; both set
  chips offered); routing rule matches by app (steam); set missing; IP only;
  both unknown; long content.
- Icons: every Material Symbols name in the three mockups was checked against
  the official `MaterialSymbolsOutlined[FILL,GRAD,opsz,wght].codepoints` list.
  All resolve (new ones: `layers` for the In set line, `info` for the Exit
  hint). `lookup` is not a Material Symbols name and is not used; `search` is
  used for the Explain button.

### 6. Explain (`explain_flow.html`)

- Input: App (select incl. "(unknown app)") and Destination (domain or IP,
  free text), plus "Try" examples that cover every path: default access,
  allowed, denied, routing rule wins, set missing, unknown app.
- Stage 1 **Access**: big verdict (Allow / Deny / Ask) in the action colour,
  the matching sentence ("Matched access rule 7c1e9a20 — firefox → *.mozilla.com
  → ALLOW" or "No access rule matched → default access: Ask"), then the list
  of rules checked in order with ✓ on the winner, the reason each earlier rule
  did not match, and a final `default` row when nothing matched.
- Connector changes with the outcome: `IF ALLOWED, ROUTING RETURNS` for Ask,
  `ALLOWED → ROUTING RETURNS` for Allow, `NOT CONSULTED — CONNECTION DENIED`
  for Deny (stage 2 is dimmed).
- Stage 2 **Routing**: exit chip (colour, name, device, UP), matching
  sentence, a warning per skipped set rule, then the checked-in-order list
  with the `default` row last.
- Final line: a one-sentence outcome ("Allowed — exits via VPN", "Dialog shown
  (default access: Ask). If allowed, exits via VPN.", "Denied — no dialog, no
  exit.").

## Design decisions and assumptions

- **Tabs**: renamed RULES → ACCESS, added ROUTING, RULE SETS and EXPLAIN. The
  Egress, Targets, Proxies and General tabs from the current settings window
  are unchanged and not drawn here.
- **Labels**: "App" replaces "Process" in tables and the dialog (matches the
  product wording; the decision dialog's internal field stays process_name).
  "Exit" replaces "Route via" / "Route". "Default exit", "Default access".
- **One default row each, not a hidden setting.** Both defaults are regular
  rows so "what happens to everything else" never requires hunting.
- **Order is precedence.** New rules are inserted at the position the ladder
  seeds (as today) and moved by ↑ ↓; the rank is shown as plain order and the
  strip stays as the ladder-rung colour it is today.
- **Rule set failure = match nothing (fall through) in Routing.** Access rules
  that reference a missing set are the fail-closed case and should show the
  same MISSING badge; not drawn in the Access table mockup.
- **Pinned exit = a routing rule.** Choosing a named exit in the decision
  dialog adds a routing rule for the dialog's scope at the top of the routing
  list. Automatic never writes routing.
- **Dialogs reuse `modal_header` / `modal_footer` pattern** and the
  `field_label` style; inputs use the existing dark input styling.
- **Colours** are the tokens in `apps/gpui/src/colors.rs`; the egress swatch
  colours and `#fbbf24` amber come from the existing `design/` mockups. No
  new palette entries.
- **Icons** use Material Symbols Outlined names; all names used in the
  mockups resolve in the official codepoints list (public, travel_explore,
  refresh, upload_file, folder_open, verified, fact_check, swap_vert, layers).
  Implementation may substitute; they are decorative.
- **Bounded height with pinned regions.** The dialog never grows past
  `min(86vh, 720px)`; only the middle scrolls and the summary + ALLOW / DENY
  + countdown are always visible. Font sizes are unchanged from the design
  scale; the savings come from two-column flow details, single-row chip strips
  and smaller gaps/paddings.
- **Whole-set rules are deliberate and loud.** A set chip exists only when the
  flow belongs to a loaded set, so the choice is grounded in "this connection
  is in geoip:ir" rather than a free picker. The warning names the size
  (networks/domains) and the exact new scope in the summary; Allow and Deny
  are never silent about the range.

## Empty and edge states covered

| State | Where | Behaviour |
|---|---|---|
| No access rules | 1B | Default row only; explains that every new connection uses the default. |
| Default = Deny | 1C | Explains fail-closed; confirm when Ask rules exist. |
| No routing rules | 2B | Default exit applies to everything; default still editable. |
| Missing rule set | 2C, 3A, 5, 6 | Badge on rule and set; rule matches nothing; Explain lists it as skipped with reason. |
| Tall dialog | 5 (Long content) | Frame capped; middle scrolls with top/bottom fade; header, countdown, summary and buttons stay pinned. |
| Many sets / long In set line | 5 | In set truncates with ellipsis + tooltip; whole-set and exit chips scroll sideways in one row. |
| Flow in a loaded set | 5 | "In set" line in the prediction card; whole-set chips offered for the rule scope. |
| Flow in no loaded set | 5 | No "In set" line and no set chip. |
| Missing set in dialog | 5 | Not listed under "In set" and offered no chip; skipped routing rule reported in the warning line. |
| Whole set chosen | 5 | Warning callout names the range for Allow and Deny; summary says "(whole set, N networks/domains)". |
| Corrupt rule set | 3A | Status CORRUPT with hover reason; same effect as missing. |
| Unknown app in Explain | 6 | App rules never match; app-less rules still apply; reason column says "app not proven". |
| Unknown destination in Explain | 6 | Domain rules can't match; IP rules and sets still can. |
| Both unknown in decision dialog | 5 | Warning banner, app locked, destination required (unchanged). |
| Offline exit in decision dialog | 5 | Disabled chip labelled "(offline)". |
| Removing a set used by a rule | 3C | Confirm names the rule and the consequence. |
| Importing a set a rule expects | 3B | Warning that the rule starts working again. |

## Open UX questions

1. **Strip colour vs. rank.** The strip shows the ladder rung the daemon
   seeded, but after a manual reorder it no longer matches the position. With
   first-match order, either drop the strip, re-colour it by current position,
   or keep it as today. The mock keeps it as today; confirm.
2. **Where the default-exit picker lives.** In 2A it is the default row's
   selector. Should an offline default exit warn inline ("Default exit VPN is
   down — you may want Direct") or is the UP badge enough?
3. **Pinned exit scope.** Pinning a specific exit creates a routing rule for
   the dialog's chosen scope (app + destination). Confirm that a one-time-only
   pinned exit with no rule is not desired — the mock only pins persistently.
4. **Rule set import source.** Mock shows pasting entries. If import is
   "pick a file", swap the textarea for a file picker; statuses and badges
   stay the same.
5. **Explain tab placement.** Shown inside Settings (4th tab). It could also
   live in the log viewer; the layout does not depend on the host.
6. **Long rule lists.** Reorder by ↑ ↓ works for short lists; dragging would
   help above ~15 rules. The mock names both, implementation may start with
   arrows only.
7. **Do set rules share a budget / require confirmation?** A whole-set Allow
   is thousands of destinations. The mock warns in the dialog; should Allow
   also require a second click ("Allow whole set") or a longer default
   duration (session instead of permanent)? Set rules are also the one place
   where a set matching many destinations is one rule — confirm they are not
   capped.
8. **App scope of a set rule.** A whole-set rule created from the dialog
   carries the dialog's App toggle (`firefox → geoip:ir`, or `any app →
   geoip:ir` when "all apps" is selected). Confirm a set rule is allowed to
   be app-scoped, and that "all apps + whole set" is allowed (it is broader
   than "all apps + any", which is blocked).
9. **Set membership at decision time.** "In set" is computed by the daemon
   against loaded sets; when a geoip set has no entry for the IP but the
   geosite has the domain, both lines show (see the Set match scenario where
   geosite:ir matches digikala.com). If a set is reloaded mid-dialog the
   prediction may be stale; the wording "predicted" covers that, but should
   the card refresh?
10. **Set entry counts differ between mockups.** The decision dialog uses
    `geoip:ir · 1,748 networks` and `geosite:ir · 2,214 domains` (from the
    review request); the Rule sets tab in `access_routing_settings.html` still
    shows 3,214 / 1,842. One count per set should be the source of truth —
    the dialog will show whatever the daemon reports for the loaded set.
