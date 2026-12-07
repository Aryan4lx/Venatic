# Venatic dashboard design system

Established conventions of `src/web/app.html`. Follow these when touching the
dashboard; do not introduce one-off colors, spacing, or controls.

## Identity

- Product: local-first threat-hunting workbench for a single SOC analyst.
- Mode: Operate - scanability, density, and honesty outrank expression.
- One accent family (blue). Severity colors are reserved for DATA (score bars,
  chips), never for chrome. No gradients, no glow, no decoration.

## Tokens (`:root` in app.html)

| Token | Value | Use |
| --- | --- | --- |
| `--bg` | `#0d1117` | page background |
| `--panel` | `#161b22` | cards, inputs, table rows |
| `--panel2` | `#10151c` | nested surfaces (modal overlay tint `#010409`) |
| `--border` | `#30363d` | all 1px edges |
| `--fg` | `#e6edf3` | primary text |
| `--muted` | `#8b949e` | secondary text, labels (passes AA on both surfaces) |
| `--accent` | `#58a6ff` | links, focus, active tab, help hover |
| `--accent-strong` | `#1f6feb` | primary button fill |
| `--accent-deep` | `#1a5fd0` | primary button hover (3.3:1 problem fixed) |
| `--hi/md/lo` | red/amber/green | score severity ONLY |
| `--mono` | ui-monospace stack | IPs, paths, code-ish values (`.mono`) |

Spacing: multiples of 4px; tables ~7px 10px cell padding; cards 8px 12px.
Radius: 6px controls, 8px cards/panels.

## Components

- Tabs: `.tabbar` button rail, `role=tablist` + roving tabindex, arrow keys
  move. Tab labels: Hunts, DNS baseline, Network, Learning, Coverage,
  Data & models.
- Purpose line: every tabpane opens with a `.purpose` sentence (what this tab
  answers), before controls.
- Buttons: `.primary` (accent fill) = the one main action per view; all others
  plain. Busy state: `setBusy()` sets `aria-busy` (opacity + pointer-events).
- Help: `.help` "?" buttons carry `data-tip`; JS renders hover/focus/tap
  bubbles (never rely on native `title`).
- Score bar: `scoreBar(v)` - `.bar hi/md/lo` fill on track + numeric value.
- Triage queue: filter bar `.qbar` (severity/detector/sort/search/group/
  export CSV); grouping coalesces identical hunt+detail rows; honest count
  line ("showing X ... of Y findings"), cap note at the detector limit.
- Stat chips: `.chip` number-over-label blocks for hunt summaries.
- Zero states: honest `.empty` lines that name the next action ("nothing here
  yet - run all hunts..."); never blank panes, never fake data.
- Tables: plain `<table>`, right-aligned `.num`, muted `.hint` cells; wrapper
  scrolls horizontally under 720px.

## Behavior rules

- Every async runner captures `renderGen` before await and re-checks after;
  stale responses never render.
- Modal (`#evModal`): `role=dialog`, focus moves to Close on open, Escape /
  backdrop click close, focus returns to the opener.
- All user text rendered through `esc()` / `setHtml()` hygiene as before.
- Charts inherit theme: Chart.js `color`/`borderColor`/`font.family` set at
  boot, kept in sync with token values.
- Responsive: <=900px forms collapse to one column; <=720px tab rail scrolls
  (4px scrollbar), tables block-scroll; the page itself never overflows
  horizontally.

## Anti-patterns (rejected in critique)

- Native-styled controls on dark bg (white inputs), `title`-only help,
  hover-only affordances, silent truncation, walls of duplicate rows instead
  of grouping, buttons floating in empty panes, severity colors on chrome.
