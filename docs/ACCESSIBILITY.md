# Accessibility and mobile audit

Scope: dashboard shell, all 13 views (`overview`, `hunts`, `finding`, `events`,
`net`, `diff`, `book`, `baseline`, `coverage`, `intel`, `allow`, `data`,
`schedules`), populated queue/finding/modal states, and keyboard navigation.

## Automated audit

- Tool: axe-core 4.10.3 (injected into the live page for this audit; not a
  shipped dependency or CI gate).
- Viewports: 1440x1000 desktop and 390x844 mobile with touch emulation.
- States: each view empty and after `Run all hunts`; Finding evidence open;
  raw-events modal open.
- Result: **0 violations** at both viewports in all tested states (no
  critical, serious, moderate, or minor findings).

## Checklist

- [x] Accessible names: diff dataset selects have explicit labels; empty
  action columns use screen-reader-only "actions" text; help icons expose
  `Help: ...` names; icon/button-only controls have text.
- [x] Landmarks: header, workspace navigation, views navigation, and main
  landmark. The tablist lives inside the views `<nav>` so the navigation
  landmark is preserved.
- [x] Keyboard flow: skip link is the first tab stop, focuses `<main>` without
  changing the route, and does not disturb the hash route; `:focus-visible`
  ring is present on controls; workspace/view navigation supports arrow-key
  roving tabindex; modal retains its existing focus trap, Escape close, and
  focus return.
- [x] Tables: table semantics preserved; scrollable wrappers get
  `role="region"` plus a header-derived label, and overflowing tables/wrappers
  become keyboard-focusable only while they actually scroll.
- [x] Charts: both Chart.js canvases have `role="img"`, descriptive
  `aria-label`s, fallback text, and adjacent data tables carrying the same
  values.
- [x] Mobile: no document horizontal overflow at 390px
  (`scrollWidth == clientWidth == 390`) across all tabs and the events modal;
  tables scroll inside their region; workspace/view nav scrolls horizontally;
  controls have at least 36px height on narrow screens (32px compact row
  buttons).
- [x] Sticky context: the context bar is sticky on desktop; it is static below
  720px because the wrapped bar is about 180px tall and would consume too much
  of a phone viewport.
- [x] Touch/discoverability: context bar, workspace nav, view nav, and primary
  forms reviewed in mobile screenshots (tests use synthetic fixture data).

## Manual keyboard pass

1. Load `/`, press Tab: focus lands on "Skip to main content"; Enter focuses
   main while the `#tab=...` route stays intact.
2. Tab reaches workspace buttons, context selects, view tabs, and page controls
   in visual order; focus ring is visible on each.
3. With a view tab focused, ArrowRight/ArrowLeft moves the roving focus across
   views and activates the selected view.
4. Open Finding evidence from a queue row: Tab cycles inside the view content,
   Back to queue restores the queue/focus behavior, and Escape closes the
   events modal with focus returned to its trigger.

## Known limits

- axe-core covers rendered states only; a manual screen-reader pass
  (NVDA/VoiceOver) was not performed.
- Chart data is conveyed by the adjacent table and canvas label; there is no
  text-only chart substitute beyond those tables.
- The mobile context bar scrolls away instead of sticking; desktop keeps the
  sticky context bar.
