# Filterable application picker — design

**Date:** 2026-12-16
**Size:** small change
**Status:** approved approach C (see Approaches)

## Intent

Picking an application from a native `<select>` is the slow part of several
portal workflows. On a large account — account 14 has close to 400
applications — the options arrive in WaaS API order, which is effectively
arbitrary, and the only way to find one is to scroll or to lean on the
browser's type-ahead, which matches from the first character only and resets
after a pause.

Two changes fix it: **sort the options by name**, and **let the user type to
narrow the list**.

## Goals

- Every application picker lists its options sorted case-insensitively by name.
- Typing in the picker narrows the list by case-insensitive substring match on
  the application name.
- The picker is keyboard-operable: open, filter, move, choose, dismiss.
- Pages that already react to the picker (traffic preflight estimate, compare
  planner, template preview) keep working untouched.
- Without JavaScript the picker is still a working `<select>`.

## Non-goals

- Matching on anything but the application name. The list payload carries
  `name`, `app_group` and `servers` but **no hostnames**; matching a customer
  domain would mean one `export` call per application, which is a different
  cost class. The user confirmed name matching is what they need.
- Server-side or incremental search. The option list is already in the page.
- Changing the account pickers, or proxy's domain picker (one app's handful of
  domains). The widget is generic and can be pointed at them later.
- Multi-select, option creation, remote loading, tagging.

## Anti-goals

Things that would make this a failure even if it technically works:

- A picker that submits an application name that does not exist. Free-text
  entry is the main reason approach A was dropped.
- Breaking `required` validation: a form with no application chosen must still
  be refused, visibly, with the message anchored near the control.
- A control that looks foreign next to the rest of the Bootstrap 5 form.

## Constraints

- The existing page scripts read `.value` off the select and listen for
  `change`: `traffic/new.html`, `traffic/compare_new.html`,
  `templates/view.html`, `features/view.html`. The native `<select>` therefore
  stays in the DOM as the source of truth; the widget writes to it and
  dispatches a bubbling `change`.
- Two pickers (`templates/view.html`, `features/view.html`) are rebuilt by
  their own JS after an account is chosen, replacing `innerHTML` and toggling
  `disabled`. The widget needs an explicit refresh entry point for them.
- `tests/js/` is dependency-free Node with a hand-rolled DOM stub
  (`tests/js/dom_stub.js`). New behaviour is tested there, which rules out
  anything needing a real browser engine to exercise its core logic.
- No new runtime dependency. Bootstrap and Bootstrap Icons come from the CDN;
  nothing else does.

## Approaches

**A — native `<input list>` + `<datalist>`.** Almost no code; the browser
filters. Rejected: it is a free-text field, so every route gains a validation
path for names that do not exist, there is no dependable "show me everything"
affordance, and rendering varies widely across browsers.

**B — a library (Tom Select / Choices.js) from the CDN.** Mature and
accessible, wraps the existing select, fires `change`. Rejected: a third CDN
dependency with no precedent in this repo, ~40 KB, needs a Bootstrap 5 theme
to not look foreign, and its behaviour cannot be exercised by `tests/js/`.

**C — hand-rolled progressive enhancement in `app.js` (chosen).** ~150 lines,
no new dependency, matches the `data-search-target` list-filter idiom already
in `app.js`, and testable under the existing stub. The accessibility work that
B would have given us for free is the cost; the surface needed here is narrow
enough to hand-roll.

## Design

### The widget

A `<select>` carrying `data-filter-select` is enhanced on `DOMContentLoaded`:

- The select is kept in the DOM and visually hidden, **never with
  `display:none`** — a `display:none` `required` control makes Chrome refuse
  to submit with "not focusable" and show nothing. It is positioned absolutely
  inside the wrapper at zero opacity so constraint validation still anchors
  its bubble at the control.
- In its place: a `form-select`-styled button showing the current selection
  (or the select's placeholder option text), and a dropdown panel holding a
  search input and a scrollable list of the options.

```
┌─────────────────────────────────────────┐
│ Select an application...            ▾   │   ← button, .form-select styling
└─────────────────────────────────────────┘
      ↓ click, or Enter/Space/ArrowDown
┌─────────────────────────────────────────┐
│ 🔍 bank                                 │   ← search input, autofocused
├─────────────────────────────────────────┤
│ Showing 3 of 387                        │   ← reuse of the list-filter idiom
├─────────────────────────────────────────┤
│ bank-portal-prod                        │   ← active row, arrow keys move it
│ bank-portal-stage                       │
│ investment-bank-www                     │
└─────────────────────────────────────────┘
```

With no matches the panel shows a muted "No matches." row, mirroring the
command palette's empty state.

### Behaviour

| Action | Result |
|---|---|
| Click button, or Enter / Space / ArrowDown on it | Panel opens, search input focused, search box cleared, active row = current selection |
| Type | Case-insensitive substring filter on the option label; count line updates; first match becomes active |
| ArrowDown / ArrowUp | Move the active row through visible options, scrolling it into view |
| Enter | Choose the active row |
| Click a row | Choose it |
| Esc, click outside, or Tab | Close, leave the selection untouched, return focus to the button |
| Choose | Write `select.value`, dispatch bubbling `change`, close, focus the button |

The underlying select keeps `required`. When it is `disabled`, the button is
disabled too.

### Hooking it up

Five application pickers get `data-filter-select`:

| Template | Select |
|---|---|
| `traffic/new.html` | `#appSelect` |
| `traffic/compare_new.html` | `#appSelect` |
| `certificates/upload.html` | `#app_name` |
| `templates/view.html` | `#applyApp` (and the compare select on the same page) |
| `features/view.html` | `#applyApp` |

The two JS-populated pickers call `window.waasFilterSelect.refresh(el)` after
rewriting their options and after toggling `disabled`.

### Sorting

Independent of the widget, and applied so a non-JS user benefits too:

All of it server-side, so it holds with JavaScript off and a missing name
cannot raise mid-render:

- `traffic.new_pull`, `traffic_compare.new` and `certificates.upload_certificate`
  sort the list they already normalise, before it reaches the template.
- `applications.api_list_applications` sorts its payload, which covers all
  three JS-populated pickers at once (`templates/view.html` ×2,
  `features/view.html`) — they are its only callers.

### Strings

New user-visible strings ("Type to filter…", "No matches.") go through the
existing `window.i18n` bridge in `base.html`, alongside `showing_x_of_y`, so
they stay translatable. The count line reuses `showing_x_of_y`.

### Styling

New rules in `app/static/css/style.css` next to the command-palette block,
using Bootstrap CSS variables (`--bs-tertiary-bg`, `--bs-border-color`) so
light and dark both work. Panel capped at ~320px with scroll.

## Testing

- `tests/js/test_filter_select.js` — dependency-free Node, extending
  `tests/js/dom_stub.js` as needed: enhancement applies only to marked
  selects; filtering matches substrings case-insensitively; choosing writes
  `.value` and dispatches `change`; arrow keys and Enter select the expected
  option; Esc leaves the value alone; `refresh()` picks up replaced options;
  the native select is never hidden with `display:none`.
- Python-side: assert the rendered pages carry `data-filter-select` and that
  options come out sorted, in the existing test modules for those pages.
- A real-browser pass on `/traffic/new?account_id=14` before this is called
  done — specifically that submitting with nothing chosen still shows the
  browser's "please select an item" message.

## Left to the builder

- Where exactly the widget code lives (a new section in `app.js` versus a
  small `app/static/js/filter-select.js` loaded from `base.html`).
- Markup details of the panel and the precise class names.
- How far `tests/js/dom_stub.js` needs extending, versus the test building its
  own small fixtures.
