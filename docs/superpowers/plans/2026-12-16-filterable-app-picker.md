# Filterable Application Picker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sort every application picker by name and let the user type to narrow it, without disturbing the page scripts that already read those selects.

**Architecture:** Sorting happens server-side (three view routes plus the JSON endpoint that feeds the three JS-populated pickers), so it works with JavaScript off. Filtering is a progressive enhancement in a new `app/static/js/filter-select.js`: a `<select data-filter-select>` stays in the DOM as the source of truth, visually hidden but never `display:none`, with a Bootstrap-styled button and a filter panel in front of it. Choosing writes `select.value` and dispatches a bubbling `change`.

**Tech Stack:** Flask 3.1 / Jinja, vanilla ES5-compatible JS (no build step, no new dependency), Bootstrap 5.3.3 from CDN, pytest + dependency-free Node tests in `tests/js/`.

**Spec:** `docs/superpowers/specs/2026-12-16-filterable-app-picker-design.md`

## Global Constraints

- No new runtime dependency, no build step, no npm. Only Bootstrap and Bootstrap Icons come from a CDN.
- The native `<select>` stays in the DOM and keeps its `name`, `value` and `required`. It is never hidden with `display:none` — Chrome refuses to submit a form whose invalid `required` control is not focusable, and shows nothing.
- Choosing an option dispatches a **bubbling** `change` on the select; four existing scripts depend on it (`traffic/new.html`, `traffic/compare_new.html`, `templates/view.html`, `features/view.html`).
- Option labels are customer-controlled application names: build rows with `document.createElement` + `textContent`, never `innerHTML`.
- Sorting is case-insensitive by application name, with a missing/empty name sorting as `''` rather than raising.
- User-visible strings go through the `window.i18n` bridge in `app/templates/base.html` (the existing `showing_x_of_y` pattern) or through Jinja `_()`.
- JS tests are plain `node tests/js/<file>.js` with no external packages; Python tests are `python -m pytest -q` from the venv.

## Review Focus

1. **Application names containing `<`, `&` or quotes** — customer-controlled text must render as text in the panel, never as markup. (Task 2)
2. **A picker with a preselected option** (`/certificates/<id>/upload?app_name=…`, `/traffic/compare/new?app_id=…`) — the button must show that label on load and the form must submit that value even if the panel is never opened. (Task 2)
3. **A select that is `disabled` at enhance time** (`#applyApp` on template and raw-config pages) — the button renders disabled and cannot open. (Task 4)
4. **Options replaced while the panel is open** (account switched mid-filter) — `refresh()` must close the panel, clear the stale query and drop the old rows. (Task 4)
5. **An account with no applications** (placeholder-only select) — filtering shows "No matches." and nothing throws. (Task 3)

---

### Task 1: Sort application options server-side

**Files:**
- Modify: `app/routes/traffic.py:264-267` (`new_pull`)
- Modify: `app/routes/traffic_compare.py:185-188` (`new`)
- Modify: `app/routes/certificates.py:93-100` (`upload_certificate`)
- Modify: `app/routes/applications.py:184-206` (`api_list_applications`)
- Test: `tests/test_app_picker_sorting.py` (create)

**Interfaces:**
- Produces: no new Python API. Each site sorts its already-normalised list in place with `key=lambda a: (a.get('name') or '').lower()`. The one-line key is deliberately repeated rather than extracted — it matches the existing per-call-site convention around `_parse_app_list` and a shared module for a sort key would be more indirection than it saves.
- `api_list_applications` sorts `app_list` (the `{'name', 'app_group'}` dicts) before the v2 id merge, so the three JS-populated pickers need no sorting of their own.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_app_picker_sorting.py
UNSORTED = [{'name': 'zeta.example.com'}, {'name': 'Alpha.example.com'},
            {'name': 'mid.example.com'}, {'name': ''}]
ORDER = ['Alpha.example.com', 'mid.example.com', 'zeta.example.com']

class FakeClient:
    def list_applications(self, params=None):
        return {'results': [dict(a) for a in UNSORTED]}

def positions(html, names):
    return [html.index(n) for n in names]

def test_traffic_new_lists_apps_sorted(logged_in_client, account, monkeypatch):
    monkeypatch.setattr('app.routes.traffic.get_client_for_account',
                        lambda account_id: (FakeClient(), account, True))
    html = logged_in_client.get(f'/traffic/new?account_id={account.id}').get_data(as_text=True)
    found = positions(html, ORDER)
    assert found == sorted(found)
```

Write one test per site on that shape — the nameless entry stays in the fixture
so a crash on a missing name shows up as a failure:

- `test_traffic_new_lists_apps_sorted` — `GET /traffic/new?account_id=<id>`, patching `app.routes.traffic.get_client_for_account`.
- `test_traffic_compare_new_lists_apps_sorted` — `GET /traffic/compare/new?account_id=<id>`, patching `app.routes.traffic_compare.get_client_for_account`.
- `test_certificate_upload_lists_apps_sorted` — `GET /certificates/<account_id>/upload`, patching `app.routes.certificates.WaasClient.from_account` to return `FakeClient()`. The route needs a non-viewer user with write permission.
- `test_api_list_applications_returns_sorted_names` — `GET /applications/api/list?account_id=<id>`, asserting `[a['name'] for a in payload['applications']] == ['', 'Alpha.example.com', 'mid.example.com', 'zeta.example.com']`.

Use a module-local `logged_in_client`/`user`/`account` fixture trio copied from
`tests/test_logpull.py:418-435,739-745` (pytest-flask supplies `client`).
A helper `positions(html, names)` returning `[html.index(n) for n in names]`
keeps the assertions readable.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_app_picker_sorting.py -q`
Expected: 4 failures on ordering (not errors — the pages render today).

- [ ] **Step 3: Sort at each of the four sites**

Sort immediately after the existing list normalisation in each route, before
it reaches `render_template`/`jsonify`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_app_picker_sorting.py -q`
Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add tests/test_app_picker_sorting.py app/routes/traffic.py app/routes/traffic_compare.py app/routes/certificates.py app/routes/applications.py
git commit -m "Sort application pickers by name"
```

---

### Task 2: The filter-select widget — enhance, filter, choose

**Files:**
- Create: `app/static/js/filter-select.js`
- Create: `tests/js/test_filter_select.js`
- Modify: `tests/js/dom_stub.js` (additive only)

**Interfaces:**
- Produces: `window.waasFilterSelect = { enhance(selectEl), refresh(selectEl) }`. `enhance` is idempotent (a second call on the same select is a no-op) and returns the wrapper element or `null` if the argument is not a `<select>`. `refresh` lands in Task 4.
- Auto-runs on `DOMContentLoaded`: `document.querySelectorAll('select[data-filter-select]').forEach(enhance)`.
- Produces (DOM contract, relied on by Task 5's CSS and page tests):

```html
<div class="filter-select">
  <select class="filter-select-native" data-filter-select …>…</select>
  <button type="button" class="form-select text-start filter-select-toggle"
          aria-haspopup="listbox" aria-expanded="false">LABEL</button>
  <div class="filter-select-panel d-none">
    <input type="text" class="form-control form-control-sm filter-select-search">
    <div class="filter-select-count small text-muted"></div>
    <div class="filter-select-options" role="listbox">
      <div class="filter-select-option" role="option" data-value="…">LABEL</div>
    </div>
  </div>
</div>
```

- Consumes: `window.i18n.filter_select_search` (search placeholder), `window.i18n.filter_select_empty` ("No matches."), `window.i18n.showing_x_of_y`, each with a hardcoded English fallback (Task 5 adds them to `base.html`).

- [ ] **Step 1: Extend the DOM stub**

In `tests/js/dom_stub.js`, additively (existing behaviour unchanged):
`Element` gains `children` (array), `appendChild`, `insertBefore`, `removeChild`,
`remove`, `contains`, `focus` (increments `focused` and sets `doc.activeElement`),
`scrollIntoView` (no-op), an `options` getter returning `OPTION` children, and
subtree-walking `querySelector`/`querySelectorAll` supporting `.class`, `tag`
and `[attr]` selectors only. `makeDocument` gains `activeElement` and
`dispatch(type, extra)` for document-level events. Export a generic
`loadScript(doc, relPath, extras)` and re-implement `loadAppJs` on top of it.

- [ ] **Step 2: Write the failing tests**

In `tests/js/test_filter_select.js`, following the harness style of
`tests/js/test_confirm_loading.js` (local `test()`/`passed`/`failed` counters,
`process.exit(failed ? 1 : 0)`):

```js
test('only marked selects are enhanced', …)            // plain <select> untouched
test('the native select is kept and never display:none', …)
test('the button shows the selected option label on load', …)  // Review Focus 2
test('typing filters options case-insensitively by substring', …)
test('the count line reports visible of total', …)
test('clicking an option writes the value and dispatches a bubbling change', …)
test('option labels are set as text, never as markup', …)      // Review Focus 1
test('enhance is idempotent', …)
```

The escaping test builds an option labelled `<img src=x onerror=1>` and asserts
the rendered row's `textContent` equals it while its `children` stay empty.
The change test asserts the handler ran **and** that the event carried
`bubbles: true`.

- [ ] **Step 3: Run to verify failure**

Run: `node tests/js/test_filter_select.js`
Expected: fails — `app/static/js/filter-select.js` does not exist.

- [ ] **Step 4: Implement `app/static/js/filter-select.js`**

Build the markup above, move the select inside the wrapper, hide it with the
class `filter-select-native` (Task 5 gives that class its absolute/zero-opacity
rules — the script sets no inline `display`), render one row per non-placeholder
option, and filter on `input` by case-insensitive `indexOf` over the option
label. Choosing sets `select.value` and dispatches
`new Event('change', { bubbles: true })`.

- [ ] **Step 5: Run to verify pass, and confirm the existing JS tests still pass**

Run: `node tests/js/test_filter_select.js && node tests/js/test_confirm_loading.js && node tests/js/test_config_transformer.js`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add app/static/js/filter-select.js tests/js/test_filter_select.js tests/js/dom_stub.js
git commit -m "Filterable select: enhance, filter and choose"
```

---

### Task 3: Open, close and keyboard control

**Files:**
- Modify: `app/static/js/filter-select.js`
- Modify: `tests/js/test_filter_select.js`

**Interfaces:**
- Consumes: Task 2's wrapper structure and internal state.
- Produces: no new public API. `aria-expanded` on the toggle tracks open state; the active row carries `.active` and `aria-selected="true"`.

- [ ] **Step 1: Write the failing tests**

```js
test('clicking the toggle opens the panel and focuses the search box', …)
test('ArrowDown on the closed toggle opens it', …)
test('ArrowDown and ArrowUp move the active row over visible options only', …)
test('Enter chooses the active row', …)
test('Escape closes without changing the value and refocuses the toggle', …)
test('a click outside closes the panel', …)
test('reopening clears the previous query and shows every option', …)
test('with no options the panel shows the empty message and nothing throws', …)  // Review Focus 5
```

The outside-click test fires a document-level `click` whose `target` is an
element outside the wrapper, via the stub's `doc.dispatch`.

- [ ] **Step 2: Run to verify failure**

Run: `node tests/js/test_filter_select.js`
Expected: the eight new tests fail.

- [ ] **Step 3: Implement open/close and key handling**

Keys per the spec's behaviour table: Enter/Space/ArrowDown open; ArrowDown,
ArrowUp, Enter, Escape, Tab inside the panel; `scrollIntoView` on the active
row. Opening resets the query and sets the active row to the current selection.

- [ ] **Step 4: Run to verify pass**

Run: `node tests/js/test_filter_select.js`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/static/js/filter-select.js tests/js/test_filter_select.js
git commit -m "Filterable select: open, close and keyboard control"
```

---

### Task 4: `refresh()` and disabled state

**Files:**
- Modify: `app/static/js/filter-select.js`
- Modify: `tests/js/test_filter_select.js`

**Interfaces:**
- Produces: `window.waasFilterSelect.refresh(selectEl)` — re-reads the select's options, value and `disabled`, rebuilds the rows, closes the panel and clears the query. Safe to call on a select that was never enhanced (no-op). This is what `templates/view.html` and `features/view.html` call after replacing `innerHTML`.

- [ ] **Step 1: Write the failing tests**

```js
test('refresh picks up options replaced after enhancement', …)
test('refresh closes an open panel and clears the stale query', …)   // Review Focus 4
test('refresh mirrors the select disabled state onto the toggle', …)
test('a select disabled at enhance time renders a disabled toggle that will not open', …)  // Review Focus 3
test('refresh on an unenhanced select is a no-op', …)
```

- [ ] **Step 2: Run to verify failure**

Run: `node tests/js/test_filter_select.js`
Expected: the five new tests fail.

- [ ] **Step 3: Implement `refresh(selectEl)` and the disabled mirror**

- [ ] **Step 4: Run to verify pass**

Run: `node tests/js/test_filter_select.js`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add app/static/js/filter-select.js tests/js/test_filter_select.js
git commit -m "Filterable select: refresh and disabled state"
```

---

### Task 5: Wire the five pickers up

**Files:**
- Modify: `app/templates/base.html:412-417` (i18n strings, script tag)
- Modify: `app/static/css/style.css` (new block after the command-palette rules, ~line 525)
- Modify: `app/templates/traffic/new.html:62`
- Modify: `app/templates/traffic/compare_new.html:60`
- Modify: `app/templates/certificates/upload.html:41`
- Modify: `app/templates/templates/view.html:137,184` and its two populate blocks (`:264-272`, `:311-318`)
- Modify: `app/templates/features/view.html:148` and its populate block (`:192-200`)
- Test: `tests/test_app_picker_sorting.py` (extend)

**Interfaces:**
- Consumes: `window.waasFilterSelect.refresh` (Task 4), the DOM contract from Task 2.

- [ ] **Step 1: Write the failing tests**

Extend `tests/test_app_picker_sorting.py` with a class asserting the markup
contract on rendered pages:

```python
def test_traffic_new_app_select_is_filterable(...)        # 'data-filter-select' on the app select
def test_compare_new_app_select_is_filterable(...)
def test_certificate_upload_app_select_is_filterable(...)
def test_template_view_app_selects_are_filterable(...)    # #applyApp and #compareApp
def test_feature_view_app_select_is_filterable(...)
def test_base_page_loads_filter_select_js(...)            # 'js/filter-select.js' in any logged-in page
```

For the two JS-populated pages also assert `waasFilterSelect.refresh` appears
in the rendered script — without that call the picker silently keeps the old
account's applications.

- [ ] **Step 2: Run to verify failure**

Run: `python -m pytest tests/test_app_picker_sorting.py -q`
Expected: the six new tests fail.

- [ ] **Step 3: Add `data-filter-select` to the five selects and the refresh calls**

`#appSelect` (traffic new), `#appSelect` (compare new), `#app_name`
(certificate upload), `#applyApp` + `#compareApp` (template view), `#applyApp`
(raw-config view). In each populate block, call
`window.waasFilterSelect.refresh(<select>)` after the options are rebuilt and
after `disabled` is toggled — in the success path, the empty-account path and
the failure path.

- [ ] **Step 4: Load the script and add the strings**

In `base.html`, add `filter_select_search` and `filter_select_empty` to the
`window.i18n` object through `_()`, and a `<script src=…filter-select.js>` tag
after `app.js`.

- [ ] **Step 5: Add the CSS**

In `app/static/css/style.css`: `.filter-select` (position relative),
`.filter-select-native` (absolute, zero opacity, no pointer events, **no
`display:none`**), `.filter-select-panel` (absolute, full width, z-index above
form controls, max-height ~320px with scroll on the options list), and
`.filter-select-option.active` reusing `var(--bs-tertiary-bg)` the way
`.command-palette-item.active` does.

- [ ] **Step 6: Run the new tests, then the whole suite**

Run: `python -m pytest tests/test_app_picker_sorting.py -q && python -m pytest -q`
Expected: new tests pass; the full suite's pass count is unchanged from before
this branch (~1600, about two minutes).

- [ ] **Step 7: Commit**

```bash
git add app/templates app/static/css/style.css tests/test_app_picker_sorting.py
git commit -m "Use the filterable picker on the five application selects"
```

---

### Task 6: Browser verification and changelog

**Files:**
- Modify: `CHANGELOG.md` (under `## [Unreleased]`)

- [ ] **Step 1: Verify in a real browser**

Against `https://v2.ssportal.waaslab.com/traffic/new?account_id=14` (the
~400-application account), confirm by observation:

1. Options are alphabetical and the picker opens with a working filter.
2. Submitting with nothing chosen still shows the browser's own "please select
   an item in the list" message, anchored at the control — the `display:none`
   trap. **This is the one thing the Node tests cannot prove.**
3. Keyboard only: Tab to the picker, open, type, arrow, Enter, submit.
4. On `/templates/<id>`, switching accounts refreshes the picker's options.
5. Dark mode renders the panel legibly.

Record what was observed, including anything that did not work.

- [ ] **Step 2: Fix anything step 1 turned up**

Any fix lands with a test in the owning task's test file where the stub can
express it; where it cannot (focus, layout, z-index), say so in the commit.

- [ ] **Step 3: Write the changelog entry**

Under `## [Unreleased]`, an `### Added` entry naming what changed and why:
sorted options and type-to-filter on the five application pickers, the ~400-app
account that prompted it, and the fact that it degrades to a plain select
without JavaScript.

- [ ] **Step 4: Commit**

```bash
git add CHANGELOG.md
git commit -m "Changelog: filterable application picker"
```
