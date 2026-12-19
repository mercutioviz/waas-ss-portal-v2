'use strict';
/**
 * Tests for app/static/js/filter-select.js — the type-to-filter picker that
 * replaces a plain <select> on the portal's application dropdowns.
 *
 * The two properties worth the most here are the ones a careless rewrite
 * would quietly lose:
 *
 *   - the native <select> stays in the DOM, keeps its value, and is never
 *     hidden with display:none (Chrome refuses to submit a form whose
 *     invalid required control is not focusable, and shows nothing);
 *   - option labels are application names, i.e. customer-controlled text, so
 *     rows are built with textContent and never innerHTML.
 *
 * Run:
 *   node tests/js/test_filter_select.js
 */
const assert = require('assert');
const { Element, makeDocument, loadScript } = require('./dom_stub');

let passed = 0, failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`  ✓  ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ✗  ${name}`);
    console.error(`     ${err.message}`);
    failed++;
  }
}

const APPS = [
  ['', 'Select an application...'],
  ['Alpha.example.com', 'Alpha.example.com'],
  ['mid.example.com', 'mid.example.com'],
  ['zeta.example.com', 'zeta.example.com'],
];

function makeSelect(pairs, attrs) {
  const select = new Element('select', Object.assign({ 'data-filter-select': '' }, attrs || {}));
  (pairs || APPS).forEach(([value, label]) => {
    const opt = new Element('option', { value: value });
    opt.value = value;
    opt.textContent = label;
    select.appendChild(opt);
  });
  return select;
}

/**
 * Build a page holding one enhanced select (plus any extra selects that must
 * NOT be enhanced) and load the widget against it.
 */
function setup(opts) {
  opts = opts || {};
  const container = new Element('div');
  const select = opts.select || makeSelect(opts.options);
  if (opts.value !== undefined) select.value = opts.value;
  if (opts.disabled) select.disabled = true;
  container.appendChild(select);
  (opts.extraSelects || []).forEach(s => container.appendChild(s));

  const doc = makeDocument({ 'select[data-filter-select]': [select] }, {});
  const sandbox = loadScript(doc, 'app/static/js/filter-select.js', opts.globals || {});

  const wrapper = container.querySelector('.filter-select');
  return {
    doc, sandbox, container, select, wrapper,
    toggle: wrapper && wrapper.querySelector('.filter-select-toggle'),
    panel: wrapper && wrapper.querySelector('.filter-select-panel'),
    search: wrapper && wrapper.querySelector('.filter-select-search'),
    count: wrapper && wrapper.querySelector('.filter-select-count'),
    // Spread: querySelectorAll returns a NodeList-like, as the browser's does.
    rows: () => [...wrapper.querySelectorAll('.filter-select-option')],
    visible: () => [...wrapper.querySelectorAll('.filter-select-option')]
      .filter(r => !r.classList.contains('d-none')),
  };
}

function type(ctx, query) {
  ctx.search.value = query;
  ctx.search.dispatch('input');
}

console.log('\nfilter-select: enhance, filter, choose\n');

test('only marked selects are enhanced', () => {
  const plain = new Element('select');
  plain.appendChild(new Element('option'));
  const ctx = setup({ extraSelects: [plain] });

  assert.ok(ctx.wrapper, 'the marked select should be wrapped');
  assert.strictEqual(plain.parentNode, ctx.container);
  assert.strictEqual(plain.classList.contains('filter-select-native'), false);
});

test('the native select is kept and never display:none', () => {
  const ctx = setup();

  assert.ok(ctx.wrapper.contains(ctx.select), 'select should live inside the wrapper');
  assert.ok(ctx.select.classList.contains('filter-select-native'));
  assert.ok(!ctx.select.style.display,
    `select must not be hidden with an inline display (got ${ctx.select.style.display})`);
});

test('the button shows the selected option label on load', () => {
  const ctx = setup({ value: 'mid.example.com' });

  assert.strictEqual(ctx.toggle.textContent, 'mid.example.com');
  assert.strictEqual(ctx.select.value, 'mid.example.com',
    'enhancing must not disturb a preselected value');
});

test('with nothing selected the button shows the placeholder option', () => {
  const ctx = setup();
  assert.strictEqual(ctx.toggle.textContent, 'Select an application...');
});

test('typing filters options case-insensitively by substring', () => {
  const ctx = setup();
  type(ctx, 'ALPH');
  assert.deepStrictEqual(ctx.visible().map(r => r.textContent), ['Alpha.example.com']);

  type(ctx, '.example.com');
  assert.strictEqual(ctx.visible().length, 3);

  type(ctx, '');
  assert.strictEqual(ctx.visible().length, 3, 'clearing the query restores every option');
});

test('the count line reports visible of total', () => {
  const ctx = setup();
  assert.strictEqual(ctx.count.textContent, '', 'no count until something is typed');

  type(ctx, 'mid');
  assert.strictEqual(ctx.count.textContent, 'Showing 1 of 3');
});

test('clicking an option writes the value and dispatches a bubbling change', () => {
  const ctx = setup();
  const seen = [];
  ctx.container.addEventListener('change', evt => seen.push(evt));

  ctx.rows().find(r => r.textContent === 'zeta.example.com').dispatch('click');

  assert.strictEqual(ctx.select.value, 'zeta.example.com');
  assert.strictEqual(ctx.toggle.textContent, 'zeta.example.com');
  assert.strictEqual(seen.length, 1, 'change must reach listeners above the select');
  assert.strictEqual(seen[0].bubbles, true);
});

test('option labels are set as text, never as markup', () => {
  const nasty = '<img src=x onerror=1>';
  const ctx = setup({ options: [['', 'Pick one'], [nasty, nasty]] });
  const row = ctx.rows()[0];

  assert.strictEqual(row.textContent, nasty);
  assert.strictEqual(row.children.length, 0, 'the label must not be parsed as markup');
});

test('the placeholder option is not offered as a row', () => {
  const ctx = setup();
  assert.strictEqual(ctx.rows().length, 3);
});

test('enhance is idempotent', () => {
  const ctx = setup();
  ctx.sandbox.waasFilterSelect.enhance(ctx.select);

  assert.strictEqual(ctx.container.querySelectorAll('.filter-select').length, 1);
  assert.strictEqual(ctx.rows().length, 3);
});

test('enhance ignores anything that is not a select', () => {
  const ctx = setup();
  assert.strictEqual(ctx.sandbox.waasFilterSelect.enhance(new Element('div')), null);
});

console.log('\nfilter-select: open, close and keyboard control\n');

const isOpen = ctx => !ctx.panel.classList.contains('d-none');
const key = (el, k) => el.dispatch('keydown', { key: k });
const activeRow = ctx => ctx.rows().find(r => r.classList.contains('active'));

test('clicking the toggle opens the panel and focuses the search box', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');

  assert.ok(isOpen(ctx));
  assert.strictEqual(ctx.toggle.getAttribute('aria-expanded'), 'true');
  assert.ok(ctx.search.focused > 0, 'the search box should take focus');
});

test('clicking the toggle again closes the panel', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  assert.ok(isOpen(ctx), 'precondition: the first click opens it');

  ctx.toggle.dispatch('click');
  assert.ok(!isOpen(ctx));
  assert.strictEqual(ctx.toggle.getAttribute('aria-expanded'), 'false');
});

test('ArrowDown on the closed toggle opens it', () => {
  const ctx = setup();
  key(ctx.toggle, 'ArrowDown');
  assert.ok(isOpen(ctx));
});

test('ArrowDown and ArrowUp move the active row over visible options only', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  type(ctx, 'a.example');          // Alpha.example.com and zeta.example.com
  assert.deepStrictEqual(ctx.visible().map(r => r.textContent),
    ['Alpha.example.com', 'zeta.example.com']);
  assert.strictEqual(activeRow(ctx).textContent, 'Alpha.example.com');

  key(ctx.search, 'ArrowDown');
  assert.strictEqual(activeRow(ctx).textContent, 'zeta.example.com');
  assert.strictEqual(activeRow(ctx).getAttribute('aria-selected'), 'true');

  key(ctx.search, 'ArrowDown');
  assert.strictEqual(activeRow(ctx).textContent, 'zeta.example.com',
    'the last visible row is the end of the list, not a wrap-around');

  key(ctx.search, 'ArrowUp');
  assert.strictEqual(activeRow(ctx).textContent, 'Alpha.example.com');
});

test('Enter chooses the active row', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  type(ctx, 'mid');
  key(ctx.search, 'Enter');

  assert.strictEqual(ctx.select.value, 'mid.example.com');
  assert.strictEqual(ctx.toggle.textContent, 'mid.example.com');
  assert.ok(!isOpen(ctx), 'choosing closes the panel');
});

test('Escape closes without changing the value and refocuses the toggle', () => {
  const ctx = setup({ value: 'mid.example.com' });
  ctx.toggle.dispatch('click');
  type(ctx, 'zeta');
  key(ctx.search, 'Escape');

  assert.ok(!isOpen(ctx));
  assert.strictEqual(ctx.select.value, 'mid.example.com');
  assert.ok(ctx.toggle.focused > 0, 'focus returns to the toggle');
});

test('a click outside closes the panel', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');

  ctx.doc.dispatch('click', { target: ctx.search });
  assert.ok(isOpen(ctx), 'a click inside the widget leaves it open');

  ctx.doc.dispatch('click', { target: new Element('div') });
  assert.ok(!isOpen(ctx));
});

test('reopening clears the previous query and shows every option', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  type(ctx, 'mid');
  key(ctx.search, 'Escape');
  ctx.toggle.dispatch('click');

  assert.strictEqual(ctx.search.value, '');
  assert.strictEqual(ctx.visible().length, 3);
  assert.strictEqual(ctx.count.textContent, '');
});

test('reopening starts on the currently selected row', () => {
  const ctx = setup({ value: 'zeta.example.com' });
  ctx.toggle.dispatch('click');
  assert.strictEqual(activeRow(ctx).textContent, 'zeta.example.com');
});

test('with no options the panel shows the empty message and nothing throws', () => {
  const ctx = setup({ options: [['', 'Select an application...']] });
  ctx.toggle.dispatch('click');

  const empty = ctx.wrapper.querySelector('.filter-select-empty');
  assert.ok(empty && !empty.classList.contains('d-none'));
  assert.strictEqual(ctx.rows().length, 0);
});

test('a query matching nothing shows the empty message', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  const empty = ctx.wrapper.querySelector('.filter-select-empty');
  assert.ok(empty.classList.contains('d-none'), 'hidden while matches remain');

  type(ctx, 'nothing-matches-this');
  assert.ok(!empty.classList.contains('d-none'));
  assert.strictEqual(ctx.count.textContent, 'Showing 0 of 3');
});

console.log('\nfilter-select: refresh and disabled state\n');

/** What the template and raw-config pages do: replace the options wholesale
 *  after the account changes, then tell the widget to catch up. */
function replaceOptions(ctx, pairs) {
  ctx.select.children.slice().forEach(opt => opt.remove());
  pairs.forEach(([value, label]) => {
    const opt = new Element('option', { value: value });
    opt.value = value;
    opt.textContent = label;
    ctx.select.appendChild(opt);
  });
  ctx.select.value = '';
}

test('refresh picks up options replaced after enhancement', () => {
  const ctx = setup();
  replaceOptions(ctx, [['', 'Select an application...'], ['new.example.com', 'new.example.com']]);
  ctx.sandbox.waasFilterSelect.refresh(ctx.select);

  assert.deepStrictEqual(ctx.rows().map(r => r.textContent), ['new.example.com']);
  assert.strictEqual(ctx.toggle.textContent, 'Select an application...');
});

test('refresh closes an open panel and clears the stale query', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  type(ctx, 'mid');
  ctx.sandbox.waasFilterSelect.refresh(ctx.select);

  assert.ok(!isOpen(ctx), 'an open panel would still be showing the old account');
  assert.strictEqual(ctx.search.value, '');
  assert.strictEqual(ctx.count.textContent, '');
  assert.strictEqual(ctx.visible().length, 3);
});

test('refresh mirrors the select disabled state onto the toggle', () => {
  const ctx = setup();
  assert.strictEqual(ctx.toggle.disabled, false);

  ctx.select.disabled = true;
  ctx.sandbox.waasFilterSelect.refresh(ctx.select);
  assert.strictEqual(ctx.toggle.disabled, true);

  ctx.select.disabled = false;
  ctx.sandbox.waasFilterSelect.refresh(ctx.select);
  assert.strictEqual(ctx.toggle.disabled, false);
});

test('a select disabled at enhance time renders a disabled toggle that will not open', () => {
  const ctx = setup({ disabled: true });

  assert.strictEqual(ctx.toggle.disabled, true);
  ctx.toggle.dispatch('click');
  assert.ok(!isOpen(ctx));
});

test('refresh on an unenhanced select is a no-op', () => {
  const ctx = setup();
  const plain = makeSelect();
  assert.strictEqual(ctx.sandbox.waasFilterSelect.refresh(plain), null);
});

console.log('\nfilter-select: the hidden select, and what a screen reader gets\n');

test('the hidden native select is taken out of the tab order', () => {
  const ctx = setup();

  // opacity:0 does NOT remove an element from sequential focus navigation, so
  // without this the tab order runs: account → invisible select → button, and
  // arrowing inside the invisible select changes the value under the label.
  assert.strictEqual(ctx.select.getAttribute('tabindex'), '-1');
  assert.strictEqual(ctx.select.getAttribute('aria-hidden'), 'true');
});

test('a change on the native select resyncs the toggle label', () => {
  const ctx = setup();

  ctx.select.value = 'mid.example.com';
  ctx.select.dispatch('change');

  assert.strictEqual(ctx.toggle.textContent, 'mid.example.com',
    'the button must never show one application while the form submits another');
});

test('the toggle borrows the label that pointed at the select', () => {
  const label = new Element('label', { for: 'appSelect' });
  label.textContent = 'Application';
  const select = makeSelect(null, { id: 'appSelect' });
  select.labels = [label];
  const ctx = setup({ select: select });

  const labelId = label.getAttribute('id');
  assert.ok(labelId, 'the label needs an id to be referenced');
  assert.strictEqual(ctx.toggle.getAttribute('aria-labelledby'), labelId);
});

test('the search box is a combobox tied to the list', () => {
  const ctx = setup();

  assert.strictEqual(ctx.search.getAttribute('role'), 'combobox');
  assert.strictEqual(ctx.search.getAttribute('aria-expanded'), 'false');
  assert.strictEqual(ctx.search.getAttribute('aria-controls'),
    ctx.wrapper.querySelector('.filter-select-options').getAttribute('id'));

  ctx.toggle.dispatch('click');
  assert.strictEqual(ctx.search.getAttribute('aria-expanded'), 'true');
});

test('the active row is named by aria-activedescendant', () => {
  const ctx = setup();
  ctx.toggle.dispatch('click');
  key(ctx.search, 'ArrowDown');

  const active = activeRow(ctx);
  assert.ok(active.getAttribute('id'), 'rows need ids to be referenced');
  assert.strictEqual(ctx.search.getAttribute('aria-activedescendant'),
    active.getAttribute('id'));
});

test('the count and empty lines are polite live regions', () => {
  const ctx = setup();
  assert.strictEqual(ctx.count.getAttribute('aria-live'), 'polite');
  assert.strictEqual(
    ctx.wrapper.querySelector('.filter-select-empty').getAttribute('aria-live'), 'polite');
});

test('refresh re-enables a toggle whose select was enabled', () => {
  // The template and raw-config pickers start disabled and are enabled once
  // the account's applications arrive. If refresh throws or skips this, the
  // picker stays greyed out forever.
  const ctx = setup({ disabled: true });
  replaceOptions(ctx, [['', 'Select an application...'], ['new.example.com', 'new.example.com']]);
  ctx.select.disabled = false;
  ctx.sandbox.waasFilterSelect.refresh(ctx.select);

  assert.strictEqual(ctx.toggle.disabled, false);
  ctx.toggle.dispatch('click');
  assert.ok(isOpen(ctx));
});

console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
