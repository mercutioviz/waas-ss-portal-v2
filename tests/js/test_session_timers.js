'use strict';
/**
 * Tests for the session-timeout block in app/static/js/app.js (Task 4).
 *
 * Two defects this replaces:
 *   - the browser carried its own hardcoded 28/30-minute timers, which
 *     silently disagreed with the server-administered session lifetime the
 *     moment an admin changed it;
 *   - activity reset only the local timers and never told the server, so a
 *     session could die with the warning modal never shown while the page
 *     looked perfectly active.
 *
 * This harness overrides setTimeout/clearTimeout/fetch (via loadScript's
 * `extras`, which Object.assign over the dom_stub's no-op defaults) so tests
 * can inspect what was scheduled and sent without actually waiting or
 * hitting the network.
 *
 * Run:
 *   node tests/js/test_session_timers.js
 */
const assert = require('assert');
const { makeDocument, makeBootstrap, loadScript } = require('./dom_stub');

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

/** Records every live (non-cleared) setTimeout call, keyed by its fake id. */
function makeTimerStub() {
  let nextId = 1;
  const scheduled = [];
  return {
    scheduled,
    setTimeout(fn, delay) {
      const rec = { id: nextId++, fn, delay };
      scheduled.push(rec);
      return rec.id;
    },
    clearTimeout(id) {
      const at = scheduled.findIndex(r => r.id === id);
      if (at >= 0) scheduled.splice(at, 1);
    },
  };
}

/** Records every fetch() call instead of making one. */
function makeFetchStub() {
  const calls = [];
  return {
    calls,
    fetch(url, opts) {
      calls.push({ url, opts });
      return Promise.resolve();
    },
  };
}

/**
 * A fake clock: app.js's session-timeout block touches `Date` only via
 * `Date.now()` (at two call sites, both inside this block), so a plain
 * object with a `.now()` method is a safe stand-in for the whole global --
 * no `new Date()` anywhere in the code under test. `advance()` lets a test
 * move time forward without any real waiting, so the 60-second throttle can
 * be driven past its boundary deterministically.
 */
function makeDateStub(start) {
  // Starts well past one throttle window: app.js initializes
  // lastKeepaliveSentAt to 0, so starting the clock at 0 too would make the
  // very first activity event look like it arrived inside the throttle
  // window and get silently swallowed, before any test gets to assert
  // anything.
  let now = start != null ? start : 10 * 60 * 1000;
  return {
    Date: { now: () => now },
    advance(ms) { now += ms; },
  };
}

/**
 * Build an authenticated page and load app.js against it, with setTimeout,
 * clearTimeout, fetch and Date.now all stubbed for inspection and control.
 * @param {object} attrs - extra attributes for <body> (the two session-data
 *   ones under test); 'data-authenticated' is always 'true'.
 */
function setup(attrs) {
  const doc = makeDocument({}, {});
  doc.body.setAttribute('data-authenticated', 'true');
  Object.keys(attrs || {}).forEach(k => doc.body.setAttribute(k, attrs[k]));

  const timers = makeTimerStub();
  const fetchStub = makeFetchStub();
  const dateStub = makeDateStub();
  const sandbox = loadScript(doc, 'app/static/js/app.js', {
    bootstrap: makeBootstrap(),
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    fetch: fetchStub.fetch,
    Date: dateStub.Date,
  });

  return {
    doc,
    sandbox,
    scheduled: timers.scheduled,
    fetchCalls: fetchStub.calls,
    advanceClock: dateStub.advance,
    delays: () => timers.scheduled.map(r => r.delay).sort((a, b) => a - b),
  };
}

console.log('\nsession timers: derived from body data attributes\n');

test('timers come from the body data attributes', () => {
  const ctx = setup({
    'data-session-lifetime-minutes': '480',
    'data-session-warning-minutes': '2',
  });

  // One resetSessionTimers() call runs at load, scheduling exactly the
  // warning and logout timers -- 478 and 480 minutes out.
  assert.deepStrictEqual(ctx.delays(), [478 * 60 * 1000, 480 * 60 * 1000]);
});

test('missing attributes fall back to 30 and 2', () => {
  // Authenticated (data-authenticated="true") but no session-data
  // attributes -- the page was rendered before this feature existed, or the
  // browser is holding a stale cached copy. Falling back must reproduce the
  // exact pre-existing 28/30-minute behaviour, not something else.
  const ctx = setup({});

  assert.deepStrictEqual(ctx.delays(), [28 * 60 * 1000, 30 * 60 * 1000]);
});

console.log('\nsession timers: activity keeps the server in sync\n');

test('activity sends at most one keepalive per 60s', () => {
  const ctx = setup({
    'data-session-lifetime-minutes': '480',
    'data-session-warning-minutes': '2',
  });

  for (let i = 0; i < 10; i++) {
    ctx.doc.dispatch('mousemove');
  }

  assert.strictEqual(ctx.fetchCalls.length, 1,
    'ten mousemoves within the same instant must collapse to one keepalive call');
  assert.strictEqual(ctx.fetchCalls[0].url, '/auth/keepalive');
  assert.strictEqual(ctx.fetchCalls[0].opts.method, 'POST');
});

test('activity 59 seconds later still does not send a second keepalive', () => {
  // Distinguishes a real 60-second throttle from "send once per page load,
  // never again" -- the latter would silently reintroduce the defect this
  // task exists to fix (a continuously-used tab still dies at the lifetime
  // boundary because the server was only ever told once).
  const ctx = setup({
    'data-session-lifetime-minutes': '480',
    'data-session-warning-minutes': '2',
  });
  ctx.doc.dispatch('mousemove');
  assert.strictEqual(ctx.fetchCalls.length, 1, 'precondition: the first move sends one keepalive');

  ctx.advanceClock(59 * 1000);
  ctx.doc.dispatch('mousemove');

  assert.strictEqual(ctx.fetchCalls.length, 1,
    'a second move inside the 60s window must not send another keepalive');
});

test('activity past the 60-second throttle sends a second keepalive', () => {
  const ctx = setup({
    'data-session-lifetime-minutes': '480',
    'data-session-warning-minutes': '2',
  });
  ctx.doc.dispatch('mousemove');
  assert.strictEqual(ctx.fetchCalls.length, 1, 'precondition: the first move sends one keepalive');

  ctx.advanceClock(60 * 1000);
  ctx.doc.dispatch('mousemove');

  assert.strictEqual(ctx.fetchCalls.length, 2,
    'activity after the throttle window elapses must release a second keepalive');
});

test('activity still resets the local warning timer', () => {
  const ctx = setup({
    'data-session-lifetime-minutes': '480',
    'data-session-warning-minutes': '2',
  });
  const before = ctx.scheduled.length;
  assert.strictEqual(before, 2, 'precondition: load schedules the warning and logout timers');

  ctx.doc.dispatch('click');

  // The old pair must have been cleared (via clearTimeout) and a fresh pair
  // scheduled -- not left to run down from before the activity, and not
  // merely piled on top of the old ones.
  assert.strictEqual(ctx.scheduled.length, 2,
    'activity must clear the old timers and schedule a fresh pair, not accumulate');
  assert.deepStrictEqual(ctx.delays(), [478 * 60 * 1000, 480 * 60 * 1000]);
});

console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
