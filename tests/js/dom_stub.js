'use strict';
/**
 * Minimal DOM/Bootstrap shim for exercising app/static/js/app.js under plain
 * Node, with no jsdom dependency (matching test_config_transformer.js, which
 * is also dependency-free).
 *
 * This implements only the surface app.js actually touches at DOMContentLoaded:
 * element classList/attributes, addEventListener/dispatch, a selector router
 * keyed on the literal selector strings app.js passes, and stubs for the
 * bootstrap Modal/Toast/Tooltip constructors.
 */

class ClassList {
  constructor(el) { this.el = el; }
  _set() { return (this.el._classes = this.el._classes || new Set()); }
  add(...c) { c.forEach(x => this._set().add(x)); }
  remove(...c) { c.forEach(x => this._set().delete(x)); }
  contains(c) { return this._set().has(c); }
}

/**
 * What querySelectorAll returns: array-LIKE, not an Array.
 *
 * This fidelity matters. A real NodeList has `length`, indexing, `item()`,
 * `forEach` and iteration — and no `filter`, `map`, `find`, `indexOf` or
 * `slice`. A stub that returned a plain Array let filter-select.js ship a
 * `NodeList.filter(...)` call that threw in every browser while all 27 Node
 * tests passed. Test code that wants array methods spreads it: `[...qsa]`.
 */
class NodeListStub {
  constructor(items) {
    items.forEach((node, i) => { this[i] = node; });
    this.length = items.length;
  }

  item(i) { return Object.prototype.hasOwnProperty.call(this, i) ? this[i] : null; }

  forEach(fn, thisArg) {
    for (let i = 0; i < this.length; i++) { fn.call(thisArg, this[i], i, this); }
  }

  *[Symbol.iterator]() {
    for (let i = 0; i < this.length; i++) { yield this[i]; }
  }
}

/**
 * Does `el` match a simple selector? Handles an optional tag name followed by
 * any number of `.class` and `[attr]` / `[attr="value"]` clauses.
 */
function matches(el, sel) {
  const parts = sel.trim().match(/^([a-zA-Z][\w-]*)?((?:\.[\w-]+|\[[^\]]+\])*)$/);
  if (!parts) throw new Error(`dom_stub: unsupported selector ${sel}`);
  if (parts[1] && el.tagName !== parts[1].toUpperCase()) return false;
  const clauses = parts[2].match(/\.[\w-]+|\[[^\]]+\]/g) || [];
  return clauses.every(clause => {
    if (clause[0] === '.') return el.classList.contains(clause.slice(1));
    const attr = clause.slice(1, -1).match(/^([\w-]+)(?:=["']?([^"']*)["']?)?$/);
    if (!attr) throw new Error(`dom_stub: unsupported selector ${sel}`);
    if (attr[2] === undefined) return el.hasAttribute(attr[1]);
    return el.getAttribute(attr[1]) === attr[2];
  });
}

class Element {
  constructor(tag, attrs, classes) {
    this.tagName = (tag || 'div').toUpperCase();
    this._attrs = Object.assign({}, attrs || {});
    this._classes = new Set(classes || []);
    this._listeners = {};
    this.classList = new ClassList(this);
    this.style = {};
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    // Set by tests to control checkValidity()
    this._valid = true;
    // Records native form.submit() calls — the thing we most want to assert on
    this.submitted = 0;
    // Tree, for scripts that build DOM rather than just toggling classes
    this.children = [];
    this.parentNode = null;
    this._doc = null;
    this.focused = 0;
  }

  // --- tree ---------------------------------------------------------------

  appendChild(child) {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    child._doc = child._doc || this._doc;
    this.children.push(child);
    return child;
  }

  insertBefore(child, ref) {
    const at = this.children.indexOf(ref);
    if (at < 0) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    child._doc = child._doc || this._doc;
    this.children.splice(at, 0, child);
    return child;
  }

  removeChild(child) {
    const at = this.children.indexOf(child);
    if (at >= 0) this.children.splice(at, 1);
    child.parentNode = null;
    return child;
  }

  remove() { if (this.parentNode) this.parentNode.removeChild(this); }

  contains(el) {
    for (let n = el; n; n = n.parentNode) { if (n === this) return true; }
    return false;
  }

  /** OPTION children, the way a real <select> exposes them. */
  get options() { return this.children.filter(c => c.tagName === 'OPTION'); }

  focus() {
    this.focused++;
    if (this._doc) this._doc.activeElement = this;
  }

  scrollIntoView() {}

  // --- events -------------------------------------------------------------

  /** Real-ish dispatch for `new Event(type, {bubbles})`, with propagation. */
  dispatchEvent(evt) {
    let defaultPrevented = false;
    evt.target = evt.target || this;
    evt.preventDefault = () => { defaultPrevented = true; };
    evt.stopPropagation = evt.stopPropagation || function () {};
    for (let n = this; n; n = evt.bubbles ? n.parentNode : null) {
      (n._listeners[evt.type] || []).forEach(fn => fn.call(n, evt));
    }
    return !defaultPrevented;
  }

  getAttribute(n) { return Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
  setAttribute(n, v) { this._attrs[n] = String(v); }
  removeAttribute(n) { delete this._attrs[n]; }
  hasAttribute(n) { return Object.prototype.hasOwnProperty.call(this._attrs, n); }

  addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); }

  /** Dispatch an event; returns false if a handler called preventDefault(). */
  dispatch(type, extra) {
    let defaultPrevented = false;
    const evt = Object.assign({
      type,
      target: this,
      preventDefault() { defaultPrevented = true; },
      stopPropagation() {},
    }, extra || {});
    (this._listeners[type] || []).forEach(fn => fn.call(this, evt));
    return !defaultPrevented;
  }

  checkValidity() { return this._valid; }
  closest() { return null; }

  /** Subtree search. Supports `tag`, `.class`, `[attr]`, `[attr="v"]` and
   *  compounds of those — enough for the markup the portal's scripts build. */
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }

  querySelectorAll(sel) {
    const out = [];
    const walk = node => node.children.forEach(child => {
      if (matches(child, sel)) out.push(child);
      walk(child);
    });
    walk(this);
    return new NodeListStub(out);
  }

  /**
   * Native submit(): per the HTML spec this does NOT fire submit listeners.
   * app.js relies on that, so the shim must model it faithfully.
   */
  submit() { this.submitted++; }
}

/**
 * @param {object} routes - map of selector string -> array of Elements
 * @param {object} ids    - map of element id -> Element
 */
function makeDocument(routes, ids) {
  const body = new Element('body', { 'data-authenticated': 'false' });
  body.appendChild = () => {};
  body.removeChild = () => {};
  const doc = {
    _listeners: {},
    body: body,
    activeElement: null,
    documentElement: new Element('html', { 'data-bs-theme': 'light' }),
    createElement(tag) { const el = new Element(tag); el._doc = doc; return el; },
    execCommand: () => {},
    querySelectorAll(sel) { return new NodeListStub(routes[sel] || []); },
    querySelector(sel) { return (routes[sel] || [])[0] || null; },
    getElementById(id) { return ids[id] || null; },
    addEventListener(type, fn) { (doc._listeners[type] = doc._listeners[type] || []).push(fn); },
    /** Fire a document-level event (outside clicks, keydowns). */
    dispatch(type, extra) {
      let defaultPrevented = false;
      const evt = Object.assign({
        type,
        target: doc,
        preventDefault() { defaultPrevented = true; },
        stopPropagation() {},
      }, extra || {});
      (doc._listeners[type] || []).forEach(fn => fn.call(doc, evt));
      return !defaultPrevented;
    },
    /** Run the DOMContentLoaded handlers a script registers at load. */
    ready() { (doc._listeners['DOMContentLoaded'] || []).forEach(fn => fn()); },
  };
  return doc;
}

/** Bootstrap stubs. Modal records show/hide so tests can assert visibility. */
function makeBootstrap() {
  const shown = [];
  class Modal {
    constructor(el) { this.el = el; this.visible = false; el._modal = this; }
    show() { this.visible = true; shown.push(this.el); }
    hide() { this.visible = false; }
  }
  class Toast { constructor(el) { this.el = el; } show() {} }
  class Tooltip { constructor(el) { this.el = el; } }
  return { Modal, Toast, Tooltip, _shown: shown };
}

/**
 * Load a repo-relative script into a sandbox wired to the given document,
 * run its DOMContentLoaded handlers, and return the sandbox.
 *
 * @param {object} doc     - from makeDocument()
 * @param {string} relPath - path from the repo root, e.g. 'app/static/js/app.js'
 * @param {object} extras  - extra globals (bootstrap, i18n, …)
 */
function loadScript(doc, relPath, extras) {
  const fs = require('fs');
  const path = require('path');
  const vm = require('vm');
  const src = fs.readFileSync(
    path.join(__dirname, '..', '..', ...relPath.split('/')), 'utf8');

  const sandbox = {
    document: doc,
    console: console,
    setTimeout: () => 0,
    clearTimeout: () => {},
    fetch: () => Promise.resolve(),
    Event: class { constructor(type, opts) { this.type = type; this.bubbles = !!(opts && opts.bubbles); } },
  };
  Object.assign(sandbox, extras || {});
  sandbox.window = sandbox;
  sandbox.window.location = { pathname: '/', href: '' };
  sandbox.localStorage = {
    _d: {},
    getItem(k) { return Object.prototype.hasOwnProperty.call(this._d, k) ? this._d[k] : null; },
    setItem(k, v) { this._d[k] = String(v); },
  };
  sandbox.navigator = {};
  sandbox.FormData = class { append() {} };
  sandbox.ResizeObserver = null;
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox);
  doc.ready();
  return sandbox;
}

/**
 * Load app/static/js/app.js into a sandbox wired to the given document.
 * Returns the sandbox so tests can inspect window.showLoading etc.
 */
function loadAppJs(doc, bootstrap) {
  return loadScript(doc, 'app/static/js/app.js', { bootstrap: bootstrap });
}

module.exports = { Element, NodeListStub, makeDocument, makeBootstrap, loadAppJs, loadScript };
