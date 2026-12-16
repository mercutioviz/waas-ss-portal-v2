/* Filterable select — a type-to-filter picker over a plain <select>.
 *
 * Mark a select with `data-filter-select` and it is enhanced on load: the
 * select itself stays in the DOM as the source of truth, with a button and a
 * filter panel in front of it. Without JavaScript nothing happens and the
 * select works the way it always did.
 *
 * Two rules this file exists to keep:
 *
 *   1. The native select is hidden by CSS (`.filter-select-native`), never by
 *      an inline `display:none`. Chrome will not submit a form whose invalid
 *      `required` control cannot be focused, and shows no message when it
 *      refuses — the failure looks like a dead button.
 *   2. Option labels are application names, i.e. customer-controlled text.
 *      Rows are built with `textContent`; nothing here touches `innerHTML`.
 *
 * Choosing an option writes `select.value` and dispatches a bubbling
 * `change`, which is what the preflight estimate, the compare planner and the
 * template preview on those pages already listen for.
 */
(function () {
    'use strict';

    var FALLBACK = {
        filter_select_search: 'Type to filter...',
        filter_select_empty: 'No matches.',
        showing_x_of_y: 'Showing %(visible)s of %(total)s'
    };

    var seq = 0;   // makes the ids ARIA has to reference unique per page

    function t(key) {
        return (window.i18n && window.i18n[key]) || FALLBACK[key];
    }

    /** querySelectorAll returns a NodeList, which has no filter/indexOf/map.
     *  Everything here goes through this before using an Array method. */
    function all(root, selector) {
        return Array.prototype.slice.call(root.querySelectorAll(selector));
    }

    function el(tag, classes, attrs) {
        var node = document.createElement(tag);
        (classes || []).forEach(function (c) { node.classList.add(c); });
        Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
        return node;
    }

    /** The label a <select> would show for its current value. */
    function selectedLabel(state) {
        var options = state.select.options;
        for (var i = 0; i < options.length; i++) {
            if (options[i].value === state.select.value) { return options[i].textContent; }
        }
        return state.placeholder;
    }

    function buildRows(state) {
        all(state.list, '.filter-select-option').forEach(function (row) {
            row.remove();
        });
        var options = state.select.options;
        for (var i = 0; i < options.length; i++) {
            if (options[i].value === '') { continue; }   // the placeholder
            state.list.appendChild(buildRow(state, options[i], i));
        }
    }

    function buildRow(state, option, index) {
        var row = el('div', ['filter-select-option'], {
            role: 'option',
            id: state.id + '-option-' + index,   // referenced by aria-activedescendant
            'data-value': option.value
        });
        row.textContent = option.textContent;
        row.addEventListener('click', function () { choose(state, option.value); });
        return row;
    }

    function visibleRows(state) {
        return all(state.list, '.filter-select-option')
            .filter(function (row) { return !row.classList.contains('d-none'); });
    }

    function setActive(state, row) {
        all(state.list, '.filter-select-option').forEach(function (other) {
            other.classList.remove('active');
            other.setAttribute('aria-selected', 'false');
        });
        if (!row) {
            state.search.removeAttribute('aria-activedescendant');
            return;
        }
        row.classList.add('active');
        row.setAttribute('aria-selected', 'true');
        // What a screen reader announces as the user arrows through the list.
        state.search.setAttribute('aria-activedescendant', row.getAttribute('id'));
        row.scrollIntoView({ block: 'nearest' });
    }

    function applyFilter(state) {
        var query = (state.search.value || '').toLowerCase().trim();
        var rows = all(state.list, '.filter-select-option');
        var visible = 0;
        rows.forEach(function (row) {
            var match = !query || row.textContent.toLowerCase().indexOf(query) !== -1;
            row.classList[match ? 'remove' : 'add']('d-none');
            if (match) { visible++; }
        });
        state.count.textContent = query
            ? t('showing_x_of_y').replace('%(visible)s', visible).replace('%(total)s', rows.length)
            : '';
        state.empty.classList[visible ? 'add' : 'remove']('d-none');
        setActive(state, visibleRows(state)[0]);
    }

    function move(state, delta) {
        var rows = visibleRows(state);
        if (!rows.length) { return; }
        var at = rows.indexOf(state.list.querySelector('.filter-select-option.active'));
        var next = Math.min(Math.max(at + delta, 0), rows.length - 1);
        setActive(state, rows[next]);
    }

    function open(state) {
        if (state.select.disabled) { return; }
        state.panel.classList.remove('d-none');
        state.toggle.setAttribute('aria-expanded', 'true');
        state.search.setAttribute('aria-expanded', 'true');
        state.search.value = '';
        applyFilter(state);
        // Start where the user already is, not at the top of 400 options.
        // Matched by attribute rather than by a built-up selector: an
        // application name is customer-controlled and may hold a quote.
        var current = visibleRows(state).filter(function (row) {
            return row.getAttribute('data-value') === state.select.value;
        })[0];
        if (current) { setActive(state, current); }
        state.search.focus();
    }

    function close(state, refocus) {
        state.panel.classList.add('d-none');
        state.toggle.setAttribute('aria-expanded', 'false');
        state.search.setAttribute('aria-expanded', 'false');
        if (refocus) { state.toggle.focus(); }
    }

    function isOpen(state) {
        return !state.panel.classList.contains('d-none');
    }

    function choose(state, value) {
        state.select.value = value;
        state.toggle.textContent = selectedLabel(state);
        close(state, true);
        state.select.dispatchEvent(new Event('change', { bubbles: true }));
    }

    /** The label of the empty-valued option, shown when nothing is chosen. */
    function placeholderOf(select) {
        for (var i = 0; i < select.options.length; i++) {
            if (select.options[i].value === '') { return select.options[i].textContent; }
        }
        return '';
    }

    function enhance(select) {
        if (!select || select.tagName !== 'SELECT') { return null; }
        if (select._filterSelect) { return select._filterSelect.wrapper; }

        var placeholder = placeholderOf(select);
        var id = 'filter-select-' + (++seq);

        var wrapper = el('div', ['filter-select']);
        var toggle = el('button', ['form-select', 'text-start', 'filter-select-toggle'], {
            type: 'button',
            'aria-haspopup': 'listbox',
            'aria-expanded': 'false'
        });
        var panel = el('div', ['filter-select-panel', 'd-none']);
        var list = el('div', ['filter-select-options'], {
            role: 'listbox',
            id: id + '-list'
        });
        var search = el('input', ['form-control', 'form-control-sm', 'filter-select-search'], {
            type: 'text',
            placeholder: t('filter_select_search'),
            'aria-label': t('filter_select_search'),
            role: 'combobox',
            'aria-autocomplete': 'list',
            'aria-expanded': 'false',
            'aria-controls': id + '-list'
        });
        // Announced as they change: "Showing 3 of 387", "No matches."
        var count = el('div', ['filter-select-count', 'small', 'text-muted'], {
            'aria-live': 'polite'
        });
        var empty = el('div', ['filter-select-empty', 'text-muted', 'small', 'd-none'], {
            'aria-live': 'polite'
        });
        empty.textContent = t('filter_select_empty');

        panel.appendChild(search);
        panel.appendChild(count);
        panel.appendChild(list);
        panel.appendChild(empty);

        select.parentNode.insertBefore(wrapper, select);
        wrapper.appendChild(select);
        wrapper.appendChild(toggle);
        wrapper.appendChild(panel);
        select.classList.add('filter-select-native');
        // The select is hidden with opacity, which leaves it focusable and in
        // the tab order — a keyboard user would land on an invisible control
        // and change the value behind the button's back. Out of the tab order
        // and out of the accessibility tree, but still focusable
        // programmatically, so constraint validation can point at it.
        select.setAttribute('tabindex', '-1');
        select.setAttribute('aria-hidden', 'true');

        // The page's <label for="..."> now points at a hidden control, so the
        // button borrows it for its accessible name.
        var label = select.labels && select.labels.length ? select.labels[0] : null;
        if (label) {
            if (!label.getAttribute('id')) { label.setAttribute('id', id + '-label'); }
            toggle.setAttribute('aria-labelledby', label.getAttribute('id'));
        }

        var state = {
            select: select, wrapper: wrapper, toggle: toggle, panel: panel,
            search: search, count: count, list: list, empty: empty,
            placeholder: placeholder, id: id
        };
        select._filterSelect = state;

        buildRows(state);
        toggle.textContent = selectedLabel(state);
        toggle.disabled = !!select.disabled;
        search.addEventListener('input', function () { applyFilter(state); });

        // Belt to the tabindex's braces: whatever moves the select's value —
        // a stray script, a restored form, the browser itself — the button
        // never ends up naming a different application than the one that
        // would be submitted.
        select.addEventListener('change', function () {
            toggle.textContent = selectedLabel(state);
        });

        toggle.addEventListener('click', function () {
            if (isOpen(state)) { close(state, false); } else { open(state); }
        });

        // Enter and Space on a focused button already produce a click, so
        // handling them here too would open and immediately close the panel.
        toggle.addEventListener('keydown', function (evt) {
            if (evt.key === 'ArrowDown' && !isOpen(state)) {
                evt.preventDefault();
                open(state);
            }
        });

        search.addEventListener('keydown', function (evt) {
            if (evt.key === 'ArrowDown') { evt.preventDefault(); move(state, 1); }
            else if (evt.key === 'ArrowUp') { evt.preventDefault(); move(state, -1); }
            else if (evt.key === 'Escape') { evt.preventDefault(); close(state, true); }
            else if (evt.key === 'Tab') { close(state, false); }
            else if (evt.key === 'Enter') {
                evt.preventDefault();   // never submit the form from the filter box
                var active = state.list.querySelector('.filter-select-option.active');
                if (active) { choose(state, active.getAttribute('data-value')); }
            }
        });

        document.addEventListener('click', function (evt) {
            if (isOpen(state) && !wrapper.contains(evt.target)) { close(state, false); }
        });

        return wrapper;
    }

    /**
     * Catch up with a select whose options, value or disabled state were
     * replaced after enhancement — what the template and raw-config pages do
     * once an account is picked. Closes the panel and drops the old query, so
     * a filter typed against the previous account cannot survive the switch.
     */
    function refresh(select) {
        var state = select && select._filterSelect;
        if (!state) { return null; }

        close(state, false);
        state.search.value = '';
        state.placeholder = placeholderOf(select);
        buildRows(state);
        applyFilter(state);
        state.toggle.textContent = selectedLabel(state);
        state.toggle.disabled = !!select.disabled;
        return state.wrapper;
    }

    window.waasFilterSelect = { enhance: enhance, refresh: refresh };

    document.addEventListener('DOMContentLoaded', function () {
        all(document, 'select[data-filter-select]').forEach(function (select) {
            enhance(select);
        });
    });
}());
