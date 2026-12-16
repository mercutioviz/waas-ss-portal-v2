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

    function t(key) {
        return (window.i18n && window.i18n[key]) || FALLBACK[key];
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
        state.list.querySelectorAll('.filter-select-option').forEach(function (row) {
            row.remove();
        });
        var options = state.select.options;
        for (var i = 0; i < options.length; i++) {
            if (options[i].value === '') { continue; }   // the placeholder
            state.list.appendChild(buildRow(state, options[i]));
        }
    }

    function buildRow(state, option) {
        var row = el('div', ['filter-select-option'], {
            role: 'option',
            'data-value': option.value
        });
        row.textContent = option.textContent;
        row.addEventListener('click', function () { choose(state, option.value); });
        return row;
    }

    function applyFilter(state) {
        var query = (state.search.value || '').toLowerCase().trim();
        var rows = state.list.querySelectorAll('.filter-select-option');
        var visible = 0;
        rows.forEach(function (row) {
            var match = !query || row.textContent.toLowerCase().indexOf(query) !== -1;
            row.classList[match ? 'remove' : 'add']('d-none');
            if (match) { visible++; }
        });
        state.count.textContent = query
            ? t('showing_x_of_y').replace('%(visible)s', visible).replace('%(total)s', rows.length)
            : '';
    }

    function choose(state, value) {
        state.select.value = value;
        state.toggle.textContent = selectedLabel(state);
        state.select.dispatchEvent(new Event('change', { bubbles: true }));
    }

    function enhance(select) {
        if (!select || select.tagName !== 'SELECT') { return null; }
        if (select._filterSelect) { return select._filterSelect.wrapper; }

        var placeholder = '';
        for (var i = 0; i < select.options.length; i++) {
            if (select.options[i].value === '') {
                placeholder = select.options[i].textContent;
                break;
            }
        }

        var wrapper = el('div', ['filter-select']);
        var toggle = el('button', ['form-select', 'text-start', 'filter-select-toggle'], {
            type: 'button',
            'aria-haspopup': 'listbox',
            'aria-expanded': 'false'
        });
        var panel = el('div', ['filter-select-panel', 'd-none']);
        var search = el('input', ['form-control', 'form-control-sm', 'filter-select-search'], {
            type: 'text',
            placeholder: t('filter_select_search'),
            'aria-label': t('filter_select_search')
        });
        var count = el('div', ['filter-select-count', 'small', 'text-muted']);
        var list = el('div', ['filter-select-options'], { role: 'listbox' });

        panel.appendChild(search);
        panel.appendChild(count);
        panel.appendChild(list);

        select.parentNode.insertBefore(wrapper, select);
        wrapper.appendChild(select);
        wrapper.appendChild(toggle);
        wrapper.appendChild(panel);
        select.classList.add('filter-select-native');

        var state = {
            select: select, wrapper: wrapper, toggle: toggle, panel: panel,
            search: search, count: count, list: list, placeholder: placeholder
        };
        select._filterSelect = state;

        buildRows(state);
        toggle.textContent = selectedLabel(state);
        search.addEventListener('input', function () { applyFilter(state); });

        return wrapper;
    }

    window.waasFilterSelect = { enhance: enhance };

    document.addEventListener('DOMContentLoaded', function () {
        document.querySelectorAll('select[data-filter-select]').forEach(function (select) {
            enhance(select);
        });
    });
}());
