"""Tests for app/greenlet_pool.py.

The whole point of the module is that greenlets do not inherit the Flask app
context, so anything reading `current_app` inside a fan-out breaks. These
assert the context is there and that results come back in input order.
"""

import pytest
from flask import current_app

from app.greenlet_pool import pooled_map


class TestPooledMap:
    def test_preserves_input_order(self, app):
        assert pooled_map(lambda n: n * 2, [1, 2, 3, 4, 5]) == [2, 4, 6, 8, 10]

    def test_the_app_context_is_available_inside_each_greenlet(self, app):
        # A bare gevent.pool fan-out raises "Working outside of application
        # context" here — that is the bug this module exists to prevent.
        names = pooled_map(lambda _: current_app.name, [1, 2, 3])
        assert names == [app.name] * 3

    def test_an_empty_list_does_no_work(self, app):
        calls = []
        assert pooled_map(lambda n: calls.append(n), []) == []
        assert calls == []

    def test_an_exception_propagates(self, app):
        def boom(n):
            raise ValueError(f'boom {n}')

        with pytest.raises(ValueError):
            pooled_map(boom, [1])

    def test_runs_more_items_than_the_pool_size(self, app):
        assert pooled_map(lambda n: n, list(range(25)), size=4) == list(range(25))
