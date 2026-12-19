"""Bounded concurrent map that carries the Flask app context into greenlets.

``WaasClient._ensure_auth`` reads credentials through ``current_app.config``
(the API key is an encrypted property), and greenlets do **not** inherit the
app context. A naive ``gevent.pool.Pool`` fan-out over client calls therefore
dies the first time one reads a credential. Each greenlet here pushes its own
app context instead; the caller must already be inside one.

Note Flask has no ``copy_current_app_context`` — only
``copy_current_request_context`` — so the application object is captured in
the caller and a fresh context is pushed per greenlet.

**Resolve auth before fanning out.** A fresh app context means a fresh
scoped session, so a v2 token refresh landing inside a greenlet would write
through a different session than the one holding the account. Callers using
v2 credentials should make one request first, in the caller's own context, so
the token is already valid by the time the pool starts. v4 API-key accounts
only read, and are unaffected.

Kept apart from ``app/poc_mode.py`` so that module stays importable, and
testable, without Flask or gevent.
"""
import gevent.pool

#: Concurrent in-flight requests. Enough to turn a minute of serial PATCHes
#: into seconds, low enough not to look like a burst to the upstream API.
DEFAULT_POOL_SIZE = 8


def pooled_map(fn, items, size=DEFAULT_POOL_SIZE):
    """Run ``fn`` over ``items`` through a bounded pool, in input order.

    ``imap`` is what preserves the order; ``imap_unordered`` would scramble
    results against the list the caller recorded in its snapshot.
    """
    from flask import current_app

    items = list(items)
    if not items:
        return []

    app = current_app._get_current_object()

    def run(item):
        with app.app_context():
            return fn(item)

    pool = gevent.pool.Pool(size)
    return list(pool.imap(run, items))
