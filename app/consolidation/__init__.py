"""Consolidation Advisor — does this account carry applications it doesn't need?

Customers pay per WaaS application. Two applications serving different
hostnames from the same back end, with the same TLS posture and the same
security needs, are two line items doing one application's work. This package
finds those and says what merging them would take.

Every module here is **pure**: no Flask, no ORM, no `WaasClient`. The route
(`app/routes/consolidation.py`) performs every fetch and hands plain dicts in,
the same split `app/logpull/` and `app/profiler/` use — and for the same
reason, which is that the scan fans out through a `gevent.pool.Pool` and
greenlets do not inherit the Flask application context.

Reading order:

- `license.py`   — the tier limits and the feasibility arithmetic
- `facts.py`     — one application's API responses, normalised
- `compat.py`    — what two applications' facts mean for each other
- `clustering.py`— grouping by hard blockers, then growing feasible clusters
- `report.py`    — ordering, framing, and what the report is allowed to claim

See `docs/CONSOLIDATION_ADVISOR.md` for the design and for the v4 API
investigation the factor model rests on.
"""
