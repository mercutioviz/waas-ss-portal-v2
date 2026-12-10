"""Traffic Analysis Advisor — which applications is a log pull worth running on?

A pull costs hours of wall clock and only one runs at a time, so choosing its
target is the expensive decision, not the pull itself. This package answers
that for a whole account from exact log counts and the v2 bandwidth report —
cheap enough to run across a hundred applications without pulling a single row.

Pure modules only: no Flask, no ORM, no network. The route and the background
task own every API call and hand plain dicts in. See `docs/TRAFFIC_ADVISOR.md`.
"""
