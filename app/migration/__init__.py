"""Migration Assessment — what will it take to move this appliance to WaaS?

A Barracuda WAF appliance's exported configuration, read as data, answering the
questions that decide a migration project: how many WaaS applications it
becomes, what the caveats are, which certificates can actually come across, and
what the appliance is doing that WaaS has no equivalent for.

**This is not an importer.** WaaS already ships `Resources → Appliance Config
Import`, which takes the same file and creates the applications. This package
produces the assessment you want *before* committing to that — including a list
of what the native importer will leave behind.

Every module here is **pure**: no Flask, no ORM, no `WaasClient`. The route
(`app/routes/migration.py`) does the upload handling and persistence and hands
plain bytes in, the same split `app/logpull/`, `app/profiler/` and
`app/consolidation/` use. Here there is no greenlet fan-out to force it; the
payoff is that the whole report is a pure function of an uploaded file, so a
change to the capability table can be replayed against captured real exports
without asking a customer for another one.

Reading order:

- `scrub.py`  — what never reaches the database
- `parse.py`  — bytes → envelope detection → object inventory

Phase 1 deliberately stops at the inventory. It describes what is in the file
and does not yet judge it, because judging it requires a capability table keyed
on `type` strings that only a real export can supply. See
`docs/MIGRATION_ASSESSMENT.md` §1.

Not to be confused with `migrations/` at the repo root, which is Alembic.
"""
from app.migration.capability import CAPABILITIES, lookup, unmapped_types
from app.migration.parse import (
    ENVELOPE_TYPED_LIST,
    ENVELOPE_UNKNOWN,
    MigrationParseError,
    parse_export,
    split_type_path,
)
from app.migration.report import build_report
from app.migration.scrub import REDACTED, is_secret_key, scrub
from app.migration.sizing import build_sizing
from app.migration.tls import build_tls

__all__ = [
    'CAPABILITIES',
    'ENVELOPE_TYPED_LIST',
    'ENVELOPE_UNKNOWN',
    'MigrationParseError',
    'REDACTED',
    'build_report',
    'build_sizing',
    'build_tls',
    'is_secret_key',
    'lookup',
    'parse_export',
    'scrub',
    'split_type_path',
    'unmapped_types',
]
