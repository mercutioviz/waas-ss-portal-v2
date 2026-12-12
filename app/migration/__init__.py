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

- `scrub.py`        — what never reaches the database
- `parse.py`        — bytes → envelope detection → object inventory
- `capability.py`   — the curated table: appliance type → WaaS verdict
- `sizing.py`       — how few WaaS applications this appliance can become
- `tls.py`          — certificates, and whether the private key is in the file
- `licensing.py`    — which WaaS tier the appliance's shape actually fits
- `reachability.py` — can WaaS route to these origins at all
- `report.py`       — the sections, the counts, and the one line to lead with
- `shareable.py`    — the same result, projected down to what a customer may see

One module breaks the pattern: `liveness.py` is the only thing here that
touches the network, and it is opt-in per assessment rather than part of
parsing an upload. Everything else is arithmetic over a file and reaches
nobody, which is what makes an assessment safe to run on a customer's config
before any engagement exists. `tests/test_migration_routes.py` pins that:
uploading with `socket` stubbed to raise must still produce a full report.

`capability.py` is the part that ages: every entry carries a provenance
comment, and `lookup()` returns `None` rather than a default verdict for a type
nobody has mapped, so a gap in the table reads as a gap in the analyser instead
of a clean bill of health. See `docs/MIGRATION_ASSESSMENT.md` §2.

Not to be confused with `migrations/` at the repo root, which is Alembic.
"""
from app.migration.capability import CAPABILITIES, lookup, unmapped_types
from app.migration.licensing import build_licensing
from app.migration.liveness import build_liveness
from app.migration.parse import (
    ENVELOPE_TYPED_LIST,
    ENVELOPE_UNKNOWN,
    MigrationParseError,
    parse_export,
    split_type_path,
)
from app.migration.reachability import build_reachability, classify_address
from app.migration.report import build_report
from app.migration.shareable import build_shareable
from app.migration.scrub import REDACTED, is_secret_key, scrub
from app.migration.sizing import build_sizing
from app.migration.tls import build_tls

__all__ = [
    'CAPABILITIES',
    'ENVELOPE_TYPED_LIST',
    'ENVELOPE_UNKNOWN',
    'MigrationParseError',
    'REDACTED',
    'build_licensing',
    'build_liveness',
    'build_reachability',
    'build_report',
    'build_shareable',
    'build_sizing',
    'build_tls',
    'classify_address',
    'is_secret_key',
    'lookup',
    'parse_export',
    'scrub',
    'split_type_path',
    'unmapped_types',
]
