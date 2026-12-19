"""Replay stored migration assessments through the current capability table.

The report is a pure function of `inventory_data`, which is why that column is
kept apart from `result_data` — a correction to the capability table can be
re-run against every export already on file without asking a customer for the
file again. This is the bulk version of the per-assessment `rebuild` route.

    python3 scripts/migration_replay.py            # show the diff, change nothing
    python3 scripts/migration_replay.py --commit   # write the new results

Prints, per assessment, what moved: the three headline counts, and which
findings left or entered the blocker list.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault('SKIP_DB_INIT', '1')

from app import create_app, db                       # noqa: E402
from app.migration.report import build_report        # noqa: E402
from app.models import MigrationAssessment           # noqa: E402


def labels(result, key):
    section = next((s for s in result.get('sections') or []
                    if s['key'] == key), None)
    return {f['label']: f['count'] for f in (section or {}).get('findings', [])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--commit', action='store_true',
                        help='persist the rebuilt reports')
    parser.add_argument('--ids', type=int, nargs='*',
                        help='assessment ids (default: all)')
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        query = MigrationAssessment.query.order_by(MigrationAssessment.id)
        if args.ids:
            query = query.filter(MigrationAssessment.id.in_(args.ids))

        for assessment in query.all():
            inventory = assessment.inventory
            if not inventory:
                print(f'#{assessment.id}: no inventory, skipped')
                continue

            before = assessment.result or {}
            after = build_report(inventory)

            print(f'\n=== #{assessment.id} {assessment.display_label} '
                  f'({assessment.appliance_version}) ===')
            for key in ('blockers', 'decisions', 'routine'):
                old = (before.get('headline') or {}).get(key)
                new = after['headline'][key]
                flag = '' if old == new else '   <-- changed'
                print(f'  {key:10} {old} -> {new}{flag}')

            old_blockers, new_blockers = labels(before, 'blockers'), labels(after, 'blockers')
            for label in sorted(set(old_blockers) - set(new_blockers)):
                print(f'  - dropped blocker: {label} (was {old_blockers[label]})')
            for label in sorted(set(new_blockers) - set(old_blockers)):
                print(f'  + new blocker:     {label} ({new_blockers[label]})')
            for label in sorted(set(old_blockers) & set(new_blockers)):
                if old_blockers[label] != new_blockers[label]:
                    print(f'  ~ recount:         {label} '
                          f'{old_blockers[label]} -> {new_blockers[label]}')

            off = after.get('not_enabled') or []
            if off:
                print('  off on every object: ' + ', '.join(
                    f"{f['label']} ({f['total_count']}, {f['enabled_source']})"
                    for f in off))

            unreadable = sorted({f['label'] for s in after['sections']
                                 for f in s['findings']
                                 if f['gate'] and f['enabled_source'] is None})
            if unreadable:
                print('  gate unreadable (still object-counted): '
                      + ', '.join(unreadable))

            print(f"  lead: {after['headline']['lead']}")

            if args.commit:
                assessment.result = after

        if args.commit:
            db.session.commit()
            print('\nCommitted.')
        else:
            db.session.rollback()
            print('\nDry run — nothing written. Re-run with --commit.')


if __name__ == '__main__':
    main()
