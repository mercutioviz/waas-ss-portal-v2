"""Background task helpers for WebSocket-powered operations."""

import logging
import time
import traceback
from datetime import datetime, timedelta

from sqlalchemy import and_, or_

from app import db, socketio
from app.waas_client import WaasClient, WaasApiError

logger = logging.getLogger(__name__)

SITE_PROFILE_RETENTION_DAYS = 30
SECURITY_METRIC_RETENTION_DAYS = 90
SECURITY_METRIC_QUICK_RANGE = 'r_1h'
#: Traffic hints go stale long before this (see app.traffic_hints.TTL_SECONDS);
#: this is only how long an unvisited row is kept before being swept.
TRAFFIC_HINT_RETENTION_DAYS = 7


def run_bulk_operation(session_id, items, operation_func, name='Bulk operation'):
    """Run a bulk operation with per-item progress events.

    Args:
        session_id: Unique ID for this operation (used as SocketIO room).
        items: List of dicts with item details (must have 'label' key).
        operation_func: Callable(item) -> dict with 'status' and optional 'error'.
        name: Human-readable operation name.
    """
    total = len(items)
    results = []

    socketio.emit('bulk_progress', {
        'phase': 'started',
        'total': total,
        'completed': 0,
        'name': name,
    }, room=session_id)

    for i, item in enumerate(items):
        try:
            result = operation_func(item)
            result['label'] = item.get('label', f'Item {i + 1}')
            results.append(result)
        except Exception as e:
            logger.error(f'Bulk op error on {item}: {traceback.format_exc()}')
            results.append({
                'label': item.get('label', f'Item {i + 1}'),
                'status': 'error',
                'error': str(e),
            })

        socketio.emit('bulk_progress', {
            'phase': 'progress',
            'total': total,
            'completed': i + 1,
            'current': results[-1],
            'percent': int(((i + 1) / total) * 100),
        }, room=session_id)

    succeeded = sum(1 for r in results if r.get('status') == 'success')
    failed = total - succeeded

    socketio.emit('bulk_progress', {
        'phase': 'completed',
        'total': total,
        'succeeded': succeeded,
        'failed': failed,
        'results': results,
    }, room=session_id)

    return results


def run_clone_operation(session_id, steps):
    """Run a multi-step clone operation with per-step progress.

    Args:
        session_id: Unique ID for this operation (used as SocketIO room).
        steps: List of dicts with 'name' and 'func' (callable returning dict).
    """
    total = len(steps)
    results = []

    socketio.emit('clone_progress', {
        'phase': 'started',
        'total': total,
        'completed': 0,
    }, room=session_id)

    for i, step in enumerate(steps):
        step_name = step.get('name', f'Step {i + 1}')

        socketio.emit('clone_progress', {
            'phase': 'step_start',
            'step': i + 1,
            'total': total,
            'step_name': step_name,
            'percent': int((i / total) * 100),
        }, room=session_id)

        try:
            result = step['func']()
            result['step_name'] = step_name
            results.append(result)
        except WaasApiError as e:
            logger.error(f'Clone step "{step_name}" error: {traceback.format_exc()}')
            results.append({
                'step_name': step_name,
                'status': 'error',
                'error': str(e),
                'api_details': {
                    'status_code': e.status_code,
                    'method': e.request_method,
                    'url': e.request_url,
                    'request_data': e.request_data,
                    'response_data': e.response_data,
                },
            })
        except Exception as e:
            logger.error(f'Clone step "{step_name}" error: {traceback.format_exc()}')
            results.append({
                'step_name': step_name,
                'status': 'error',
                'error': str(e),
            })

        socketio.emit('clone_progress', {
            'phase': 'step_complete',
            'step': i + 1,
            'total': total,
            'step_name': step_name,
            'result': results[-1],
            'percent': int(((i + 1) / total) * 100),
        }, room=session_id)

        # Abort on critical failure (step 1 is create app — if that fails, skip rest)
        if results[-1].get('status') == 'error' and i == 0:
            socketio.emit('clone_progress', {
                'phase': 'aborted',
                'reason': results[-1].get('error', 'Critical step failed'),
                'results': results,
            }, room=session_id)
            return results

    all_ok = all(r.get('status') == 'success' for r in results)

    socketio.emit('clone_progress', {
        'phase': 'completed',
        'success': all_ok,
        'results': results,
    }, room=session_id)

    return results


def run_site_profile(app, profile_id: int, session_id: str, target_url: str) -> None:
    """Greenlet body: probe `target_url`, persist result, emit progress.

    Signals over SocketIO as `profile_progress` events with the same
    started / step_start / step_complete / completed / error shape as
    clone_progress (adapted for our step vocabulary).

    All failure paths — including unhandled exceptions — write a terminal
    status back to the SiteProfile row so no row is left stuck in 'probing'.
    """
    from app.models import SiteProfile
    from app.probe_identity import probe_user_agent
    from app.profiler.probe import PROBE_STEPS, SsrfRejected, run_probe
    from app.profiler.recommender import recommend
    from app.socketio_events import clear_join_signal, pending_join

    with app.app_context():
        # Wait up to 10s for the browser to join the room before we start
        # emitting. The route pre-creates the Event before spawning us, so
        # handle_join will fire it whichever ordering the scheduler picks.
        # 10s is generous cover for slow SocketIO polling handshakes;
        # falls through anyway so a browser that never connects doesn't
        # hang the greenlet.
        try:
            pending_join(session_id).wait(timeout=10.0)
        except Exception:  # pragma: no cover — defensive
            pass

        profile_row = db.session.get(SiteProfile, profile_id)
        if profile_row is None:
            logger.error(f'run_site_profile: no SiteProfile with id={profile_id}')
            clear_join_signal(session_id)
            return

        profile_row.status = SiteProfile.STATUS_PROBING
        db.session.commit()

        step_labels = {s.key: s.label for s in PROBE_STEPS}
        total = len(PROBE_STEPS)

        socketio.emit('profile_progress', {
            'phase': 'started',
            'total': total,
            'target_url': target_url,
        }, room=session_id)

        # Track step ordering so 'skip' / 'error' events can be positioned
        # correctly in the UI even when a step is missed entirely.
        step_index = {s.key: i + 1 for i, s in enumerate(PROBE_STEPS)}

        def _emit(step_key: str, phase: str, data: dict | None = None) -> None:
            payload = {
                'phase': f'step_{phase}',
                'step': step_index.get(step_key, 0),
                'total': total,
                'step_key': step_key,
                'step_name': step_labels.get(step_key, step_key),
                'percent': int((step_index.get(step_key, 0) / total) * 100),
            }
            if data:
                payload['data'] = data
            socketio.emit('profile_progress', payload, room=session_id)

        try:
            # Resolved here, inside the app context, and passed down as a
            # value: the subresource fan-out runs in greenlets that do not
            # inherit it. See app/probe_identity.py.
            profile = run_probe(target_url, emit=_emit,
                                user_agent=probe_user_agent())
            recommendation = recommend(profile)

            profile_row.profile = profile.to_dict()
            profile_row.recommendation = recommendation
            profile_row.status = SiteProfile.STATUS_COMPLETE
            profile_row.completed_at = datetime.utcnow()
            db.session.commit()

            socketio.emit('profile_progress', {
                'phase': 'completed',
                'redirect_url': f'/profiler/{profile_id}/results',
                'confidence': profile.confidence,
            }, room=session_id)

        except SsrfRejected as e:
            profile_row.status = SiteProfile.STATUS_ERROR
            profile_row.error_message = str(e)
            profile_row.completed_at = datetime.utcnow()
            db.session.commit()
            socketio.emit('profile_progress', {
                'phase': 'error',
                'reason': str(e),
                'category': 'ssrf',
            }, room=session_id)

        except Exception as e:  # noqa: BLE001 — terminal-state guarantee
            logger.error(f'run_site_profile error: {traceback.format_exc()}')
            profile_row.status = SiteProfile.STATUS_ERROR
            profile_row.error_message = str(e)
            profile_row.completed_at = datetime.utcnow()
            db.session.commit()
            socketio.emit('profile_progress', {
                'phase': 'error',
                'reason': str(e),
                'category': 'internal',
            }, room=session_id)

        finally:
            clear_join_signal(session_id)


#: Concurrent applications in flight during a consolidation scan. Pure
#: network wait, and the portal runs a single gevent worker, so this costs no
#: CPU — the same reasoning as app/overview_dashboard.py:POOL_SIZE.
CONSOLIDATION_POOL_SIZE = 8

#: Wall-clock ceiling for the per-application fan-out. Generous because the
#: scan is a background job behind a progress page, not a request: nothing
#: upstream is waiting on a socket. Applications not reached by the deadline
#: are recorded as unassessed rather than dropped.
CONSOLIDATION_BUDGET_SECONDS = 600.0

#: Per-call timeout, so one hung application cannot eat the whole budget.
CONSOLIDATION_REQUEST_TIMEOUT = 20.0


class ClientLease:
    """Hands out one `WaasClient` per concurrent greenlet, never two at once.

    **`WaasClient` must not be shared between greenlets.** `_make_request`
    mutates `self.session.headers` (`Authorization` for v4, `auth-api` for
    v2) and `self.api_key`, and only then performs network I/O — which yields
    under gevent. Two greenlets on one client can therefore interleave
    between the header write and the send, and a request goes out with the
    other's auth.

    `app/overview_dashboard.py` avoids this by fanning out one greenlet per
    *account*, so a client is only ever touched by one. This scan fans out
    per *application within* one account, so it needs the explicit lease
    instead: a fixed pool of clients, each borrowed by exactly one greenlet
    at a time and returned afterwards.

    The clients are built by the caller in the parent application context,
    because `WaasClient.__init__` reads `current_app.config` and greenlets do
    not inherit the Flask app context. `_make_request` itself needs no
    context, so a client constructed outside is safe to use inside.
    """

    def __init__(self, clients):
        import gevent.queue
        if not clients:
            raise ValueError('ClientLease needs at least one client')
        self._free = gevent.queue.Queue()
        self.size = len(clients)
        for client in clients:
            self._free.put(client)

    def borrow(self):
        from contextlib import contextmanager

        @contextmanager
        def _lease():
            client = self._free.get()
            try:
                yield client
            finally:
                self._free.put(client)

        return _lease()


def _warn_if_truncated(v2_response, scan):
    """Record when the v2 application list returned only its first page.

    `list_applications_v2` fetches one page. The response carries `count` and
    `next`, so a longer account would be silently half-scanned — the same
    class of quiet undercount as reading an error document as an empty list.
    Detected and surfaced rather than followed, because a partial scan the
    reader knows about is safe and one they do not is not.
    """
    if not isinstance(v2_response, dict):
        return
    results = v2_response.get('results')
    count = v2_response.get('count')
    if v2_response.get('next') or (
            isinstance(count, int) and isinstance(results, list)
            and len(results) < count):
        logger.warning(
            'consolidation: v2 app list truncated for scan %s — got %s of %s',
            scan.id, len(results or []), count)
        scan.error_message = (
            f'Only the first page of applications was listed '
            f'({len(results or [])} of {count}). The report covers that page '
            f'alone.')


def _site_profiles_by_hostname(account_id):
    """Map hostname -> most recent completed site profile for an account.

    Loaded once here, in the parent application context, and passed down to
    the fan-out as plain dicts. Querying from inside the greenlets would mean
    one SQLAlchemy session per greenlet against SQLite, and would need an app
    context down there that the greenlets do not have.
    """
    from urllib.parse import urlparse

    from app.models import SiteProfile

    profiles = (
        SiteProfile.query
        .filter_by(account_id=account_id, status=SiteProfile.STATUS_COMPLETE)
        .order_by(SiteProfile.completed_at.desc())
        .all()
    )

    by_host = {}
    for row in profiles:
        hostname = (urlparse(row.target_url).hostname or '').lower()
        if hostname and hostname not in by_host:  # newest wins
            by_host[hostname] = {
                'completed_at': row.completed_at,
                'profile': row.profile or {},
            }
    return by_host


def _profile_for_app(export, profiles_by_host):
    """Best stored site profile for an application, matched on its domains."""
    from app.consolidation.facts import hostname_of, as_list

    endpoints = (export or {}).get('endpoints') or {}
    for domain in as_list(endpoints.get('domains')):
        hostname = hostname_of(domain)
        if hostname and hostname in profiles_by_host:
            return profiles_by_host[hostname]
    return None


def _collect_one_app(lease, summary, profiles_by_host, into, on_done):
    """Greenlet body: gather one application's facts.

    Every call is independently guarded. A failure in a *blocking* source
    (export, security, log servers) makes the application unassessable rather
    than defaulted — see `app/consolidation/facts.py`. A failure in a
    degrading source weakens ranking but still allows clustering.
    """
    from app.consolidation.facts import build_facts

    name = (summary or {}).get('name')
    if not name:
        return

    parts, errors = {}, {}

    with lease.borrow() as client:
        calls = (
            ('export', lambda: client.get_application(name)),
            ('security', lambda: client.get_security_config(name)),
            ('log_servers', lambda: client.get_log_servers(name)),
            ('certificates', lambda: client.list_certificates(name)),
            ('traffic_rules', lambda: client.get_traffic_rules(name)),
        )
        for key, call in calls:
            try:
                parts[key] = call()
            except WaasApiError as e:
                errors[key] = str(e)
            except Exception as e:  # noqa: BLE001 — one app must not kill the scan
                logger.warning('consolidation: %s failed for app %s: %s', key, name, e)
                errors[key] = str(e)

    # get_security_config() swallows per-section errors and returns whatever
    # it could read, so an empty dict means every section failed. Without
    # this check that reads as "four sections, all None" — a default wearing
    # a measurement's clothes, which is exactly what facts.py forbids.
    if 'security' not in errors and not parts.get('security'):
        errors['security'] = 'no security sections could be read'

    into[name] = build_facts(
        summary,
        export=parts.get('export'),
        security=parts.get('security'),
        certificates=parts.get('certificates'),
        log_servers=parts.get('log_servers'),
        traffic_rules=parts.get('traffic_rules'),
        site_profile=_profile_for_app(parts.get('export'), profiles_by_host),
        errors=errors,
    )
    on_done(name)


def run_consolidation_scan(app, scan_id: int, session_id: str) -> None:
    """Greenlet body: scan one account for consolidation candidates.

    Roughly five API calls per application, so ~300 on a 59-app account.
    That is minutes of wall clock, which is why this is a background job and
    why the finished report is persisted: reopening it must be a database
    read, never a second pass over the API.

    Auth is resolved here, in the parent application context, before any
    fan-out. `list_applications_v2()` is a **v2** call that rewrites the
    shared session's auth headers, so it must never run concurrently with the
    v4 per-application calls — and `_ensure_auth`'s v2 token refresh reads
    `current_app`, which would raise inside a context-free greenlet. Doing it
    first makes both impossible.

    All failure paths write a terminal status, so no row is left in
    'scanning'.
    """
    from app.consolidation import clustering, report as report_builder
    from app.models import ConsolidationScan, WaasAccount
    from app.overview_dashboard import extract_app_list, run_in_pool
    from app.socketio_events import clear_join_signal, pending_join

    with app.app_context():
        try:
            pending_join(session_id).wait(timeout=10.0)
        except Exception:  # pragma: no cover — defensive
            pass

        scan = db.session.get(ConsolidationScan, scan_id)
        if scan is None:
            logger.error('run_consolidation_scan: no ConsolidationScan id=%s', scan_id)
            clear_join_signal(session_id)
            return

        def _emit(phase, **payload):
            socketio.emit('consolidation_progress',
                          {'phase': phase, **payload}, room=session_id)

        try:
            scan.status = ConsolidationScan.STATUS_SCANNING
            db.session.commit()

            account = db.session.get(WaasAccount, scan.account_id)
            if account is None:
                raise WaasApiError('Account no longer exists.')

            _emit('started')

            # --- Everything that needs the app context happens here --------
            profiles_by_host = _site_profiles_by_hostname(account.id)

            # The client used for the listing calls keeps its account, so v2
            # token refresh still works. It is only ever used here, in the
            # app context — never handed to a greenlet.
            lister = WaasClient.from_account(account)
            lister.default_timeout = CONSOLIDATION_REQUEST_TIMEOUT

            # license_plan only exists on the v2 list, and the v2 endpoint
            # answers an account without v2 credentials with HTTP 200 and an
            # error document rather than a 4xx. Gate on the credentials the
            # way profiler._v2_capable_accounts_for_user does, so the common
            # case is not a round-trip whose success has to be second-guessed.
            summaries = []
            tier_source = 'v4'
            if account.has_v2_credentials:
                try:
                    v2_response = lister.list_applications_v2()
                    summaries = extract_app_list(v2_response)
                    tier_source = 'v2'
                    _warn_if_truncated(v2_response, scan)
                except WaasApiError as e:
                    logger.info('consolidation: v2 app list unavailable (%s); '
                                'falling back to v4 without license data', e)

            if tier_source == 'v4':
                # No license_plan on this path, so the report makes no
                # feasibility claim and says why.
                summaries = extract_app_list(lister.list_applications())

            # An account with no applications is a fact about the account.
            # "We listed nothing" and "nothing is worth merging" are
            # different claims and the report must not conflate them, so
            # refuse to build a report that cannot distinguish them.
            if not summaries:
                raise WaasApiError(
                    'The application list came back empty. That is either an '
                    'account with no applications or a listing that did not '
                    'work; this scan cannot tell which, so it has not '
                    'produced a report.')

            scan.apps_total = len(summaries)
            db.session.commit()
            _emit('listed', total=len(summaries), tier_source=tier_source)

            # Clients for the fan-out are **detached from the account**.
            #
            # `_make_request` reaches `current_app` indirectly: `_ensure_auth`
            # reads `self._account.api_key`, which is a property that calls
            # `app.encryption.decrypt_value` and that reads
            # `current_app.config['SECRET_KEY']`. Greenlets do not inherit the
            # Flask app context, so every call in the fan-out failed with
            # "Working outside of application context" on 2026-12-10 — 85 of
            # them in one scan, each swallowed into a per-app error.
            #
            # Clearing `_account` makes `_ensure_auth` a no-op, so the auth
            # header resolved here in the app context is simply reused. It
            # also keeps SQLAlchemy instances off the greenlets entirely.
            # The trade is that a v2 token cannot refresh mid-scan; it is
            # resolved fresh above and a scan is minutes, not hours.
            clients = []
            for _ in range(CONSOLIDATION_POOL_SIZE):
                worker = WaasClient.from_account(account)
                worker.default_timeout = CONSOLIDATION_REQUEST_TIMEOUT
                worker._account = None
                clients.append(worker)
            lease = ClientLease(clients)

            # --- Fan-out: no app context, no shared client ------------------
            collected = {}
            done = {'count': 0}

            def _on_done(name):
                done['count'] += 1
                _emit('app_done', done=done['count'],
                      total=len(summaries), app=name)

            finished = run_in_pool(
                [
                    (lambda s=summary: _collect_one_app(
                        lease, s, profiles_by_host, collected, _on_done))
                    for summary in summaries
                ],
                CONSOLIDATION_BUDGET_SECONDS,
                pool_size=CONSOLIDATION_POOL_SIZE,
            )

            # Applications the budget never reached are unassessed, not
            # absent: silently omitting them would understate the account.
            from app.consolidation.facts import build_facts
            for summary in summaries:
                name = (summary or {}).get('name')
                if name and name not in collected:
                    collected[name] = build_facts(
                        summary,
                        errors={'export': 'not reached before the scan deadline'},
                    )

            facts_list = [collected[key] for key in sorted(collected)]
            clusters = clustering.build_clusters(facts_list)
            built = report_builder.build_report(facts_list, clusters=clusters)

            scan.apps_scanned = finished
            scan.facts = [_facts_to_dict(f) for f in facts_list]
            scan.result = _report_to_dict(built)
            scan.status = ConsolidationScan.STATUS_COMPLETE
            scan.completed_at = datetime.utcnow()
            db.session.commit()

            _emit('completed',
                  redirect_url=f'/consolidation/{scan_id}/report',
                  clusters=built.headline.clusters,
                  apps_saved=built.headline.apps_saved_total)

        except Exception as e:  # noqa: BLE001 — terminal-state guarantee
            logger.error('run_consolidation_scan error: %s', traceback.format_exc())
            scan = db.session.get(ConsolidationScan, scan_id)
            if scan is not None:
                scan.status = ConsolidationScan.STATUS_ERROR
                scan.error_message = str(e)
                scan.completed_at = datetime.utcnow()
                db.session.commit()
            _emit('error', reason=str(e))

        finally:
            clear_join_signal(session_id)


def _facts_to_dict(facts):
    """Serialise AppFacts for `ConsolidationScan.facts_data`.

    Stored so a change to clustering or scoring can be replayed against a
    captured real account without re-scanning it.
    """
    return {
        'name': facts.name,
        'app_id': facts.app_id,
        'license_plan_raw': facts.license_plan_raw,
        'tier': facts.tier,
        'app_group': facts.app_group,
        'domains': list(facts.domains),
        'region_primary': facts.region_primary,
        'region_secondary': facts.region_secondary,
        'dedicated_ip': facts.dedicated_ip,
        'tls': [list(pair) for pair in (facts.tls or ())] if facts.tls is not None else None,
        'servers': [s.describe() for s in facts.servers],
        'certificates': list(facts.certificates),
        'log_servers': [s.describe() for s in facts.log_servers],
        'traffic_rules_count': facts.traffic_rules_count,
        'stack': list(facts.stack),
        'stack_observed_at': (facts.stack_observed_at.isoformat()
                              if facts.stack_observed_at else None),
        'unassessed_reasons': list(facts.unassessed_reasons),
        'degraded_reasons': list(facts.degraded_reasons),
    }


def _cluster_to_dict(cluster, account_tier):
    from app.consolidation.report import tier_matrix, upgrade_note

    return {
        'names': list(cluster.names),
        'size': cluster.size,
        'apps_saved': cluster.apps_saved,
        'over_envelope': cluster.over_envelope,
        'merge_key': cluster.merge_key.describe(),
        'demand': {
            'apps': cluster.demand.apps,
            'domains': cluster.demand.domains,
            'backends': cluster.demand.backends,
            'rules_needed': cluster.demand.rules_needed,
            'origin_servers': cluster.demand.origin_servers,
            'log_servers': cluster.demand.log_servers,
        },
        'tiers': [
            {
                'tier': row['tier'],
                'label': row['label'],
                'fits': row['feasibility'].fits,
                'detail': row['feasibility'].describe(),
            }
            for row in tier_matrix(cluster)
        ],
        'upgrade': upgrade_note(cluster, account_tier),
        'reconciliations': [
            {'factor': v.factor, 'label': v.label, 'detail': v.detail}
            for v in cluster.reconciliations()
        ],
        'unknowns': [
            {'factor': v.factor, 'label': v.label, 'detail': v.detail}
            for v in cluster.unknowns()
        ],
        'evidence': [
            {
                'a': a, 'b': b,
                'factors': [
                    {'factor': v.factor, 'label': v.label,
                     'kind': v.kind, 'detail': v.detail}
                    for v in verdicts if v.detail
                ],
            }
            for a, b, verdicts in cluster.pairwise()
        ],
    }


def _report_to_dict(built):
    """Serialise a Report for `ConsolidationScan.result_data`."""
    return {
        'account_tier': built.account_tier,
        'mixed_tiers': built.mixed_tiers,
        'headline': {
            'apps_total': built.headline.apps_total,
            'apps_assessable': built.headline.apps_assessable,
            'apps_unassessed': built.headline.apps_unassessed,
            'clusters': built.headline.clusters,
            'clusters_infeasible': built.headline.clusters_infeasible,
            'apps_saved_now': built.headline.apps_saved_now,
            'apps_saved_after_upgrade': built.headline.apps_saved_after_upgrade,
            'apps_saved_total': built.headline.apps_saved_total,
        },
        'sections': [
            {
                'key': section.key,
                'title': section.title,
                'blurb': section.blurb,
                'apps_saved': section.apps_saved,
                'clusters': [_cluster_to_dict(c, c.tier)
                             for c in section.clusters],
            }
            for section in built.sections
        ],
        'unassessed': [
            {'name': f.name, 'reasons': list(f.unassessed_reasons)}
            for f in built.unassessed
        ],
        'unclustered': [
            {'name': f.name, 'domains': list(f.domains),
             'servers': [s.describe() for s in f.servers]}
            for f in built.unclustered
        ],
        'limitations': list(built.limitations),
    }


def run_site_profile_cleanup(app) -> int:
    """Delete SiteProfile rows older than the administered retention window.

    Runs on a daily APScheduler cron job (see app/__init__.py) and is also
    exposed as `flask cleanup-site-profiles` for manual invocation. Defaults
    to SITE_PROFILE_RETENTION_DAYS; see app.settings_registry for the
    admin-configurable value.
    """
    from app import settings
    from app.models import SiteProfile

    with app.app_context():
        retention_days = settings.get('site_profile_retention_days')
        cutoff = datetime.utcnow() - timedelta(days=retention_days)
        deleted = SiteProfile.query.filter(SiteProfile.created_at < cutoff) \
            .delete(synchronize_session=False)
        db.session.commit()
        logger.info(f'Site profile cleanup: deleted {deleted} row(s) older than '
                    f'{retention_days} days.')
        return deleted


def _parse_app_list(result):
    """Normalise a list_applications() response into a plain Python list.

    Duplicated (not imported) from app.routes.applications, matching the
    existing convention of each call site keeping its own small copy
    (see app/routes/features.py, app/routes/templates.py).
    """
    if isinstance(result, list):
        return result
    if isinstance(result, dict):
        apps = result.get('results', result.get('data', result.get('applications', [])))
        return apps if isinstance(apps, list) else [result]
    return []


def capture_security_metrics(app) -> int:
    """Snapshot per-app WAF security metrics for trend history.

    Iterates every active WaasAccount (system-wide, not scoped to a portal
    user) and every application under it, reusing the existing get_logs() +
    aggregate_waf_logs() aggregation — no duplicate metric logic.

    Runs on an hourly APScheduler job (see app/__init__.py) and is also
    exposed as `flask run-security-metrics` for manual invocation.
    """
    from app.models import WaasAccount, SecurityMetricSnapshot
    from app.security_dashboard import aggregate_waf_logs

    captured = 0

    with app.app_context():
        accounts = WaasAccount.query.filter_by(is_active=True).all()
        for account in accounts:
            try:
                client = WaasClient.from_account(account)
                apps = _parse_app_list(client.list_applications())
            except WaasApiError as e:
                logger.warning(f'Security metric capture: failed to list apps for account {account.id}: {e}')
                continue

            for app_entry in apps:
                app_id = app_entry.get('name')
                if not app_id:
                    continue
                try:
                    result = client.get_logs(
                        app_id,
                        quick_range=SECURITY_METRIC_QUICK_RANGE,
                        items_per_page=1000,
                        filter_fields={'LogType': [{'condition': 'is', 'value': 'WF'}]},
                    )
                except WaasApiError as e:
                    logger.warning(f'Security metric capture: failed to fetch logs for '
                                   f'account {account.id}/{app_id}: {e}')
                    continue

                logs = result.get('results', []) if isinstance(result, dict) else []
                total_from_api = result.get('count', len(logs)) if isinstance(result, dict) else len(logs)
                data = aggregate_waf_logs(logs, SECURITY_METRIC_QUICK_RANGE, total_from_api=total_from_api)

                snapshot = SecurityMetricSnapshot(
                    account_id=account.id,
                    app_id=app_id,
                    app_name=app_entry.get('name', app_id),
                    quick_range=SECURITY_METRIC_QUICK_RANGE,
                    blocked_count=data['blocked_count'],
                    unique_ip_count=data['unique_ip_count'],
                    unique_rule_count=data['unique_rule_count'],
                )
                snapshot.top_rules = data['top_rules']
                snapshot.top_ips = data['top_ips']
                snapshot.top_urls = data['top_urls']
                db.session.add(snapshot)
                captured += 1

        db.session.commit()
        logger.info(f'Security metric capture: recorded {captured} snapshot(s).')
        return captured


def run_security_metric_cleanup(app) -> int:
    """Delete SecurityMetricSnapshot rows older than the administered retention window.

    Runs on a daily APScheduler cron job (see app/__init__.py) and is also
    exposed as `flask cleanup-security-metrics` for manual invocation. Defaults
    to SECURITY_METRIC_RETENTION_DAYS; see app.settings_registry for the
    admin-configurable value.
    """
    from app import settings
    from app.models import SecurityMetricSnapshot

    with app.app_context():
        retention_days = settings.get('security_metric_retention_days')
        cutoff = datetime.utcnow() - timedelta(days=retention_days)
        deleted = SecurityMetricSnapshot.query.filter(SecurityMetricSnapshot.captured_at < cutoff) \
            .delete(synchronize_session=False)
        db.session.commit()
        logger.info(f'Security metric cleanup: deleted {deleted} row(s) older than '
                    f'{retention_days} days.')
        return deleted


def run_traffic_hint_cleanup(app) -> int:
    """Delete AppTrafficSnapshot rows older than the administered retention window.

    These are a cache, not a history, and they are refreshed in place while an
    app is being looked at. This sweep exists only to collect rows for apps
    that have been deleted or accounts nobody visits any more — without it the
    table grows by one row per app ever listed and never shrinks. Defaults to
    TRAFFIC_HINT_RETENTION_DAYS; see app.settings_registry for the
    admin-configurable value.
    """
    from app import settings
    from app.models import AppTrafficSnapshot

    with app.app_context():
        retention_days = settings.get('traffic_hint_retention_days')
        cutoff = datetime.utcnow() - timedelta(days=retention_days)
        deleted = AppTrafficSnapshot.query.filter(AppTrafficSnapshot.captured_at < cutoff) \
            .delete(synchronize_session=False)
        db.session.commit()
        logger.info(f'Traffic hint cleanup: deleted {deleted} row(s) older than '
                    f'{retention_days} days.')
        return deleted


# --- Log pulls (traffic reduction analysis) --------------------------------

LOG_PULL_RAW_RETENTION_DAYS = 3
LOG_PULL_RESULT_RETENTION_DAYS = 30

#: Comparison windows keep their rows longer than an ad-hoc pull's. A
#: comparison is a baseline you come back to — re-analysing one with a
#: different focus URL or segment needs the rows, and three days is shorter
#: than the gap between making a change and wondering what it did. They are
#: also small: eight two-hour windows of a busy app came to 27 MB.
COMPARISON_RAW_RETENTION_DAYS = 14


def run_log_pull(app, pull_id: int, session_id: str) -> None:
    """Greenlet body: collect access logs for a LogPull, persist, emit progress.

    Unlike run_site_profile this can run for hours, which changes two things.
    Progress is written to the LogPull row on a throttle and SocketIO merely
    mirrors it, so a browser that reconnects (or a user on another machine)
    sees real state. And every exit path — including a service restart
    landing mid-pull — leaves either a terminal status or `interrupted` with
    the partial data intact and resumable.
    """
    from app import settings
    from app.logpull.runner import DiskAborted, PullRunner
    from app.logpull.windows import Cancelled, Window
    from app.models import LogPull
    from app.socketio_events import clear_join_signal, pending_join

    with app.app_context():
        try:
            pending_join(session_id).wait(timeout=10.0)
        except Exception:  # pragma: no cover — defensive
            pass

        pull = db.session.get(LogPull, pull_id)
        if pull is None:
            logger.error(f'run_log_pull: no LogPull with id={pull_id}')
            clear_join_signal(session_id)
            return

        def emit(payload):
            socketio.emit('logpull_progress', payload, room=session_id)

        try:
            account = pull.account
            client = WaasClient.from_account(account)

            pull.status = LogPull.STATUS_RUNNING
            pull.started_at = datetime.utcnow()
            pull.phase = LogPull.PHASE_COUNTING
            pull.raw_expires_at = datetime.utcnow() + timedelta(
                days=settings.get('log_pull_raw_retention_days'))
            db.session.commit()
            emit(pull.to_dict())

            runner = PullRunner(db, pull, client, app.instance_path, emit=emit)

            # Exact denominator for the progress bar. Already computed at
            # pre-flight, but re-counted here because the user may have sat
            # on the confirmation page and the window has moved since.
            if not pull.rows_expected:
                total = runner.source.count(Window(pull.range_start, pull.range_end))
                pull.rows_expected = total
                db.session.commit()

            summary = runner.run()
            summary['analysis'] = _analyze_collected(app, pull, summary, emit,
                                                     runner.store)

            pull.result = summary
            db.session.commit()

            # Before STATUS_COMPLETE, not after: watch.html redirects to the
            # results page the moment it sees that status, so follow-ups that
            # ran afterwards would leave the user staring at cards that fill
            # in behind them with no indication more was coming.
            #
            # Guarded again out here even though `_run_followups` catches its
            # own: the collection is hours of work and the follow-ups are a
            # nicety, so there is no failure in them worth converting a
            # finished pull into an errored one.
            try:
                _run_followups(app, pull, emit)
            except Exception:  # noqa: BLE001 — never lose a completed collection
                logger.error(f'pull {pull.id} follow-ups failed: '
                             f'{traceback.format_exc()}')
                db.session.rollback()

            pull.status = LogPull.STATUS_COMPLETE
            pull.phase = LogPull.PHASE_DONE
            pull.completed_at = datetime.utcnow()
            pull.bytes_on_disk = runner.store.size_bytes()
            pull.eta_seconds = 0
            db.session.commit()
            emit(pull.to_dict())

        except Cancelled:
            logger.info(f'run_log_pull: pull {pull_id} cancelled by user')
            _finish_pull(pull, LogPull.STATUS_CANCELLED,
                         'Cancelled. Partial data kept.', emit)

        except DiskAborted as e:
            logger.error(f'run_log_pull: pull {pull_id} aborted on disk: {e}')
            _finish_pull(pull, LogPull.STATUS_ABORTED_DISK, str(e), emit)

        except WaasApiError as e:
            logger.error(f'run_log_pull: pull {pull_id} API error: {e}')
            _finish_pull(pull, LogPull.STATUS_ERROR, str(e), emit)

        except Exception as e:  # noqa: BLE001 — terminal-state guarantee
            logger.error(f'run_log_pull error: {traceback.format_exc()}')
            _finish_pull(pull, LogPull.STATUS_ERROR, str(e), emit)

        finally:
            clear_join_signal(session_id)


#: Emit an analysis progress tick at most this often. The parse is a tight
#: loop over millions of rows; a socket write per chunk would cost more than
#: the parsing.
ANALYSIS_EMIT_INTERVAL_SECONDS = 2.0


def _run_followups(app, pull, emit):
    """Run the opt-in origin follow-ups for a freshly collected pull.

    Both of these send live requests to the customer's own web servers, which
    collecting logs never does, so they happen only when the user ticked the
    box on the form. The consent is read off the row rather than passed in:
    a pull can be resumed after a service restart and the answer has to
    survive that.

    Nothing in here is allowed to fail the pull. The rows are on disk and the
    collection is the expensive part — the same rule `_analyze_collected`
    follows, for the same reason.
    """
    from app.models import LogPull

    if not pull.auto_followups:
        return

    # Probing an origin on the strength of an analysis that blew up would be
    # sending real traffic on the basis of nothing.
    analysis = (pull.result or {}).get('analysis') or {}
    if analysis.get('error'):
        logger.info('pull %s: skipping follow-ups, analysis errored', pull.id)
        return

    report = pull.report or {}

    # Order matters, and it is the opposite of the obvious one.
    #
    # The header audit sends a Chrome User-Agent (it wants the headers a
    # browser would receive). WaaS Bot Mitigation fingerprints the client,
    # fails to match it to anything in BotDB, and files it under
    # `Uncategorized:Unclassified` — a blocked category on some apps, whose
    # follow-up action is CHALLENGE WITH CAPTCHA. Once that fires, every
    # later request from this IP gets a challenge page at HTTP 200.
    #
    # Measured on Perdue.com, twice, eleven days apart and byte-identical:
    # the baseline probe passes, the *second* request to the same URL is
    # DENYed (`WEB_SCRAPING_BLOCKED_CATEGORY`, OAT-011 Scraping), and the
    # third gets the CAPTCHA. It is not a rate or burst effect — two
    # requests is not a burst — so pacing the probes would not avoid it.
    #
    # The robots fetch uses an honest `WaaS-Portal/2.0` UA, which is not in
    # a blocked category and sails through. It is also the request whose
    # result is easiest to misread, because a challenge page parses as a
    # valid robots.txt with no rules. So it goes first, before anything can
    # put this IP into a challenge state. Pull #35 ran them the other way
    # round and reported a customer's 56-rule file as blocking nothing.
    try:
        pull.phase = LogPull.PHASE_PROPOSING
        db.session.commit()
        emit(pull.to_dict())
        # No pasted text: there is no user present to paste any. The fragment
        # records that, and the results page says so.
        report['robots'] = _robots_proposal_for(app, pull, auto=True)
    except Exception:  # noqa: BLE001 — a probe must never cost a collection
        logger.error(f'pull {pull.id} auto robots proposal failed: '
                     f'{traceback.format_exc()}')

    try:
        if analysis.get('audit_targets'):
            pull.phase = LogPull.PHASE_PROBING
            db.session.commit()
            emit(pull.to_dict())
            report['header_audit'] = _header_audit_for(pull)
        else:
            logger.info('pull %s: no audit targets, skipping header audit',
                        pull.id)
    except Exception:  # noqa: BLE001 — same rule as the proposal
        logger.error(f'pull {pull.id} auto header audit failed: '
                     f'{traceback.format_exc()}')

    try:
        pull.report = report
        db.session.commit()
    except Exception:  # noqa: BLE001
        logger.error(f'pull {pull.id} could not store follow-up results: '
                     f'{traceback.format_exc()}')
        db.session.rollback()


def _analyze_collected(app, pull, summary, emit, store=None):
    """Run the cache analysis over the rows just collected.

    Failure here is not failure of the pull. The rows are on disk and the
    collection is the expensive part, so an analysis that blows up leaves a
    complete pull with an `analysis_error` the user can retry, rather than
    throwing away hours of fetching.
    """
    from app.logpull.analysis import analyze_pull
    from app.logpull.crawlers import ranges_cache_dir
    from app.logpull.store import PullStore
    from app.models import LogPull

    store = store or PullStore(app.instance_path, pull.id)
    pull.phase = LogPull.PHASE_ANALYZING
    db.session.commit()
    emit(pull.to_dict())

    state = {'last': 0.0}

    def on_progress(rows):
        now = time.monotonic()
        if now - state['last'] < ANALYSIS_EMIT_INTERVAL_SECONDS:
            return
        state['last'] = now
        emit({**pull.to_dict(), 'analysis_rows': rows})

    try:
        return analyze_pull(store, summary, on_progress=on_progress,
                            ranges_dir=ranges_cache_dir(app.instance_path))
    except Exception as e:  # noqa: BLE001 — never lose a completed collection
        logger.error(f'log pull {pull.id} analysis failed: {traceback.format_exc()}')
        return {'error': str(e)[:300]}


def run_log_pull_analysis(app, pull_id: int) -> None:
    """Re-run the cache analysis over an already-collected pull.

    Needed because the analysis is cheap relative to the collection and its
    logic will keep changing: a pull collected last week should be able to
    benefit from this week's metrics without spending hours re-fetching rows
    that are already on disk.
    """
    from app.logpull.store import PullStore
    from app.models import LogPull

    with app.app_context():
        pull = db.session.get(LogPull, pull_id)
        if pull is None:
            logger.error(f'run_log_pull_analysis: no LogPull with id={pull_id}')
            return

        def emit(payload):
            socketio.emit('logpull_progress', payload, room=pull.session_id)

        store = PullStore(app.instance_path, pull.id)
        previous_phase = pull.phase
        try:
            summary = pull.result or {}
            analysis = _analyze_collected(app, pull, summary, emit, store)
            summary['analysis'] = analysis
            pull.result = summary
            pull.phase = LogPull.PHASE_DONE
            db.session.commit()
            emit(pull.to_dict())
        except Exception:  # noqa: BLE001 — defensive; _analyze_collected catches its own
            logger.error(f'run_log_pull_analysis error: {traceback.format_exc()}')
            db.session.rollback()
            pull.phase = previous_phase
            db.session.commit()


def _header_audit_for(pull):
    """Probe this pull's audit targets and return the report fragment.

    Shared by the explicit button and the opt-in chain so there is one
    implementation of what a probe run means. Never raises: the audit is
    best-effort and a failure has to leave a readable card, not a failed pull.
    """
    from app.logpull.header_audit import audit
    from app.probe_identity import probe_user_agent

    analysis = (pull.result or {}).get('analysis') or {}
    targets = analysis.get('audit_targets') or []
    try:
        result = audit(targets, user_agent=probe_user_agent())
    except Exception as e:  # noqa: BLE001 — the audit is best-effort
        logger.error(f'header audit for pull {pull.id} failed: '
                     f'{traceback.format_exc()}')
        result = {
            'error': str(e)[:300], 'assets': [], 'findings': [],
            'probed': 0, 'requested': len(targets),
        }
    result['skipped_hosts'] = analysis.get('audit_skipped_hosts') or []
    return result


def run_header_audit(app, pull_id: int) -> None:
    """Probe the busiest static assets live and record what came back.

    Sends real requests to the customer's origin, so it happens either because
    a user pressed the button or because they ticked `auto_followups` when
    starting the pull — never as an unannounced side effect of collecting logs.
    """
    from app.models import LogPull

    with app.app_context():
        pull = db.session.get(LogPull, pull_id)
        if pull is None:
            logger.error(f'run_header_audit: no LogPull with id={pull_id}')
            return

        report = pull.report or {}
        report['header_audit'] = _header_audit_for(pull)
        pull.report = report
        db.session.commit()
        socketio.emit('logpull_audit_done', {'pull_id': pull.id},
                      room=pull.session_id)


def run_robots_proposal(app, pull_id: int, current_text=None) -> None:
    """Generate a robots.txt proposal and measure it against the pull.

    Two streaming passes over the rows on disk, so this is minutes on a large
    corpus rather than the hours a collection takes — but far too long for a
    request, hence a background task like the audit.

    `current_text` is the file the origin serves, when the user has pasted it.
    That is better evidence than anything the portal can fetch: a live request
    for /robots.txt goes through WaaS, which rewrites the response. Without
    it, `build_report` falls back to fetching and records what it got.
    """
    from app.models import LogPull

    with app.app_context():
        pull = db.session.get(LogPull, pull_id)
        if pull is None:
            logger.error(f'run_robots_proposal: no LogPull with id={pull_id}')
            return

        state = {'last': 0.0}

        def on_progress(rows):
            now = time.monotonic()
            if now - state['last'] < ANALYSIS_EMIT_INTERVAL_SECONDS:
                return
            state['last'] = now
            socketio.emit('logpull_progress',
                          {**pull.to_dict(), 'robots_rows': rows},
                          room=pull.session_id)

        report = pull.report or {}
        report['robots'] = _robots_proposal_for(
            app, pull, current_text=current_text, on_progress=on_progress)
        pull.report = report
        db.session.commit()
        socketio.emit('logpull_robots_done', {'pull_id': pull.id},
                      room=pull.session_id)


def _robots_proposal_for(app, pull, *, current_text=None, on_progress=None,
                         auto=False):
    """Build this pull's robots.txt proposal and return the report fragment.

    Shared by the explicit button and the opt-in chain. Never raises — a failed
    proposal is something to report on the card, not something that should
    cost the user a completed collection.

    `auto` records that nobody was present to paste the origin's file, which
    the results page uses to say so. The distinction matters more here than it
    looks: WaaS rewrites /robots.txt on the way through, so a fetched copy is
    not the file the origin serves, and every "what your current file stops"
    figure is measured against whatever `current_text` ended up being.
    """
    from functools import partial

    from app.logpull.analysis import is_auditable_host
    from app.logpull.robots import build_report, fetch_robots
    from app.logpull.store import PullStore
    from app.probe_identity import probe_user_agent

    try:
        store = PullStore(app.instance_path, pull.id)
        result = build_report(
            store, pull.result or {}, current_text=current_text,
            check_host=is_auditable_host, on_progress=on_progress,
            fetcher=partial(fetch_robots, user_agent=probe_user_agent()))
    except Exception as e:  # noqa: BLE001 — a failed proposal is reportable
        logger.error(f'robots proposal for pull {pull.id} failed: '
                     f'{traceback.format_exc()}')
        result = {'error': str(e)[:300], 'host': None,
                  'findings': [], 'proposal': None}
    # True only when the portal fetched the file itself. A manual re-run with
    # pasted text clears this, which is the precedence we want.
    result['auto_generated'] = bool(auto) and current_text is None
    return result


def run_abuse_analysis(app, pull_id: int) -> None:
    """Profile per-address behaviour over the rows on disk.

    Two streaming passes like the robots proposal — one to find the addresses
    worth profiling, one to profile them — so this is seconds to a couple of
    minutes depending on corpus size, and still far too long for a request.

    The crawler prefix lists are refreshed first so verified crawlers can be
    separated from the addresses that merely claim to be them. That fetch is
    best-effort: `load_ranges` never raises, and without it every crawler is
    reported as unverifiable rather than as an impostor.
    """
    from app.logpull.abuse import analyze_pull as analyze_abuse
    from app.logpull.crawlers import ranges_cache_dir
    from app.logpull.store import PullStore
    from app.models import LogPull

    with app.app_context():
        pull = db.session.get(LogPull, pull_id)
        if pull is None:
            logger.error(f'run_abuse_analysis: no LogPull with id={pull_id}')
            return

        state = {'last': 0.0}

        def on_progress(rows):
            now = time.monotonic()
            if now - state['last'] < ANALYSIS_EMIT_INTERVAL_SECONDS:
                return
            state['last'] = now
            socketio.emit('logpull_progress',
                          {**pull.to_dict(), 'abuse_rows': rows},
                          room=pull.session_id)

        report = pull.report or {}
        try:
            store = PullStore(app.instance_path, pull.id)
            report['abuse'] = analyze_abuse(
                store, pull.result or {},
                ranges_dir=ranges_cache_dir(app.instance_path),
                on_progress=on_progress,
            )
        except Exception as e:  # noqa: BLE001 — a failed profile is reportable
            logger.error(f'run_abuse_analysis error: {traceback.format_exc()}')
            report['abuse'] = {'error': str(e)[:300], 'suspects': [],
                               'crawlers': [], 'findings': []}
        # `report` is a plain property over a Text column, so the dict has to
        # be reassigned — mutating it in place never marks the column dirty.
        pull.report = report
        db.session.commit()
        socketio.emit('logpull_abuse_done', {'pull_id': pull.id},
                      room=pull.session_id)


def _finish_pull(pull, status, message, emit):
    """Write a terminal status, tolerating a broken session."""
    from app.models import LogPull

    try:
        pull.status = status
        pull.phase = LogPull.PHASE_DONE
        pull.error_message = message
        pull.completed_at = datetime.utcnow()
        db.session.commit()
        emit(pull.to_dict())
    except Exception:  # pragma: no cover — defensive
        logger.error(f'_finish_pull failed: {traceback.format_exc()}')
        db.session.rollback()


# --- Traffic comparisons ---------------------------------------------------


def run_traffic_comparison(app, comparison_id: int, session_id: str,
                           wait_for_join: bool = True) -> None:
    """Greenlet body: collect every settled window, then wait or finish.

    Windows run one at a time through the ordinary `PullRunner`, so each gets
    the same checkpointing, cancel polling and disk guard an individual pull
    gets. What this layer adds is the sequence, the parent-level progress the
    watch page reads, and the decision at the end: if the `after` window has
    not elapsed yet the comparison parks in `waiting` and the scheduler picks
    it up later, rather than blocking a greenlet for hours.
    """
    from app.logpull.windows import Cancelled
    from app.models import LogPull, TrafficComparison
    from app.socketio_events import clear_join_signal, pending_join
    from app.traffic_comparison import ensure_after_window, pending_windows

    with app.app_context():
        if wait_for_join:
            try:
                pending_join(session_id).wait(timeout=10.0)
            except Exception:  # pragma: no cover — defensive
                pass

        comparison = db.session.get(TrafficComparison, comparison_id)
        if comparison is None:
            logger.error(f'run_traffic_comparison: no row with id={comparison_id}')
            clear_join_signal(session_id)
            return

        def emit(payload=None):
            socketio.emit('comparison_progress',
                          payload or comparison.to_dict(), room=session_id)

        try:
            client = WaasClient.from_account(comparison.account)

            if comparison.started_at is None:
                comparison.started_at = datetime.utcnow()
            comparison.status = TrafficComparison.STATUS_COLLECTING
            comparison.error_message = None
            db.session.commit()
            emit()

            # Re-checked each pass rather than iterated once: the `after`
            # window can come due *while* earlier windows are collecting,
            # which saves waiting a whole scheduler cycle for it.
            while True:
                ensure_after_window(comparison)
                db.session.refresh(comparison)
                if comparison.cancel_requested:
                    raise Cancelled()

                queue = pending_windows(comparison)
                if not queue:
                    break

                for pull in queue:
                    db.session.refresh(comparison)
                    if comparison.cancel_requested:
                        raise Cancelled()
                    comparison.current_label = pull.window_label
                    db.session.commit()
                    emit()
                    _collect_comparison_window(app, comparison, pull, client, emit)

            _finish_comparison(app, comparison, emit)

        except Cancelled:
            logger.info(f'comparison {comparison_id} cancelled by user')
            _fail_comparison(comparison, TrafficComparison.STATUS_CANCELLED,
                             'Cancelled. Collected windows were kept.', emit)
        except WaasApiError as e:
            logger.error(f'comparison {comparison_id} API error: {e}')
            _fail_comparison(comparison, TrafficComparison.STATUS_ERROR,
                             str(e), emit)
        except Exception as e:  # noqa: BLE001 — terminal-state guarantee
            logger.error(f'run_traffic_comparison: {traceback.format_exc()}')
            _fail_comparison(comparison, TrafficComparison.STATUS_ERROR,
                             str(e), emit)
        finally:
            clear_join_signal(session_id)


def _collect_comparison_window(app, comparison, pull, client, emit) -> None:
    """Drive one window to completion through the ordinary pull runner."""
    from app.logpull.runner import PullRunner
    from app.logpull.windows import Window
    from app.models import LogPull

    pull.status = LogPull.STATUS_RUNNING
    pull.started_at = datetime.utcnow()
    pull.phase = LogPull.PHASE_COUNTING
    db.session.commit()

    runner = PullRunner(db, pull, client, app.instance_path,
                        emit=lambda _payload: emit())

    if not pull.rows_expected:
        # Only when arming could not supply one — a comparison started from
        # the wizard carries an exact count per window already.
        pull.rows_expected = runner.source.count(
            Window(pull.range_start, pull.range_end))
        db.session.commit()

    try:
        pull.result = runner.run()
    except BaseException as exc:
        # Whatever stopped this window — cancel, disk, API — the child must
        # not be left claiming to be RUNNING. A stale active row holds the
        # portal's single collection slot against every other user, and the
        # startup reconciler only runs on restart.
        _finish_pull(pull, LogPull.STATUS_CANCELLED
                     if exc.__class__.__name__ == 'Cancelled'
                     else LogPull.STATUS_ERROR,
                     str(exc) or exc.__class__.__name__, lambda _p: emit())
        raise

    pull.status = LogPull.STATUS_COMPLETE
    pull.phase = LogPull.PHASE_DONE
    pull.completed_at = datetime.utcnow()
    pull.bytes_on_disk = runner.store.size_bytes()
    pull.eta_seconds = 0
    db.session.commit()
    emit()


def _finish_comparison(app, comparison, emit) -> None:
    """Analyse if every window is in, otherwise park until `after` is due."""
    from app.logpull.crawlers import RangeVerifier, load_ranges, ranges_cache_dir
    from app.models import LogPull, Notification, TrafficComparison
    from app.traffic_comparison import analyze

    after = comparison.window('after')
    if after is None or after.status != LogPull.STATUS_COMPLETE:
        comparison.status = TrafficComparison.STATUS_WAITING
        comparison.current_label = None
        db.session.commit()
        emit()
        return

    comparison.status = TrafficComparison.STATUS_ANALYZING
    comparison.current_label = None
    db.session.commit()
    emit()

    # Verification is what makes a claim about "Googlebot" worth anything, so
    # it runs by default. An unreachable list leaves crawlers reported as
    # unverifiable rather than as impostors.
    try:
        networks, _meta = load_ranges(ranges_cache_dir(app.instance_path))
        verifier = RangeVerifier(networks)
    except Exception:  # noqa: BLE001 — never fail a collection on this
        logger.warning('comparison %s: crawler ranges unavailable',
                       comparison.id)
        verifier = None

    comparison.result = analyze(comparison, app.instance_path, verifier=verifier)
    comparison.status = TrafficComparison.STATUS_COMPLETE
    comparison.completed_at = datetime.utcnow()
    db.session.commit()
    emit()

    try:
        Notification.create(
            user_id=comparison.user_id,
            type='traffic_comparison',
            title='Traffic comparison ready',
            message=(f'The before/after comparison for {comparison.app_name} '
                     f'has finished collecting and is ready to read.'),
            link=f'/traffic/compare/{comparison.id}/results',
        )
        db.session.commit()
    except Exception:  # noqa: BLE001 — a missed notice is not a failed run
        logger.warning('comparison %s: could not raise notification',
                       comparison.id)
        db.session.rollback()


def _fail_comparison(comparison, status, message, emit) -> None:
    try:
        comparison.status = status
        comparison.error_message = message
        comparison.completed_at = datetime.utcnow()
        comparison.current_label = None
        db.session.commit()
        emit()
    except Exception:  # pragma: no cover — defensive
        logger.error(f'_fail_comparison failed: {traceback.format_exc()}')
        db.session.rollback()


def run_due_comparisons(app) -> int:
    """Scheduler tick: start any comparison whose `after` window has settled.

    One at a time, and only when no pull holds the slot. Arriving a tick late
    costs nothing — the window is a fixed range in the past, so the rows do
    not move while it waits.
    """
    from app.models import LogPull, TrafficComparison

    with app.app_context():
        if LogPull.query.filter(
                LogPull.status.in_(LogPull.ACTIVE_STATUSES)).first() is not None:
            return 0

        # An interrupted comparison has settled windows to finish right now,
        # so it does not wait on `after_due_at`; a waiting one has nothing to
        # do until its last window has elapsed.
        due = TrafficComparison.query.filter(
            TrafficComparison.cancel_requested.is_(False),
            or_(
                TrafficComparison.status == TrafficComparison.STATUS_INTERRUPTED,
                and_(
                    TrafficComparison.status == TrafficComparison.STATUS_WAITING,
                    TrafficComparison.after_due_at.isnot(None),
                    TrafficComparison.after_due_at <= datetime.utcnow(),
                ),
            ),
        ).order_by(TrafficComparison.created_at).first()

        if due is None:
            return 0

        logger.info('comparison %s: after window is due, resuming', due.id)
        socketio.start_background_task(
            run_traffic_comparison, app, due.id, due.session_id, False)
        return 1


def reconcile_interrupted_comparisons(app) -> int:
    """Return comparisons left mid-collection by a restart to a resumable state.

    Their child pulls are marked interrupted by `reconcile_interrupted_pulls`
    and keep their day checkpoints, so the work already done is not lost —
    this only makes the parent eligible to be picked up again.
    """
    from app.models import TrafficComparison

    with app.app_context():
        stale = TrafficComparison.query.filter(
            TrafficComparison.status.in_(TrafficComparison.BUSY_STATUSES)
        ).all()
        for comparison in stale:
            comparison.status = TrafficComparison.STATUS_INTERRUPTED
            comparison.current_label = None
            comparison.error_message = (
                'Interrupted by a portal restart. Collected windows were '
                'kept; collection resumes automatically.'
            )
            if comparison.after_due_at is None:
                comparison.after_due_at = datetime.utcnow()
        if stale:
            db.session.commit()
            logger.info(f'Marked {len(stale)} interrupted comparison(s).')
        return len(stale)


def reconcile_interrupted_pulls(app) -> int:
    """Mark pulls left RUNNING by a restart as interrupted.

    Called at startup. A greenlet does not survive `systemctl restart`, so
    any row still claiming to be running is stale. Its partial data stays on
    disk and the day checkpoints make it resumable, so this marks rather
    than deletes.
    """
    from app.models import LogPull

    with app.app_context():
        stale = LogPull.query.filter(
            LogPull.status.in_(LogPull.ACTIVE_STATUSES)
        ).all()
        for pull in stale:
            pull.status = LogPull.STATUS_INTERRUPTED
            pull.error_message = (
                'Interrupted by a portal restart. Collected days were kept; '
                'resuming continues from the last completed day.'
            )
        if stale:
            db.session.commit()
            logger.info(f'Marked {len(stale)} interrupted log pull(s).')
        return len(stale)


def run_log_pull_cleanup(app) -> int:
    """Retention sweep: reap raw rows, then whole pulls.

    Two windows, deliberately. Raw rows are gigabytes with a short useful
    life; the aggregates and report are kilobytes and should outlive them.
    Splitting the two is what makes a 3-day raw retention safe — the pull
    stays visible and its report still opens afterwards, just marked as
    having expired raw data. The result window is administered (defaults to
    LOG_PULL_RESULT_RETENTION_DAYS; see app.settings_registry); raw expiry is
    set per-pull at collection time in run_log_pull.
    """
    from app import settings
    from app.logpull.store import PullStore
    from app.models import LogPull

    with app.app_context():
        freed = 0
        now = datetime.utcnow()
        result_retention_days = settings.get('log_pull_result_retention_days')

        raw_due = LogPull.query.filter(
            LogPull.raw_deleted.is_(False),
            LogPull.raw_expires_at.isnot(None),
            LogPull.raw_expires_at < now,
            LogPull.status.notin_(LogPull.ACTIVE_STATUSES),
            # A pinned window belongs to a comparison the user asked to keep.
            LogPull.pinned.is_(False),
        ).all()
        for pull in raw_due:
            freed += PullStore(app.instance_path, pull.id).delete_raw()
            pull.raw_deleted = True
            pull.bytes_on_disk = PullStore(app.instance_path, pull.id).size_bytes()

        result_cutoff = now - timedelta(days=result_retention_days)
        old = LogPull.query.filter(
            LogPull.created_at < result_cutoff,
            LogPull.status.notin_(LogPull.ACTIVE_STATUSES),
            # A comparison's windows are governed by their parent, below.
            # Reaping one here would leave the parent describing a result it
            # can no longer show the evidence for.
            LogPull.comparison_id.is_(None),
        ).all()
        for pull in old:
            freed += PullStore(app.instance_path, pull.id).delete_all()
            db.session.delete(pull)

        comparisons = _reap_old_comparisons(app, result_cutoff)
        freed += comparisons['freed']

        if raw_due or old or comparisons['count']:
            db.session.commit()
            logger.info(
                f'Log pull cleanup: reaped raw for {len(raw_due)}, '
                f'deleted {len(old)} pull(s) and {comparisons["count"]} '
                f'comparison(s), freed {freed / 1e6:.1f} MB.'
            )
        return len(raw_due) + len(old) + comparisons['count']


def _reap_old_comparisons(app, cutoff):
    """Delete expired comparisons together with their windows.

    Parent and children go in one pass because SQLite runs with
    `PRAGMA foreign_keys = 0` — the declared `ondelete='CASCADE'` never
    fires, and deleting the parent alone would leave orphaned `log_pulls`
    rows pointing at nothing, each still owning a directory on disk.
    See `app/account_deletion.py` for the same discipline.
    """
    from app.logpull.store import PullStore
    from app.models import LogPull, TrafficComparison

    due = TrafficComparison.query.filter(
        TrafficComparison.created_at < cutoff,
        TrafficComparison.pinned.is_(False),
        TrafficComparison.status.notin_(TrafficComparison.BUSY_STATUSES),
    ).all()

    freed = 0
    for comparison in due:
        for pull in list(comparison.windows):
            freed += PullStore(app.instance_path, pull.id).delete_all()
            db.session.delete(pull)
        db.session.delete(comparison)

    # Windows whose parent vanished some other way: without this they would
    # never be swept, because the pull-level query above skips every row with
    # a comparison_id set.
    live = {c.id for c in TrafficComparison.query.with_entities(
        TrafficComparison.id).all()}
    orphans = [p for p in LogPull.query.filter(
        LogPull.comparison_id.isnot(None),
        LogPull.status.notin_(LogPull.ACTIVE_STATUSES),
    ).all() if p.comparison_id not in live]
    for pull in orphans:
        freed += PullStore(app.instance_path, pull.id).delete_all()
        db.session.delete(pull)

    return {'count': len(due), 'freed': freed, 'orphans': len(orphans)}


# ---------------------------------------------------------------------------
# Traffic Analysis Advisor
# ---------------------------------------------------------------------------

#: Concurrent counts in flight. Measured: a single count is 0.2-0.9s, but
#: eight at once against one account drove every call into a 30s read timeout
#: with urllib3 retrying underneath. Four completed cleanly. Concurrency, not
#: window width, is the binding constraint here.
ADVISOR_POOL_SIZE = 4

#: Per-count ceiling. Generous because cost scales with *matched rows*, not
#: with the window: a filter matching 40.9M rows measured 83s against 0.3s for
#: a small one. A short timeout would fail exactly the largest applications,
#: which are the ones worth assessing.
ADVISOR_REQUEST_TIMEOUT = 120

#: Clients in the lease pool. One per concurrent greenlet; see ClientLease.
ADVISOR_CLIENT_POOL = ADVISOR_POOL_SIZE

#: Wall-clock ceiling for each stage. A 95-application account measured ~14s
#: for the volume stage and ~270s for the signal stage, so these leave room
#: for a slower account without letting a wedged scan run forever. Exceeding
#: one keeps whatever finished and reports the rest as unassessed.
ADVISOR_VOLUME_BUDGET = 600.0
ADVISOR_SIGNAL_BUDGET = 1800.0


def _advisor_count(client, app_name, window, filter_fields, tries=2):
    """One exact count. Returns `(value, error)` — never raises.

    A failure on one application must not cost the rest of the account their
    numbers, so errors are recorded per call and the scan reports them as
    unassessed rather than as zero.
    """
    import gevent

    last = None
    for attempt in range(tries):
        try:
            result = client.get_logs(
                app_name, filter_fields=filter_fields, page=1, items_per_page=1,
                from_epoch=window[0], to_epoch=window[1],
                timeout=ADVISOR_REQUEST_TIMEOUT,
            )
            return result.get('count') or 0, None
        except WaasApiError as exc:
            last = exc
            if attempt < tries - 1:
                gevent.sleep(2.0 * (attempt + 1))
    return None, str(last)[:255]


def _advisor_bandwidth(account, app_names):
    """Per-app metered bytes and attack share, or `({}, reason)`.

    One call for the whole account — the only per-application traffic figure
    the API exposes anywhere. Returns a reason rather than an empty success
    when it is unavailable, because "no bandwidth data" and "no traffic" are
    different claims and the report has to say which it has.
    """
    from app import traffic_hints

    if not account.has_v2_credentials:
        return {}, 'account has no v2 credentials'

    client = WaasClient.from_account(account)
    try:
        measured, upstream = traffic_hints.fetch_bandwidth_report(client, account)
    except WaasApiError as exc:
        return {}, str(exc)[:160]

    if not measured:
        return {}, 'the bandwidth report returned no rows'

    # The v2 report family takes no account parameter: it describes whichever
    # account the v2 login resolves to. With the scoping fix that is normally
    # the right one, but nothing in the response proves it, so the overlap
    # test still runs before a single byte is attributed to these apps.
    if not traffic_hints.scope_matches(measured, app_names):
        return {}, (f'the bandwidth report describes a different account'
                    f'{" (" + upstream + ")" if upstream else ""} — '
                    f'none of its applications match this one')
    return measured, None


def run_traffic_advisor_scan(app, scan_id: int, session_id: str) -> None:
    """Greenlet body: work out which of an account's applications are worth
    pointing a log pull at.

    Two stages, because the second costs seven times the first per app:

        stage 1   one volume count per application
        stage 2   seven signal counts per application above the size floor

    Gating stage 2 on the floor is the whole economy of the scan. An
    application with 1,200 requests in 30 days cannot support a finding
    whatever its composition is, so asking about its composition is wasted.

    Auth is resolved in the parent app context before any fan-out, and the
    fan-out clients are detached from their account: `_ensure_auth` reaches
    for `current_app.config` through the account's encrypted properties, and
    greenlets do not inherit the Flask app context.
    """
    import time as _time

    from app.models import TrafficAdvisorScan, WaasAccount
    from app.overview_dashboard import app_names, extract_app_list, run_in_pool
    from app.socketio_events import clear_join_signal, pending_join
    from app.traffic_advisor import report as report_builder
    from app.traffic_advisor import signals as sig

    with app.app_context():
        try:
            pending_join(session_id).wait(timeout=10.0)
        except Exception:  # pragma: no cover — defensive
            pass

        scan = db.session.get(TrafficAdvisorScan, scan_id)
        if scan is None:
            logger.error('run_traffic_advisor_scan: no scan id=%s', scan_id)
            clear_join_signal(session_id)
            return

        def _emit(phase, **payload):
            socketio.emit('advisor_progress', {'phase': phase, **payload},
                          room=session_id)

        try:
            scan.status = TrafficAdvisorScan.STATUS_SCANNING
            db.session.commit()

            account = db.session.get(WaasAccount, scan.account_id)
            if account is None:
                raise WaasApiError('Account no longer exists.')

            _emit('started')

            now = int(_time.time())
            window = (now - scan.window_days * 86400, now)

            # --- listing and bandwidth: parent context, before fan-out -----
            lister = WaasClient.from_account(account)
            names = app_names(extract_app_list(lister.list_applications()))
            if not names:
                # "We listed nothing" and "nothing is worth analysing" are
                # different claims, and the scan cannot tell which it has.
                raise WaasApiError(
                    'The application list came back empty, so this scan would '
                    'report "no candidates" without having looked at anything.')

            bandwidth, bytes_error = _advisor_bandwidth(account, names)
            bytes_available = bool(bandwidth)

            scan.apps_total = len(names)
            scan.bytes_available = bytes_available
            scan.counts_total = len(names)      # stage 2 adds to this later
            db.session.commit()

            _emit('listed', total=len(names), bytes_available=bytes_available)

            # --- fan-out clients, detached from the account ----------------
            clients = []
            for _i in range(ADVISOR_CLIENT_POOL):
                client = WaasClient.from_account(account)
                client._account = None
                clients.append(client)
            lease = ClientLease(clients)

            measures = {name: dict(bandwidth.get(name) or {}) for name in names}
            progress = {'done': 0, 'total': len(names)}

            def _tick(app_name=None):
                """Progress from inside a greenlet: emit, touch no ORM.

                `scan` is expired after every commit, so assigning to it here
                triggers a lazy reload, which reaches for `current_app` — and
                greenlets do not inherit the app context. The first live run
                died exactly that way, and because the failed flush poisoned
                the session, the error handler could not write a terminal
                status either. Counters live in a plain dict and are written
                back in the parent context between stages.
                """
                progress['done'] += 1
                _emit('count_done', done=progress['done'],
                      total=progress['total'], app=app_name)

            # --- stage 1: volume ------------------------------------------
            def _volume(name):
                with lease.borrow() as client:
                    value, error = _advisor_count(client, name, window,
                                                  sig.TOTAL_FILTER)
                measures[name]['requests'] = value
                if error:
                    measures[name]['error'] = error
                _tick(name)

            run_in_pool([lambda n=n: _volume(n) for n in names],
                        ADVISOR_VOLUME_BUDGET, pool_size=ADVISOR_POOL_SIZE)
            scan.counts_done = progress['done']
            db.session.commit()

            # --- stage 2: composition, only above the floor ---------------
            busy = [name for name in names
                    if sig.above_floor(measures[name],
                                       bytes_available=bytes_available)]
            progress['total'] = len(names) + len(busy) * sig.SIGNAL_COUNT
            scan.counts_total = progress['total']
            db.session.commit()
            _emit('stage2', apps=len(busy), total=progress['total'])

            def _signal(name, key, fields):
                with lease.borrow() as client:
                    value, error = _advisor_count(client, name, window, fields)
                measures[name][key] = value
                if error:
                    measures[name].setdefault('signal_errors', {})[key] = error
                _tick(name)

            jobs = [lambda n=n, k=k, f=f: _signal(n, k, f)
                    for n in busy
                    for k, f in sig.COUNT_FILTERS.items()]
            run_in_pool(jobs, ADVISOR_SIGNAL_BUDGET, pool_size=ADVISOR_POOL_SIZE)

            # --- score -----------------------------------------------------
            document = report_builder.build(measures, {
                'account_name': account.account_name,
                'window_days': scan.window_days,
                'bytes_available': bytes_available,
                'bytes_error': bytes_error,
            })

            scan.facts = measures
            scan.result = document
            scan.counts_done = progress['done']
            scan.status = TrafficAdvisorScan.STATUS_COMPLETE
            scan.completed_at = datetime.utcnow()
            db.session.commit()

            _emit('completed', redirect_url=f'/traffic/advisor/{scan_id}/report')

        except Exception as e:  # noqa: BLE001 — terminal-state guarantee
            logger.error('run_traffic_advisor_scan error: %s', traceback.format_exc())
            # A failed flush leaves the session unusable, so the terminal
            # status could not be written without this — the row would stay
            # in 'scanning' forever and the watch page would spin.
            db.session.rollback()
            scan = db.session.get(TrafficAdvisorScan, scan_id)
            if scan is not None:
                scan.status = TrafficAdvisorScan.STATUS_ERROR
                scan.error_message = str(e)
                scan.completed_at = datetime.utcnow()
                db.session.commit()
            _emit('error', reason=str(e))

        finally:
            clear_join_signal(session_id)
