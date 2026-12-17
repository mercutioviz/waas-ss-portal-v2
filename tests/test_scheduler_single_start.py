"""The APScheduler must start in exactly one process.

Regression test for the 2026-12-17 finding that every scheduled job ran twice
in production -- once in the gunicorn arbiter, once in the worker.

Cause: ``gunicorn.conf.py`` sets ``preload_app = True``, so ``create_app()``
(and the ``scheduler.start()`` at its end) runs in the *master* before fork.
The gevent worker class monkey-patches ``threading`` before preload, which
makes APScheduler's background thread a greenlet -- and greenlets live in
process memory, so ``fork()`` copies a *live* scheduler into the worker. Both
processes then fired every job. Confirmed at the time by per-PID counts in the
journal: run_due_comparisons 70/70, run_reports 23/23, capture_security_metrics
6/6, each cleanup 1/1.

The fix defers the start: under gunicorn the master only *registers* the jobs,
and the worker starts the scheduler from the ``post_worker_init`` hook. That
hook is the correct one -- gunicorn calls ``post_fork`` *before*
``GeventWorker.init_process()`` runs ``hub.reinit()``, so a greenlet spawned in
``post_fork`` would attach to the stale pre-fork hub. ``post_worker_init`` runs
at the end of ``init_process()``, after the hub has been re-created.
"""
import importlib.util
import os
import sys
from pathlib import Path

import pytest

import app as app_pkg


REPO_ROOT = Path(__file__).resolve().parent.parent
GUNICORN_CONF = REPO_ROOT / 'gunicorn.conf.py'

DEFER_FLAG = 'WAAS_SCHEDULER_DEFERRED'


def load_gunicorn_conf():
    """Execute gunicorn.conf.py the way gunicorn's config loader does."""
    spec = importlib.util.spec_from_file_location(
        'waas_gunicorn_conf_under_test', GUNICORN_CONF
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StubWorkerLog:
    def __init__(self):
        self.messages = []

    def info(self, msg, *args):
        self.messages.append(msg % args if args else msg)


class StubWorker:
    """Minimal stand-in for the gunicorn Worker passed to post_worker_init."""

    def __init__(self):
        self.log = StubWorkerLog()


class StubScheduler:
    """Stand-in for the flask_apscheduler handle."""

    def __init__(self, running=False, has_app=True):
        self.running = running
        self.app = object() if has_app else None
        self.start_calls = 0

    def start(self):
        if self.running:
            raise RuntimeError('Scheduler is already running')
        self.running = True
        self.start_calls += 1


# --- the deferral decision -------------------------------------------------

def test_start_is_deferred_when_flag_set(monkeypatch):
    monkeypatch.setenv(DEFER_FLAG, '1')
    assert app_pkg.scheduler_start_is_deferred() is True


def test_start_is_not_deferred_without_flag(monkeypatch):
    monkeypatch.delenv(DEFER_FLAG, raising=False)
    assert app_pkg.scheduler_start_is_deferred() is False


def test_start_is_not_deferred_for_other_values(monkeypatch):
    """Only an explicit "1" defers, so a stray value can't silently disable
    the scheduler in dev, where nothing would ever start it."""
    monkeypatch.setenv(DEFER_FLAG, '0')
    assert app_pkg.scheduler_start_is_deferred() is False


# --- the gunicorn side of the contract -------------------------------------

def test_gunicorn_conf_sets_the_defer_flag(monkeypatch):
    """The master must set the flag at config-load time.

    gunicorn loads the config file in BaseApplication.__init__ (base.py:27)
    and preloads the app later, in Arbiter.setup (arbiter.py:116), so a flag
    set here is visible to create_app().
    """
    monkeypatch.delenv(DEFER_FLAG, raising=False)
    load_gunicorn_conf()
    assert os.environ.get(DEFER_FLAG) == '1'


def test_gunicorn_conf_still_preloads_with_one_gevent_worker():
    """Pin the settings the fix reasons about; if these change the fix needs
    revisiting (preload is what keeps the single worker's memory down)."""
    conf = load_gunicorn_conf()
    assert conf.preload_app is True
    assert conf.workers == 1
    assert 'gevent' in conf.worker_class.lower()


def test_gunicorn_conf_defines_post_worker_init():
    conf = load_gunicorn_conf()
    assert callable(getattr(conf, 'post_worker_init', None)), (
        'post_worker_init is where the worker starts the scheduler; '
        'post_fork would be too early (runs before gevent hub.reinit)'
    )


def test_gunicorn_conf_does_not_use_post_fork():
    """post_fork runs before GeventWorker.init_process() calls hub.reinit(),
    so a scheduler greenlet spawned there binds to the stale pre-fork hub."""
    conf = load_gunicorn_conf()
    assert getattr(conf, 'post_fork', None) is None


# --- starting in the worker ------------------------------------------------

def test_worker_start_starts_a_registered_scheduler(monkeypatch):
    stub = StubScheduler(running=False)
    monkeypatch.setattr(app_pkg, 'scheduler', stub)
    assert app_pkg.start_scheduler_in_worker() is True
    assert stub.start_calls == 1
    assert stub.running is True


def test_worker_start_is_idempotent(monkeypatch):
    """A second call must not raise -- APScheduler's start() errors if the
    scheduler is already running."""
    stub = StubScheduler(running=True)
    monkeypatch.setattr(app_pkg, 'scheduler', stub)
    assert app_pkg.start_scheduler_in_worker() is False
    assert stub.start_calls == 0


def test_worker_start_noop_when_no_jobs_registered(monkeypatch):
    """If create_app() skipped the scheduler block (TESTING, or the debug
    reloader's first process), there is nothing to start and the hook must
    not blow up the worker boot."""
    stub = StubScheduler(running=False, has_app=False)
    monkeypatch.setattr(app_pkg, 'scheduler', stub)
    assert app_pkg.start_scheduler_in_worker() is False
    assert stub.start_calls == 0


def test_post_worker_init_hook_starts_the_scheduler(monkeypatch):
    """End to end: the hook gunicorn actually calls starts the scheduler."""
    stub = StubScheduler(running=False)
    monkeypatch.setattr(app_pkg, 'scheduler', stub)
    conf = load_gunicorn_conf()
    conf.post_worker_init(StubWorker())
    assert stub.start_calls == 1


def test_post_worker_init_survives_an_unregistered_scheduler(monkeypatch):
    """Worker boot must not fail just because there were no jobs to start."""
    stub = StubScheduler(running=False, has_app=False)
    monkeypatch.setattr(app_pkg, 'scheduler', stub)
    conf = load_gunicorn_conf()
    worker = StubWorker()
    conf.post_worker_init(worker)
    assert stub.start_calls == 0
    assert worker.log.messages
