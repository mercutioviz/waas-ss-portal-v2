"""Gunicorn production configuration."""

import os

# --- Scheduler ownership ---------------------------------------------------
# With preload_app below, create_app() runs in the *arbiter*, before fork. The
# gevent worker class monkey-patches threading first, so APScheduler's
# background thread is a greenlet -- which fork copies into the worker, live.
# Before this flag existed, that left a running scheduler in both processes and
# every job fired twice (confirmed 2026-12-17: run_due_comparisons 70/70,
# run_reports 23/23, capture_security_metrics 6/6 per PID over six hours).
#
# So the arbiter only registers the jobs; post_worker_init below starts them in
# the worker. gunicorn loads this file in BaseApplication.__init__, well before
# it preloads the app in Arbiter.setup, so create_app() sees the flag.
#
# This assumes workers = 1 (it is, below, and a test pins it): the hook runs per
# worker, so raising the worker count would put a scheduler in each one and
# bring the double-run back N-fold. Going multi-worker needs a shared job store
# or a single designated scheduler process.
os.environ['WAAS_SCHEDULER_DEFERRED'] = '1'


def post_worker_init(worker):
    """Start the scheduler in the worker, once it is safe to spawn greenlets.

    Deliberately not post_fork: gunicorn calls that *before*
    GeventWorker.init_process() runs hub.reinit(), so a greenlet spawned there
    would attach to the stale pre-fork hub. post_worker_init runs at the end of
    init_process(), after the hub has been re-created.
    """
    from app import start_scheduler_in_worker

    if start_scheduler_in_worker():
        worker.log.info('APScheduler started in worker pid %s', os.getpid())
    else:
        worker.log.info('APScheduler not started in worker pid %s '
                        '(already running or no jobs registered)', os.getpid())


# Server socket
bind = 'unix:/home/admin/waas-ss-portal-v2/waas-portal-v2.sock'

# Worker processes
# Single worker required for Flask-SocketIO without a message queue (Redis).
# Gevent handles concurrency via greenlets, so one worker is sufficient.
worker_class = 'geventwebsocket.gunicorn.workers.GeventWebSocketWorker'
workers = 1

preload_app = True

# Timeouts
timeout = 120
graceful_timeout = 30
keepalive = 5

# Logging
accesslog = 'logs/gunicorn-access.log'
errorlog = 'logs/gunicorn-error.log'
loglevel = 'info'

# Process naming
proc_name = 'waas-portal-v2'

# Security
limit_request_line = 8190
limit_request_fields = 100
