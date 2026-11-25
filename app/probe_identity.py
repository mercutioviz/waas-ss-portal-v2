"""The identity every origin-facing probe presents to a customer's server.

**This string is load-bearing.** WaaS Bot Mitigation fingerprints each client
and matches it against BotDB; a client it cannot place lands in
`Uncategorized:Unclassified`, which on some applications is a blocked category
whose follow-up action is `CHALLENGE WITH CAPTCHA`. The portal is exempted by a
WaaS bot definition that matches this exact User-Agent together with the
portal's egress address. Change the string without updating that rule and the
CAPTCHAs come straight back.

That is why there is no version number in it. A `v2.0` suffix would mean every
release bumped the portal out of its own allow-list, silently, with the
breakage showing up as a confusing analysis result weeks later rather than as a
failed deploy.

The history this replaces: the header audit used to send a verbatim Chrome
string, on the reasoning that a cache-header audit should see what a browser
sees. It worked as a disguise and that was the problem — a client claiming to
be Chrome while fingerprinting as something else is precisely what bot
mitigation exists to catch. Measured on one customer twice, eleven days apart
and byte-identical: baseline probe passes, second request DENYed
(`WEB_SCRAPING_BLOCKED_CATEGORY`), third answered with a CAPTCHA. Two requests
is not a burst, so no amount of pacing avoided it.

One consequence to keep in mind when reading a header audit: the portal no
longer impersonates a browser, so an origin that varies on User-Agent may hand
a real browser different cache headers than the ones reported. The audit
records the UA it used so that stays visible rather than becoming a silent
assumption.
"""
from __future__ import annotations

#: The default identity. Deployments override it with `PROBE_USER_AGENT`;
#: `config.py` deliberately carries no copy of this literal, because it cannot
#: import this module without a circular import and two copies would drift.
DEFAULT_USER_AGENT = 'WaaS Support Portal Agent'


def probe_user_agent():
    """Resolve the configured probe UA. **Call this at an app-context
    boundary and pass the result down** — never from inside a probe.

    The reason is specific and was nearly a silent bug. Flask holds the app
    context in a `ContextVar`, and a gevent greenlet starts with a fresh
    context rather than inheriting its spawner's. `subresources.fetch_all`
    fans its fetches out through a `gevent.pool.Pool`, so a `current_app`
    lookup down there raises `RuntimeError: Working outside of application
    context` and any fallback quietly yields the default — while every other
    probe in the same run used the configured string.

    That failure is invisible under the default configuration and appears
    only once an operator sets `PROBE_USER_AGENT`, which is the one case the
    setting exists for. A plain string crosses a greenlet boundary; a
    ContextVar does not. So the probe modules take a `user_agent` argument
    defaulting to `DEFAULT_USER_AGENT`, and `app/background_tasks.py` calls
    this once per run where the app context is real.
    """
    from flask import current_app, has_app_context

    if has_app_context():
        configured = current_app.config.get('PROBE_USER_AGENT')
        # A blank or whitespace-only override is a misconfiguration, not a
        # request to send no User-Agent at all.
        if configured and configured.strip():
            return configured.strip()
    return DEFAULT_USER_AGENT
