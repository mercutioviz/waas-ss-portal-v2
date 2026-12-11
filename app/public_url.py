"""Keeping the portal's own URLs on the hostname the visitor actually used.

The WaaS edge rewrites the Host header: a request a user sends to
`ssportal.waaslab.com` arrives at this origin as `Host: portal.waaslab.com`.
Anything that builds an absolute URL from the incoming Host therefore names
`portal.waaslab.com` — and that name resolves to **this origin directly**,
not to the edge. A browser that follows such a URL leaves the WaaS-protected
path for the rest of its session: no WAF, no bot mitigation, no rate limiting,
and a certificate that does not cover the name.

Two places built absolute URLs that way, both found from one symptom — typing
`/traffic/advisor` without its trailing slash:

1. **Werkzeug's canonical-slash redirect.** Every blueprint index is registered
   at `/` under a `url_prefix`, so the un-slashed form is not a route and
   Werkzeug answers 308 with an *absolute* `Location` built from the Host
   header. All ten blueprints do this; `/traffic/advisor` is simply where it
   was noticed.

2. **The password-reset link** (`url_for(..., _external=True)` with
   `SERVER_NAME` unset), which bakes the rewritten host into an email that
   outlives the request.

The fix for (1) is to make `Location` relative whenever it points at the host
the request already came in on: a relative `Location` is resolved by the
browser against the hostname *it* used, so it is correct no matter what any
proxy in front rewrote. The fix for (2) is to name the public hostname
explicitly, because there is no request for the email to be relative to.

Do **not** reach for Flask's `SERVER_NAME` to solve either. Setting it makes
Flask refuse every request whose Host does not match — and the Host arriving
here is the rewritten one, so it would take the portal down.

This module is deliberately free of Flask imports so both rules can be tested
as plain functions.
"""
from urllib.parse import urlsplit, urlunsplit


def relative_location(location, request_host):
    """Rewrite an absolute `Location` to a path, when it names `request_host`.

    Returns the replacement, or None to leave the header alone. None is
    returned for three distinct reasons, all of which must stay untouched:

    - the header is already relative, so there is nothing to strip;
    - it names a *different* host, which is a genuine cross-host redirect and
      rewriting it would send the browser to the wrong place entirely;
    - its path begins with `//`, which a browser reads as a protocol-relative
      *authority*. Stripping the scheme and host off `https://host//evil.com`
      would yield `//evil.com` — an open redirect manufactured by the very
      code meant to prevent one.
    """
    if not location:
        return None
    parts = urlsplit(location)
    if not parts.netloc:
        return None
    if parts.netloc.lower() != (request_host or '').lower():
        return None
    path = parts.path or '/'
    if path.startswith('//'):
        return None
    return urlunsplit(('', '', path, parts.query, parts.fragment))


def join_public(base, path):
    """Join a configured public base URL to an app-relative path.

    Returns None when no base is configured, so the caller can fall back
    rather than silently emitting a half-formed URL.
    """
    if not base or not path:
        return None
    return base.rstrip('/') + (path if path.startswith('/') else '/' + path)
