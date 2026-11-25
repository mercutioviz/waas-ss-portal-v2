"""The identity the portal presents when probing a customer's own server.

This is not a cosmetic string. A WaaS Bot Mitigation rule matching it, plus
the portal's egress address, is what keeps the probes out of an unclassified
BotDB category whose follow-up action is a CAPTCHA.
"""
import gevent
import gevent.pool

from app.logpull.crawlers import classify_ua, looks_like_crawler
from app.probe_identity import DEFAULT_USER_AGENT, probe_user_agent


class TestTheDefault:
    def test_the_literal_is_pinned(self):
        """A WaaS bot rule in a customer's account matches this byte for byte.
        Changing it must be a deliberate edit here, not a side effect."""
        assert DEFAULT_USER_AGENT == 'WaaS Support Portal Agent'

    def test_it_carries_no_version_number(self):
        """A `v2.0` suffix would bump the portal out of its own allow-list on
        the next release — silently, surfacing weeks later as a confusing
        analysis result rather than a failed deploy."""
        assert 'v2' not in DEFAULT_USER_AGENT
        assert not any(ch.isdigit() for ch in DEFAULT_USER_AGENT)

    def test_it_does_not_impersonate_a_browser(self):
        assert 'Mozilla' not in DEFAULT_USER_AGENT
        assert 'Chrome' not in DEFAULT_USER_AGENT


class TestResolution:
    def test_outside_an_app_context_it_falls_back(self):
        """Probe modules are unit-tested with no app at all."""
        assert probe_user_agent() == DEFAULT_USER_AGENT

    def test_inside_an_app_context_with_nothing_configured(self, app):
        with app.app_context():
            assert probe_user_agent() == DEFAULT_USER_AGENT

    def test_a_configured_override_wins(self, app):
        app.config['PROBE_USER_AGENT'] = 'Acme-Probe'
        with app.app_context():
            assert probe_user_agent() == 'Acme-Probe'

    def test_a_blank_override_is_a_misconfiguration_not_an_instruction(self, app):
        """Sending no User-Agent at all is never what was meant."""
        app.config['PROBE_USER_AGENT'] = '   '
        with app.app_context():
            assert probe_user_agent() == DEFAULT_USER_AGENT

    def test_surrounding_whitespace_is_trimmed(self, app):
        """A trailing space in a systemd Environment= line would otherwise
        make the UA stop matching the WaaS rule."""
        app.config['PROBE_USER_AGENT'] = '  Acme-Probe \n'
        with app.app_context():
            assert probe_user_agent() == 'Acme-Probe'


class TestGreenletBoundary:
    def test_a_greenlet_does_not_inherit_the_app_context(self, app):
        """The reason `probe_user_agent()` is called at the boundary and its
        result passed down as a value.

        `subresources.fetch_all` fans out through a `gevent.pool.Pool`. Flask
        keeps the app context in a ContextVar and a greenlet starts with a
        fresh context, so resolving the UA inside a probe would quietly yield
        the default while the rest of the run used the configured string —
        invisible under default config, and broken only once someone actually
        sets `PROBE_USER_AGENT`.
        """
        app.config['PROBE_USER_AGENT'] = 'Acme-Probe'
        seen = {}

        def inside():
            seen['value'] = probe_user_agent()

        with app.app_context():
            seen['outside'] = probe_user_agent()
            gevent.pool.Pool(1).spawn(inside).join()

        assert seen['outside'] == 'Acme-Probe'
        # Not a bug being asserted — a platform fact being pinned, so that if
        # it ever changes the design comment stops being load-bearing.
        assert seen['value'] == DEFAULT_USER_AGENT


class TestNoModuleReintroducesImpersonation:
    """A browser User-Agent in a probe is how this started.

    The header audit sent a verbatim Chrome string for good-looking reasons —
    it wanted the cache headers a browser receives. The disguise is what got
    it CAPTCHA'd, because a client claiming to be Chrome while fingerprinting
    otherwise is exactly what bot mitigation catches. This guards against the
    same reasoning being applied again in a new probe.
    """

    def _trees(self):
        """Parsed sources, so comments and docstrings cannot trip the guard —
        these modules discuss browser UAs and `current_app` at length."""
        import ast
        import pathlib
        root = pathlib.Path(__file__).resolve().parent.parent / 'app'
        for sub in ('logpull', 'profiler'):
            for path in sorted((root / sub).glob('*.py')):
                yield path.name, ast.parse(path.read_text(encoding='utf-8'))

    def test_no_probe_module_sends_a_browser_ua(self):
        """`crawlers.py` legitimately names browser tokens as data it
        classifies, so this looks only at values assigned to a
        `User-Agent` header key."""
        import ast
        offenders = []
        for name, tree in self._trees():
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict):
                    continue
                for key, value in zip(node.keys, node.values):
                    if not (isinstance(key, ast.Constant)
                            and key.value == 'User-Agent'):
                        continue
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        offenders.append(f'{name}: {value.value[:40]!r}')
        assert not offenders, (
            'User-Agent must come from app.probe_identity, not a literal: '
            + ', '.join(offenders))

    def test_the_probe_modules_do_not_import_flask(self):
        """They must take the UA as a value. A `current_app` lookup inside a
        probe is unreachable from a greenlet — see TestGreenletBoundary."""
        import ast
        offenders = []
        for name, tree in self._trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and (node.module or '').split('.')[0] == 'flask':
                    offenders.append(name)
                elif isinstance(node, ast.Import):
                    offenders += [name for a in node.names
                                  if a.name.split('.')[0] == 'flask']
        assert not offenders, (
            'probe modules must receive the UA, not resolve it: '
            + ', '.join(sorted(set(offenders))))


class TestWeDoNotClassifyOurselves:
    """Our own probe traffic shows up in the customer's logs and gets pulled
    back in by a later log pull. If the UA ever started matching the crawler
    heuristics, the portal would count its own probes as crawler traffic in
    the robots proposal and the abuse analysis.
    """

    def test_the_registry_does_not_know_us(self):
        assert classify_ua(DEFAULT_USER_AGENT) is None

    def test_the_generic_heuristic_does_not_match_us(self):
        """`looks_like_crawler` keys on bot/spider/crawl/scrapy/fetcher.
        'Agent' is deliberately not among them — but nothing else enforces
        that this string stays clear of all five."""
        assert looks_like_crawler(DEFAULT_USER_AGENT) is False
