"""Tests for subresources.discover — HTML → absolute URL list.

The discover pass is where most of the regression risk lives, and _fetch_one
is covered directly via requests_mock since it's a single synchronous call —
that's where cache-header capture lives.

`fetch_all` used to be left to end-to-end verification because it involves
network concurrency. It is covered now, narrowly, because that concurrency is
load-bearing for the User-Agent: it fans out through a `gevent.pool.Pool`, and
greenlets do not inherit the Flask app context. The UA has to be bound at
spawn time on the caller's greenlet, and nothing but a test of the fan-out
itself can prove it was.
"""

import requests_mock

from app.probe_identity import DEFAULT_USER_AGENT
from app.profiler.subresources import _fetch_one, discover, fetch_all


BASE = 'https://acme.example.com/'


def _find(pairs, url):
    for u, k in pairs:
        if u == url:
            return k
    return None


class TestDiscoverBasic:
    def test_finds_script_src(self):
        html = '<script src="/js/app.js"></script>'
        pairs = discover(html, BASE)
        assert (BASE + 'js/app.js', 'script') in pairs

    def test_finds_stylesheet_link(self):
        html = '<link rel="stylesheet" href="/css/main.css">'
        pairs = discover(html, BASE)
        assert _find(pairs, BASE + 'css/main.css') == 'style'

    def test_finds_img_src(self):
        html = '<img src="/img/logo.png">'
        pairs = discover(html, BASE)
        assert _find(pairs, BASE + 'img/logo.png') == 'image'

    def test_finds_iframe_src(self):
        html = '<iframe src="https://player.vimeo.com/video/1"></iframe>'
        pairs = discover(html, BASE)
        assert _find(pairs, 'https://player.vimeo.com/video/1') == 'iframe'


class TestDiscoverEdgeCases:
    def test_srcset_yields_first_url(self):
        html = '<img srcset="/a.png 1x, /b.png 2x">'
        pairs = discover(html, BASE)
        urls = [u for u, _ in pairs]
        assert BASE + 'a.png' in urls
        assert BASE + 'b.png' in urls

    def test_data_src_lazy_loaded(self):
        html = '<img data-src="/lazy.png">'
        pairs = discover(html, BASE)
        assert _find(pairs, BASE + 'lazy.png') == 'image'

    def test_absolute_urls_kept_as_is(self):
        html = '<script src="https://cdn.example.net/js/a.js"></script>'
        pairs = discover(html, BASE)
        assert 'https://cdn.example.net/js/a.js' in [u for u, _ in pairs]

    def test_data_and_javascript_urls_skipped(self):
        html = (
            '<img src="data:image/png;base64,AAA">'
            '<a href="javascript:void(0)"></a>'
            '<img src="blob:1234">'
        )
        pairs = discover(html, BASE)
        assert pairs == []

    def test_dedup_within_html(self):
        html = '<script src="/a.js"></script><script src="/a.js"></script>'
        pairs = discover(html, BASE)
        urls = [u for u, _ in pairs]
        assert urls.count(BASE + 'a.js') == 1

    def test_inline_style_url_extracted(self):
        html = '<style>.hero { background: url("/img/hero.jpg"); }</style>'
        pairs = discover(html, BASE)
        assert BASE + 'img/hero.jpg' in [u for u, _ in pairs]

    def test_empty_html(self):
        assert discover('', BASE) == []
        assert discover(None, BASE) == []


class TestUserAgentAcrossTheGreenletFanOut:
    """The assertion the whole probe-identity design hinges on."""

    def _run(self, **kwargs):
        urls = [(f'{BASE}a{i}.js', 'script') for i in range(4)]
        with requests_mock.Mocker() as m:
            for url, _kind in urls:
                m.head(url, status_code=200)
            fetch_all(urls, 'acme.example.com', budget_seconds=5, **kwargs)
            return [r.headers.get('User-Agent') for r in m.request_history]

    def test_every_fanned_out_request_carries_the_configured_ua(self):
        """Not just the first. A UA resolved inside the greenlet would come
        back as the default here while the caller used the override."""
        sent = self._run(user_agent='Acme-Probe')
        assert len(sent) == 4
        assert set(sent) == {'Acme-Probe'}

    def test_the_default_applies_when_nothing_is_passed(self):
        assert set(self._run()) == {DEFAULT_USER_AGENT}

    def test_no_fanned_out_request_impersonates_a_browser(self):
        assert not any('Mozilla' in (ua or '') for ua in self._run())


class TestFetchOneCacheHeaders:
    def test_the_head_probe_sends_the_given_user_agent(self):
        with requests_mock.Mocker() as m:
            m.head(BASE + 'app.js', status_code=200)
            _fetch_one(BASE + 'app.js', 'script', ('acme', 'example.com'),
                       user_agent='Acme-Probe')
            assert m.request_history[0].headers['User-Agent'] == 'Acme-Probe'

    def test_the_get_fallback_sends_it_too(self):
        """A 405/501 on HEAD retries with GET — easy place to drop the UA."""
        with requests_mock.Mocker() as m:
            m.head(BASE + 'app.js', status_code=405)
            m.get(BASE + 'app.js', status_code=200)
            _fetch_one(BASE + 'app.js', 'script', ('acme', 'example.com'),
                       user_agent='Acme-Probe')
            assert [r.headers['User-Agent'] for r in m.request_history] == \
                ['Acme-Probe', 'Acme-Probe']

    def test_captures_cache_control_and_etag(self):
        with requests_mock.Mocker() as m:
            m.head(BASE + 'app.js', status_code=200, headers={
                'Cache-Control': 'public, max-age=3600', 'ETag': '"abc"',
            })
            hit = _fetch_one(BASE + 'app.js', 'script', ('acme', 'example.com'))
        assert hit.cache_control == 'public, max-age=3600'
        assert hit.etag is True
        assert hit.max_age == 3600

    def test_absent_cache_headers_leave_fields_unset(self):
        with requests_mock.Mocker() as m:
            m.head(BASE + 'app.js', status_code=200)
            hit = _fetch_one(BASE + 'app.js', 'script', ('acme', 'example.com'))
        assert hit.cache_control is None
        assert hit.etag is False
        assert hit.max_age is None
