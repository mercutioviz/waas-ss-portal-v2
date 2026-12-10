"""Smoke tests — verify the app factory produces a runnable Flask app and
that the auth boundary behaves as expected. These are the first tests in the
v2 tree; adding a real feature should extend this file (or split it) rather
than delete these."""


def test_app_factory_produces_testing_app(app):
    assert app.testing is True
    assert 'sqlite' in app.config['SQLALCHEMY_DATABASE_URI']


def test_login_page_renders(client):
    resp = client.get('/auth/login')
    assert resp.status_code == 200
    assert b'<form' in resp.data


def test_dashboard_requires_auth(client):
    resp = client.get('/dashboard', follow_redirects=False)
    assert resp.status_code == 302
    assert '/auth/login' in resp.headers.get('Location', '')


def test_version_comes_from_the_version_file():
    """config.VERSION is read from the VERSION file at the repo root, so a
    release bump only has to touch that file."""
    from pathlib import Path

    import config

    version_file = Path(config.basedir) / 'VERSION'
    assert config.VERSION == version_file.read_text(encoding='utf-8').strip()
    assert config.VERSION != '0.0.0-unknown'


def test_missing_version_file_does_not_raise(tmp_path, monkeypatch):
    """A half-finished deploy shows a placeholder rather than failing to boot."""
    import config

    monkeypatch.setattr(config, 'basedir', str(tmp_path))
    assert config._read_version() == '0.0.0-unknown'

    (tmp_path / 'VERSION').write_text('   \n', encoding='utf-8')
    assert config._read_version() == '0.0.0-unknown'
