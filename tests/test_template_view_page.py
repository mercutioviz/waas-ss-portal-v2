"""Page-level tests for the template detail view (`/templates/<id>`).

These exist because of a failure that no route test could catch: the diff
preview modal's markup sat between `{% endblock %}` for `content` and
`{% block extra_js %}`, i.e. outside every block. Jinja discards markup a
child template puts outside its blocks, so the modal never reached the
browser while the script that drives it did. Clicking "Preview Changes"
fetched the config fine (200, valid JSON), then threw on a null element
inside the `.then`, and the promise's `.catch` reported it as "Failed to
load application config" — pointing at an API that was working.

The route returned 200 throughout. Only the rendered body shows the bug, so
that is what these assert on.
"""

import json

import pytest

from app.models import ConfigTemplate, User, WaasAccount


@pytest.fixture
def user(app, db):
    u = User(username='view-tester', email='vt@example.com', role='user',
             is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def account(app, db, user):
    acc = WaasAccount(user_id=user.id, account_name='Acme WaaS',
                      is_active=True)
    acc.api_key = 'v4-key'
    db.session.add(acc)
    db.session.commit()
    return acc


@pytest.fixture
def template(app, db, user):
    t = ConfigTemplate(user_id=user.id, name='Baseline Hardening',
                       config_data=json.dumps({'protection_mode': 'block'}))
    db.session.add(t)
    db.session.commit()
    return t


@pytest.fixture
def view_html(client, user, account, template):
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    resp = client.get(f'/templates/{template.id}')
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


class TestDiffPreviewModal:
    """Every element `renderDiff` and the click handler reach for must exist.

    Asserted by id rather than by "a modal renders", because the ids are the
    actual contract between the markup and the script — a lookup that returns
    null is what broke, and it breaks silently.
    """

    @pytest.mark.parametrize('element_id', [
        'diffPreviewModal',  # bootstrap.Modal target
        'diffSummary',
        'diffCurrent',
        'diffTemplate',
    ])
    def test_preview_target_is_rendered(self, view_html, element_id):
        assert f'id="{element_id}"' in view_html

    def test_preview_button_and_script_are_rendered(self, view_html):
        # The other half of the pair: if the script ever stops rendering, the
        # modal assertions above would still pass while the button did nothing.
        assert 'id="previewBtn"' in view_html
        assert 'function renderDiff' in view_html
        assert 'window.TEMPLATE_CONFIG' in view_html
