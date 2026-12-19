"""Secret scrubbing for appliance config exports.

An appliance export is the most credential-dense file the portal handles. The
scrubber runs at the parser boundary rather than at render time, so these tests
are the only thing standing between a customer's LDAP bind password and our
SQLite file.
"""
from app.migration.scrub import (REDACTED, ScrubReport, is_encrypted_wrapper,
                                 is_secret_key, scrub)


class TestIsSecretKey:
    def test_matches_common_secret_names(self):
        for key in ('password', 'passphrase', 'bind_password', 'key_passphrase',
                    'client_secret', 'auth_token', 'api_token', 'credential',
                    'private_key', 'privatekey', 'shared_key', 'policy_sas_key',
                    'ssl_key', 'key', 'passwords', 'credentials'):
            assert is_secret_key(key), key

    def test_leaves_ordinary_fields_alone(self):
        for key in ('name', 'ip_address', 'port', 'certificate', 'hostname',
                    'keyword', 'keys_per_second', 'comments'):
            assert not is_secret_key(key), key

    def test_normalises_case_and_separator(self):
        """Barracuda mixes `-` and `_`; both normalise to the same name."""
        assert is_secret_key('BIND-PASSWORD')
        assert is_secret_key('SAS_KEY')
        assert is_secret_key('Policy-SAS-Key')

    def test_real_export_settings_are_not_redacted(self):
        """Every one of these was wrongly redacted by the first substring
        matcher, on a real 16MB export. `allow_private_key_export` is the one
        that matters most — it decides the whole certificate story."""
        for key in ('allow_private_key_export', 'assign_associated_key',
                    'cors-allow-credentials', 'credential-authentication-type',
                    'credential-protection-type',
                    'credential-spraying-blocking-threshold',
                    'credential-stuffing-password-field',
                    'credential-stuffing-username-field',
                    'csrf-token-validity', 'number-of-passwords-to-lookup',
                    'password-expired-url', 'token-name', 'token-type'):
            assert not is_secret_key(key), key

    def test_real_export_secrets_are_still_redacted(self):
        for key in ('password', 'secret-key', 'policy-sas-key',
                    'cloud-syslog-token', 'key'):
            assert is_secret_key(key), key


class TestValueTypeGuard:
    def test_booleans_and_numbers_are_never_redacted(self):
        """A secret is not a boolean. Belt-and-braces behind the name rules,
        for flag fields whose names read like credentials."""
        out = scrub({'token': True, 'key': 0, 'secret': 1.5})
        assert out == {'token': True, 'key': 0, 'secret': 1.5}

    def test_string_values_under_the_same_names_are_redacted(self):
        out = scrub({'token': 'abc', 'key': 'xyz'})
        assert out == {'token': REDACTED, 'key': REDACTED}


class TestEncryptedWrapper:
    def test_detects_string_true(self):
        assert is_encrypted_wrapper({'encrypted': 'true', 'value': 'c:abc'})

    def test_detects_boolean_true(self):
        assert is_encrypted_wrapper({'encrypted': True, 'value': 'c:abc'})

    def test_rejects_false_and_other_shapes(self):
        assert not is_encrypted_wrapper({'encrypted': 'false', 'value': 'x'})
        assert not is_encrypted_wrapper({'value': 'x'})
        assert not is_encrypted_wrapper('encrypted')


class TestScrub:
    def test_redacts_secret_named_scalar(self):
        out = scrub({'name': 'svc', 'password': 'hunter2'})
        assert out == {'name': 'svc', 'password': REDACTED}

    def test_redacts_a_list_under_a_secret_key(self):
        """The regression that motivated the branch: recursing into a list
        under a secret-named key copies its leaves out intact."""
        out = scrub({'passwords': ['hunter2', 'swordfish']})
        assert out == {'passwords': REDACTED}
        assert 'hunter2' not in str(out)

    def test_redacts_a_dict_under_a_secret_key(self):
        out = scrub({'credentials': {'user': 'admin', 'pass': 'hunter2'}})
        assert out == {'credentials': REDACTED}
        assert 'hunter2' not in str(out)

    def test_unwraps_encrypted_values_anywhere(self):
        out = scrub({'ordinary_field': {'encrypted': 'true', 'value': 'c:xyz'}})
        assert out['ordinary_field'] == {'encrypted': 'true', 'value': REDACTED}

    def test_encrypted_wrapper_under_secret_key_counts_as_wrapper(self):
        report = ScrubReport()
        scrub({'private_key': {'encrypted': 'true', 'value': 'c:xyz'}}, report)
        assert report.encrypted_wrappers == 1

    def test_preserves_structure_and_ordinary_values(self):
        doc = {'services': [{'name': 'web', 'port': 443, 'tls': True,
                             'servers': [{'ip': '10.0.0.1'}]}]}
        assert scrub(doc) == doc

    def test_recurses_into_nested_objects(self):
        out = scrub({'a': [{'b': {'c': {'token': 'xyz'}}}]})
        assert out['a'][0]['b']['c']['token'] == REDACTED

    def test_handles_scalars_and_none(self):
        assert scrub('plain') == 'plain'
        assert scrub(None) is None
        assert scrub(7) == 7

    def test_keeps_the_key_name(self):
        """Over-redaction must stay visible — the field name is the finding."""
        out = scrub({'bind_password': 'x'})
        assert 'bind_password' in out


class TestScrubReport:
    def test_counts_and_sorts_by_frequency(self):
        report = ScrubReport()
        scrub({'a': {'password': '1'}, 'b': {'password': '2'}, 'c': {'token': '3'}},
              report)
        keys = report.to_dict()['redacted_keys']
        assert keys[0] == {'key': 'password', 'count': 2}
        assert {'key': 'token', 'count': 1} in keys

    def test_total_includes_wrappers(self):
        report = ScrubReport()
        scrub({'password': 'x', 'other': {'encrypted': 'true', 'value': 'c:1'}},
              report)
        assert report.to_dict()['total_redacted'] == 2
