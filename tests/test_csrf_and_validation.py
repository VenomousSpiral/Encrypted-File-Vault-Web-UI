"""Regression tests for CSRF protection and parent-folder validation.

CSRF enforcement is skipped while app.config['TESTING'] is true (so the rest
of the suite can drive endpoints directly); these tests flip it off to verify
the real behaviour, then restore it.
"""
import io
import zipfile as zfmod


def _set_testing(client, value):
    client.application.config['TESTING'] = value


class TestCSRFProtection:
    """State-changing requests must carry the session-bound CSRF token."""

    def test_post_without_token_rejected(self, e2e_client):
        c = e2e_client
        _set_testing(c, False)
        try:
            r = c.post('/api/mkdir', json={'name': 'evil'})  # no X-CSRF-Token
            assert r.status_code == 403, f'expected 403, got {r.status_code}'
            assert 'CSRF' in (r.get_json() or {}).get('error', '')
        finally:
            _set_testing(c, True)

    def test_post_with_wrong_token_rejected(self, e2e_client):
        c = e2e_client
        _set_testing(c, False)
        try:
            r = c.post('/api/mkdir', json={'name': 'evil'},
                       headers={'X-CSRF-Token': 'deadbeef' * 8})
            assert r.status_code == 403
        finally:
            _set_testing(c, True)

    def test_post_with_valid_token_allowed(self, e2e_client):
        c = e2e_client
        with c.session_transaction() as sess:
            token = sess.get('csrf_token', '')
        assert token, 'page renders should have seeded a csrf token in session'

        _set_testing(c, False)
        try:
            r = c.post('/api/mkdir', json={'name': 'good-folder'},
                       headers={'X-CSRF-Token': token})
            assert r.status_code == 200, f'{r.status_code}: {r.data!r}'
        finally:
            _set_testing(c, True)

    def test_form_field_token_accepted_on_login(self):
        """Plain HTML <form> posts carry the token as a hidden field."""
        import tempfile
        from tests.conftest import make_test_client
        c = make_test_client(tempfile.mkdtemp(prefix='vault_csrf_'))
        # Fresh client, not yet logged in: render login page to seed session.
        c.get('/login')
        with c.session_transaction() as sess:
            token = sess['csrf_token']
        _set_testing(c, False)
        try:
            r = c.post('/login', data={
                'username': 'testuser',
                'password': 'correcthorsebatterystaple',
                '_csrf_token': token,
            })
            assert r.status_code != 403, 'valid form-field token must pass CSRF'
        finally:
            _set_testing(c, True)

    def test_safe_methods_never_checked(self, e2e_client):
        c = e2e_client
        _set_testing(c, False)
        try:
            r = c.get('/explorer')
            assert r.status_code in (200, 302), 'GET must not require CSRF token'
        finally:
            _set_testing(c, True)


class TestParentValidation:
    """mkdir/move/upload must reject parents that aren't the user's folders."""

    def test_mkdir_under_nonexistent_parent_rejected(self, e2e_client):
        c = e2e_client
        r = c.post('/api/mkdir', json={'name': 'x', 'parent_id': 999_999})
        assert r.status_code == 400
        assert 'folder' in (r.get_json() or {}).get('error', '').lower()

    def test_move_into_nonexistent_parent_rejected(self, e2e_client):
        c = e2e_client
        mk = c.post('/api/mkdir', json={'name': 'src'})
        fid = mk.get_json()['id']
        r = c.post('/api/move', json={'id': fid, 'parent_id': 999_999})
        assert r.status_code == 400

    def test_folder_cycle_move_rejected(self, e2e_client):
        c = e2e_client
        d1 = c.post('/api/mkdir', json={'name': 'd1'}).get_json()['id']
        d2 = c.post('/api/mkdir', json={'name': 'd2', 'parent_id': d1}).get_json()['id']
        # moving d1 under its own child d2 would detach the subtree → reject
        r = c.post('/api/move', json={'id': d1, 'parent_id': d2})
        assert r.status_code == 400
        # …and into itself likewise
        r = c.post('/api/move', json={'id': d1, 'parent_id': d1})
        assert r.status_code == 400

    def test_upload_into_foreign_or_missing_parent_rejected(self, e2e_client):
        c = e2e_client
        buf = io.BytesIO()
        with zfmod.ZipFile(buf, 'w') as zf:
            zf.writestr('a.txt', b'hello')
        r = c.post('/api/upload', data={
            'file': (io.BytesIO(buf.getvalue()), 'a.cbz'),
            'parent_id': '999999',
        }, content_type='multipart/form-data')
        assert r.status_code == 400

    def test_valid_nested_move_still_works(self, e2e_client):
        c = e2e_client
        d1 = c.post('/api/mkdir', json={'name': 'a'}).get_json()['id']
        f = c.post('/api/create-text', json={
            'name': 'note.txt', 'parent_id': None}).get_json()
        r = c.post('/api/move', json={'id': f['id'], 'parent_id': d1})
        assert r.status_code == 200
