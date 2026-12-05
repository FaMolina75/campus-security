"""Regresiones de HTTP y política CSP, sin proveedores externos."""
import os
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
os.environ.setdefault('APP_ENV','development')
os.environ.setdefault('SECRET_KEY','isolated-security-hardening-test-key')
from backend import app as core
ROOT=Path(__file__).resolve().parents[1]


class SecurityHttpTests(unittest.TestCase):
    def setUp(self):
        core.app.config['TESTING']=True
        self.client=core.app.test_client()
        self.headers={'X-CSRF-Token':self.client.get('/api/auth/csrf').json['csrf_token']}
    def test_oversized_authenticated_form_is_413_not_500(self):
        r=self.client.post('/api/auth/login',headers=self.headers,data=b'{"body":"'+b'a'*(1024*1024)+b'"}',content_type='application/json')
        self.assertEqual(r.status_code,413)
        self.assertIn('1 MB',r.json['error'])
    def test_retry_after_is_returned_without_tuple_attribute_error(self):
        with core.app.test_request_context('/api/auth/login'):
            e=MagicMock();e.retry_after=30
            response,status=core.error_429(e)
            self.assertEqual(status,429);self.assertEqual(response.headers['Retry-After'],'30')
    def test_audit_failure_is_never_swallowed(self):
        with core.app.test_request_context('/api/auth/login'),patch.object(core,'ejecutar',side_effect=RuntimeError('synthetic')):
            with self.assertRaises(RuntimeError):core.auditar('TEST','synthetic')
    def test_invalid_captcha_does_not_open_lockout_transaction(self):
        with patch.object(core,'consultar_uno',return_value=None),patch.object(core,'verificar_recaptcha',return_value=False),patch.object(core,'registrar_acceso'),patch.object(core,'db_cursor') as tx:
            r=self.client.post('/api/auth/login',json={'correo':'synthetic@example.com','password':'wrong'},headers=self.headers)
        self.assertEqual(r.status_code,403);tx.assert_not_called()


class BrowserPolicyTests(unittest.TestCase):
    def test_login_and_legacy_admin_have_no_inline_executable_or_styles(self):
        for file,script in [('index.html','login.js'),('dashboards/admin/index.html','admin.js')]:
            html=(ROOT/'frontend'/file).read_text()
            self.assertIn('/assets/'+script,html)
            self.assertNotRegex(html,r'<script\s*>')
            self.assertNotRegex(html,r'<style\s*>')
            self.assertNotRegex(html,r'\sstyle\s*=')
            self.assertNotRegex(html,r'\son[a-z]+\s*=')
    def test_all_executable_dependencies_except_google_are_local(self):
        for file in ['index.html','dashboards/admin/index.html','academico.html']:
            html=(ROOT/'frontend'/file).read_text()
            for src in re.findall(r'<script[^>]*src="([^"]+)"',html):
                self.assertTrue(src.startswith('/assets/') or src=='https://www.google.com/recaptcha/api.js?render=explicit',src)
    def test_strict_global_policy_allows_recaptcha_without_unsafe_inline(self):
        config=json.loads((ROOT/'frontend/vercel.json').read_text())
        policies=[h['value'] for rule in config['headers'] for h in rule['headers'] if h['key']=='Content-Security-Policy']
        for policy in policies:
            self.assertIn("script-src 'self'",policy)
            self.assertIn("style-src 'self'",policy)
            self.assertNotIn('unsafe-inline',policy);self.assertNotIn('unsafe-eval',policy)
        self.assertIn('https://www.google.com/recaptcha/',policies[0])
        self.assertIn('https://www.gstatic.com/recaptcha/',policies[0])
    def test_vendor_files_match_recorded_checksums(self):
        import hashlib
        base=ROOT/'frontend/assets/vendor'
        for file,metadata in json.loads((base/'manifest.json').read_text()).items():
            self.assertEqual(hashlib.sha256((base/file).read_bytes()).hexdigest(),metadata['sha256'],file)
