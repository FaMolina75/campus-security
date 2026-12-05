"""Bloqueo distribuido, desbloqueo y auditoría atómica contra MySQL LOCAL efímero."""
import os
import unittest
from unittest.mock import patch
from datetime import timedelta
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import test_campus_mysql as fixtures
from backend import app as core


@unittest.skipUnless(fixtures.PORT,'Requiere MySQL local aislado')
class SecurityMysqlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.preparar()
    def setUp(self):
        fixtures.fixtures();core.app.config['TESTING']=True;core.limiter.enabled=False
        self.db=patch.object(core,'conectar_db',side_effect=fixtures.conectar);self.db.start()
        self.recaptcha=patch.object(core,'verificar_recaptcha',return_value=True);self.recaptcha.start()
        self.client,self.headers=self.new_client()
    def tearDown(self):self.recaptcha.stop();self.db.stop()
    def new_client(self):
        client=core.app.test_client()
        return client,{'X-CSRF-Token':client.get('/api/auth/csrf').json['csrf_token']}
    def query(self,sql,params=()):
        conn=fixtures.conectar();c=conn.cursor(dictionary=True,buffered=True);c.execute(sql,params)
        result=c.fetchall() if c.with_rows else [];conn.commit();c.close();conn.close();return result
    def login(self,password='wrong',email='test30@example.com',client=None,headers=None):
        return (client or self.client).post('/api/auth/login',json={'correo':email,'password':password,'recaptcha_token':'isolated-test'},headers=headers or self.headers)
    def user(self):return self.query('SELECT bloqueado,intentos_fallidos FROM usuarios WHERE id_usuario=30')[0]
    def admin(self):
        client,headers=self.new_client()
        r=self.login('Synthetic-test-password-2026','test1@example.com',client,headers)
        self.assertEqual(r.status_code,200,r.json)
        return client,{'X-CSRF-Token':client.get('/api/auth/csrf').json['csrf_token']}
    def test_third_failure_locks_until_admin_and_revokes_existing_sessions(self):
        self.assertEqual(self.login('Synthetic-test-password-2026').status_code,200)
        self.headers={'X-CSRF-Token':self.client.get('/api/auth/csrf').json['csrf_token']}
        self.assertEqual([self.login().status_code for _ in range(3)],[401,401,403])
        self.assertEqual(self.user(),{'bloqueado':1,'intentos_fallidos':3})
        self.assertEqual(self.login('Synthetic-test-password-2026').status_code,403)
        self.assertTrue(all(r['revocada'] for r in self.query('SELECT revocada FROM sesiones_usuario WHERE id_usuario=30')))
        self.assertEqual(self.client.get('/api/auth/me').status_code,401)
        events=self.query("SELECT accion FROM auditoria_operaciones WHERE accion='BLOQUEO_TRES_FALLOS'")
        self.assertEqual(len(events),1)
    def test_sql_payload_is_data_not_a_login_or_database_change(self):
        before = self.query('SELECT COUNT(*) AS n FROM usuarios')[0]['n']
        # reCAPTCHA está simulado solo en este proceso aislado; MySQL es real.
        r = self.login(password="' OR '1'='1", email="nobody'OR'1'='1@example.com")
        self.assertEqual(r.status_code, 401, r.json)
        self.assertEqual(self.client.get('/api/auth/me').status_code, 401)
        self.assertEqual(self.query('SELECT COUNT(*) AS n FROM usuarios')[0]['n'], before)
        self.assertEqual(self.query('SELECT id_sesion FROM sesiones_usuario'), [])

    def test_success_resets_only_consecutive_failures(self):
        self.login();self.login();self.assertEqual(self.user()['intentos_fallidos'],2)
        self.assertEqual(self.login('Synthetic-test-password-2026').status_code,200)
        self.assertEqual(self.user()['intentos_fallidos'],0)
        self.headers={'X-CSRF-Token':self.client.get('/api/auth/csrf').json['csrf_token']}
        self.assertEqual(self.login().status_code,401)
        self.assertEqual(self.user(),{'bloqueado':0,'intentos_fallidos':1})
    def test_invalid_captcha_does_not_count(self):
        with patch.object(core,'verificar_recaptcha',return_value=False):
            for _ in range(4):self.assertEqual(self.login().status_code,403)
        self.assertEqual(self.user(),{'bloqueado':0,'intentos_fallidos':0})
    def test_three_concurrent_failures_lock_exactly_once(self):
        barrier=Barrier(3)
        def fail(_):
            client,headers=self.new_client();barrier.wait(timeout=10)
            return self.login(client=client,headers=headers).status_code
        with ThreadPoolExecutor(max_workers=3) as pool:codes=list(pool.map(fail,range(3)))
        self.assertEqual(sorted(codes),[401,401,403]);self.assertEqual(self.user()['intentos_fallidos'],3)
        self.assertEqual(len(self.query("SELECT id_auditoria FROM auditoria_operaciones WHERE accion='BLOQUEO_TRES_FALLOS'")),1)
    def test_admin_unlock_clears_counter_and_allows_login(self):
        for _ in range(3):self.login()
        client,headers=self.admin()
        r=client.put('/api/admin/usuarios/30/bloquear',json={'motivo':'Desbloqueo de prueba aislada'},headers=headers)
        self.assertEqual(r.status_code,200,r.json);self.assertEqual(self.user(),{'bloqueado':0,'intentos_fallidos':0})
        self.assertEqual(self.login('Synthetic-test-password-2026').status_code,200)
    def test_audit_failure_rolls_back_successful_login_and_session(self):
        self.login();self.login()
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')):
            self.assertEqual(self.login('Synthetic-test-password-2026').status_code,500)
        self.assertEqual(self.query('SELECT id_sesion FROM sesiones_usuario'),[])
        self.assertEqual(self.user()['intentos_fallidos'],2)
    def test_audit_failure_rolls_back_third_failure_lock(self):
        self.login();self.login()
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')):
            self.assertEqual(self.login().status_code,500)
        self.assertEqual(self.user(),{'bloqueado':0,'intentos_fallidos':2})
    def test_creation_and_audit_failure_roll_back_together(self):
        client,headers=self.admin()
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')):
            r=client.post('/api/admin/carreras',json={'clave':'ROLLBACK','nombre':'Prueba','duracion_semestres':4,'creditos_totales':100},headers=headers)
        self.assertEqual(r.status_code,500)
        self.assertEqual(self.query("SELECT * FROM carreras WHERE clave='ROLLBACK'"),[])
    def test_ticket_is_not_saved_or_sent_when_audit_fails(self):
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')),patch.object(core,'enviar_correo') as send:
            r=self.client.post('/api/soporte/enviar',headers=self.headers,json={'nombre':'Prueba aislada','correo':'synthetic@example.com','asunto':'Otro','mensaje':'Mensaje de prueba ficticio'})
        self.assertEqual(r.status_code,500);send.assert_not_called()
        self.assertEqual(self.query('SELECT * FROM tickets_soporte'),[])
    def test_password_recovery_does_not_unlock_blocked_account(self):
        for _ in range(3):self.login()
        with patch.object(core.secrets,'choice',return_value='1'),patch.object(core,'enviar_correo',return_value=True):
            r=self.client.post('/api/auth/recuperar-solicitar',headers=self.headers,json={'correo':'test30@example.com','recaptcha_token':'isolated-test'})
        self.assertEqual(r.status_code,200,r.json)
        r=self.client.post('/api/auth/recuperar-cambiar',headers=self.headers,json={'correo':'test30@example.com','token':'111111','nueva_password':'Changed-synthetic-password'})
        self.assertEqual(r.status_code,200,r.json)
        self.assertEqual(self.login('Changed-synthetic-password').status_code,403)
    def test_recovery_audit_failure_preserves_previous_token(self):
        self.query("INSERT INTO tokens_recuperacion(id_usuario,token_hash,intentos,usado,fecha_expiracion) VALUES (30,'synthetic-old',0,0,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE))")
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')),patch.object(core,'enviar_correo') as send:
            r=self.client.post('/api/auth/recuperar-solicitar',headers=self.headers,json={'correo':'test30@example.com','recaptcha_token':'isolated-test'})
        self.assertEqual(r.status_code,500);send.assert_not_called()
        self.assertEqual(self.query('SELECT token_hash,usado FROM tokens_recuperacion'),[{'token_hash':'synthetic-old','usado':0}])
    def test_verification_audit_failure_does_not_verify_or_consume(self):
        self.query('UPDATE usuarios SET correo_verificado=0 WHERE id_usuario=30')
        code=core.hash_verificacion_correo(30,'123456')
        self.query('INSERT INTO verificaciones_correo(id_usuario,codigo_hash,intentos,usado,fecha_expiracion) VALUES (30,%s,0,0,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE))',(code,))
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')):
            r=self.client.post('/api/auth/verificacion-confirmar',headers=self.headers,json={'correo':'test30@example.com','codigo':'123456'})
        self.assertEqual(r.status_code,500)
        self.assertEqual(self.query('SELECT correo_verificado FROM usuarios WHERE id_usuario=30')[0]['correo_verificado'],0)
        self.assertEqual(self.query('SELECT usado FROM verificaciones_correo')[0]['usado'],0)
    def test_logout_revocation_and_audit_are_atomic(self):
        self.assertEqual(self.login('Synthetic-test-password-2026').status_code,200)
        headers={'X-CSRF-Token':self.client.get('/api/auth/csrf').json['csrf_token']}
        with patch.object(core,'auditar',side_effect=RuntimeError('synthetic audit failure')):
            r=self.client.post('/api/auth/logout',headers=headers,json={})
        self.assertEqual(r.status_code,500)
        self.assertEqual(self.query('SELECT revocada FROM sesiones_usuario')[0]['revocada'],0)
        self.assertEqual(self.client.post('/api/auth/logout',headers=headers,json={}).status_code,200)
        self.assertEqual(self.query('SELECT revocada FROM sesiones_usuario')[0]['revocada'],1)
