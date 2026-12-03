"""Permisos y validación HTTP aislados, sin TiDB ni proveedores externos."""
import os
import unittest
from unittest.mock import patch
from decimal import Decimal
os.environ.setdefault('APP_ENV','development')
os.environ.setdefault('SECRET_KEY','test-only-secret-for-campus-http')
from backend import app as core
from backend.academico import nota_valida


class CampusHttpTests(unittest.TestCase):
    def setUp(self):
        core.app.config['TESTING']=True
        self.client=core.app.test_client()
        self.headers={'X-CSRF-Token':self.client.get('/api/auth/csrf').json['csrf_token']}

    def test_notes_reject_nonfinite_booleans_and_extra_precision(self):
        for v in [None,True,False,'NaN','Infinity','-1','100.01','1.001',{},[]]:
            with self.subTest(v=v): self.assertIsNone(nota_valida(v))
        self.assertEqual(nota_valida('70.25'),Decimal('70.25'))
        self.assertEqual(nota_valida(0),Decimal('0.00'))

    def test_anonymous_cannot_read_any_academic_resource(self):
        with patch.object(core,'cargar_usuario_sesion',return_value=None):
            for path in ['/campus/mi-expediente','/campus/alumnos','/campus/alumnos/30','/campus/grupos','/campus/grupos/40','/campus/grupos/40/calificaciones.xlsx','/campus/admin/usuarios']:
                self.assertEqual(self.client.get('/api'+path).status_code,401,path)

    def test_student_cannot_read_staff_lists_or_reset_passwords(self):
        with patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':30,'rol':'alumno'}),patch.object(core,'consultar_uno') as db:
            for path in ['/campus/alumnos','/campus/alumnos/31','/campus/grupos','/campus/grupos/40','/campus/grupos/40/calificaciones.xlsx','/campus/admin/usuarios']:
                self.assertEqual(self.client.get('/api'+path).status_code,403,path)
            self.assertEqual(self.client.post('/api/campus/admin/usuarios/1/restablecer-password',json={},headers=self.headers).status_code,403)
            db.assert_not_called()

    def test_writes_require_csrf(self):
        with patch.object(core,'cargar_usuario_sesion') as session:
            self.assertEqual(self.client.put('/api/campus/grupos/1/calificaciones',json={}).status_code,403)
            self.assertEqual(self.client.put('/api/campus/alumnos/1/estado',json={}).status_code,403)
            session.assert_not_called()

    def test_teacher_cannot_modify_students_or_reset_passwords(self):
        u={'id_usuario':20,'rol':'profesor'}
        with patch.object(core,'cargar_usuario_sesion',return_value=u):
            self.assertEqual(self.client.put('/api/campus/alumnos/30/estado',json={'estado':'Baja definitiva'},headers=self.headers).status_code,403)
            self.assertEqual(self.client.post('/api/campus/admin/usuarios/30/restablecer-password',json={},headers=self.headers).status_code,403)

    def test_temporary_password_blocks_resources_but_allows_me(self):
        u={'id_usuario':20,'rol':'profesor','cambio_obligatorio':1}
        with patch.object(core,'cargar_usuario_sesion',return_value=u),patch.object(core,'consultar_todos') as db:
            r=self.client.get('/api/campus/grupos')
            self.assertEqual(r.status_code,403);self.assertTrue(r.json['cambio_obligatorio'])
            self.assertEqual(self.client.get('/api/auth/me').status_code,200)
            db.assert_not_called()

    def test_invalid_notes_never_open_a_transaction(self):
        u={'id_usuario':20,'rol':'profesor'}
        with patch.object(core,'cargar_usuario_sesion',return_value=u),patch.object(core,'db_cursor') as db:
            for nota in [True,'NaN',101,-1,'80.001']:
                r=self.client.put('/api/campus/grupos/40/calificaciones',json={'motivo':'Evaluación inicial','notas':[{'id_kardex':50,'unidad':1,'calificacion':nota}]},headers=self.headers)
                self.assertEqual(r.status_code,400)
            db.assert_not_called()

    def test_cross_group_read_checks_teacher_ownership(self):
        captured={}
        def query(sql,params): captured.update(sql=sql,params=params);return None
        with patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':20,'rol':'profesor'}),patch.object(core,'consultar_uno',side_effect=query):
            self.assertEqual(self.client.get('/api/campus/grupos/99').status_code,404)
        self.assertIn('gr.id_profesor=%s',captured['sql']);self.assertEqual(captured['params'],(99,20))

    def test_coordinator_scopes_student_to_own_career(self):
        with patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':10,'rol':'coordinadora','id_carrera':1}),patch.object(core,'consultar_uno',return_value=None) as q:
            self.assertEqual(self.client.get('/api/campus/alumnos/99').status_code,404)
        self.assertIn('u.id_carrera=%s',q.call_args.args[0]);self.assertEqual(q.call_args.args[1],(99,1))

    def test_student_identity_comes_from_session(self):
        with patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':30,'rol':'alumno'}),patch.object(core,'consultar_uno',return_value=None) as q:
            self.client.get('/api/campus/mi-expediente?id_usuario=31')
        self.assertEqual(q.call_args.args[1],(30,30))

    def test_legacy_endpoints_cannot_bypass_unit_grading(self):
        with patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':20,'rol':'profesor'}):
            self.assertEqual(self.client.post('/api/profesor/calificar',json={},headers=self.headers).status_code,410)
        with patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':10,'rol':'coordinadora'}):
            self.assertEqual(self.client.post('/api/coordinador/inscribir',json={},headers=self.headers).status_code,410)

class HorarioTests(unittest.TestCase):
    def test_overlap_and_adjacent_times(self):
        from backend.horarios import se_cruzan
        self.assertTrue(se_cruzan('Lunes y Miércoles 07:00 - 09:00','Lun/Mié 08:00-10:00'))
        self.assertFalse(se_cruzan('Lun/Mié 07:00-09:00','Lun/Mié 09:00-11:00'))
        self.assertFalse(se_cruzan('Mar/Jue 07:00-09:00','Lun/Mié 07:00-09:00'))
        self.assertTrue(se_cruzan('Lunes a Viernes 07:00-09:00','Mié 08:00-10:00'))
    def test_unparseable_is_not_assumed_free(self):
        from backend.horarios import interpretar,se_cruzan
        self.assertIsNone(interpretar('Pendiente'))
        self.assertIsNone(interpretar('Lun 25:00-26:00'))
        self.assertIsNone(se_cruzan('Pendiente','Mar 07:00-09:00'))
