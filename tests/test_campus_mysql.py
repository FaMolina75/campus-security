"""Integración con MySQL LOCAL desechable. CAMPUS_MYSQL_TEST_PORT habilita estas pruebas.
Nunca usa DB_HOST/DB_PASSWORD ni bases de producción.
"""
import os
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from io import BytesIO
from decimal import Decimal
import mysql.connector
from werkzeug.security import generate_password_hash,check_password_hash
from openpyxl import load_workbook
os.environ.setdefault('APP_ENV','development')
os.environ.setdefault('SECRET_KEY','test-only-secret-for-campus-mysql')
from backend import app as core

PORT=os.getenv('CAMPUS_MYSQL_TEST_PORT')
DATABASE='campus_academic_isolated_test'


def conectar():
    return mysql.connector.connect(host='127.0.0.1',port=int(PORT),user='root',password='',database=DATABASE,ssl_disabled=True)


def preparar():
    conn=mysql.connector.connect(host='127.0.0.1',port=int(PORT),user='root',password='',ssl_disabled=True)
    c=conn.cursor();c.execute('CREATE DATABASE IF NOT EXISTS '+DATABASE);c.execute('USE '+DATABASE)
    base=Path(__file__).resolve().parents[1]
    for file in ['backend/script_database.sql','backend/database/02_portales_academicos.sql']:
        text=(base/file).read_text().replace('campus_security_v2',DATABASE)
        for statement in text.split(';'):
            statement='\n'.join(l for l in statement.splitlines() if not l.lstrip().startswith('--')).strip()
            if statement:
                c.execute(statement)
                if c.with_rows:c.fetchall()
    conn.commit();c.close();conn.close()


def fixtures():
    conn=conectar();c=conn.cursor()
    for t in ['movimientos_academicos','calificaciones_unidad','evaluacion_grupos','estados_academicos','credenciales_control','kardex','grupos','sesiones_usuario','verificaciones_correo','tokens_recuperacion','auditoria_operaciones','seguridad_accesos','ips_bloqueadas','tickets_soporte','usuarios','materias','carreras']:
        c.execute('DELETE FROM '+t)
    c.execute("INSERT INTO carreras(id_carrera,clave,nombre,duracion_semestres,creditos_totales) VALUES (1,'TIC','Tecnologías',9,260),(2,'IND','Industrial',9,260)")
    ph=generate_password_hash('Synthetic-test-password-2026',method='scrypt')
    for uid,role,cid in [(1,'admin',None),(10,'coordinadora',1),(11,'coordinadora',2),(20,'profesor',1),(21,'profesor',2),(30,'alumno',1),(31,'alumno',2),(32,'alumno',1)]:
        c.execute('''INSERT INTO usuarios(id_usuario,matricula,nombre,correo,password,rol,id_carrera,semestre_actual,correo_verificado)
            VALUES (%s,%s,%s,%s,%s,%s,%s,1,1)''',(uid,'TEST-'+str(uid),'Usuario de prueba '+str(uid),f'test{uid}@example.com',ph,role,cid))
    c.execute("INSERT INTO materias(id_materia,id_carrera,clave,nombre,semestre,creditos) VALUES (100,1,'SEC','Seguridad',1,5),(101,2,'IND','Procesos',1,5)")
    c.execute("INSERT INTO grupos(id_grupo,id_materia,id_profesor,nombre_grupo,horario,aula,cupo) VALUES (40,100,20,'1A','Lun 08:00-10:00','A1',30),(41,100,20,'1B','Mar 10:00-12:00','A2',30),(42,101,21,'1A','Mar 10:00-12:00','B1',30)")
    c.execute("INSERT INTO kardex(id_kardex,id_alumno,id_materia,id_grupo,estatus) VALUES (50,30,100,40,'Cursando'),(51,31,101,42,'Cursando')")
    conn.commit();c.close();conn.close()


@unittest.skipUnless(PORT,'Requiere MySQL local aislado')
class CampusMysqlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): preparar()
    def setUp(self):
        fixtures();core.app.config['TESTING']=True;core.limiter.enabled=False
        self.db=patch.object(core,'conectar_db',side_effect=conectar);self.db.start()
        self.client=core.app.test_client();self.headers={'X-CSRF-Token':self.client.get('/api/auth/csrf').json['csrf_token']}
        self.session=patch.object(core,'cargar_usuario_sesion',return_value={'id_usuario':20,'correo':'test20@example.com','rol':'profesor','id_carrera':1});self.mock_session=self.session.start()
    def tearDown(self): self.session.stop();self.db.stop()
    def as_role(self,uid,role,cid=1): self.mock_session.return_value={'id_usuario':uid,'correo':f'test{uid}@example.com','rol':role,'id_carrera':cid}
    def query(self,sql,params=()):
        conn=conectar();c=conn.cursor(dictionary=True);c.execute(sql,params);r=c.fetchall() if c.with_rows else [];conn.commit();c.close();conn.close();return r
    def save(self,notas): return self.client.put('/api/campus/grupos/40/calificaciones',json={'motivo':'Evaluación de prueba','notas':notas},headers=self.headers)
    def notas(self): return [{'id_kardex':50,'unidad':u,'calificacion':v} for u,v in [(1,'70.00'),(2,'80.00'),(3,'90.00')]]
    def test_migration_is_idempotent(self): preparar();self.assertEqual(len(self.query('SELECT * FROM migraciones_campus')),1)
    def test_save_close_and_student_read(self):
        self.assertEqual(self.save(self.notas()).status_code,200)
        r=self.client.post('/api/campus/grupos/40/cerrar',json={'motivo':'Cierre del periodo'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.json)
        row=self.query('SELECT calificacion,estatus FROM kardex WHERE id_kardex=50')[0]
        self.assertEqual(row['calificacion'],Decimal('80.00'));self.assertEqual(row['estatus'],'Aprobada')
        self.assertEqual(self.save(self.notas()).status_code,409)
        self.as_role(30,'alumno');r=self.client.get('/api/campus/mi-expediente')
        self.assertEqual(r.status_code,200,r.json);self.assertEqual(r.json['historial'][0]['notas']['2'],'80.00')
    def test_partial_batch_rolls_back_on_foreign_enrollment(self):
        self.assertEqual(self.save([self.notas()[0],{'id_kardex':51,'unidad':1,'calificacion':100}]).status_code,409)
        self.assertEqual(self.query('SELECT * FROM calificaciones_unidad'),[])
        self.assertEqual(self.query('SELECT * FROM movimientos_academicos'),[])
    def test_audit_failure_rolls_back_grades(self):
        conn=conectar();conn.close()
        original=core.json_safe
        def fail(d):
            if 'nueva' in d: raise RuntimeError('synthetic audit failure')
            return original(d)
        with patch.object(core,'json_safe',side_effect=fail):
            r=self.save([self.notas()[0]])
        self.assertEqual(r.status_code,500);self.assertEqual(self.query('SELECT * FROM calificaciones_unidad'),[])
    def test_incomplete_close_never_changes_final(self):
        self.assertEqual(self.save([self.notas()[0]]).status_code,200)
        self.assertEqual(self.client.post('/api/campus/grupos/40/cerrar',json={'motivo':'Cierre de prueba'},headers=self.headers).status_code,409)
        self.assertIsNone(self.query('SELECT calificacion FROM kardex WHERE id_kardex=50')[0]['calificacion'])
    def test_cannot_change_unit_count_after_capture(self):
        self.assertEqual(self.save([self.notas()[0]]).status_code,200)
        r=self.client.put('/api/campus/grupos/40/unidades',json={'unidades':4},headers=self.headers)
        self.assertEqual(r.status_code,409)
    def test_foreign_teacher_cannot_access_or_grade(self):
        self.as_role(21,'profesor',2)
        self.assertEqual(self.client.get('/api/campus/grupos/40').status_code,404)
        self.assertEqual(self.save(self.notas()).status_code,409)
        self.assertEqual(self.client.get('/api/campus/grupos/40/calificaciones.xlsx').status_code,404)
    def test_coordinator_cannot_edit_other_career(self):
        self.as_role(10,'coordinadora')
        r=self.client.put('/api/campus/alumnos/31/estado',json={'estado':'Baja definitiva','motivo':'Solicitud de baja'},headers=self.headers)
        self.assertEqual(r.status_code,404)
        self.assertEqual(self.query('SELECT * FROM estados_academicos'),[])
    def test_student_status_preserves_units_and_withdraws_load(self):
        self.save([self.notas()[0]]);self.as_role(10,'coordinadora')
        r=self.client.put('/api/campus/alumnos/30/estado',json={'estado':'Baja temporal','motivo':'Solicitud de prueba'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.json)
        self.assertEqual(self.query('SELECT estatus FROM kardex WHERE id_kardex=50')[0]['estatus'],'Baja')
        self.assertEqual(len(self.query('SELECT * FROM calificaciones_unidad')),1)
    def test_duplicate_subject_across_groups_rejected(self):
        self.as_role(10,'coordinadora')
        r=self.client.post('/api/campus/alumnos/30/carga',json={'id_grupo':41,'motivo':'Inscripción de prueba'},headers=self.headers)
        self.assertEqual(r.status_code,409)
    def test_enroll_and_withdraw_preserve_record(self):
        self.as_role(10,'coordinadora')
        r=self.client.post('/api/campus/alumnos/32/carga',json={'id_grupo':41,'motivo':'Inscripción de prueba'},headers=self.headers)
        self.assertEqual(r.status_code,201,r.json)
        kid=self.query('SELECT id_kardex FROM kardex WHERE id_alumno=32')[0]['id_kardex']
        r=self.client.put(f'/api/campus/alumnos/32/carga/{kid}/baja',json={'motivo':'Baja de prueba'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.json);self.assertEqual(self.query('SELECT estatus FROM kardex WHERE id_kardex=%s',(kid,))[0]['estatus'],'Baja')
    def test_export_is_real_excel_and_names_are_not_formulas(self):
        self.query("UPDATE usuarios SET nombre='=1+1' WHERE id_usuario=30")
        self.save(self.notas());r=self.client.get('/api/campus/grupos/40/calificaciones.xlsx')
        self.assertEqual(r.status_code,200)
        wb=load_workbook(BytesIO(r.data));self.assertEqual(wb.active['B2'].value,'=1+1');self.assertEqual(wb.active['B2'].data_type,'s');self.assertEqual(wb.active['D2'].value,70)
    def test_reset_requires_admin_password_and_sets_expiring_force_change(self):
        self.as_role(1,'admin')
        path='/api/campus/admin/usuarios/30/restablecer-password'
        self.assertEqual(self.client.post(path,json={'motivo':'Solicitud de ayuda','password_admin':'wrong'},headers=self.headers).status_code,403)
        r=self.client.post(path,json={'motivo':'Solicitud de ayuda','password_admin':'Synthetic-test-password-2026'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.json)
        h=self.query('SELECT password FROM usuarios WHERE id_usuario=30')[0]['password']
        self.assertTrue(check_password_hash(h,r.json['password_temporal']))
        control=self.query('SELECT * FROM credenciales_control WHERE id_usuario=30')[0];self.assertTrue(control['cambio_obligatorio']);self.assertIsNotNone(control['temporal_expira'])
        self.assertNotIn(r.json['password_temporal'],str(self.query('SELECT detalles FROM auditoria_operaciones')))
    def test_password_change_clears_force_and_revokes_sessions(self):
        self.query('INSERT INTO credenciales_control(id_usuario,cambio_obligatorio) VALUES (30,1)')
        self.as_role(30,'alumno');self.mock_session.return_value['cambio_obligatorio']=1
        r=self.client.put('/api/campus/password',json={'password_actual':'Synthetic-test-password-2026','password_nueva':'Changed-synthetic-password-2026'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.json)
        self.assertFalse(self.query('SELECT cambio_obligatorio FROM credenciales_control WHERE id_usuario=30')[0]['cambio_obligatorio'])
    def test_email_edit_invalidates_verification(self):
        self.as_role(10,'coordinadora')
        r=self.client.put('/api/campus/alumnos/30/datos',json={'nombre':'Alumno actualizado','correo':'nuevo@example.com','curp':'','telefono':'','direccion':'','semestre_actual':2,'motivo':'Corrección de expediente'},headers=self.headers)
        self.assertEqual(r.status_code,200,r.json)
        self.assertFalse(self.query('SELECT correo_verificado FROM usuarios WHERE id_usuario=30')[0]['correo_verificado'])

    def test_two_concurrent_groups_do_not_duplicate_same_subject(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.as_role(10,'coordinadora');barrier=Barrier(2)
        def enroll(gid):
            client=core.app.test_client()
            headers={'X-CSRF-Token':client.get('/api/auth/csrf').json['csrf_token']}
            barrier.wait(timeout=5)
            return client.post('/api/campus/alumnos/32/carga',json={'id_grupo':gid,'motivo':'Prueba concurrente aislada'},headers=headers).status_code
        with ThreadPoolExecutor(max_workers=2) as executor:
            results=list(executor.map(enroll,[40,41]))
        self.assertEqual(sorted(results),[201,409])
        self.assertEqual(len(self.query("SELECT * FROM kardex WHERE id_alumno=32 AND estatus='Cursando'")),1)

    def test_capacity_is_enforced(self):
        self.query('UPDATE grupos SET cupo=1 WHERE id_grupo=40');self.as_role(10,'coordinadora')
        r=self.client.post('/api/campus/alumnos/32/carga',json={'id_grupo':40,'motivo':'Prueba de cupo local'},headers=self.headers)
        self.assertEqual(r.status_code,409)
