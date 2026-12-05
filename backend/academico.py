"""Portales académicos. Requiere database/02_portales_academicos.sql; no ejecuta DDL."""
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from io import BytesIO
import secrets
from backend.horarios import interpretar, se_cruzan
from flask import g, request, jsonify, send_file
from werkzeug.security import check_password_hash, generate_password_hash

ESTADOS = ('Activo', 'Baja temporal', 'Baja definitiva', 'Egresado')


def nota_valida(valor):
    if isinstance(valor, bool) or not isinstance(valor, (int, float, str)):
        return None
    try:
        nota = Decimal(str(valor))
        if not nota.is_finite() or not 0 <= nota <= 100 or nota.as_tuple().exponent < -2:
            return None
        return nota.quantize(Decimal('0.01'))
    except (InvalidOperation, ValueError):
        return None


def registrar(app, core):
    rol, error = core.requiere_rol, core.error_json

    def auditoria(cursor, accion, detalles):
        cursor.execute('''INSERT INTO auditoria_operaciones
            (id_usuario,usuario,rol,accion,detalles,ip_origen) VALUES (%s,%s,%s,%s,%s,%s)''',
            (g.usuario['id_usuario'],g.usuario['correo'],g.usuario['rol'],accion,
             core.json_safe(detalles),core.ip_cliente()))

    def movimiento(cursor, alumno, accion, motivo, detalles):
        cursor.execute('''INSERT INTO movimientos_academicos
            (id_alumno,id_responsable,accion,motivo,detalles) VALUES (%s,%s,%s,%s,%s)''',
            (alumno,g.usuario['id_usuario'],accion,motivo,core.json_safe(detalles)))
        auditoria(cursor,accion,dict(id_alumno=alumno,**detalles))

    def motivo_valido(data):
        m=data.get('motivo')
        return m.strip() if isinstance(m,str) and 5<=len(m.strip())<=500 else None

    def alumno_autorizado(uid,cursor=None,bloquear=False):
        sql='''SELECT u.id_usuario,u.matricula,u.nombre,u.correo,u.rol,u.id_carrera,
            u.semestre_actual,u.curp,u.telefono,u.direccion,u.perfil_completo,
            u.bloqueado,u.correo_verificado,u.estatus_pago,u.fecha_registro,c.nombre AS carrera,
            COALESCE(e.estado,'Activo') AS estado_academico
            FROM usuarios u LEFT JOIN carreras c ON c.id_carrera=u.id_carrera
            LEFT JOIN estados_academicos e ON e.id_usuario=u.id_usuario
            WHERE u.id_usuario=%s AND u.rol='alumno' '''
        params=[uid]
        if g.usuario['rol']=='alumno':
            sql+=' AND u.id_usuario=%s'; params.append(g.usuario['id_usuario'])
        elif g.usuario['rol']=='coordinadora':
            sql+=' AND u.id_carrera=%s'; params.append(g.usuario['id_carrera'])
        elif g.usuario['rol']!='admin':
            return None
        if bloquear: sql+=' FOR UPDATE'
        if cursor:
            cursor.execute(sql,tuple(params)); return cursor.fetchone()
        return core.consultar_uno(sql,tuple(params))

    def expediente(uid):
        alumno=alumno_autorizado(uid)
        if not alumno: return error('Alumno no disponible para tu cuenta',404)
        historial=core.consultar_todos('''SELECT k.id_kardex,k.id_materia,k.id_grupo,
            k.estatus,k.calificacion,k.fecha_inscripcion,m.nombre AS materia,m.clave,
            m.creditos,m.semestre,m.tipo,gr.nombre_grupo,gr.horario,gr.aula,
            p.nombre AS profesor,COALESCE(ev.unidades,3) AS unidades,COALESCE(ev.cerrado,0) AS cerrado
            FROM kardex k JOIN materias m ON m.id_materia=k.id_materia
            LEFT JOIN grupos gr ON gr.id_grupo=k.id_grupo
            LEFT JOIN usuarios p ON p.id_usuario=gr.id_profesor
            LEFT JOIN evaluacion_grupos ev ON ev.id_grupo=gr.id_grupo
            WHERE k.id_alumno=%s ORDER BY m.semestre,m.nombre,k.id_kardex''',(uid,))
        notas=core.consultar_todos('''SELECT cu.id_kardex,cu.unidad,cu.calificacion
            FROM calificaciones_unidad cu JOIN kardex k ON k.id_kardex=cu.id_kardex
            WHERE k.id_alumno=%s ORDER BY cu.unidad''',(uid,))
        for f in historial:
            f['notas']={str(n['unidad']):str(n['calificacion']) for n in notas if n['id_kardex']==f['id_kardex']}
        movimientos=core.consultar_todos('''SELECT m.accion,m.motivo,m.detalles,m.fecha,
            u.nombre AS responsable FROM movimientos_academicos m
            JOIN usuarios u ON u.id_usuario=m.id_responsable
            WHERE m.id_alumno=%s ORDER BY m.id_movimiento DESC LIMIT 200''',(uid,))
        return jsonify(alumno=alumno,historial=historial,movimientos=movimientos)

    @app.get('/api/campus/mi-expediente')
    @rol('alumno')
    def mi_expediente(): return expediente(g.usuario['id_usuario'])

    @app.get('/api/campus/alumnos/<int:uid>')
    @rol('coordinadora','admin')
    def ver_expediente(uid): return expediente(uid)

    @app.get('/api/campus/alumnos')
    @rol('coordinadora','admin')
    def buscar_alumnos():
        texto=request.args.get('buscar','').strip()
        if len(texto)>100: return error('Búsqueda demasiado larga')
        try: pagina=int(request.args.get('pagina','1'))
        except ValueError: return error('Página inválida')
        if not 1<=pagina<=10000: return error('Página inválida')
        sql='''SELECT u.id_usuario,u.matricula,u.nombre,u.correo,u.id_carrera,
            u.semestre_actual,u.bloqueado,c.nombre AS carrera,
            COALESCE(e.estado,'Activo') AS estado_academico FROM usuarios u
            LEFT JOIN carreras c ON c.id_carrera=u.id_carrera
            LEFT JOIN estados_academicos e ON e.id_usuario=u.id_usuario WHERE u.rol='alumno' '''
        params=[]
        if g.usuario['rol']=='coordinadora':
            sql+=' AND u.id_carrera=%s'; params.append(g.usuario['id_carrera'])
        sql+=''' AND (LOCATE(%s,u.nombre)>0 OR LOCATE(%s,u.matricula)>0 OR LOCATE(%s,u.correo)>0)
            ORDER BY u.nombre,u.id_usuario LIMIT 51 OFFSET %s'''
        params.extend([texto,texto,texto,(pagina-1)*50])
        filas=core.consultar_todos(sql,tuple(params))
        return jsonify(alumnos=filas[:50],pagina=pagina,hay_mas=len(filas)>50)

    @app.put('/api/campus/alumnos/<int:uid>/datos')
    @rol('coordinadora','admin')
    def editar_alumno(uid):
        d=core.json_body(); motivo=motivo_valido(d)
        nombre=str(d.get('nombre') or '').strip(); correo=core.normalizar_email(d.get('correo'))
        curp=str(d.get('curp') or '').strip().upper(); telefono=str(d.get('telefono') or '').strip()
        direccion=str(d.get('direccion') or '').strip(); semestre=core.entero_positivo(d.get('semestre_actual'))
        if not motivo or not 3<=len(nombre)<=100 or not core.validar_email(correo) or len(correo)>100:
            return error('Nombre, correo o motivo inválido (nombre/correo: máximo 100 caracteres)')
        if not semestre or semestre>20 or len(direccion)>255: return error('Semestre o dirección inválido')
        if curp and not core.re.fullmatch(r'[A-ZÑ&]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d',curp): return error('CURP inválida')
        if telefono and not core.re.fullmatch(r'\d{10}',telefono): return error('Teléfono inválido')
        with core.db_cursor() as (conn,cursor):
            anterior=alumno_autorizado(uid,cursor,True)
            if not anterior: return error('Alumno no disponible para tu cuenta',404)
            cambio=correo!=anterior['correo'].lower()
            try:
                cursor.execute('''UPDATE usuarios SET nombre=%s,correo=%s,curp=%s,telefono=%s,
                    direccion=%s,semestre_actual=%s,perfil_completo=%s,
                    correo_verificado=CASE WHEN %s THEN 0 ELSE correo_verificado END WHERE id_usuario=%s''',
                    (nombre,correo,curp or None,telefono or None,direccion or None,semestre,
                     int(bool(curp and telefono and len(direccion)>=10)),cambio,uid))
            except core.mysql.connector.IntegrityError: return error('El correo ya está asignado',409)
            if cambio:
                cursor.execute('UPDATE sesiones_usuario SET revocada=1,fecha_revocacion=UTC_TIMESTAMP() WHERE id_usuario=%s',(uid,))
                cursor.execute('UPDATE tokens_recuperacion SET usado=1 WHERE id_usuario=%s',(uid,))
                cursor.execute('UPDATE verificaciones_correo SET usado=1 WHERE id_usuario=%s',(uid,))
            movimiento(cursor,uid,'EDITAR_EXPEDIENTE',motivo,{'campos':['nombre','correo','curp','telefono','direccion','semestre_actual'],'correo_requiere_verificacion':cambio})
            conn.commit()
        return jsonify(mensaje='Expediente actualizado. Si cambió el correo, deberá verificarlo nuevamente.')

    @app.put('/api/campus/alumnos/<int:uid>/estado')
    @rol('coordinadora','admin')
    def estado_alumno(uid):
        d=core.json_body(); estado=d.get('estado'); motivo=motivo_valido(d)
        if estado not in ESTADOS or not motivo: return error('Estado o motivo inválido')
        with core.db_cursor() as (conn,cursor):
            alumno=alumno_autorizado(uid,cursor,True)
            if not alumno: return error('Alumno no disponible para tu cuenta',404)
            if alumno['estado_academico']==estado: return error('El alumno ya tiene ese estado',409)
            cursor.execute('''INSERT INTO estados_academicos(id_usuario,estado) VALUES (%s,%s)
                ON DUPLICATE KEY UPDATE estado=VALUES(estado),fecha_actualizacion=UTC_TIMESTAMP()''',(uid,estado))
            bajas=[]
            if estado!='Activo':
                cursor.execute("SELECT id_kardex FROM kardex WHERE id_alumno=%s AND estatus='Cursando' FOR UPDATE",(uid,))
                bajas=[r['id_kardex'] for r in cursor.fetchall()]
                cursor.execute("UPDATE kardex SET estatus='Baja' WHERE id_alumno=%s AND estatus='Cursando'",(uid,))
            movimiento(cursor,uid,'ESTADO_ACADEMICO',motivo,{'anterior':alumno['estado_academico'],'nuevo':estado,'inscripciones_dadas_de_baja':bajas})
            conn.commit()
        return jsonify(mensaje='Estado actualizado; historial conservado. Reactivar no reinscribe materias automáticamente.')

    @app.get('/api/campus/catalogos')
    @rol('coordinadora','admin')
    def catalogos():
        filtro=' AND m.id_carrera=%s' if g.usuario['rol']=='coordinadora' else ''
        params=(g.usuario['id_carrera'],) if filtro else ()
        grupos=core.consultar_todos('''SELECT gr.*,m.nombre AS materia,m.id_carrera,p.nombre AS profesor,
            COALESCE(e.unidades,3) AS unidades,COALESCE(e.cerrado,0) AS cerrado FROM grupos gr
            JOIN materias m ON m.id_materia=gr.id_materia JOIN usuarios p ON p.id_usuario=gr.id_profesor
            LEFT JOIN evaluacion_grupos e ON e.id_grupo=gr.id_grupo WHERE gr.activo=1 '''+filtro+' ORDER BY m.nombre,gr.nombre_grupo',params)
        materias=core.consultar_todos('SELECT m.* FROM materias m WHERE m.activo=1 '+filtro+' ORDER BY m.nombre',params)
        profesores=core.consultar_todos("SELECT id_usuario,nombre,id_carrera FROM usuarios WHERE rol='profesor' AND bloqueado=0 "+(' AND id_carrera=%s' if filtro else '')+' ORDER BY nombre',params)
        return jsonify(grupos=grupos,materias=materias,profesores=profesores)

    @app.post('/api/campus/alumnos/<int:uid>/carga')
    @rol('coordinadora','admin')
    def inscribir(uid):
        d=core.json_body(); gid=core.entero_positivo(d.get('id_grupo')); motivo=motivo_valido(d)
        if not gid or not motivo: return error('Grupo y motivo obligatorios')
        with core.db_cursor() as (conn,cursor):
            # Serializa inscripciones del mismo alumno incluso entre grupos diferentes.
            alumno=alumno_autorizado(uid,cursor,True)
            if not alumno or alumno['estado_academico']!='Activo' or alumno['bloqueado']:
                return error('Alumno no disponible o inactivo',409)
            cursor.execute('''SELECT gr.*,m.id_carrera,COALESCE(e.cerrado,0) AS cerrado FROM grupos gr
                JOIN materias m ON m.id_materia=gr.id_materia LEFT JOIN evaluacion_grupos e ON e.id_grupo=gr.id_grupo
                WHERE gr.id_grupo=%s AND gr.activo=1 AND m.activo=1 FOR UPDATE''',(gid,))
            grupo=cursor.fetchone()
            if not grupo or grupo['id_carrera']!=alumno['id_carrera'] or grupo['cerrado']:
                return error('Grupo no disponible para la carrera del alumno',409)
            cursor.execute("SELECT id_kardex FROM kardex WHERE id_alumno=%s AND id_materia=%s AND estatus IN ('Cursando','Aprobada') LIMIT 1 FOR UPDATE",(uid,grupo['id_materia']))
            if cursor.fetchone(): return error('La materia ya está cursándose o aprobada',409)
            cursor.execute("SELECT id_kardex FROM kardex WHERE id_grupo=%s AND estatus='Cursando' FOR UPDATE",(gid,))
            if len(cursor.fetchall())>=grupo['cupo']: return error('Grupo sin cupo',409)
            cursor.execute("SELECT gr.horario FROM kardex k JOIN grupos gr ON gr.id_grupo=k.id_grupo WHERE k.id_alumno=%s AND k.estatus='Cursando'",(uid,))
            existentes=cursor.fetchall()
            if interpretar(grupo['horario']) is None or any(interpretar(r['horario']) is None for r in existentes):
                return error('No se pudo verificar el horario. Coordinación debe normalizarlo antes de inscribir.',409)
            if any(se_cruzan(grupo['horario'],r['horario']) for r in existentes):
                return error('El horario se cruza con otra materia del alumno',409)
            cursor.execute("INSERT INTO kardex(id_alumno,id_materia,id_grupo,estatus) VALUES (%s,%s,%s,'Cursando')",(uid,grupo['id_materia'],gid))
            movimiento(cursor,uid,'ALTA_MATERIA',motivo,{'id_kardex':cursor.lastrowid,'id_grupo':gid})
            conn.commit()
        return jsonify(mensaje='Materia agregada a la carga'),201

    @app.put('/api/campus/alumnos/<int:uid>/carga/<int:kid>/baja')
    @rol('coordinadora','admin')
    def baja_materia(uid,kid):
        motivo=motivo_valido(core.json_body())
        if not motivo: return error('Indica un motivo de 5 a 500 caracteres')
        with core.db_cursor() as (conn,cursor):
            if not alumno_autorizado(uid,cursor,True): return error('Alumno no disponible para tu cuenta',404)
            cursor.execute('SELECT id_kardex,estatus FROM kardex WHERE id_kardex=%s AND id_alumno=%s FOR UPDATE',(kid,uid))
            fila=cursor.fetchone()
            if not fila or fila['estatus']!='Cursando': return error('Solo puede darse de baja una materia en curso',409)
            cursor.execute("UPDATE kardex SET estatus='Baja' WHERE id_kardex=%s",(kid,))
            movimiento(cursor,uid,'BAJA_MATERIA',motivo,{'id_kardex':kid}); conn.commit()
        return jsonify(mensaje='Materia dada de baja; calificaciones e historial conservados')

    def grupo_autorizado(gid,cursor=None,bloquear=False):
        sql='''SELECT gr.*,m.nombre AS materia,m.clave,m.id_carrera,
            COALESCE(e.unidades,3) AS unidades,COALESCE(e.cerrado,0) AS cerrado FROM grupos gr
            JOIN materias m ON m.id_materia=gr.id_materia LEFT JOIN evaluacion_grupos e ON e.id_grupo=gr.id_grupo
            WHERE gr.id_grupo=%s'''; params=[gid]
        if g.usuario['rol']=='profesor':
            sql+=' AND gr.id_profesor=%s'; params.append(g.usuario['id_usuario'])
        elif g.usuario['rol']=='coordinadora':
            sql+=' AND m.id_carrera=%s'; params.append(g.usuario['id_carrera'])
        elif g.usuario['rol']!='admin': return None
        if bloquear: sql+=' FOR UPDATE'
        if cursor:
            cursor.execute(sql,tuple(params)); return cursor.fetchone()
        return core.consultar_uno(sql,tuple(params))

    @app.get('/api/campus/grupos')
    @rol('profesor','coordinadora','admin')
    def grupos():
        sql='''SELECT gr.*,m.nombre AS materia,p.nombre AS profesor,COALESCE(e.unidades,3) AS unidades,
            COALESCE(e.cerrado,0) AS cerrado FROM grupos gr JOIN materias m ON m.id_materia=gr.id_materia
            JOIN usuarios p ON p.id_usuario=gr.id_profesor LEFT JOIN evaluacion_grupos e ON e.id_grupo=gr.id_grupo WHERE gr.activo=1'''; params=()
        if g.usuario['rol']=='profesor':
            sql+=' AND gr.id_profesor=%s'; params=(g.usuario['id_usuario'],)
        elif g.usuario['rol']=='coordinadora':
            sql+=' AND m.id_carrera=%s'; params=(g.usuario['id_carrera'],)
        return jsonify(grupos=core.consultar_todos(sql+' ORDER BY m.nombre,gr.nombre_grupo',params))

    def lista_grupo(gid):
        grupo=grupo_autorizado(gid)
        if not grupo: return None,None
        alumnos=core.consultar_todos('''SELECT k.id_kardex,k.id_alumno,k.estatus,k.calificacion,
            u.matricula,u.nombre,COALESCE(e.estado,'Activo') AS estado_academico FROM kardex k
            JOIN usuarios u ON u.id_usuario=k.id_alumno LEFT JOIN estados_academicos e ON e.id_usuario=u.id_usuario
            WHERE k.id_grupo=%s ORDER BY u.nombre,k.id_kardex''',(gid,))
        notas=core.consultar_todos('''SELECT cu.id_kardex,cu.unidad,cu.calificacion FROM calificaciones_unidad cu
            JOIN kardex k ON k.id_kardex=cu.id_kardex WHERE k.id_grupo=%s''',(gid,))
        for a in alumnos:
            a['notas']={str(n['unidad']):str(n['calificacion']) for n in notas if n['id_kardex']==a['id_kardex']}
        return grupo,alumnos

    @app.get('/api/campus/grupos/<int:gid>')
    @rol('profesor','coordinadora','admin')
    def lista(gid):
        grupo,alumnos=lista_grupo(gid)
        if not grupo: return error('Grupo no disponible para tu cuenta',404)
        return jsonify(grupo=grupo,alumnos=alumnos)

    @app.put('/api/campus/grupos/<int:gid>/unidades')
    @rol('profesor')
    def configurar_unidades(gid):
        valor=core.json_body().get('unidades')
        if type(valor) is not int or not 1<=valor<=12: return error('Número de unidades inválido (1 a 12)')
        with core.db_cursor() as (conn,cursor):
            grupo=grupo_autorizado(gid,cursor,True)
            if not grupo or grupo['cerrado'] or not grupo['activo']: return error('Grupo no disponible para configurar',409)
            cursor.execute('SELECT cu.id_kardex FROM calificaciones_unidad cu JOIN kardex k ON k.id_kardex=cu.id_kardex WHERE k.id_grupo=%s LIMIT 1',(gid,))
            if cursor.fetchone(): return error('No se pueden cambiar unidades después de capturar notas',409)
            cursor.execute('''INSERT INTO evaluacion_grupos(id_grupo,unidades) VALUES (%s,%s)
                ON DUPLICATE KEY UPDATE unidades=VALUES(unidades)''',(gid,valor))
            auditoria(cursor,'CONFIGURAR_UNIDADES',{'id_grupo':gid,'unidades':valor}); conn.commit()
        return jsonify(mensaje='Unidades configuradas; cada unidad tiene el mismo peso')

    @app.put('/api/campus/grupos/<int:gid>/calificaciones')
    @rol('profesor')
    @core.limiter.limit('30 per minute')
    def guardar_notas(gid):
        d=core.json_body(); notas=d.get('notas'); motivo=motivo_valido(d)
        if not isinstance(notas,list) or not 1<=len(notas)<=500 or not motivo:
            return error('Envía de 1 a 500 notas y un motivo válido')
        validadas=[]; claves=set()
        for n in notas:
            if not isinstance(n,dict): return error('Nota inválida')
            kid=n.get('id_kardex'); unidad=n.get('unidad'); valor=nota_valida(n.get('calificacion'))
            if type(kid) is not int or kid<=0 or type(unidad) is not int or not 1<=unidad<=12 or valor is None:
                return error('Unidad o calificación inválida; rango 0 a 100 con hasta dos decimales')
            if (kid,unidad) in claves: return error('Nota duplicada en la solicitud')
            claves.add((kid,unidad)); validadas.append((kid,unidad,valor))
        with core.db_cursor() as (conn,cursor):
            grupo=grupo_autorizado(gid,cursor,True)
            if not grupo or grupo['cerrado'] or not grupo['activo']: return error('Grupo no disponible para captura',409)
            for kid,unidad,valor in validadas:
                if unidad>grupo['unidades']: return error('La unidad no pertenece al plan del grupo')
                cursor.execute('''SELECT k.id_alumno,k.estatus,COALESCE(e.estado,'Activo') AS estado FROM kardex k
                    JOIN usuarios u ON u.id_usuario=k.id_alumno LEFT JOIN estados_academicos e ON e.id_usuario=u.id_usuario
                    WHERE k.id_kardex=%s AND k.id_grupo=%s FOR UPDATE''',(kid,gid))
                fila=cursor.fetchone()
                if not fila or fila['estatus']!='Cursando' or fila['estado']!='Activo':
                    return error('Una inscripción no está activa o no pertenece al grupo',409)
                cursor.execute('SELECT calificacion FROM calificaciones_unidad WHERE id_kardex=%s AND unidad=%s',(kid,unidad))
                anterior=cursor.fetchone()
                cursor.execute('''INSERT INTO calificaciones_unidad(id_kardex,unidad,calificacion,id_profesor)
                    VALUES (%s,%s,%s,%s) ON DUPLICATE KEY UPDATE calificacion=VALUES(calificacion),
                    id_profesor=VALUES(id_profesor),fecha_actualizacion=UTC_TIMESTAMP()''',(kid,unidad,valor,g.usuario['id_usuario']))
                movimiento(cursor,fila['id_alumno'],'CALIFICACION_UNIDAD',motivo,{'id_kardex':kid,'unidad':unidad,'anterior':str(anterior['calificacion']) if anterior else None,'nueva':str(valor)})
            conn.commit()
        return jsonify(mensaje='Calificaciones guardadas')

    @app.post('/api/campus/grupos/<int:gid>/cerrar')
    @rol('profesor')
    def cerrar_grupo(gid):
        motivo=motivo_valido(core.json_body())
        if not motivo: return error('Indica el motivo del cierre')
        with core.db_cursor() as (conn,cursor):
            grupo=grupo_autorizado(gid,cursor,True)
            if not grupo or grupo['cerrado'] or not grupo['activo']: return error('Grupo no disponible para cierre',409)
            cursor.execute("SELECT id_kardex,id_alumno FROM kardex WHERE id_grupo=%s AND estatus='Cursando' FOR UPDATE",(gid,))
            alumnos=cursor.fetchall()
            if not alumnos: return error('El grupo no tiene inscripciones en curso',409)
            for a in alumnos:
                cursor.execute('SELECT unidad,calificacion FROM calificaciones_unidad WHERE id_kardex=%s ORDER BY unidad',(a['id_kardex'],))
                notas=cursor.fetchall()
                if {n['unidad'] for n in notas}!=set(range(1,grupo['unidades']+1)):
                    return error('Faltan unidades por capturar; no se cerró ninguna calificación',409)
                promedio=(sum(Decimal(str(n['calificacion'])) for n in notas)/grupo['unidades']).quantize(Decimal('.01'),rounding=ROUND_HALF_UP)
                estatus='Aprobada' if promedio>=core.CALIFICACION_APROBATORIA else 'Reprobada'
                cursor.execute('UPDATE kardex SET calificacion=%s,estatus=%s,fecha_calificacion=UTC_TIMESTAMP() WHERE id_kardex=%s',(promedio,estatus,a['id_kardex']))
                movimiento(cursor,a['id_alumno'],'CIERRE_CALIFICACION',motivo,{'id_kardex':a['id_kardex'],'promedio':str(promedio),'estatus':estatus})
            cursor.execute('''INSERT INTO evaluacion_grupos(id_grupo,unidades,cerrado,fecha_cierre)
                VALUES (%s,%s,1,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE cerrado=1,fecha_cierre=UTC_TIMESTAMP()''',(gid,grupo['unidades']))
            auditoria(cursor,'CIERRE_GRUPO',{'id_grupo':gid,'alumnos':len(alumnos)}); conn.commit()
        return jsonify(mensaje='Grupo cerrado; promedios finales asentados')

    @app.get('/api/campus/grupos/<int:gid>/calificaciones.xlsx')
    @rol('profesor','coordinadora','admin')
    def exportar(gid):
        from openpyxl import Workbook
        grupo,alumnos=lista_grupo(gid)
        if not grupo: return error('Grupo no disponible para tu cuenta',404)
        wb=Workbook(); ws=wb.active; ws.title='Calificaciones'
        ws.append(['Matrícula','Alumno','Estado']+[f'Unidad {i}' for i in range(1,grupo['unidades']+1)]+['Final'])
        for a in alumnos:
            ws.append([a['matricula'],a['nombre'],a['estatus']]+[float(a['notas'][str(i)]) if str(i) in a['notas'] else None for i in range(1,grupo['unidades']+1)]+[float(a['calificacion']) if a['calificacion'] is not None else None])
            for cell in list(ws[ws.max_row])[:3]: cell.data_type='s'
        ws.freeze_panes='D2'; ws.auto_filter.ref=ws.dimensions
        for col in ws.columns: ws.column_dimensions[col[0].column_letter].width=32 if col[0].column==2 else 18
        salida=BytesIO(); wb.save(salida); salida.seek(0)
        with core.db_cursor() as (conn,cursor):
            auditoria(cursor,'EXPORTAR_CALIFICACIONES',{'id_grupo':gid,'filas':len(alumnos)}); conn.commit()
        return send_file(salida,mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',as_attachment=True,download_name=f'calificaciones-grupo-{gid}.xlsx')

    @app.get('/api/campus/admin/usuarios')
    @rol('admin')
    def usuarios_paginados():
        buscar=request.args.get('buscar','').strip()
        try: pagina=int(request.args.get('pagina','1'))
        except ValueError: return error('Página inválida')
        if len(buscar)>100 or not 1<=pagina<=10000: return error('Consulta inválida')
        filas=core.consultar_todos("""SELECT id_usuario,matricula,nombre,correo,rol,bloqueado,
            correo_verificado,intentos_fallidos FROM usuarios WHERE LOCATE(%s,nombre)>0 OR LOCATE(%s,correo)>0
            OR LOCATE(%s,rol)>0 OR LOCATE(%s,matricula)>0
            ORDER BY nombre,id_usuario LIMIT 51 OFFSET %s""",(buscar,buscar,buscar,buscar,(pagina-1)*50))
        return jsonify(usuarios=filas[:50],pagina=pagina,hay_mas=len(filas)>50)

    @app.post('/api/campus/admin/usuarios/<int:uid>/restablecer-password')
    @rol('admin')
    @core.limiter.limit('5 per 15 minutes')
    def restablecer(uid):
        d=core.json_body(); motivo=motivo_valido(d); actual=d.get('password_admin')
        if not motivo or not isinstance(actual,str) or len(actual)>128: return error('Confirma tu contraseña y un motivo válido')
        if uid==g.usuario['id_usuario']: return error('Para tu propia cuenta utiliza Cambiar contraseña')
        temporal=secrets.token_urlsafe(18); nuevo_hash=generate_password_hash(temporal,method='scrypt')
        with core.db_cursor() as (conn,cursor):
            cursor.execute('SELECT password FROM usuarios WHERE id_usuario=%s FOR UPDATE',(g.usuario['id_usuario'],))
            admin=cursor.fetchone()
            if not admin or not check_password_hash(admin['password'],actual): return error('Confirmación de administrador incorrecta',403)
            cursor.execute('SELECT id_usuario FROM usuarios WHERE id_usuario=%s FOR UPDATE',(uid,))
            if not cursor.fetchone(): return error('Usuario no encontrado',404)
            cursor.execute('UPDATE usuarios SET password=%s,intentos_fallidos=0 WHERE id_usuario=%s',(nuevo_hash,uid))
            cursor.execute('''INSERT INTO credenciales_control(id_usuario,cambio_obligatorio,temporal_expira)
                VALUES (%s,1,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 24 HOUR))
                ON DUPLICATE KEY UPDATE cambio_obligatorio=1,temporal_expira=VALUES(temporal_expira)''',(uid,))
            cursor.execute('UPDATE sesiones_usuario SET revocada=1,fecha_revocacion=UTC_TIMESTAMP() WHERE id_usuario=%s',(uid,))
            cursor.execute('UPDATE tokens_recuperacion SET usado=1 WHERE id_usuario=%s',(uid,))
            auditoria(cursor,'ADMIN_RESTABLECER_PASSWORD',{'id_usuario':uid,'motivo':motivo}); conn.commit()
        return jsonify(mensaje='Contraseña temporal válida durante 24 horas. Entrégala de forma privada. El usuario deberá cambiarla al entrar.',password_temporal=temporal)

    @app.put('/api/campus/password')
    @rol()
    @core.limiter.limit('5 per 15 minutes')
    def cambiar_password():
        d=core.json_body(); actual=d.get('password_actual'); nueva=d.get('password_nueva')
        if not isinstance(actual,str) or len(actual)>128 or not core.password_valida(nueva) or nueva==actual:
            return error('Usa entre 12 y 128 caracteres y una clave distinta')
        uid=g.usuario['id_usuario']; nuevo_hash=generate_password_hash(nueva,method='scrypt')
        with core.db_cursor() as (conn,cursor):
            cursor.execute('SELECT password FROM usuarios WHERE id_usuario=%s FOR UPDATE',(uid,))
            usuario=cursor.fetchone()
            if not usuario or not check_password_hash(usuario['password'],actual): return error('Contraseña actual incorrecta',403)
            cursor.execute('UPDATE usuarios SET password=%s,intentos_fallidos=0 WHERE id_usuario=%s',(nuevo_hash,uid))
            cursor.execute('UPDATE credenciales_control SET cambio_obligatorio=0,temporal_expira=NULL WHERE id_usuario=%s',(uid,))
            cursor.execute('UPDATE sesiones_usuario SET revocada=1,fecha_revocacion=UTC_TIMESTAMP() WHERE id_usuario=%s',(uid,))
            cursor.execute('UPDATE tokens_recuperacion SET usado=1 WHERE id_usuario=%s',(uid,))
            auditoria(cursor,'CAMBIO_PASSWORD',{'id_usuario':uid}); conn.commit()
        return jsonify(mensaje='Contraseña actualizada; vuelve a iniciar sesión')
