# Portales académicos y evaluación por unidades

## Publicación

1. Ejecutar `backend/database/02_portales_academicos.sql` seleccionando la base activa. En el despliegue actual es `campus_security_v1`, que ya tiene esquema V2. El script no fija nombre de base, no borra datos ni cambia tablas existentes. Es idempotente.
2. Verificar las seis tablas nuevas y la versión `02_portales_academicos` en `migraciones_campus`.
3. Publicar backend y frontend del mismo commit. Render usa `gunicorn backend.app:app`; Vercel usa la carpeta `frontend` y la reescritura `/api` existente.
4. Verificar `/api/health` con versión `2.1-academico`, `/academico.html` y rechazo de llamadas anónimas a `/api/campus/*`.
5. Comprobar con usuarios autorizados de cada rol. Nunca sembrar usuarios ficticios en producción para esta validación.

Para revertir el código se puede desplegar el commit anterior conservando las tablas aditivas. No borrar las notas ni movimientos nuevos. La versión anterior no representa las unidades ni respeta todos los controles nuevos; restringir escrituras académicas durante una reversión. No hay transformación ni copia automática de datos históricos.

## Reglas

- De 1 a 12 unidades por grupo; valor inicial 3. Configurable por el profesor antes de la primera captura.
- Todas las unidades tienen el mismo peso. Notas de 0 a 100 con hasta dos decimales.
- Promedio con redondeo decimal a dos cifras; umbral de aprobación `CALIFICACION_APROBATORIA` (70 por defecto).
- Guardar unidades no cierra el kardex. El cierre del grupo requiere todas las unidades de cada inscripción en curso y se registra en una transacción junto con las notas finales y la auditoría.
- El cierre es definitivo desde el portal. No se incluye reapertura administrativa ni edición de notas finales históricas.
- Las notas históricas finales se conservan. Sus unidades aparecen pendientes si nunca fueron capturadas; no se fabrican notas.
- Los estados son Activo, Baja temporal, Baja definitiva y Egresado. Una transición fuera de Activo da de baja las inscripciones en curso sin borrar calificaciones. Reactivar no reinscribe automáticamente.
- Bajas y ediciones requieren motivo. Cambiar correo invalida su verificación, códigos anteriores y sesiones.
- La carrera del alumno limita las materias disponibles. Se comprueban cupo, duplicados y cruce de horarios semanales reconocidos. Formatos admitidos: `Lun/Mié 07:00-09:00`, `Lunes y Miércoles 07:00 - 09:00`, `Lunes a Viernes 07:00-09:00`. Un horario no interpretable detiene la inscripción para revisión.
- No se implementan prerrequisitos, calendarios de exámenes ni reglas automáticas para declarar egreso. Esas decisiones corresponden a coordinación.

## Seguridad

- Alumno: identidad obtenida de sesión, sin aceptar un identificador de otro alumno.
- Profesor: grupos propios; solo inscripciones activas para capturar y cerrar.
- Coordinación: alumnos y grupos de su carrera. No puede restablecer credenciales ni editar notas docentes.
- Administrador: consulta global, bloqueo de cuentas y restablecimiento de contraseñas. No se expone eliminación física.
- Restablecimiento: requiere contraseña actual del administrador y motivo, genera clave aleatoria de 24 horas, invalida sesiones y códigos de recuperación, exige cambio al entrar. El secreto se muestra una vez y no se registra en auditoría.
- Se conservan CSRF, reCAPTCHA, límites por IP y cookies seguras. Login agrega límite por cuenta. La clave temporal no evita la verificación de correo ni desbloquea cuentas.
- Las nuevas escrituras académicas incluyen auditoría en la misma transacción. Si falla la auditoría, no se guarda el cambio.
- Descarga XLSX con datos de texto explícitos para evitar fórmulas provenientes de nombres o matrículas.
- El nuevo portal usa archivos JS/CSS propios, construcción de DOM con texto y una CSP restringida. El panel administrativo avanzado anterior conserva su configuración CSP anterior.
- Conexión DB con verificación de certificado e identidad TLS. Los secretos se configuran únicamente en Render; no se incluyen en Git.
- La base conserva datos personales existentes; la gestión institucional de retención, respaldos y acceso del personal sigue siendo necesaria.

## Verificación local

```sh
python -m unittest discover -s tests -v
CAMPUS_MYSQL_TEST_PORT=33316 python -m unittest discover -s tests -v
node --check frontend/assets/campus.js
```

La segunda ejecución usa exclusivamente MySQL local en `127.0.0.1`, una base llamada `campus_academic_isolated_test` y usuarios sintéticos. Nunca utiliza variables de TiDB. El workflow de GitHub crea un servicio MySQL efímero para ejecutar estas pruebas.

Las pruebas cubren permisos por rol y objeto, CSRF, datos inválidos, reversión de lotes parciales, auditoría fallida, notas y promedios, cierre incompleto, preservación de bajas, concurrencia entre grupos de una misma materia, cupo, cambio de correo, restablecimiento y archivos XLSX sin fórmulas inyectadas.
