# SecurityCampus

Plataforma web de gestión académica con control de acceso por roles y auditoría. Integra el expediente del alumno, la evaluación por unidades, los movimientos de coordinación y la administración de seguridad.

**Versión del servidor:** `2.2-security`. Proyecto con propósito académico; los controles descritos corresponden al código y a las comprobaciones indicadas, no a una certificación de seguridad.

- [Aplicación publicada](https://campus-security-frontend-topaz.vercel.app/)
- [Estado de la API](https://campus-security-frontend-topaz.vercel.app/api/health)
- [Repositorio](https://github.com/FaMolina75/campus-security)

## Funciones por rol

| Rol del sistema | Funciones implementadas |
| --- | --- |
| Alumno (`alumno`) | Consulta de perfil, carga académica, horario, calificaciones finales y por unidades, y movimientos de su expediente. Actualización de los datos de perfil permitidos y cambio de contraseña. |
| Profesor (`profesor`) | Consulta de sus grupos y alumnos, impresión de listas, configuración de unidades, captura de calificaciones, cierre del grupo y descarga de calificaciones por unidades en XLSX. |
| Coordinación (`coordinadora`) | Consulta y edición de alumnos de su carrera con motivo, cambios de estado académico, inscripción y baja de materias de la carga, consulta de grupos y profesores, y creación de grupos. |
| Administrador (`admin`) | Consulta global de expedientes y grupos, gestión de usuarios y catálogos, bloqueo y desbloqueo de cuentas, restablecimiento de contraseñas, consulta de accesos y operaciones, alertas informativas y bloqueo de IP. |

El acceso común está en `frontend/index.html`. El portal académico se encuentra en `frontend/academico.html`; el panel administrativo avanzado está en `frontend/dashboards/admin/index.html`. Los permisos se comprueban en la API, además de adaptar la interfaz al rol.

También se incluyen registro de alumnos, verificación de correo institucional, recuperación de contraseña y envío de solicitudes a soporte.

### Reglas académicas

- Cada grupo admite de **1 a 12 unidades**; inicialmente tiene tres. El profesor puede cambiar la cantidad antes de la primera captura.
- Las notas van de **0 a 100**, con hasta dos decimales. Todas las unidades tienen el mismo peso. El umbral de aprobación predeterminado es **70**, configurable con `CALIFICACION_APROBATORIA`.
- Guardar unidades no cierra el kardex. El cierre exige todas las unidades de las inscripciones en curso y registra notas finales y auditoría en una transacción.
- El cierre es definitivo desde el portal. Las calificaciones históricas se conservan; si no existen unidades históricas, no se inventan.
- Estados disponibles: **Activo, Baja temporal, Baja definitiva y Egresado**. Salir de Activo da de baja las inscripciones en curso y conserva el historial. Reactivar no reinscribe automáticamente.
- La inscripción valida carrera, cupo, duplicados y cruces de horarios semanales reconocidos. Un horario que no se puede interpretar requiere revisión.
- Las bajas y las ediciones de coordinación requieren motivo. No se expone eliminación física de usuarios desde la aplicación.

## Arquitectura y herramientas

```text
Navegador
   │ HTTPS
   ▼
Vercel: HTML, CSS y JavaScript
   │ /api/* → reescritura al servidor
   ▼
Render: Gunicorn + Flask
   ├── TLS → TiDB Cloud: datos académicos, sesiones y auditoría
   ├──────→ Redis: límites de solicitudes compartidos
   ├─ HTTPS → Google reCAPTCHA: validación del desafío
   └─ HTTPS → API de Brevo: correo transaccional
```

| Herramienta | Uso en el proyecto |
| --- | --- |
| Python y Flask | API REST, autenticación, permisos y lógica académica. |
| Gunicorn | Servidor WSGI de producción. |
| TiDB Cloud / protocolo MySQL | Persistencia relacional; conexión con `mysql-connector-python`, pool y verificación TLS. |
| Redis y Flask-Limiter | Límites de solicitudes por IP y, en el acceso, por cuenta. |
| HTML, CSS y JavaScript | Interfaz estática, consumo de API y portal académico sin framework de frontend. |
| Bootstrap 5.3.3, FontAwesome 6.5.2 y SweetAlert2 11.26.26 | Componentes, iconos y diálogos del acceso y panel administrativo; archivos distribuidos localmente. |
| Werkzeug | Generación y comprobación de hashes de contraseña. |
| Google reCAPTCHA v2 | Protección de los formularios públicos, validada por el servidor. |
| Brevo | Envío de recuperación, verificación y mensajes de soporte mediante su API. |
| openpyxl | Generación de reportes XLSX con textos tratados para evitar fórmulas inyectadas. |
| Git, GitHub y GitHub Actions | Control de versiones, revisión de cambios y pruebas con MySQL efímero. |
| Vercel y Render | Publicación del frontend y del backend, respectivamente. |

Las dependencias Python y sus versiones están en [`requirements.txt`](requirements.txt). Los recursos del navegador, sus fuentes, licencias y huellas SHA-256 están en [`frontend/assets/vendor/manifest.json`](frontend/assets/vendor/manifest.json).

## Seguridad implementada

### Acceso y credenciales

- Las contraseñas nuevas usan **scrypt**. El acceso acepta hashes compatibles de scrypt/PBKDF2; no compara contraseñas en texto plano.
- Google reCAPTCHA se verifica en el servidor, con comprobación de hostname permitido. El CAPTCHA heredado que exponía la respuesta está deshabilitado.
- Formularios públicos con campo trampa (*honeypot*) y límites de solicitudes.
- **Tres contraseñas incorrectas consecutivas, con CAPTCHA válido, bloquean la cuenta y revocan sus sesiones.** Los primeros dos fallos devuelven 401; el tercero, 403. Los intentos se serializan en la base de datos para controlar concurrencia entre procesos e IP.
- CAPTCHA ausente o inválido no incrementa el contador. Un acceso correcto antes del tercer fallo reinicia el contador.
- El bloqueo requiere desbloqueo administrativo: esperar, recuperar o restablecer la contraseña no desbloquea la cuenta. El desbloqueo reinicia los fallos.
- La recuperación responde de forma genérica para no confirmar si existe el correo. Sus códigos tienen caducidad y control de uso e intentos.
- El restablecimiento administrativo exige contraseña actual del administrador y motivo. Genera una clave temporal válida por 24 horas, mostrada una vez, revoca sesiones y códigos de recuperación y obliga a cambiarla al entrar. No evita la verificación de correo.

### Sesiones y autorización

- Tokens aleatorios; en la base de datos se guarda su hash SHA-256. Las sesiones pueden revocarse.
- Cookies `HttpOnly`, `SameSite=Lax` y `Secure` en producción. Caducidad absoluta de ocho horas y expiración por inactividad de **120 segundos**, según las constantes actuales del servidor.
- Protección CSRF para escrituras con `X-CSRF-Token`. CORS usa orígenes configurados explícitamente cuando se habilita.
- El alumno obtiene su identidad de la sesión; el profesor opera sobre sus grupos; coordinación se limita a su carrera. Cambiar un ID en la petición no concede permiso sobre otro expediente.
- Cambiar el correo invalida su verificación, códigos previos y sesiones.

### Datos, auditoría y navegador

- Consultas SQL parametrizadas, validación de entradas y transacciones para cambios sensibles.
- Login, bloqueo, logout, recuperación, verificación y las operaciones administrativas/académicas cubiertas guardan su auditoría en la misma transacción: **si falla la auditoría, se revierte el cambio**.
- Registros de accesos exitosos y fallidos, IP, agente de usuario y operaciones. Las credenciales y códigos no se incluyen en la auditoría.
- Alertas informativas por cinco o más fallos desde una IP en 60 minutos. Estas alertas no bloquean automáticamente la IP; el bloqueo de cuenta al tercer fallo es un mecanismo distinto.
- Límite de cuerpo de solicitud de **1 MB**, con respuesta JSON **413**. Los errores internos devuelven un mensaje genérico.
- CSP sin `unsafe-inline` ni `unsafe-eval`; archivos JS/CSS locales. Solo se habilitan los orígenes Google necesarios para reCAPTCHA donde se utiliza.
- Cabeceras de protección frente a inclusión en marcos, detección de tipos y permisos innecesarios del navegador. Configuración en [`frontend/vercel.json`](frontend/vercel.json).
- La conexión de base de datos verifica certificado e identidad del servidor TLS. Los secretos se suministran por variables de entorno.

## Estructura del repositorio

```text
backend/
  app.py                         API, autenticación, sesiones y administración
  academico.py                   Expedientes, cargas, unidades y movimientos
  horarios.py                    Interpretación de horarios semanales
  database/01_preparar_v2.sql     Esquema base V2 para una instalación nueva
  database/02_portales_academicos.sql  Ampliación académica aditiva
frontend/
  index.html                     Acceso y formularios públicos
  academico.html                 Portal académico por rol
  dashboards/                    Entradas por rol y panel administrativo
  assets/                        JS, CSS y bibliotecas locales
  vercel.json                    Reescritura de API y cabeceras
tests/                          Pruebas HTTP, seguridad y MySQL
docs/                           Reglas, despliegue y evidencias de revisión
.github/workflows/antibot-tests.yml  Suite automatizada
requirements.txt                 Dependencias Python
```

`backend/script_database.sql`, `backend/seeder.py` y `backend/crear_admin.py` son herramientas/esquemas históricos con supuestos específicos. Revisarlos antes de usarlos; no son el procedimiento automático de instalación V2 ni deben ejecutarse sobre producción para hacer una demostración.

## Configuración y ejecución

### Preparar un entorno de desarrollo

Se utiliza Python 3.12 en CI. Desde la raíz del repositorio:

```sh
git clone https://github.com/FaMolina75/campus-security.git
cd campus-security
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

En Windows, activar el entorno con `.venv\Scripts\Activate.ps1` en PowerShell.

Para una base **nueva y aislada**, revisar y aplicar `backend/database/01_preparar_v2.sql`; después seleccionar esa base y aplicar `backend/database/02_portales_academicos.sql`. El segundo script es aditivo e idempotente. El backend no crea tablas automáticamente.

En una base existente, revisar primero el esquema y disponer de respaldo. La instalación publicada usa el nombre histórico `campus_security_v1` con esquema V2; el nombre no determina la versión y no debe renombrarse como parte de estas instrucciones.

### Variables de entorno

Configurar los valores reales en el entorno del proceso o en el gestor de secretos del proveedor. La aplicación no carga automáticamente un archivo `.env`.

| Variable | Propósito |
| --- | --- |
| `APP_ENV` | `development` para desarrollo; `production` en Render. |
| `SECRET_KEY` | Secreto estable y aleatorio; mínimo 32 caracteres en producción. |
| `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` | Conexión a una base compatible con el esquema V2. Puerto predeterminado 4000; base predeterminada `campus_security_v2`. |
| `DB_SSL_CA` | CA opcional; se usa el paquete de CA de certifi si no se especifica. La verificación TLS permanece activa. |
| `RATELIMIT_STORAGE_URI` | URI del almacenamiento Redis. Producción rechaza `memory://`; desarrollo lo usa por defecto. |
| `RECAPTCHA_SITE_KEY`, `RECAPTCHA_SECRET_KEY` | Claves pública y privada de reCAPTCHA v2. La privada solo va en el servidor. |
| `RECAPTCHA_ALLOWED_HOSTNAMES` | Hostnames permitidos separados por comas, sin esquema ni rutas. |
| `BREVO_API_KEY` | Clave privada de la API de Brevo. |
| `EMAIL_SISTEMA`, `EMAIL_SOPORTE` | Remitente autorizado y destinatario de soporte. |
| `FRONTEND_ORIGINS` | Orígenes CORS permitidos, separados por comas, si se necesita acceso entre orígenes. |
| `CALIFICACION_APROBATORIA` | Umbral de aprobación; 70 por defecto. |
| `PORT` | Puerto HTTP del backend; 5000 por defecto. |

No publicar secretos, claves temporales ni credenciales de demostración en el README, commits o capturas. Preparar usuarios iniciales mediante un procedimiento controlado compatible con el esquema; no existe una contraseña de administrador universal.

Ejecutar el backend de desarrollo:

```sh
python -m backend.app
```

La API queda en `http://127.0.0.1:5000/api/health`. El frontend utiliza rutas relativas `/api`: necesita un servidor/proxy que sirva `frontend/` y reenvíe esas rutas al backend. Abrir el HTML con `file://` o servir solo archivos estáticos no configura la API. Usar una base de pruebas y claves reCAPTCHA válidas para el hostname de desarrollo; no desactivar controles de producción para probar.

### Publicación

- **Render:** comando de inicio `gunicorn backend.app:app`, dependencias de `requirements.txt`, `APP_ENV=production`, secretos del servidor, Redis y base TLS configurados.
- **Vercel:** raíz del frontend `frontend/`. `vercel.json` reenvía `/api/*` al servicio Render y aplica las cabeceras de seguridad. Si cambia el backend, actualizar esa dirección.
- Publicar frontend y backend compatibles. `ProxyFix` se activa en producción y presupone un proxy confiable que controla los encabezados reenviados.
- Comprobar `/api/health`, acceso por roles, reCAPTCHA, correo, cookies, CSP y revocación tras publicar. Mantener un administrador de respaldo o procedimiento operativo de recuperación: el bloqueo también afecta a administradores.

## Pruebas y comprobaciones

```sh
python -m unittest discover -s tests -p 'test_*.py' -v
node --check frontend/assets/login.js
node --check frontend/assets/admin.js
node --check frontend/assets/campus.js
```

Sin un MySQL de pruebas se omiten las pruebas de integración. Para ejecutarlas, usar una instancia **aislada y descartable** en localhost y señalar su puerto con `CAMPUS_MYSQL_TEST_PORT`; revisar primero la preparación en `tests/`, que administra la base `campus_academic_isolated_test`. No apuntar estas pruebas a TiDB de producción.

GitHub Actions prepara MySQL efímero en el puerto 3306 y ejecuta la suite completa. Se cubren permisos por rol y objeto, CSRF, CAPTCHA, bloqueo concurrente, revocación, desbloqueo, reversión por fallo de auditoría, calificaciones, cupo, bajas y exportación XLSX.

**Estado de la revisión del 5 de diciembre de 2026:** 94 pruebas aprobadas en CI para la versión 2.2. En producción se comprobaron `health`, 403 sin CSRF, 403 sin CAPTCHA válido, 401 sin sesión, 413 por exceso de tamaño, recursos publicados y CSP. Se observó la carga del CAPTCHA y del diálogo de recuperación en navegador. La entrega de un correo de recuperación se confirmó en Brevo y en el buzón autorizado.

El bloqueo y los fallos de auditoría se probaron en MySQL de pruebas; no se bloquearon cuentas reales para esa comprobación. La credencial histórica del respaldo fue rechazada por TiDB; esto no demuestra la rotación de todos los secretos. Las pruebas automatizadas no sustituyen una revisión de infraestructura ni una prueba de penetración completa.

## Alcance pendiente y operación

- No hay MFA, reapertura de grupos cerrados, prerrequisitos, calendario de exámenes ni egreso automático implementados.
- Las alertas de IP se calculan al consultar; no son notificaciones automáticas ni un sistema SIEM.
- El CSV del panel administrativo avanzado exporta las filas visibles, no todo el historial.
- Retención de datos y logs, respaldos con pruebas de restauración, rotación de secretos, supervisión y acceso institucional a proveedores requieren operación y verificación continuas.
- Rendimiento e índices deben medirse con volumen representativo antes de afirmar capacidad de carga.

## Documentación técnica

- [Seguridad 2.2: reglas actuales y comprobaciones](docs/SEGURIDAD_2_2.md).
- [Portales académicos: reglas, permisos y migración](docs/PORTALES_ACADEMICOS.md).
- [Capa 2: despliegue y auditoría](docs/CAPA2_DESPLIEGUE.md).
- [Diagnóstico de auditoría](docs/CAPA2_AUDITORIA_DIAGNOSTICO.md).
- [Verificación de la capa antibots](docs/QA_CAPA1_ANTIBOTS.md).

Los documentos de capas anteriores conservan el contexto de sus versiones; para bloqueo y CSP prevalece la descripción de seguridad 2.2.

## Demostración de seguridad

Ejecutar `python3 tools/demo_seguridad.py --base-url https://campus-security-frontend-topaz.vercel.app` para generar un informe HTML/JSON de controles HTTP con pocas solicitudes, sin credenciales. Ver el [guion y las pruebas aisladas de bloqueo, inyección y transacciones](docs/DEMOSTRACION_SEGURIDAD.md). Las pruebas SQL usan MySQL descartable; el chequeo público no conecta directamente a TiDB.
