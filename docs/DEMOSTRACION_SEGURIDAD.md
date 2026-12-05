# Demostración controlada de seguridad

La demostración tiene dos partes: evidencia HTTP contra la aplicación y pruebas con base de datos aislada. Ninguna requiere publicar secretos o desactivar controles del servicio real.

## 1. Login y acceso a datos: informe visible

Desde la raíz del repositorio, con Python 3.12:

```sh
python3 tools/demo_seguridad.py --base-url https://campus-security-frontend-topaz.vercel.app
```

Abrir `demo-resultados/informe.html` en el navegador. El archivo `resultados.json` conserva resultados para revisión. El script hace nueve solicitudes secuenciales, sin contraseña real ni sesión autenticada; una solicitud supera ligeramente 1 MB para comprobar el rechazo 413. Un login sin CAPTCHA puede dejar un evento de rechazo en la auditoría.

| Acción de demostración | Evidencia esperada |
| --- | --- |
| Consultar versión | API 2.2-security disponible. |
| Pedir sesión, expedientes o auditoría sin autenticación | 401 en cada recurso. |
| Obtener CSRF | Token vinculado a la sesión anónima, omitido del informe. |
| Enviar login sin CSRF | 403 identificado como rechazo CSRF. |
| Enviar login con CSRF, sin CAPTCHA | 403 identificado como rechazo de reCAPTCHA. |
| Enviar cuerpo mayor de 1 MB | 413. |

La salida es `OK` o `REVISAR` por comprobación. Código de salida: 0 si todas pasan, 1 si hay resultados inesperados, 2 si la ejecución se interrumpe. No se interpreta cualquier error 403 como evidencia correcta: se comprueba también el mensaje para CSRF y CAPTCHA. Un 429 requiere esperar la ventana del limitador antes de repetir; no ejecutar en bucle.

Solo se aceptan el origen HTTPS publicado y localhost; se rechazan redirecciones. Para una instancia local compatible:

```sh
python3 tools/demo_seguridad.py --base-url http://127.0.0.1:5000 --salida demo-resultados
```

El script no conecta a TiDB, no extrae datos, no prueba contraseñas reales y no ejecuta carga masiva. Rechazar una consulta anónima demuestra el control de acceso de esa ruta, no la seguridad completa de la base.

## 2. Bloqueo, SQL y transacciones: MySQL descartable

Las pruebas existentes usan una base local fija `campus_academic_isolated_test` con registros sintéticos. Preparan el esquema y vacían sus tablas entre casos. **El puerto debe pertenecer a una instancia descartable dedicada a pruebas.** No reutilizar una base personal, institucional o de producción.

El workflow `.github/workflows/antibot-tests.yml` prepara automáticamente MySQL efímero y ejecuta la suite. Esa es la opción reproducible sin configurar una base manualmente.

Si ya se dispone de MySQL de pruebas en localhost, root sin contraseña, usar su puerto:

```sh
CAMPUS_MYSQL_TEST_PORT=3306 python -m unittest discover -s tests -p 'test_security_mysql.py' -v
```

Sin esa variable se omiten las pruebas MySQL: **omitida no significa aprobada**. El acceso utiliza exclusivamente localhost y la base fija; no utiliza las variables de conexión a TiDB.

Casos que se pueden mostrar en la terminal y explicar:

| Prueba | Qué comprueba |
| --- | --- |
| `test_third_failure_locks_until_admin_and_revokes_existing_sessions` | Dos fallos 401, tercero 403, contador en tres, bloqueo persistente y sesiones revocadas. |
| `test_admin_unlock_clears_counter_and_allows_login` | Desbloqueo administrativo, reinicio del contador y acceso posterior. |
| `test_three_concurrent_failures_lock_exactly_once` | Tres intentos simultáneos producen un único evento de bloqueo. |
| `test_sql_payload_is_data_not_a_login_or_database_change` | Un correo y contraseña con sintaxis de inyección no crean sesión ni modifican la cantidad de usuarios. No pretende cubrir todas las variantes de SQLi. |
| `test_audit_failure_rolls_back_successful_login_and_session` | Un fallo inducido de auditoría impide confirmar una sesión. |
| `test_audit_failure_rolls_back_third_failure_lock` | La transacción no deja un bloqueo parcial si falla el registro de auditoría. |
| `test_password_recovery_does_not_unlock_blocked_account` | Recuperar la contraseña no evita el bloqueo administrativo. |

En estas pruebas se simula la respuesta de reCAPTCHA **solo dentro del proceso de pruebas**, y se sustituye la conexión por MySQL local. Así se llega a la lógica de contraseña y transacciones sin resolver desafíos reales. No se modifica ni se omite el CAPTCHA de producción.

Para demostrar permisos entre roles, notas, cupo y preservación del historial, ejecutar la suite completa con ese mismo MySQL efímero:

```sh
CAMPUS_MYSQL_TEST_PORT=3306 python -m unittest discover -s tests -p 'test_*.py' -v
```

## Guion para exponer

1. Abrir el login y señalar el CAPTCHA; no mostrar claves privadas ni consolas de proveedores con secretos.
2. Ejecutar el chequeo HTTP y abrir el informe. Explicar qué petición se rechazó y por qué.
3. Mostrar en CI o terminal los casos MySQL aprobados: inyección, tres fallos, desbloqueo y auditoría atómica.
4. Relacionar cada resultado con `backend/app.py`, `backend/academico.py` y las pruebas correspondientes.
5. Si se muestra el bloqueo en vivo, usar exclusivamente una cuenta demo y mantener una sesión administrativa de respaldo para desbloquearla. Cada intento de contraseña debe pasar un CAPTCHA válido; el script HTTP no realiza este paso.

No presentar este material como un pentest completo. No mide resistencia a DDoS, configuración de red de TiDB, privilegios del proveedor, restauración de respaldos o todas las formas de inyección. El reporte HTTP tampoco demuestra permisos entre dos usuarios autenticados.
