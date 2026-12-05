# Correcciones de seguridad 2.2

## Comportamiento de acceso

Tres contraseñas incorrectas consecutivas para una cuenta existente, después de validar reCAPTCHA, bloquean la cuenta. La tercera respuesta es 403; los primeros dos errores son 401. CAPTCHA ausente, inválido o un formulario trampa no incrementan el contador. Una cuenta inexistente tampoco crea estados de bloqueo.

El bloqueo queda en la base de datos, afecta a todos los procesos e IP y revoca las sesiones existentes. Solo un administrador puede desbloquear la cuenta; esperar o recuperar/restablecer la contraseña no elimina ese bloqueo. El desbloqueo reinicia el contador. Un login correcto anterior al umbral también reinicia los fallos consecutivos.

Se mantienen los límites de solicitudes por IP y por cuenta. El bloqueo se aplica también a administradores: debe existir un administrador de respaldo o un procedimiento de recuperación del operador de base de datos. No hay un endpoint público de desbloqueo ni una excepción secreta para administradores.

## Auditoría

Login, bloqueo automático, cierre de sesión, recuperación y verificación de correo guardan sus cambios con auditoría en la misma transacción. Altas de usuarios, carreras y materias, edición del perfil, bloqueo de IP y registro de tickets usan el mismo mecanismo. La captura de unidades y los movimientos académicos ya eran atómicos.

Un fallo al guardar la auditoría impide confirmar la operación; no se anuncia éxito con cambios ya guardados sin evento. La entrega SMTP es una operación externa posterior al registro durable: su entrega se comprueba en Brevo y en el buzón, no con el texto genérico de recuperación. No se registran contraseñas ni códigos en las auditorías.

## Navegador

Login y panel administrativo usan JS y CSS externos del mismo origen. Bootstrap 5.3.3, FontAwesome 6.5.2 y SweetAlert2 11.26.26 se distribuyen localmente con versiones, licencias y huellas SHA-256 en assets/vendor/manifest.json. No se ejecutan bibliotecas desde un enlace de versión mayor mutable en cada visita.

La CSP global prohíbe scripts/estilos incrustados y eval. Solo habilita los orígenes de Google necesarios para reCAPTCHA; el portal académico y el panel administrativo tienen políticas exclusivamente del mismo origen. No se añaden excepciones unsafe-inline para resolver errores visuales.

## HTTP

Solicitudes mayores de 1 MB devuelven 413 con un mensaje JSON. Las excepciones HTTP conservan su clasificación y el límite 429 admite Retry-After sin producir errores por acceder a una tupla como respuesta.

## Publicación y reversión

No se requiere migración: se usan las columnas existentes intentos_fallidos, bloqueado y bloqueo_hasta. Publicar backend y frontend de este commit y comprobar health versión 2.2-security, CSP, 413, CSRF y acceso anónimo. Revertir el código no desbloquea las cuentas ya bloqueadas ni elimina sus eventos.

Las pruebas completas de GitHub usan MySQL efímero y usuarios sintéticos. Cubren intentos simultáneos, revocación de sesiones, desbloqueo, contador consecutivo, rechazo de CAPTCHA y reversión si falla la auditoría. Nunca modifican TiDB de producción.

## Credenciales históricas

Durante esta revisión, un intento de conexión TLS con la credencial incluida en el respaldo antiguo fue rechazado por TiDB con error de autenticación 1045. No se conservó ni publicó el valor de esa credencial en los cambios. Esta comprobación confirma que esa combinación de usuario y contraseña ya no autentica; no sustituye la revisión institucional de otros secretos ni una auditoría de permisos del proveedor.
