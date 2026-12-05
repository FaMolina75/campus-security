#!/usr/bin/env python3
"""Demostración HTTP limitada: sin credenciales, sin ráfagas ni acceso SQL directo."""
import argparse
import html
import http.cookiejar
import json
from pathlib import Path
import sys
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPCookieProcessor, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validar_destino(value):
    u = urlsplit(value)
    locales = {'localhost', '127.0.0.1', '::1'}
    publicado = u.hostname == 'campus-security-frontend-topaz.vercel.app'
    if (u.username or u.password or u.path not in ('', '/') or u.query or u.fragment
            or not (u.hostname in locales or publicado)
            or u.scheme not in ('http', 'https')
            or (publicado and (u.scheme != 'https' or u.port not in (None, 443)))):
        raise argparse.ArgumentTypeError('Usa localhost o el origen HTTPS publicado de SecurityCampus, sin ruta ni credenciales.')
    return value.rstrip('/')


def ejecutar(base):
    opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect())
    resultados = []

    def pedir(path, payload=None, csrf=None):
        headers = {'Accept': 'application/json', 'User-Agent': 'SecurityCampus-demo/1.0'}
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        if csrf:
            headers['X-CSRF-Token'] = csrf
        try:
            r = opener.open(Request(base + path, data=payload, headers=headers), timeout=30)
        except HTTPError as exc:
            r = exc
        with r:
            data = r.read(65536)
            try:
                obj = json.loads(data)
            except (ValueError, UnicodeDecodeError):
                obj = {}
            return r.status, obj

    def registrar(nombre, ok, detalle, status=None):
        resultados.append(dict(prueba=nombre, aprobado=bool(ok), http=status, detalle=detalle))
        print(f"[{'OK' if ok else 'REVISAR'}] {nombre}: {detalle}", flush=True)

    status, obj = pedir('/api/health')
    registrar('Servidor', status == 200 and obj.get('version') == '2.2-security',
              'Versión 2.2-security esperada.', status)
    for nombre, path in [('Sesión', '/api/auth/me'),
                         ('Expedientes', '/api/campus/alumnos'),
                         ('Auditoría', '/api/admin/auditoria/operaciones')]:
        status, _ = pedir(path)
        registrar(nombre, status == 401, 'Consulta anónima debe rechazarse con 401.', status)
    status, obj = pedir('/api/auth/csrf')
    csrf = obj.get('csrf_token')
    registrar('Inicialización CSRF', status == 200 and isinstance(csrf, str) and bool(csrf),
              'Token obtenido en una sesión anónima; no se guarda en el informe.', status)
    login = json.dumps({'correo': 'demo-seguridad@example.com', 'password': 'valor-invalido-de-demostracion'}).encode()
    status, obj = pedir('/api/auth/login', login)
    registrar('Escritura sin CSRF', status == 403 and 'CSRF' in obj.get('error', ''),
              'El servidor debe identificar el rechazo CSRF.', status)
    if csrf:
        status, obj = pedir('/api/auth/login', login, csrf)
        registrar('Login sin CAPTCHA', status == 403 and 'reCAPTCHA' in obj.get('error', ''),
                  'El servidor debe rechazar la falta de CAPTCHA; no prueba el contador de contraseñas.', status)
        status, _ = pedir('/api/auth/login', b'{"padding":"' + b'x' * 1048576 + b'"}', csrf)
        registrar('Cuerpo mayor de 1 MB', status == 413, 'Debe rechazarse con 413.', status)
    else:
        registrar('Pruebas dependientes de CSRF', False, 'No ejecutadas: falta token CSRF válido.')
    return resultados


def guardar(destino, base, resultados):
    informe = {'fecha_utc': datetime.now(timezone.utc).isoformat(), 'destino': base,
               'alcance': 'HTTP anónimo; no certifica la base de datos ni el bloqueo de cuentas.',
               'resultados': resultados}
    destino.mkdir(parents=True, exist_ok=True)
    (destino / 'resultados.json').write_text(json.dumps(informe, ensure_ascii=False, indent=2), encoding='utf-8')
    filas = ''.join('<tr><td>' + html.escape(r['prueba']) + '</td><td>' +
                    ('OK' if r['aprobado'] else 'REVISAR') + '</td><td>' + str(r['http'] or '—') +
                    '</td><td>' + html.escape(r['detalle']) + '</td></tr>' for r in resultados)
    contenido = '''<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Demostración de seguridad · SecurityCampus</title><body><h1>SecurityCampus: evidencia HTTP</h1>'''
    contenido += '<p>Destino: ' + html.escape(base) + '</p><p>Fecha UTC: ' + informe['fecha_utc'] + '</p>'
    contenido += '<p>' + informe['alcance'] + '</p><table border="1" cellpadding="8"><tr><th>Prueba</th><th>Resultado</th><th>HTTP</th><th>Qué demuestra</th></tr>' + filas + '</table>'
    contenido += '<p>No se probaron aquí: bloqueo al tercer fallo, SQL, transacciones, TLS de la base ni permisos entre usuarios autenticados. Utilizar las pruebas aisladas documentadas.</p></body></html>'
    (destino / 'informe.html').write_text(contenido, encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-url', type=validar_destino, required=True)
    parser.add_argument('--salida', type=Path, default=Path('demo-resultados'))
    args = parser.parse_args()
    try:
        resultados = ejecutar(args.base_url)
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        print(f'Comprobación interrumpida ({type(exc).__name__}); no se genera un informe de éxito.', file=sys.stderr)
        return 2
    guardar(args.salida, args.base_url, resultados)
    print('Informe: ' + str((args.salida / 'informe.html').resolve()))
    return 0 if all(r['aprobado'] for r in resultados) else 1


if __name__ == '__main__':
    sys.exit(main())
