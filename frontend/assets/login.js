
    "use strict";

    /* SecurityCampus V2: login y registro con reCAPTCHA v2. */


    // =========================================================
    // 1. CONFIGURACIÓN
    // =========================================================

    const API_BASE = "/api";

    const RUTAS_POR_ROL = Object.freeze({
        admin: "/academico.html",
        coordinadora: "/academico.html",
        profesor: "/academico.html",
        alumno: "/academico.html"
    });

    let csrfToken = null;

    let recaptchaSiteKey = null;
    let recaptchaLoginId = null;
    let recaptchaRegistroId = null;
    let recaptchaRecuperacionId = null;
    let recaptchaVerificacionId = null;
    let registroEnProceso = false;

    let loginEnProceso = false;


    // =========================================================
    // 2. UTILIDADES
    // =========================================================

    function $(id) {
        return document.getElementById(id);
    }


    function mostrarAlerta(icon, title, text) {
        return Swal.fire({
            icon,
            title,
            text,
            confirmButtonColor: "#2563eb"
        });
    }


    function activarBoton(id, activo, textoEspera = "Procesando...") {
        const boton = $(id);

        if (activo) {
            boton.dataset.textoOriginal = boton.innerHTML;
            boton.disabled = true;
            boton.textContent = textoEspera;
        } else {
            boton.disabled = false;

            if (boton.dataset.textoOriginal) {
                boton.innerHTML = boton.dataset.textoOriginal;
            }
        }
    }


    function normalizarCorreo(correo) {
        return String(correo || "")
            .trim()
            .toLowerCase();
    }


    function obtenerRutaRol(rol) {
        return RUTAS_POR_ROL[rol] || null;
    }


    function redirigirUsuario(usuario) {
        if (!usuario || typeof usuario !== "object") {
            throw new Error("El servidor no devolvió un usuario válido.");
        }

        const ruta = obtenerRutaRol(usuario.rol);

        if (!ruta) {
            throw new Error("El rol de la cuenta no está reconocido.");
        }

        window.location.replace(ruta);
    }


    // =========================================================
    // 3. CLIENTE API
    // =========================================================

    // Evita solicitudes GET idénticas simultáneas (por ejemplo, al abrir modales).
    // No se cachean respuestas: solo se comparte la petición mientras está activa.
    const solicitudesGetPendientes = new Map();

    async function apiRequest(
        endpoint,
        {
            method = "GET",
            body = null,
            requireCsrf = true
        } = {}
    ) {
        const metodo = method.toUpperCase();

        const headers = {
            "Accept": "application/json"
        };

        if (body !== null) {
            headers["Content-Type"] = "application/json";
        }

        const esEscritura = ![
            "GET",
            "HEAD",
            "OPTIONS"
        ].includes(metodo);

        if (esEscritura && requireCsrf) {
            if (!csrfToken) {
                throw new Error(
                    "No se pudo inicializar la protección de seguridad."
                );
            }

            headers["X-CSRF-Token"] = csrfToken;
        }

        const claveGet = metodo === "GET" && body === null
            ? endpoint
            : null;

        if (claveGet !== null && solicitudesGetPendientes.has(claveGet)) {
            return solicitudesGetPendientes.get(claveGet);
        }

        const ejecutar = async () => {
            const respuesta = await fetch(
                `${API_BASE}${endpoint}`,
                {
                    method: metodo,
                    credentials: "include",
                    headers,
                    cache: "no-store",
                    body: body === null
                        ? undefined
                        : JSON.stringify(body)
                }
            );

            const tipoContenido =
                respuesta.headers.get("content-type") || "";

            const data = tipoContenido.includes("application/json")
                ? await respuesta.json()
                : {};

            if (!respuesta.ok) {
                if (respuesta.status === 429) {
                    throw new Error(
                        "Hay demasiadas solicitudes en este momento. Espera un poco antes de volver a intentar."
                    );
                }
                throw new Error(
                    data.error ||
                    data.mensaje ||
                    `Error HTTP ${respuesta.status}`
                );
            }

            return data;
        };

        if (claveGet === null) {
            return ejecutar();
        }

        const pendiente = ejecutar();
        solicitudesGetPendientes.set(claveGet, pendiente);
        try {
            return await pendiente;
        } finally {
            solicitudesGetPendientes.delete(claveGet);
        }
    }


    // =========================================================
    // 4. OBTENER TOKEN CSRF
    // =========================================================

    async function cargarCsrf() {
        const data = await apiRequest(
            "/auth/csrf"
        );

        if (
            !data.csrf_token ||
            typeof data.csrf_token !== "string"
        ) {
            throw new Error(
                "El servidor no proporcionó un token CSRF válido."
            );
        }

        csrfToken = data.csrf_token;
    }



    async function prepararRecaptcha() {
        $("recaptchaMensaje").textContent = "Cargando verificación de seguridad…";
        const config = await apiRequest("/auth/recaptcha-config");
        if (!config.site_key) throw new Error("reCAPTCHA no está configurado.");
        recaptchaSiteKey = config.site_key;
        const inicio = Date.now();
        while ((!window.grecaptcha || typeof window.grecaptcha.render !== "function") && Date.now() - inicio < 15000) {
            await new Promise(resolve => setTimeout(resolve, 150));
        }
        if (!window.grecaptcha || typeof window.grecaptcha.render !== "function") throw new Error("No se pudo cargar Google reCAPTCHA.");
        recaptchaLoginId = window.grecaptcha.render("googleRecaptchaLogin", {sitekey: recaptchaSiteKey, "expired-callback": () => $("recaptchaMensaje").textContent = "La verificación expiró."});
        $("recaptchaMensaje").textContent = "";
    }

    function tokenRecaptcha(tipo) {
        const id = ({login:recaptchaLoginId, registro:recaptchaRegistroId, recuperacion:recaptchaRecuperacionId, verificacion:recaptchaVerificacionId})[tipo];
        if (id === null || !window.grecaptcha) throw new Error("La verificación de seguridad no está disponible.");
        const token = window.grecaptcha.getResponse(id);
        if (!token) throw new Error("Marca la casilla de Google reCAPTCHA.");
        return token;
    }

    function reiniciarRecaptcha(tipo) {
        const id = ({login:recaptchaLoginId, registro:recaptchaRegistroId, recuperacion:recaptchaRecuperacionId, verificacion:recaptchaVerificacionId})[tipo];
        if (id !== null && window.grecaptcha) window.grecaptcha.reset(id);
    }

    async function cargarCarrerasRegistro() {
        const selector = $("regCarrera");
        selector.disabled = true;
        selector.replaceChildren(new Option("Cargando carreras...", ""));
        try {
            const data = await apiRequest("/auth/carreras");
            const carreras = Array.isArray(data) ? data : data.carreras;
            if (!Array.isArray(carreras)) throw new Error("Respuesta de carreras inválida.");
            selector.replaceChildren(new Option("Selecciona una carrera", ""));
            for (const c of carreras) {
                if (c.id_carrera != null && (c.nombre || c.nombre_carrera)) selector.add(new Option(c.nombre || c.nombre_carrera, String(c.id_carrera)));
            }
            if (selector.options.length < 2) throw new Error("No hay carreras activas.");
            selector.disabled = false;
        } catch (error) {
            selector.replaceChildren(new Option("Carreras no disponibles", ""));
            $("recaptchaRegistroMensaje").textContent = error.message;
        }
    }

    async function registrarAlumno(evento) {
        evento.preventDefault();
        if (registroEnProceso) return;
        const nombre = $("regNombre").value.trim();
        const correo = normalizarCorreo($("regCorreo").value);
        const id_carrera = Number($("regCarrera").value);
        const password = $("regPassword").value;
        if (nombre.length < 3 || !correo || !Number.isSafeInteger(id_carrera) || id_carrera <= 0) {
            await mostrarAlerta("warning", "Datos incompletos", "Revisa tu nombre, correo y carrera."); return;
        }
        if (password.length < 12 || password.length > 128 || password !== $("regConfirmarPassword").value) {
            await mostrarAlerta("warning", "Contraseña inválida", "Usa entre 12 y 128 caracteres y confirma la misma contraseña."); return;
        }
        let recaptcha_token;
        try { recaptcha_token = tokenRecaptcha("registro"); }
        catch (error) { $("recaptchaRegistroMensaje").textContent = error.message; return; }
        registroEnProceso = true;
        activarBoton("btnRegistrarAlumno", true, "Registrando...");
        try {
            const respuesta = await apiRequest("/auth/registro-alumno", {method:"POST", body:{nombre,correo,password,id_carrera,recaptcha_token,sitio_web:$("hpRegistro").value}});
            const matricula = respuesta.matricula || (respuesta.usuario && respuesta.usuario.matricula);
            $("formRegistroAlumno").reset();
            reiniciarRecaptcha("registro");
            $("logCorreo").value = correo;
            $("verCorreo").value = correo;
            await mostrarAlerta("success", "Cuenta creada", "Matrícula: " + (matricula || "generada por el servidor") + ". Solicita el código para verificar tu correo.");
            const modal = $("modalRegistroAlumno");
            modal.addEventListener("hidden.bs.modal", () => bootstrap.Modal.getOrCreateInstance($("modalVerificarCorreo")).show(), {once:true});
            bootstrap.Modal.getOrCreateInstance(modal).hide();
        } catch (error) {
            reiniciarRecaptcha("registro");
            await mostrarAlerta("error", "No se pudo registrar", error.message);
        } finally {
            registroEnProceso = false;
            activarBoton("btnRegistrarAlumno", false);
        }
    }

    // =========================================================
    // 6. LOGIN
    // =========================================================

    async function realizarLogin(evento) {
        evento.preventDefault();

        if (loginEnProceso) {
            return;
        }

        const correo = normalizarCorreo(
            $("logCorreo").value
        );

        const password = $("logPass").value;


        if (!correo || !password) {
            await mostrarAlerta(
                "warning",
                "Datos incompletos",
                "Ingresa tu correo y contraseña."
            );

            return;
        }

        let recaptcha_token;
        try { recaptcha_token = tokenRecaptcha("login"); }
        catch (error) { $("recaptchaMensaje").textContent = error.message; return; }

        loginEnProceso = true;

        activarBoton(
            "btnLogin",
            true,
            "Autenticando..."
        );

        try {
            /*
            El backend debe:

            1. Validar CAPTCHA.
            2. Verificar contraseña.
            3. Comprobar correo verificado.
            4. Comprobar bloqueos.
            5. Crear sesión segura.
            6. Enviar cookie HttpOnly.
            7. Devolver usuario y rol.
            */

            const respuesta = await apiRequest(
                "/auth/login",
                {
                    method: "POST",
                    body: {
                        correo,
                        password,
                        recaptcha_token,
                        sitio_web: $("hpLogin").value
                    }
                }
            );

            /*
            Después de autenticar, obtenemos la identidad
            desde la sesión del servidor.

            No utilizamos sessionStorage.
            */

            const resultadoSesion = await apiRequest(
                "/auth/me"
            );

            const usuario =
                resultadoSesion.usuario || resultadoSesion;

            $("logPass").value = "";



            redirigirUsuario(usuario);

        } catch (error) {
            $("logPass").value = "";



            await mostrarAlerta(
                "error",
                "Acceso denegado",
                error.message ||
                "No fue posible iniciar sesión."
            );

            reiniciarRecaptcha("login");

        } finally {
            loginEnProceso = false;

            activarBoton(
                "btnLogin",
                false
            );
        }
    }


    // =========================================================
    // 7. SOLICITAR RECUPERACIÓN
    // =========================================================

    async function solicitarRecuperacion(evento) {
        evento.preventDefault();

        const correo = normalizarCorreo(
            $("recCorreo").value
        );

        let recaptcha_token;
        try { recaptcha_token = tokenRecaptcha("recuperacion"); }
        catch (error) { $("recaptchaRecuperacionMensaje").textContent = error.message; return; }
        $("recaptchaRecuperacionMensaje").textContent = "";
        activarBoton(
            "btnSolicitarRecuperacion",
            true,
            "Procesando..."
        );

        try {
            await apiRequest(
                "/auth/recuperar-solicitar",
                {
                    method: "POST",
                    body: {
                        correo, recaptcha_token, sitio_web: $("hpRecuperacion").value
                    }
                }
            );

            bootstrap.Modal.getOrCreateInstance(
                $("modalRecuperar")
            ).hide();

            $("formCambiarPass").reset();

            $("cambioCorreo").value = correo;

            bootstrap.Modal.getOrCreateInstance(
                $("modalCambiarPass")
            ).show();

            await mostrarAlerta(
                "info",
                "Revisa tu correo",
                "Si existe una cuenta asociada, recibirás un código de recuperación."
            );

        } catch (error) {
            await mostrarAlerta(
                "error",
                "No se pudo procesar la solicitud",
                error.message
            );

        } finally {
            reiniciarRecaptcha("recuperacion");
            activarBoton(
                "btnSolicitarRecuperacion",
                false
            );
        }
    }


    // =========================================================
    // 8. CAMBIAR CONTRASEÑA
    // =========================================================

    async function ejecutarCambioPass(evento) {
        evento.preventDefault();

        const correo = normalizarCorreo(
            $("cambioCorreo").value
        );

        const token = $("cambioToken")
            .value
            .trim();

        const password1 = $("cambioPass1").value;

        const password2 = $("cambioPass2").value;

        if (!/^\d{6}$/.test(token)) {
            await mostrarAlerta(
                "warning",
                "Código inválido",
                "Ingresa los seis dígitos del código."
            );

            return;
        }

        if (password1.length < 12) {
            await mostrarAlerta(
                "warning",
                "Contraseña demasiado corta",
                "La nueva contraseña debe tener al menos 12 caracteres."
            );

            return;
        }

        if (password1 !== password2) {
            await mostrarAlerta(
                "warning",
                "Las contraseñas no coinciden",
                "Verifica los dos campos."
            );

            return;
        }

        activarBoton(
            "btnGuardarCambioPass",
            true,
            "Validando..."
        );

        try {
            await apiRequest(
                "/auth/recuperar-cambiar",
                {
                    method: "POST",
                    body: {
                        correo,
                        token,
                        nueva_password: password1
                    }
                }
            );

            bootstrap.Modal.getOrCreateInstance(
                $("modalCambiarPass")
            ).hide();

            $("formCambiarPass").reset();

            $("logPass").value = "";

            await mostrarAlerta(
                "success",
                "Contraseña actualizada",
                "Si el código fue validado, tu contraseña se ha actualizado. Ya puedes iniciar sesión."
            );

            reiniciarRecaptcha("login");

        } catch (error) {
            await mostrarAlerta(
                "error",
                "No fue posible cambiar la contraseña",
                error.message
            );

        } finally {
            activarBoton(
                "btnGuardarCambioPass",
                false
            );
        }
    }


    // =========================================================
    // 9. SOPORTE TÉCNICO
    // =========================================================

    async function enviarTicketSoporte(evento) {
        evento.preventDefault();

        const nombre = $("sopNombre")
            .value
            .trim();

        const correo = normalizarCorreo(
            $("sopCorreo").value
        );

        const asunto = $("sopAsunto").value;

        const mensaje = $("sopMensaje")
            .value
            .trim();

        if (
            nombre.length < 3 ||
            mensaje.length < 10
        ) {
            await mostrarAlerta(
                "warning",
                "Información insuficiente",
                "Completa tu nombre y describe el problema."
            );

            return;
        }

        activarBoton(
            "btnSoporte",
            true,
            "Enviando..."
        );

        try {
            const respuesta = await apiRequest(
                "/soporte/enviar",
                {
                    method: "POST",
                    body: {
                        nombre,
                        correo,
                        asunto,
                        mensaje
                    }
                }
            );

            bootstrap.Modal.getOrCreateInstance(
                $("modalSoporte")
            ).hide();

            $("formSoporte").reset();

            await mostrarAlerta(
                "success",
                "Solicitud recibida",
                respuesta.mensaje ||
                "Tu solicitud fue recibida por soporte técnico."
            );

        } catch (error) {
            await mostrarAlerta(
                "error",
                "No se pudo enviar el ticket",
                error.message
            );

        } finally {
            activarBoton(
                "btnSoporte",
                false
            );
        }
    }


    // =========================================================
    // 10. MOSTRAR / OCULTAR CONTRASEÑA
    // =========================================================

    function configurarPasswordVisible() {
        $("btnMostrarPassword").addEventListener(
            "click",
            () => {
                const input = $("logPass");

                const visible =
                    input.type === "password";

                input.type = visible
                    ? "text"
                    : "password";

                $("btnMostrarPassword").innerHTML =
                    visible
                        ? '<i class="fa-solid fa-eye-slash"></i>'
                        : '<i class="fa-solid fa-eye"></i>';

                $("btnMostrarPassword").setAttribute(
                    "aria-label",
                    visible
                        ? "Ocultar contraseña"
                        : "Mostrar contraseña"
                );
            }
        );
    }


    // =========================================================
    // 11. COMPROBAR SESIÓN EXISTENTE
    // =========================================================

    async function comprobarSesionExistente() {
        try {
            const respuesta = await apiRequest(
                "/auth/me"
            );

            const usuario =
                respuesta.usuario || respuesta;

            if (
                usuario &&
                usuario.rol &&
                obtenerRutaRol(usuario.rol)
            ) {
                redirigirUsuario(usuario);
            }

        } catch (error) {
            /*
            Una respuesta 401 es normal cuando
            el visitante todavía no ha iniciado sesión.

            No se muestra un error por ese motivo.
            */
        }
    }


    // =========================================================
    // 12. INICIALIZACIÓN
    // =========================================================


    // VERIFICACIÓN DE CORREO INSTITUCIONAL
    async function solicitarVerificacionCorreo(evento) {
        evento.preventDefault();
        const correo = normalizarCorreo($("verCorreo").value);

        let recaptcha_token;
        try { recaptcha_token = tokenRecaptcha("verificacion"); }
        catch (error) { $("recaptchaVerificacionMensaje").textContent = error.message; return; }
        $("recaptchaVerificacionMensaje").textContent = "";
        activarBoton("btnSolicitarVerificacion", true, "Enviando...");
        try {
            const respuesta = await apiRequest(
                "/auth/verificacion-solicitar",
                {method: "POST", body: {correo, recaptcha_token, sitio_web: $("hpVerificacion").value}}
            );
            await mostrarAlerta(
                "info",
                "Revisa tu correo",
                respuesta.mensaje ||
                "Si tu cuenta está pendiente, recibirás un código."
            );
        } catch (error) {
            await mostrarAlerta(
                "error", "No se pudo solicitar el código", error.message
            );
        } finally {
            reiniciarRecaptcha("verificacion");
            activarBoton("btnSolicitarVerificacion", false);
        }
    }

    async function confirmarVerificacionCorreo(evento) {
        evento.preventDefault();
        const correo = normalizarCorreo($("verCorreo").value);
        const codigo = $("verCodigo").value.trim();

        if (!/^\d{6}$/.test(codigo)) {
            await mostrarAlerta(
                "warning", "Código inválido", "Ingresa seis dígitos."
            );
            return;
        }

        activarBoton("btnConfirmarVerificacion", true, "Verificando...");
        try {
            const respuesta = await apiRequest(
                "/auth/verificacion-confirmar",
                {method: "POST", body: {correo, codigo}}
            );

            $("logCorreo").value = correo;
            $("verCodigo").value = "";
            bootstrap.Modal.getOrCreateInstance(
                $("modalVerificarCorreo")
            ).hide();

            await mostrarAlerta(
                "success",
                "Correo verificado",
                respuesta.mensaje || "Ya puedes iniciar sesión."
            );
            reiniciarRecaptcha("login");
        } catch (error) {
            await mostrarAlerta(
                "error", "No se pudo verificar el correo", error.message
            );
        } finally {
            activarBoton("btnConfirmarVerificacion", false);
        }
    }

    async function inicializarLogin() {
        $("formSolicitarVerificacion").addEventListener(
            "submit", solicitarVerificacionCorreo
        );

        $("formConfirmarVerificacion").addEventListener(
            "submit", confirmarVerificacionCorreo
        );

        $("modalVerificarCorreo").addEventListener(
            "show.bs.modal",
            () => {
                const correoLogin = normalizarCorreo($("logCorreo").value);
                if (correoLogin) {
                    $("verCorreo").value = correoLogin;
                }
            }
        );

        $("formLogin").addEventListener(
            "submit",
            realizarLogin
        );

        $("formRecuperar").addEventListener(
            "submit",
            solicitarRecuperacion
        );

        $("formCambiarPass").addEventListener(
            "submit",
            ejecutarCambioPass
        );

        $("formSoporte").addEventListener(
            "submit",
            enviarTicketSoporte
        );


        configurarPasswordVisible();
        $("formRegistroAlumno").addEventListener("submit", registrarAlumno);
        $("modalRecuperar").addEventListener("shown.bs.modal", () => {
            if (recaptchaSiteKey && recaptchaRecuperacionId === null) recaptchaRecuperacionId = window.grecaptcha.render("googleRecaptchaRecuperacion", {sitekey:recaptchaSiteKey});
        });
        $("modalVerificarCorreo").addEventListener("shown.bs.modal", () => {
            if (recaptchaSiteKey && recaptchaVerificacionId === null) recaptchaVerificacionId = window.grecaptcha.render("googleRecaptchaVerificacion", {sitekey:recaptchaSiteKey});
        });
        $("modalRegistroAlumno").addEventListener("shown.bs.modal", async () => {
            await cargarCarrerasRegistro();
            if (recaptchaSiteKey && recaptchaRegistroId === null) recaptchaRegistroId = window.grecaptcha.render("googleRecaptchaRegistro", {sitekey:recaptchaSiteKey});
        });

        /*
        No borramos sessionStorage.

        Tampoco cerramos automáticamente
        una sesión válida al entrar al login.
        */

        try {
            // Cargar reCAPTCHA en paralelo: no esperar a la consulta de sesión
            // ni al token CSRF para empezar a mostrar la casilla.
            const inicioSeguridad = Promise.all([
                cargarCsrf(),
                prepararRecaptcha()
            ]);
            await comprobarSesionExistente();
            await inicioSeguridad;

        } catch (error) {
            console.error(
                "Error inicializando login:",
                error
            );

            await mostrarAlerta(
                "error",
                "Servicio temporalmente no disponible",
                "No fue posible inicializar los controles de seguridad. Actualiza la página."
            );
        }
    }


    document.addEventListener(
        "DOMContentLoaded",
        inicializarLogin
    );

