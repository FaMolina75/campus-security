
    "use strict";

    /*
    ============================================================
    SECURITYCAMPUS V2
    FRONTEND ADMINISTRATIVO

    CONTRATO DE AUTENTICACIÓN ESPERADO:

    GET  /api/auth/me
    GET  /api/auth/csrf
    POST /api/auth/logout

    La sesión se mantiene mediante una cookie HttpOnly
    administrada por el backend.

    El backend debe:
    - Verificar autenticación en cada endpoint.
    - Verificar el rol admin.
    - Aplicar CSRF en operaciones de escritura.
    - Revocar sesiones.
    - Aplicar 120 segundos de inactividad.
    - Restringir CORS al origen autorizado.
    ============================================================
    */


    // ==========================================================
    // 1. CONFIGURACIÓN
    // ==========================================================

    /*
    En desarrollo local:
    Frontend: http://localhost:5500
    Backend:  http://127.0.0.1:5000

    Para producción se debe configurar la URL mediante
    un proceso de compilación o configuración controlada.

    No apuntamos a Render mientras probamos V2.
    */

    const API_BASE = "/api";

    const LOGIN_URL = "../../index.html";

    const INACTIVITY_LIMIT = 120000;

    let csrfToken = null;

    let currentUser = null;

    let lastActivity = Date.now();

    let sessionClosed = false;

    let activityRefreshTimer = null;


    // ==========================================================
    // 2. UTILIDADES
    // ==========================================================

    function $(id) {
        return document.getElementById(id);
    }


    function valor(id) {
        return $(id).value.trim();
    }


    function textoSeguro(valorEntrada) {
        return String(valorEntrada ?? "");
    }


    function escaparHTML(valorEntrada) {
        return textoSeguro(valorEntrada)
            .replaceAll("&", "&amp;")
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;")
            .replaceAll('"', "&quot;")
            .replaceAll("'", "&#39;");
    }


    function fechaLegible(fecha) {
        if (!fecha) return "—";

        const valor = new Date(fecha);

        return Number.isNaN(valor.getTime())
            ? textoSeguro(fecha)
            : valor.toLocaleString("es-MX");
    }


    function mostrarError(error) {
        console.error("SecurityCampus V2:", error);

        Swal.fire({
            icon: "error",
            title: "Operación no completada",
            text: error.message || "Ocurrió un problema inesperado."
        });
    }


    function mensajeExito(titulo, mensaje) {
        return Swal.fire({
            icon: "success",
            title: titulo,
            text: mensaje,
            confirmButtonColor: "#2563eb"
        });
    }


    function establecerVacio(id, columnas, mensaje) {
        const tbody = $(id);

        tbody.replaceChildren();

        const fila = document.createElement("tr");

        const celda = document.createElement("td");

        celda.colSpan = columnas;
        celda.className = "empty-state";
        celda.textContent = mensaje;

        fila.appendChild(celda);
        tbody.appendChild(fila);
    }


    function filtrarTabla(idTabla, busqueda) {
        const termino = busqueda.toLocaleLowerCase("es");

        $(idTabla)
            .querySelectorAll("tr")
            .forEach(fila => {
                const contenido = fila.textContent
                    .toLocaleLowerCase("es");

                fila.hidden = !contenido.includes(termino);
            });
    }


    function cerrarModal(idModal) {
        const elemento = $(idModal);

        const instancia = bootstrap.Modal.getInstance(elemento);

        if (instancia) {
            instancia.hide();
        }
    }


    // ==========================================================
    // 3. CLIENTE API SEGURO
    // ==========================================================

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

        if (
            requireCsrf &&
            !["GET", "HEAD", "OPTIONS"].includes(metodo)
        ) {
            if (!csrfToken) {
                throw new Error(
                    "No se ha obtenido el token de protección CSRF."
                );
            }

            headers["X-CSRF-Token"] = csrfToken;
        }

        let response;
        try {
            response = await fetch(`${API_BASE}${endpoint}`, {
                method: metodo,
                credentials: "include",
                headers,
                cache: "no-store",
                body: body !== null ? JSON.stringify(body) : null
            });
        } catch (error) {
            throw new Error("No se pudo conectar con el servidor. Revisa tu conexión e inténtalo de nuevo.");
        }

        let data = {};

        const contentType = response.headers.get("content-type") || "";

        if (contentType.includes("application/json")) {
            data = await response.json();
        }

        if (response.status === 401 || response.status === 403) {
            if (endpoint !== "/auth/me" && endpoint !== "/auth/csrf") {
                /*
                401 = sesión no válida.
                403 puede significar permisos insuficientes o CSRF
                inválido; no asumimos que sea una sesión expirada.
                */
                if (response.status === 401) {
                    await finalizarSesionLocal(
                        "Tu sesión ha expirado."
                    );
                }
            }
        }

        if (!response.ok) {
            if (response.status === 429) {
                throw new Error("Demasiadas solicitudes. Espera unos segundos y vuelve a intentarlo.");
            }
            if (response.status >= 500) {
                throw new Error("El servidor está temporalmente ocupado. Inténtalo nuevamente.");
            }
            throw new Error(
                data.error ||
                data.mensaje ||
                `Error HTTP ${response.status}`
            );
        }

        return data;
    }


    // ==========================================================
    // 4. AUTENTICACIÓN
    // ==========================================================

    async function verificarSesion() {
        const data = await apiRequest(
            "/auth/me",
            { requireCsrf: false }
        );

        const usuario = data.usuario || data;

        if (
            !usuario ||
            usuario.rol !== "admin" ||
            !usuario.id_usuario
        ) {
            throw new Error("Acceso administrativo no autorizado.");
        }

        currentUser = usuario;

        $("nombreAdmin").textContent =
            usuario.nombre || "Administrador";

        const csrfData = await apiRequest(
            "/auth/csrf",
            { requireCsrf: false }
        );

        csrfToken = csrfData.csrf_token;

        if (!csrfToken) {
            throw new Error(
                "El servidor no proporcionó protección CSRF."
            );
        }

        $("loadingScreen").classList.add("hidden");
    }


    // ==========================================================
    // 5. CIERRE DE SESIÓN
    // ==========================================================

    async function finalizarSesionLocal(mensaje) {
        if (sessionClosed) return;

        sessionClosed = true;

        csrfToken = null;
        currentUser = null;

        clearTimeout(activityRefreshTimer);

        /*
        No confiamos en borrar sessionStorage como mecanismo
        de seguridad. La revocación real ocurre en el backend.
        */

        if (mensaje) {
            await Swal.fire({
                icon: "info",
                title: "Sesión finalizada",
                text: mensaje,
                timer: 1800,
                showConfirmButton: false
            });
        }

        window.location.replace(LOGIN_URL);
    }


    async function cerrarSesion() {
        if (sessionClosed) return;

        try {
            await apiRequest("/auth/logout", {
                method: "POST"
            });

            await finalizarSesionLocal(
                "Has cerrado sesión correctamente."
            );

        } catch (error) {
            /*
            Si el servidor no confirma la revocación,
            no afirmamos que la sesión esté cerrada.
            */
            mostrarError(
                new Error(
                    "No se pudo confirmar el cierre de sesión. " +
                    "Comprueba la conexión y vuelve a intentarlo."
                )
            );
        }
    }


    // ==========================================================
    // 6. INACTIVIDAD: 2 MINUTOS
    // ==========================================================

    function registrarActividad() {
        if (sessionClosed) return;

        lastActivity = Date.now();

        actualizarContador();
    }


    function actualizarContador() {
        if (sessionClosed) return;

        const transcurrido = Date.now() - lastActivity;

        const restante = Math.max(
            0,
            INACTIVITY_LIMIT - transcurrido
        );

        const segundos = Math.ceil(restante / 1000);

        const minutosTexto = String(
            Math.floor(segundos / 60)
        ).padStart(2, "0");

        const segundosTexto = String(
            segundos % 60
        ).padStart(2, "0");

        $("contadorSesion").textContent =
            `${minutosTexto}:${segundosTexto}`;

        if (restante <= 0) {
            /*
            El frontend deja de utilizar la sesión.
            El backend debe rechazarla por inactividad
            aunque alguien modifique este JavaScript.
            */
            finalizarSesionLocal(
                "Se alcanzaron 2 minutos de inactividad."
            );
        }
    }


    /*
    Los eventos de movimiento se limitan para evitar
    actualizaciones innecesarias.
    */

    let ultimoEvento = 0;

    function detectarActividad() {
        const ahora = Date.now();

        if (ahora - ultimoEvento < 1000) return;

        ultimoEvento = ahora;

        registrarActividad();
    }


    ["pointerdown", "keydown", "touchstart", "scroll"].forEach(
        evento => {
            window.addEventListener(
                evento,
                detectarActividad,
                { passive: true }
            );
        }
    );

    setInterval(actualizarContador, 1000);


    // ==========================================================
    // 7. NAVEGACIÓN
    // ==========================================================

    function cambiarSeccion(seccionId, boton) {
        document.querySelectorAll(".section-view")
            .forEach(seccion => {
                seccion.classList.remove("active");
            });

        document.querySelectorAll(".sidebar .nav-link")
            .forEach(elemento => {
                elemento.classList.remove("active");
            });

        $(`seccion-${seccionId}`).classList.add("active");

        boton.classList.add("active");

        const titulos = {
            dashboard: "Centro de Control",
            usuarios: "Identidades y Accesos",
            materias: "Planes de Estudio",
            auditoria: "Auditoría de Seguridad"
        };

        $("tituloSeccion").textContent =
            titulos[seccionId] || "SecurityCampus V2";

        if (seccionId === "dashboard") {
            cargarStats();
        }

        if (seccionId === "usuarios") {
            cargarUsuarios();
            cargarCarrerasSelects();
        }

        if (seccionId === "materias") {
            cargarMaterias();
            cargarCarrerasSelects();
        }

        if (seccionId === "auditoria") {
            cargarAuditoriaIAM();
            cargarAuditoriaOperaciones();
            cargarAlertasSeguridad();
        }
    }


    // ==========================================================
    // 8. DASHBOARD
    // ==========================================================

    async function cargarStats() {
        ["statUsuarios", "statMaterias", "statAlertas"].forEach(id => {
            $(id).textContent = "…";
        });
        try {
            const stats = await apiRequest("/admin/stats");

            $("statUsuarios").textContent =
                Number(stats.usuarios || 0).toLocaleString("es-MX");

            $("statMaterias").textContent =
                Number(stats.materias || 0).toLocaleString("es-MX");

            $("statAlertas").textContent =
                Number(stats.alertas || 0).toLocaleString("es-MX");

        } catch (error) {
            ["statUsuarios", "statMaterias", "statAlertas"].forEach(id => {
                $(id).textContent = "—";
            });
            mostrarError(error);
        }
    }


    // ==========================================================
    // 9. CARRERAS
    // ==========================================================

    async function cargarCarrerasSelects() {
        try {
            const carreras = await apiRequest("/admin/carreras");

            if (!Array.isArray(carreras)) {
                throw new Error("Formato de carreras incorrecto.");
            }

            const selects = [
                "alCarrera",
                "coordCarrera",
                "matSelectCarrera"
            ];

            selects.forEach(id => {
                const select = $(id);

                select.replaceChildren();

                const inicial = document.createElement("option");

                inicial.value = "";
                inicial.textContent = "Seleccione una carrera";

                select.appendChild(inicial);

                carreras.forEach(carrera => {
                    const opcion = document.createElement("option");

                    opcion.value = carrera.id_carrera;

                    opcion.textContent =
                        `${carrera.nombre} (${carrera.clave})`;

                    opcion.dataset.clave = carrera.clave;

                    select.appendChild(opcion);
                });
            });

        } catch (error) {
            mostrarError(error);
        }
    }


    // ==========================================================
    // 10. USUARIOS
    // ==========================================================

    let solicitudUsuarios = 0;

    async function cargarUsuarios() {
        const solicitudActual = ++solicitudUsuarios;
        establecerVacio("tablaUsuariosBody", 8, "Cargando datos…");
        try {
            const usuarios = await apiRequest("/admin/usuarios");
            if (solicitudActual !== solicitudUsuarios) return;

            if (!Array.isArray(usuarios)) {
                throw new Error("Formato de usuarios incorrecto.");
            }

            const tbody = $("tablaUsuariosBody");

            tbody.replaceChildren();

            if (usuarios.length === 0) {
                establecerVacio(
                    "tablaUsuariosBody",
                    8,
                    "No hay usuarios registrados."
                );
                return;
            }

            usuarios.forEach(usuario => {
                const tr = document.createElement("tr");

                const colores = {
                    admin: "bg-dark",
                    alumno: "bg-primary",
                    profesor: "bg-info text-dark",
                    coordinadora: "bg-secondary"
                };

                const claseRol =
                    colores[usuario.rol] || "bg-secondary";

                const verificado = Boolean(usuario.correo_verificado);

                const bloqueado = Boolean(usuario.bloqueado);

                tr.innerHTML = `
                <td>
                    <span class="badge bg-light text-dark border">
                        ${escaparHTML(usuario.matricula)}
                    </span>
                </td>

                <td class="fw-bold">
                    ${escaparHTML(usuario.nombre)}
                </td>

                <td>
                    ${escaparHTML(usuario.correo)}
                </td>

                <td>
                    <span class="badge badge-role ${claseRol}">
                        ${escaparHTML(usuario.rol)}
                    </span>
                </td>

                <td>
                    ${escaparHTML(usuario.carrera || "Global")}
                </td>

                <td>
                    <span class="badge ${
                    verificado ? "bg-success" : "bg-warning text-dark"
                }">
                        ${verificado ? "Verificado" : "Pendiente"}
                    </span>
                </td>

                <td>
                    <span class="badge ${
                    bloqueado ? "bg-danger" : "bg-success"
                }">
                        ${bloqueado ? "Bloqueado" : "Activo"}
                    </span>
                </td>

                <td class="acciones-usuario"></td>
            `;

                if (usuario.rol !== "admin") {
                    const celda = tr.querySelector(".acciones-usuario");

                    const boton = document.createElement("button");

                    boton.type = "button";

                    boton.className = bloqueado
                        ? "btn btn-sm btn-outline-success"
                        : "btn btn-sm btn-outline-danger";

                    boton.textContent = bloqueado
                        ? "Desbloquear"
                        : "Bloquear";

                    boton.addEventListener("click", () => {
                        toggleBloqueo(usuario.id_usuario);
                    });

                    celda.appendChild(boton);
                }

                tbody.appendChild(tr);
            });

        } catch (error) {
            if (solicitudActual !== solicitudUsuarios) return;
            establecerVacio("tablaUsuariosBody", 8, "No se pudieron cargar los datos. Vuelve a entrar en esta sección para reintentar.");
            mostrarError(error);
        }
    }


    // ==========================================================
    // 11. CREAR USUARIOS CON ACTIVACIÓN POR CORREO
    // ==========================================================

    async function guardarUsuarioEstandar(evento, rol) {
        evento.preventDefault();

        const formularios = {
            alumno: "formAlumno",
            profesor: "formDocente",
            coordinadora: "formCoordinador"
        };

        const modales = {
            alumno: "modalAlumno",
            profesor: "modalDocente",
            coordinadora: "modalCoordinador"
        };

        let payload = {
            rol
        };

        if (rol === "alumno") {
            payload.nombre = valor("alNombre");
            payload.correo = valor("alCorreo").toLowerCase();
            payload.id_carrera = Number(valor("alCarrera"));

            payload.curp = valor("alCurp").toUpperCase() || null;
            payload.telefono = valor("alTel") || null;
            payload.direccion = valor("alDir") || null;
        }

        if (rol === "profesor") {
            payload.nombre = valor("profNombre");
            payload.correo = valor("profCorreo").toLowerCase();
        }

        if (rol === "coordinadora") {
            payload.nombre = valor("coordNombre");
            payload.correo = valor("coordCorreo").toLowerCase();
            payload.id_carrera = Number(valor("coordCarrera"));
        }

        if (!payload.nombre || !payload.correo) {
            mostrarError(new Error("Nombre y correo son obligatorios."));
            return;
        }

        // No enviar IDs inválidos: Number("") produce 0.
        if (["alumno", "coordinadora"].includes(rol) &&
            (!Number.isSafeInteger(payload.id_carrera) || payload.id_carrera <= 0)) {
            mostrarError(new Error("Selecciona una carrera válida."));
            return;
        }

        const formulario = evento.currentTarget;
        if (!formulario.reportValidity()) return;
        const boton = formulario.querySelector('button[type="submit"]');
        if (!boton || boton.disabled) return;
        boton.disabled = true;

        try {
            /*
            CONTRATO V2:

            POST /api/admin/usuarios

            El servidor debe:
            1. Validar rol admin.
            2. Validar datos.
            3. Comprobar duplicados.
            4. Generar matrícula.
            5. Crear cuenta pendiente.
            6. Generar código de activación.
            7. Enviar correo mediante Brevo.
            8. Registrar auditoría.
            */

            const resultado = await apiRequest(
                "/admin/usuarios",
                {
                    method: "POST",
                    body: payload
                }
            );

            cerrarModal(modales[rol]);

            $(formularios[rol]).reset();

            await mensajeExito(
                "Usuario registrado",
                resultado.mensaje ||
                "Cuenta creada. El usuario debe verificar su correo."
            );

            await cargarUsuarios();

        } catch (error) {
            mostrarError(error);

        } finally {
            boton.disabled = false;
        }
    }


    // ==========================================================
    // 12. BLOQUEO DE USUARIOS
    // ==========================================================

    const bloqueosEnCurso = new Set();

    async function toggleBloqueo(idUsuario) {
        if (bloqueosEnCurso.has(idUsuario)) return;
        bloqueosEnCurso.add(idUsuario);
        try {
            await confirmarCambioBloqueo(idUsuario);
        } finally {
            bloqueosEnCurso.delete(idUsuario);
        }
    }

    async function confirmarCambioBloqueo(idUsuario) {
        const confirmacion = await Swal.fire({
            icon: "warning",
            title: "¿Cambiar estado del usuario?",
            text: "Esta operación quedará registrada en auditoría.",
            showCancelButton: true,
            confirmButtonText: "Confirmar",
            cancelButtonText: "Cancelar"
        });

        if (!confirmacion.isConfirmed) return;

        try {
            await apiRequest(
                `/admin/usuarios/${encodeURIComponent(idUsuario)}/bloquear`,
                {
                    method: "PUT"
                }
            );

            await mensajeExito(
                "Estado actualizado",
                "Los permisos del usuario se han actualizado."
            );

            cargarUsuarios();

        } catch (error) {
            mostrarError(error);
        }
    }


    // ==========================================================
    // 13. MATERIAS
    // ==========================================================

    let solicitudMaterias = 0;

    async function cargarMaterias() {
        const solicitudActual = ++solicitudMaterias;
        establecerVacio("tablaMateriasBody", 6, "Cargando datos…");
        try {
            const materias = await apiRequest("/admin/materias");
            if (solicitudActual !== solicitudMaterias) return;

            if (!Array.isArray(materias)) {
                throw new Error("Formato de materias incorrecto.");
            }

            const tbody = $("tablaMateriasBody");

            tbody.replaceChildren();

            if (materias.length === 0) {
                establecerVacio(
                    "tablaMateriasBody",
                    6,
                    "No hay materias registradas."
                );
                return;
            }

            materias.forEach(materia => {
                const tr = document.createElement("tr");

                tr.innerHTML = `
                <td>
                    <span class="badge bg-success">
                        ${escaparHTML(materia.clave)}
                    </span>
                </td>

                <td class="fw-bold">
                    ${escaparHTML(materia.nombre)}
                </td>

                <td>
                    ${escaparHTML(materia.semestre)}
                </td>

                <td>
                    ${escaparHTML(materia.creditos)}
                </td>

                <td>
                    ${escaparHTML(
                    textoSeguro(materia.tipo).replaceAll("_", " ")
                )}
                </td>

                <td>
                    ${escaparHTML(materia.carrera)}
                </td>
            `;

                tbody.appendChild(tr);
            });

        } catch (error) {
            if (solicitudActual !== solicitudMaterias) return;
            establecerVacio("tablaMateriasBody", 6, "No se pudieron cargar los datos. Vuelve a entrar en esta sección para reintentar.");
            mostrarError(error);
        }
    }


    // ==========================================================
    // 14. CREAR CARRERA
    // ==========================================================

    async function guardarCarrera(evento) {
        evento.preventDefault();

        const payload = {
            clave: valor("carClave").toUpperCase(),
            nombre: valor("carNombre"),
            duracion_semestres: Number(valor("carSemestres")),
            creditos_totales: Number(valor("carCreditos"))
        };

        const boton = evento.target.querySelector(
            'button[type="submit"]'
        );

        if (!boton || boton.disabled) return;
        if (!evento.currentTarget.reportValidity()) return;
        boton.disabled = true;

        try {
            const resultado = await apiRequest(
                "/admin/carreras",
                {
                    method: "POST",
                    body: payload
                }
            );

            cerrarModal("modalCarrera");

            $("formCarrera").reset();

            await mensajeExito(
                "Carrera registrada",
                resultado.mensaje || "La carrera se creó correctamente."
            );

            await cargarCarrerasSelects();

        } catch (error) {
            mostrarError(error);

        } finally {
            boton.disabled = false;
        }
    }


    // ==========================================================
    // 15. CREAR MATERIA
    // ==========================================================

    async function guardarMateriaAuto(evento) {
        evento.preventDefault();

        const payload = {
            id_carrera: Number(valor("matSelectCarrera")),
            nombre: valor("matNombre"),
            semestre: Number(valor("matSemestre")),
            creditos: Number(valor("matCreditos")),
            tipo: valor("matTipo")
        };

        /*
        La clave de materia debe generarse en el backend,
        para evitar colisiones y manipulación del cliente.
        */

        const boton = evento.target.querySelector(
            'button[type="submit"]'
        );

        if (!boton || boton.disabled) return;
        if (!evento.currentTarget.reportValidity()) return;
        boton.disabled = true;

        try {
            const resultado = await apiRequest(
                "/admin/materias",
                {
                    method: "POST",
                    body: payload
                }
            );

            cerrarModal("modalMateria");

            $("formMateria").reset();

            await mensajeExito(
                "Materia registrada",
                `Clave asignada: ${resultado.clave || "Generada por servidor"}`
            );

            cargarMaterias();

        } catch (error) {
            mostrarError(error);

        } finally {
            boton.disabled = false;
        }
    }


    // ==========================================================
    // 16. AUDITORÍA DE ACCESOS
    // ==========================================================

    let solicitudAlertasSeguridad = 0;

    async function cargarAlertasSeguridad() {
        const solicitudActual = ++solicitudAlertasSeguridad;
        const resumen = $("resumenAlertas");
        const lista = $("listaAlertas");
        resumen.textContent = "Consultando alertas...";
        lista.replaceChildren();
        try {
            const resultado = await apiRequest("/admin/auditoria/alertas?minutos=60&umbral=5");
            if (solicitudActual !== solicitudAlertasSeguridad) return;
            const alertas = Array.isArray(resultado.alertas) ? resultado.alertas : [];
            resumen.textContent = alertas.length
                ? alertas.length + " IP(s) con cinco o más intentos fallidos."
                : "Sin alertas con el umbral actual.";
            alertas.forEach(alerta => {
                const elemento = document.createElement("li");
                elemento.textContent = alerta.ip + ": " + alerta.intentos + " intentos fallidos";
                lista.appendChild(elemento);
            });
        } catch (error) {
            if (solicitudActual !== solicitudAlertasSeguridad) return;
            resumen.textContent = "No se pudieron cargar las alertas. Vuelve a abrir Auditoría para reintentar.";
            console.error("Error al consultar alertas de seguridad:", error);
        }
    }

    let paginaAuditoriaAcc = 1;
    const limiteAuditoriaAcc = 50;
    let hayPaginaSiguienteAuditoriaAcc = false;

    let solicitudAuditoriaAcc = 0;

    async function cargarAuditoriaIAM() {
        const solicitudActual = ++solicitudAuditoriaAcc;
        $("auditoriaAccAnterior").disabled = true;
        $("auditoriaAccSiguiente").disabled = true;
        establecerVacio("tablaAuditoriaRed", 6, "Consultando auditoría…");
        try {
            const params = new URLSearchParams({
                pagina: String(paginaAuditoriaAcc),
                limite: String(limiteAuditoriaAcc)
            });
            for (const [campo, id] of [
                ["desde", "auditoriaAccDesde"],
                ["hasta", "auditoriaAccHasta"],
                ["correo", "auditoriaAccCorreo"],
                ["exitoso", "auditoriaAccResultado"]
            ]) {
                const valor = $(id).value.trim();
                if (valor) params.set(campo, valor);
            }
            const logs = await apiRequest(
                "/admin/auditoria/accesos/buscar?" + params.toString()
            );
            // Ignorar respuestas antiguas si el administrador cambió de filtro o página.
            if (solicitudActual !== solicitudAuditoriaAcc) return;
            hayPaginaSiguienteAuditoriaAcc = Array.isArray(logs) && logs.length === limiteAuditoriaAcc;
            $("auditoriaAccPagina").textContent = "Página " + paginaAuditoriaAcc;
            $("auditoriaAccAnterior").disabled = paginaAuditoriaAcc === 1;
            $("auditoriaAccSiguiente").disabled = !hayPaginaSiguienteAuditoriaAcc;

            if (!Array.isArray(logs)) {
                throw new Error("Formato de auditoría incorrecto.");
            }

            const tbody = $("tablaAuditoriaRed");

            tbody.replaceChildren();

            if (logs.length === 0) {
                establecerVacio(
                    "tablaAuditoriaRed",
                    6,
                    "No existen accesos registrados."
                );
                return;
            }

            logs.forEach(log => {
                const tr = document.createElement("tr");

                const exitoso = Boolean(log.exitoso);

                const estadoBloqueoConocido = log.esta_baneada !== undefined && log.esta_baneada !== null;
                const baneada = estadoBloqueoConocido && Boolean(log.esta_baneada);

                tr.innerHTML = `
                <td>
                    ${escaparHTML(log.id_acceso)}
                </td>

                <td>
                    ${escaparHTML(fechaLegible(log.fecha_intento))}
                </td>

                <td>
                    ${escaparHTML(log.correo_intentado)}
                </td>

                <td class="font-monospace">
                    ${escaparHTML(log.ip_origen)}
                </td>

                <td>
                    <span class="badge ${
                    exitoso ? "bg-success" : "bg-danger"
                }">
                        ${exitoso ? "Concedido" : "Denegado"}
                    </span>
                </td>

                <td class="accion-firewall"></td>
            `;

                const celda = tr.querySelector(".accion-firewall");

                if (!estadoBloqueoConocido) {
                    celda.textContent = "Estado no disponible";
                } else if (baneada) {
                    const badge = document.createElement("span");

                    badge.className = "badge bg-dark";
                    badge.textContent = "IP bloqueada";

                    celda.appendChild(badge);

                } else if (!exitoso) {
                    const boton = document.createElement("button");

                    boton.type = "button";
                    boton.className = "btn btn-sm btn-outline-danger";
                    boton.textContent = "Bloquear IP";

                    boton.addEventListener("click", () => {
                        banearIP(log.ip_origen);
                    });

                    celda.appendChild(boton);

                } else {
                    celda.textContent = "Acceso permitido";
                }

                tbody.appendChild(tr);
            });

        } catch (error) {
            if (solicitudActual === solicitudAuditoriaAcc) {
                hayPaginaSiguienteAuditoriaAcc = false;
                $("auditoriaAccAnterior").disabled = true;
                $("auditoriaAccSiguiente").disabled = true;
                establecerVacio("tablaAuditoriaRed", 6, "No se pudo consultar la auditoría. Reintenta con Aplicar filtros.");
                mostrarError(error);
            }
        }
    }


    // ==========================================================
    // 17. AUDITORÍA DE OPERACIONES
    // ==========================================================

    let paginaAuditoriaOps = 1;
    const limiteAuditoriaOps = 50;
    let hayPaginaSiguienteAuditoriaOps = false;

    let solicitudAuditoriaOps = 0;

    async function cargarAuditoriaOperaciones() {
        const solicitudActual = ++solicitudAuditoriaOps;
        $("auditoriaOpsAnterior").disabled = true;
        $("auditoriaOpsSiguiente").disabled = true;
        establecerVacio("tablaAuditoriaOps", 6, "Consultando auditoría…");
        try {
            const params = new URLSearchParams({
                pagina: String(paginaAuditoriaOps),
                limite: String(limiteAuditoriaOps)
            });
            for (const [campo, id] of [
                ["desde", "auditoriaOpsDesde"],
                ["hasta", "auditoriaOpsHasta"],
                ["accion", "auditoriaOpsAccion"]
            ]) {
                const valor = $(id).value.trim();
                if (valor) params.set(campo, valor);
            }
            const logs = await apiRequest(
                "/admin/auditoria/operaciones/buscar?" + params.toString()
            );
            // Ignorar respuestas antiguas si el administrador cambió de filtro o página.
            if (solicitudActual !== solicitudAuditoriaOps) return;
            hayPaginaSiguienteAuditoriaOps = Array.isArray(logs) && logs.length === limiteAuditoriaOps;
            $("auditoriaOpsPagina").textContent = "Página " + paginaAuditoriaOps;
            $("auditoriaOpsAnterior").disabled = paginaAuditoriaOps === 1;
            $("auditoriaOpsSiguiente").disabled = !hayPaginaSiguienteAuditoriaOps;

            if (!Array.isArray(logs)) {
                throw new Error("Formato de operaciones incorrecto.");
            }

            const tbody = $("tablaAuditoriaOps");

            tbody.replaceChildren();

            if (logs.length === 0) {
                establecerVacio(
                    "tablaAuditoriaOps",
                    6,
                    "No hay operaciones registradas."
                );
                return;
            }

            logs.forEach(log => {
                const tr = document.createElement("tr");

                tr.innerHTML = `
                <td>
                    ${escaparHTML(fechaLegible(log.fecha))}
                </td>

                <td class="fw-bold">
                    ${escaparHTML(log.usuario)}
                </td>

                <td>
                    ${escaparHTML(log.rol)}
                </td>

                <td>
                    ${escaparHTML(log.accion)}
                </td>

                <td>
                    ${escaparHTML(log.detalles)}
                </td>

                <td class="font-monospace">
                    ${escaparHTML(log.ip_origen)}
                </td>
            `;

                tbody.appendChild(tr);
            });

        } catch (error) {
            if (solicitudActual === solicitudAuditoriaOps) {
                hayPaginaSiguienteAuditoriaOps = false;
                $("auditoriaOpsAnterior").disabled = true;
                $("auditoriaOpsSiguiente").disabled = true;
                establecerVacio("tablaAuditoriaOps", 6, "No se pudo consultar la auditoría. Reintenta con Aplicar filtros.");
                mostrarError(error);
            }
        }
    }


    // ==========================================================
    // 18. FIREWALL
    // ==========================================================

    async function banearIP(ip) {
        const confirmacion = await Swal.fire({
            icon: "warning",
            title: "¿Bloquear dirección IP?",
            text: `IP: ${ip}`,
            showCancelButton: true,
            confirmButtonColor: "#dc2626",
            confirmButtonText: "Bloquear IP",
            cancelButtonText: "Cancelar"
        });

        if (!confirmacion.isConfirmed) return;

        try {
            await apiRequest(
                "/admin/ban_ip",
                {
                    method: "POST",
                    body: { ip }
                }
            );

            await mensajeExito(
                "IP bloqueada",
                "La regla de seguridad se ha registrado."
            );

            cargarAuditoriaIAM();

        } catch (error) {
            mostrarError(error);
        }
    }


    // ==========================================================
    // 19. EXPORTACIÓN CSV SEGURA
    // ==========================================================

    function protegerCeldaCSV(valorEntrada) {
        let valor = textoSeguro(valorEntrada)
            .replace(/\r\n|\r|\n/g, " ")
            .trim();

        /*
        Evita que Excel u otras hojas de cálculo
        interpreten datos de auditoría como fórmulas.
        */

        if (/^[\s]*[=+\-@\t]/.test(valor)) {
            valor = "'" + valor;
        }

        return `"${valor.replaceAll('"', '""')}"`;
    }


    function exportarCSV(nombre, idTabla) {
        const tabla = $(idTabla);

        const filas = [];

        const encabezados = Array.from(
            tabla.closest("table").querySelectorAll("thead th")
        ).map(celda => protegerCeldaCSV(celda.textContent));

        filas.push(encabezados.join(","));

        tabla.querySelectorAll("tr").forEach(tr => {
            if (tr.hidden) return;

            const celdas = tr.querySelectorAll("td");

            if (celdas.length !== encabezados.length) return;

            const valores = Array.from(celdas).map(
                celda => protegerCeldaCSV(celda.textContent)
            );

            filas.push(valores.join(","));
        });

        const blob = new Blob(
            ["\uFEFF" + filas.join("\r\n")],
            { type: "text/csv;charset=utf-8" }
        );

        const url = URL.createObjectURL(blob);

        const enlace = document.createElement("a");

        enlace.href = url;
        enlace.download =
            `${nombre}_${new Date().toISOString().slice(0, 10)}.csv`;

        document.body.appendChild(enlace);

        enlace.click();

        enlace.remove();

        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }


    // ==========================================================
    // 20. EVENTOS
    // ==========================================================

    function configurarEventos() {
        document.querySelectorAll("[data-section]")
            .forEach(boton => {
                boton.addEventListener("click", () => {
                    cambiarSeccion(
                        boton.dataset.section,
                        boton
                    );
                });
            });

        $("btnCerrarSesion").addEventListener(
            "click",
            cerrarSesion
        );

        $("formAlumno").addEventListener(
            "submit",
            evento => guardarUsuarioEstandar(evento, "alumno")
        );

        $("formDocente").addEventListener(
            "submit",
            evento => guardarUsuarioEstandar(evento, "profesor")
        );

        $("formCoordinador").addEventListener(
            "submit",
            evento => guardarUsuarioEstandar(evento, "coordinadora")
        );

        $("formCarrera").addEventListener(
            "submit",
            guardarCarrera
        );

        $("formMateria").addEventListener(
            "submit",
            guardarMateriaAuto
        );

        $("buscadorUsuarios").addEventListener(
            "input",
            evento => filtrarTabla(
                "tablaUsuariosBody",
                evento.target.value
            )
        );

        $("buscadorMaterias").addEventListener(
            "input",
            evento => filtrarTabla(
                "tablaMateriasBody",
                evento.target.value
            )
        );

        $("actualizarAlertas").addEventListener("click", cargarAlertasSeguridad);

        $("auditoriaAccAplicar").addEventListener("click", () => {
            paginaAuditoriaAcc = 1;
            cargarAuditoriaIAM();
        });
        $("auditoriaAccAnterior").addEventListener("click", () => {
            if (paginaAuditoriaAcc > 1) {
                paginaAuditoriaAcc--;
                cargarAuditoriaIAM();
            }
        });
        $("auditoriaAccSiguiente").addEventListener("click", () => {
            if (hayPaginaSiguienteAuditoriaAcc) {
                paginaAuditoriaAcc++;
                cargarAuditoriaIAM();
            }
        });

        $("buscadorAccesos").addEventListener(
            "input",
            evento => filtrarTabla(
                "tablaAuditoriaRed",
                evento.target.value
            )
        );

        $("auditoriaOpsAplicar").addEventListener("click", () => {
            paginaAuditoriaOps = 1;
            cargarAuditoriaOperaciones();
        });
        $("auditoriaOpsAnterior").addEventListener("click", () => {
            if (paginaAuditoriaOps > 1) {
                paginaAuditoriaOps--;
                cargarAuditoriaOperaciones();
            }
        });
        $("auditoriaOpsSiguiente").addEventListener("click", () => {
            if (hayPaginaSiguienteAuditoriaOps) {
                paginaAuditoriaOps++;
                cargarAuditoriaOperaciones();
            }
        });

        $("buscadorOperaciones").addEventListener(
            "input",
            evento => filtrarTabla(
                "tablaAuditoriaOps",
                evento.target.value
            )
        );

        $("exportarAccesos").addEventListener(
            "click",
            () => exportarCSV(
                "SecurityCampus_Accesos",
                "tablaAuditoriaRed"
            )
        );

        $("exportarOperaciones").addEventListener(
            "click",
            () => exportarCSV(
                "SecurityCampus_Operaciones",
                "tablaAuditoriaOps"
            )
        );
    }


    // ==========================================================
    // 21. INICIALIZACIÓN
    // ==========================================================

    async function iniciarSecurityCampus() {
        configurarEventos();

        try {
            await verificarSesion();

            registrarActividad();

            // Las estadísticas son secundarias: un fallo temporal no debe
            // cerrar una sesión administrativa que ya fue validada.
            try {
                await cargarStats();
            } catch (error) {
                console.error("No se pudieron cargar las estadísticas:", error);
                mostrarError(error);
            }

            console.info(
                "SecurityCampus V2: panel administrativo inicializado."
            );

        } catch (error) {
            console.error(
                "No se pudo validar la sesión:",
                error
            );

            await finalizarSesionLocal(
                "No se pudo verificar el acceso administrativo."
            );
        }
    }


    document.addEventListener(
        "DOMContentLoaded",
        iniciarSecurityCampus
    );

