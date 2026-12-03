-- Migración aditiva e idempotente: seleccionar la base activa. Sin borrados.
CREATE TABLE IF NOT EXISTS estados_academicos (
 id_usuario INT PRIMARY KEY,
 estado ENUM('Activo','Baja temporal','Baja definitiva','Egresado') NOT NULL DEFAULT 'Activo',
 fecha_actualizacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (id_usuario) REFERENCES usuarios(id_usuario)
);
CREATE TABLE IF NOT EXISTS credenciales_control (
 id_usuario INT PRIMARY KEY, cambio_obligatorio BOOLEAN NOT NULL DEFAULT FALSE,
 temporal_expira DATETIME NULL, FOREIGN KEY (id_usuario) REFERENCES usuarios(id_usuario)
);
CREATE TABLE IF NOT EXISTS evaluacion_grupos (
 id_grupo INT PRIMARY KEY, unidades INT NOT NULL DEFAULT 3,
 cerrado BOOLEAN NOT NULL DEFAULT FALSE, fecha_cierre DATETIME NULL,
 FOREIGN KEY (id_grupo) REFERENCES grupos(id_grupo), CHECK (unidades BETWEEN 1 AND 12)
);
CREATE TABLE IF NOT EXISTS calificaciones_unidad (
 id_kardex BIGINT NOT NULL, unidad INT NOT NULL, calificacion DECIMAL(5,2) NOT NULL,
 id_profesor INT NOT NULL, fecha_actualizacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (id_kardex, unidad), FOREIGN KEY (id_kardex) REFERENCES kardex(id_kardex),
 FOREIGN KEY (id_profesor) REFERENCES usuarios(id_usuario),
 CHECK (unidad BETWEEN 1 AND 12), CHECK (calificacion BETWEEN 0 AND 100)
);
CREATE TABLE IF NOT EXISTS movimientos_academicos (
 id_movimiento BIGINT AUTO_INCREMENT PRIMARY KEY, id_alumno INT NOT NULL,
 id_responsable INT NOT NULL, accion VARCHAR(60) NOT NULL, motivo VARCHAR(500) NOT NULL,
 detalles TEXT NOT NULL, fecha DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY (id_alumno) REFERENCES usuarios(id_usuario),
 FOREIGN KEY (id_responsable) REFERENCES usuarios(id_usuario),
 INDEX idx_movimientos_alumno_fecha (id_alumno, fecha)
);
CREATE TABLE IF NOT EXISTS migraciones_campus (
 version VARCHAR(80) PRIMARY KEY, aplicada DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT IGNORE INTO migraciones_campus(version) VALUES ('02_portales_academicos');
