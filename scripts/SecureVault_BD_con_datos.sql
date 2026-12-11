-- SecureVault: base de datos con datos iniciales de laboratorio
-- MySQL 8.0.18+. Ejecutar completo sobre una instalación nueva.
-- Incluye el esquema, tres roles y ocho usuarios de aplicación.
-- Para iniciar sesión se requiere la configuración privada correspondiente a la carga MFA.

-- SecureVault | MySQL 8.0.18+ | schema and roles
-- Run as a database administrator on the EMPTY development schema.
-- Deliberately no DROP, no disabling constraints, no hardcoded credentials.
-- Do not run a second time over existing tables; this is an initial installation.
CREATE DATABASE IF NOT EXISTS securevault_db
  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE securevault_db;
SET SESSION time_zone = '+00:00';
SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION';

CREATE TABLE rol (
  id_rol INT NOT NULL AUTO_INCREMENT,
  nombre VARCHAR(30) NOT NULL,
  descripcion VARCHAR(255) NOT NULL,
  PRIMARY KEY (id_rol),
  UNIQUE KEY uq_rol_nombre (nombre)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE usuario (
  id_usuario BIGINT NOT NULL AUTO_INCREMENT,
  id_rol INT NOT NULL,
  nombre_completo VARCHAR(150) NOT NULL,
  username VARCHAR(50) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  password_hash BINARY(32) NOT NULL,
  password_salt BINARY(16) NOT NULL,
  password_iterations INT NOT NULL DEFAULT 600000,
  mfa_secret_encrypted VARBINARY(64) NOT NULL,
  mfa_secret_iv BINARY(12) NOT NULL,
  mfa_key_id VARCHAR(32) NOT NULL,
  ultimo_periodo_totp BIGINT NULL,
  activo BOOLEAN NOT NULL DEFAULT TRUE,
  fecha_creacion DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id_usuario),
  UNIQUE KEY uq_usuario_username (username),
  CONSTRAINT fk_usuario_rol FOREIGN KEY (id_rol) REFERENCES rol(id_rol) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_usuario_iterations CHECK (password_iterations >= 600000),
  CONSTRAINT ck_usuario_activo CHECK (activo IN (0,1)),
  CONSTRAINT ck_usuario_mfa_length CHECK (OCTET_LENGTH(mfa_secret_encrypted) = 36),
  CONSTRAINT ck_usuario_totp CHECK (ultimo_periodo_totp IS NULL OR ultimo_periodo_totp >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE llave_publica (
  id_llave BIGINT NOT NULL AUTO_INCREMENT,
  id_usuario BIGINT NOT NULL,
  llave_publica BLOB NOT NULL,
  algoritmo VARCHAR(30) NOT NULL DEFAULT 'RSA',
  longitud_bits SMALLINT NOT NULL DEFAULT 2048,
  huella_digital BINARY(32) NOT NULL,
  mac_vinculacion BINARY(32) NOT NULL,
  activa BOOLEAN NOT NULL DEFAULT TRUE,
  fecha_registro DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  fecha_revocacion DATETIME(3) NULL,
  PRIMARY KEY (id_llave),
  UNIQUE KEY uq_llave_huella (huella_digital),
  UNIQUE KEY uq_llave_titular (id_llave,id_usuario),
  CONSTRAINT fk_llave_usuario FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_llave_rsa CHECK (algoritmo = 'RSA' AND longitud_bits = 2048),
  CONSTRAINT ck_llave_revocacion CHECK ((activa = 1 AND fecha_revocacion IS NULL) OR (activa = 0 AND fecha_revocacion IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE `orden` (
  id_orden CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  id_operador BIGINT NOT NULL,
  id_llave_operador BIGINT NOT NULL,
  monto_cifrado VARBINARY(128) NOT NULL,
  beneficiario_cifrado VARBINARY(1024) NOT NULL,
  descripcion_cifrada BLOB NOT NULL,
  hash_solicitud BINARY(32) NOT NULL,
  firma_operador VARBINARY(256) NOT NULL,
  estado ENUM('PENDIENTE','AUTORIZADA','RECHAZADA') NOT NULL DEFAULT 'PENDIENTE',
  version_formato_firma SMALLINT NOT NULL DEFAULT 1,
  fecha_creacion DATETIME(3) NOT NULL,
  fecha_registro DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id_orden),
  KEY ix_orden_estado_fecha (estado,fecha_registro),
  CONSTRAINT fk_orden_operador FOREIGN KEY (id_operador) REFERENCES usuario(id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT fk_orden_llave FOREIGN KEY (id_llave_operador,id_operador) REFERENCES llave_publica(id_llave,id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_orden_firma CHECK (OCTET_LENGTH(firma_operador) = 256),
  CONSTRAINT ck_orden_version CHECK (version_formato_firma > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE documento_respaldo (
  id_documento BIGINT NOT NULL AUTO_INCREMENT,
  id_orden CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  posicion TINYINT NOT NULL,
  nombre_archivo_cifrado VARBINARY(1100) NOT NULL,
  tipo_archivo VARCHAR(100) NOT NULL,
  tamano_bytes INT NOT NULL,
  contenido_cifrado MEDIUMBLOB NOT NULL,
  hash_documento BINARY(32) NOT NULL,
  fecha_registro DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id_documento),
  UNIQUE KEY uq_documento_posicion (id_orden,posicion),
  CONSTRAINT fk_documento_orden FOREIGN KEY (id_orden) REFERENCES `orden`(id_orden) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_documento_posicion CHECK (posicion BETWEEN 1 AND 5),
  CONSTRAINT ck_documento_tamano CHECK (tamano_bytes BETWEEN 1 AND 5242880)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE desafio_mfa (
  id_desafio CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  id_usuario BIGINT NOT NULL,
  id_orden CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
  jti_sesion CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
  hash_secreto_desafio BINARY(32) NOT NULL,
  hash_contenido BINARY(32) NULL,
  tipo_desafio ENUM('LOGIN','AUTORIZACION','RECHAZO') NOT NULL,
  intentos TINYINT NOT NULL DEFAULT 0,
  estado ENUM('PENDIENTE','VALIDADO','CONSUMIDO','CANCELADO','EXPIRADO') NOT NULL DEFAULT 'PENDIENTE',
  fecha_creacion DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  fecha_expiracion DATETIME(3) NOT NULL,
  fecha_validacion DATETIME(3) NULL,
  fecha_consumo DATETIME(3) NULL,
  PRIMARY KEY (id_desafio),
  UNIQUE KEY uq_desafio_vinculo (id_desafio,id_usuario,id_orden),
  KEY ix_desafio_usuario_estado (id_usuario,estado,fecha_expiracion),
  CONSTRAINT fk_desafio_usuario FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT fk_desafio_orden FOREIGN KEY (id_orden) REFERENCES `orden`(id_orden) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_desafio_intentos CHECK (intentos BETWEEN 0 AND 3),
  CONSTRAINT ck_desafio_vigencia CHECK (fecha_expiracion > fecha_creacion),
  CONSTRAINT ck_desafio_contexto CHECK ((tipo_desafio = 'LOGIN' AND jti_sesion IS NULL AND hash_contenido IS NULL) OR (tipo_desafio IN ('AUTORIZACION','RECHAZO') AND jti_sesion IS NOT NULL AND hash_contenido IS NOT NULL))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE resolucion (
  id_resolucion BIGINT NOT NULL AUTO_INCREMENT,
  id_orden CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  id_supervisor BIGINT NOT NULL,
  id_llave_supervisor BIGINT NOT NULL,
  id_desafio CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  tipo_resolucion ENUM('AUTORIZADA','RECHAZADA') NOT NULL,
  motivo_rechazo_cifrado BLOB NULL,
  hash_contenido_evaluado BINARY(32) NOT NULL,
  firma_supervisor VARBINARY(256) NOT NULL,
  version_formato_firma SMALLINT NOT NULL DEFAULT 1,
  fecha_resolucion DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id_resolucion),
  UNIQUE KEY uq_resolucion_orden (id_orden),
  UNIQUE KEY uq_resolucion_desafio (id_desafio),
  CONSTRAINT fk_resolucion_orden FOREIGN KEY (id_orden) REFERENCES `orden`(id_orden) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT fk_resolucion_supervisor FOREIGN KEY (id_supervisor) REFERENCES usuario(id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT fk_resolucion_llave FOREIGN KEY (id_llave_supervisor,id_supervisor) REFERENCES llave_publica(id_llave,id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT fk_resolucion_desafio FOREIGN KEY (id_desafio,id_supervisor,id_orden) REFERENCES desafio_mfa(id_desafio,id_usuario,id_orden) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_resolucion_motivo CHECK ((tipo_resolucion = 'AUTORIZADA' AND motivo_rechazo_cifrado IS NULL) OR (tipo_resolucion = 'RECHAZADA' AND motivo_rechazo_cifrado IS NOT NULL AND OCTET_LENGTH(motivo_rechazo_cifrado) > 0)),
  CONSTRAINT ck_resolucion_firma CHECK (OCTET_LENGTH(firma_supervisor) = 256),
  CONSTRAINT ck_resolucion_version CHECK (version_formato_firma > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE token_revocado (
  jti CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  id_usuario BIGINT NOT NULL,
  fecha_revocacion DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  fecha_expiracion DATETIME(3) NOT NULL,
  motivo VARCHAR(100) NOT NULL,
  PRIMARY KEY (jti),
  KEY ix_token_expiracion (fecha_expiracion),
  CONSTRAINT fk_token_usuario FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE bitacora_seguridad (
  id_evento CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  secuencia BIGINT NOT NULL,
  id_usuario BIGINT NULL,
  tipo_evento VARCHAR(50) NOT NULL,
  componente_origen VARCHAR(30) NOT NULL,
  direccion_ip VARCHAR(45) NULL,
  id_recurso VARCHAR(100) NULL,
  resultado VARCHAR(30) NOT NULL,
  descripcion VARCHAR(1000) NOT NULL,
  fecha_hora DATETIME(3) NOT NULL,
  version_formato_hash SMALLINT NOT NULL DEFAULT 1,
  hash_anterior BINARY(32) NOT NULL,
  hash_actual BINARY(32) NOT NULL,
  PRIMARY KEY (id_evento),
  UNIQUE KEY uq_bitacora_secuencia (secuencia),
  KEY ix_bitacora_fecha (fecha_hora),
  CONSTRAINT fk_bitacora_usuario FOREIGN KEY (id_usuario) REFERENCES usuario(id_usuario) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT ck_bitacora_secuencia CHECK (secuencia > 0),
  CONSTRAINT ck_bitacora_version CHECK (version_formato_hash > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT INTO rol (id_rol,nombre,descripcion) VALUES
 (1,'OPERADOR','Registra solicitudes financieras firmadas'),
 (2,'SUPERVISOR','Verifica y resuelve solicitudes financieras'),
 (3,'AUDITOR','Consulta eventos y ejecuta auditorias criptograficas');

-- Verification: 9 tables, 13 foreign-key constraints, 3 roles.
SELECT COUNT(*) AS total_tablas FROM information_schema.TABLES
 WHERE TABLE_SCHEMA='securevault_db' AND TABLE_TYPE='BASE TABLE';
SELECT COUNT(*) AS total_fk FROM information_schema.TABLE_CONSTRAINTS
 WHERE CONSTRAINT_SCHEMA='securevault_db' AND CONSTRAINT_TYPE='FOREIGN KEY';
SELECT id_rol,nombre FROM rol ORDER BY id_rol;
SHOW TABLES;

-- Datos de laboratorio; no publicar sin revisar.
USE securevault_db;
SET SESSION time_zone = '+00:00';
START TRANSACTION;
INSERT INTO usuario (id_usuario,id_rol,nombre_completo,username,password_hash,password_salt,password_iterations,mfa_secret_encrypted,mfa_secret_iv,mfa_key_id,activo) VALUES
 (1,1,'Operador 1','operador1',X'c02053df3c24e28f29db2bc1ef788236be0c05a0a600e24dcac42d9d1d131405',X'6a9b0d9e553774b53119dd05f476a7d6',600000,X'f6518507d6ea830f10d0579356bcd472c23330efc9783b5b0569ce36d5d3366ab06534cc',X'aa9f50b839c4b7e629ddd0cd','mfa-v1',TRUE),
 (2,1,'Operador 2','operador2',X'6f2fcf91d8d03c6d781eefab5bf2797056926c13f9ebda2a8532956802dcd911',X'ac80c349cb0ee528f6f3a47ba5501cdd',600000,X'd617970d16d648b41cf1367999b1c4c64cf32cc7a2d367ea9cbbdc4bebc05c072872f52a',X'03fc7f9bb11fd8934a8be7e0','mfa-v1',TRUE),
 (3,1,'Operador 3','operador3',X'3d4e88970ec3b0c6068a6be37f67a001f501fca1dda27f2cce4b82461c97b563',X'052473a76bbbcd5ff15bcb9c56b47800',600000,X'29ecc394cd59412682590b5c9a404678462ce7d4b29fc3b9591eea219f941b6fdb9ac486',X'c9f5d89a7f38dab555dc1b7d','mfa-v1',TRUE),
 (4,2,'Supervisor 1','supervisor1',X'a506c33ec46ccf69bd0659f4e26d5417c198bcba8d747b15a9aa604e60397cf9',X'bf2dd501aba5e162681e00efa95704d6',600000,X'd73b6c18a7c8424fc78e8a29f832bde0afb0419274c377d6d0ffd08ef2f54a48157a8859',X'e86d8f14a6596968f0d2ad08','mfa-v1',TRUE),
 (5,2,'Supervisor 2','supervisor2',X'a090c0c1dc227098a5270eb6a2b50d207088a821445c8f4c0d0c8dbd21a202ad',X'b5d535de0ff60342e521e2e066461151',600000,X'ca9df9287c14ab7d8349fe43e0e633df1449b58f7ba91cc2df61eaeb65cff14caccee755',X'404d5a0a0352b1b955ec5990','mfa-v1',TRUE),
 (6,2,'Supervisor 3','supervisor3',X'06c75d98d90a5b0a458fc60f125ed1376a680a4eff2587d688c768de60caedc4',X'4ba29f83afcf37ae6100c9d5bb72006d',600000,X'c21bf0056af08cdf7b5e0cba18ee8d6abbe3afbfd674d14f0fa53c605cbe6cf562c23b9d',X'e6a4721dc8a8c6180c6d470c','mfa-v1',TRUE),
 (7,3,'Auditor 1','auditor1',X'9f62068a8d5201e428a8697a703cb432ed3b953f828a8d3686fe3e58f6c4f42a',X'36425d20786f367826be75a5216c2b1f',600000,X'dd159a98f729a885decf3762b32f737dfcc00ed3e9dbab3ab49efb1e69ccfa20e6167a55',X'05dc02f802f1ee5e87c13152','mfa-v1',TRUE),
 (8,3,'Auditor 2','auditor2',X'78d2cc2f881cbe768914d74ab42a872d2e05f7bca2b617f9666a3509b29abe6f',X'8e44b218ecc73be8f3da731e33f9139a',600000,X'2babe5e721ab7bf278f1125c03f70ed5885456d66e13a974a0efc9d26da8a649a8203274',X'2c02438edec4e1f4bf9b2974','mfa-v1',TRUE);
COMMIT;
SELECT r.nombre,COUNT(*) AS total FROM usuario u JOIN rol r ON r.id_rol=u.id_rol GROUP BY r.id_rol,r.nombre ORDER BY r.id_rol;

-- Verificación de la carga inicial: OPERADOR 3, SUPERVISOR 3, AUDITOR 2.
SELECT r.nombre AS rol, COUNT(u.id_usuario) AS usuarios_registrados
FROM rol AS r
LEFT JOIN usuario AS u ON u.id_rol = r.id_rol
GROUP BY r.id_rol, r.nombre
ORDER BY r.id_rol;
