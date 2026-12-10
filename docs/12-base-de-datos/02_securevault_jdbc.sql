-- MySQL 8.0.18+ | Ejecute como administrador.
-- Solo para una cuenta nueva. Si ya existe, revise sus permisos por separado.
-- Conserve la contraseña aleatoria que devuelve MySQL fuera del repositorio.
CREATE USER 'securevault_app'@'localhost' IDENTIFIED BY RANDOM PASSWORD REQUIRE SSL;

GRANT SELECT ON securevault_db.rol TO 'securevault_app'@'localhost';
GRANT SELECT, UPDATE (ultimo_periodo_totp) ON securevault_db.usuario TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT, UPDATE (activa,fecha_revocacion) ON securevault_db.llave_publica TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT, UPDATE (estado) ON securevault_db.`orden` TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT ON securevault_db.documento_respaldo TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT, UPDATE (intentos,estado,fecha_validacion,fecha_consumo) ON securevault_db.desafio_mfa TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT ON securevault_db.resolucion TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT ON securevault_db.token_revocado TO 'securevault_app'@'localhost';
GRANT SELECT, INSERT ON securevault_db.bitacora_seguridad TO 'securevault_app'@'localhost';
SHOW GRANTS FOR 'securevault_app'@'localhost';
