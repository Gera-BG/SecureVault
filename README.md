# SecureVault

Sistema de órdenes financieras ficticias. La ruta de ejecución es Cliente JavaFX → Proxy TCP 5000 → Core TLS 5001 → MySQL 3306. Solo el Core usa JDBC. El desarrollo de la interfaz JavaFX corresponde al integrante a cargo del cliente.

## Arranque en Windows

Requisitos locales. Java 8 con JavaFX, Maven 3.9.9 y MySQL 8.0. La configuración del equipo usa las rutas de JDK 8 y Maven de NetBeans 23. Los scripts aceptan parámetros `-Jdk`, `-Maven` y `-Privado`.

En PowerShell, desde la raíz del repositorio:

```powershell
.\scripts\Iniciar-Backend.ps1 -Modo Verificar
.\scripts\Iniciar-Backend.ps1 -Modo Preparar
```

Verificar confirma usuarios, roles, esquema y permisos. Usa `SecureVault-local\jdbc.credential.xml` si existe o solicita la contraseña MySQL en un cuadro de PowerShell. Preparar crea certificado TLS y llaves cifradas RSA en el directorio privado, con secretos protegidos por DPAPI y sin reemplazar la configuración existente. Para las cuentas ya instaladas utiliza el secreto MFA original de `SecureVault-local\credenciales-privadas.txt`.

Con MySQL abierto, ejecuta cada comando en una terminal separada:

```powershell
.\scripts\Iniciar-Backend.ps1 -Modo Core
.\scripts\Iniciar-Backend.ps1 -Modo Proxy
```

Para integrar JavaFX entrega al compañero únicamente `proxy-public.der` y, por un canal de confianza independiente, la huella Base64 de `proxy-fingerprint.txt`. El cliente se conecta al Proxy. El modo de arranque predeterminado enlaza ambos servidores a loopback. En red local, ajusta el enlace del Proxy para que lo alcancen los clientes y restringe Core y MySQL a sus orígenes permitidos. Para un Core remoto, usa un certificado cuyo SAN coincida con su dirección o nombre y distribuye su certificado público al Proxy.

## Verificación

```powershell
.\scripts\Probar-Backend.ps1
.\scripts\Probar-Backend.ps1 -Capture -Tampering
```

El script crea una instancia MySQL y credenciales de laboratorio en una carpeta temporal privada. Usa los puertos 13316, 15000 y 15001. La opción `-Capture` requiere TShark y Npcap y guarda una captura filtrada a los dos enlaces TCP. La opción `-Tampering` comprueba la alerta al cambiar un registro ficticio en la instancia temporal. Conserva la carpeta temporal únicamente mientras necesites sus evidencias y protégela como material privado. El script cierra los procesos que crea.

- [Contrato del cliente y configuración de red](docs/07-protocolo-comunicacion.md)
- [Esquema y aprovisionamiento MySQL](docs/12-base-de-datos/README.md)
- [Avance y resultados de pruebas](docs/avance.md)
