# SecureVault-Cliente (JavaFX)

Cliente visual. Solo se conecta al Proxy (TCP 5000) con cifrado híbrido RSA-OAEP + AES-GCM. Nunca habla con el Core ni con MySQL.

## Configuración

1. Copia `securevault-cliente.properties.example` como `securevault-cliente.properties` en la carpeta desde la que ejecutes el cliente.
2. Escribe la ruta de `proxy-public.der` y la huella Base64 de `proxy-fingerprint.txt` (las genera `Iniciar-Backend.ps1 -Modo Preparar`).
3. Las llaves de cada usuario se guardan cifradas en `~/.securevault/<usuario>.keys.properties`, fuera del repositorio.

## Ejecución (JDK 8 con JavaFX)

```
mvn -f SecureVault-Cliente/pom.xml compile exec:java
```

## Pantallas por rol

| Rol | Pestañas |
|---|---|
| Operador | Nueva orden (firma y envío), Llaves |
| Supervisor | Órdenes pendientes (detalle, verificar firma, autorizar, rechazar), Llaves |
| Auditor | Bitácora de eventos, Auditoría criptográfica |

## Controles de seguridad del cliente

- Código MFA solo con teclado virtual (clics, dígitos en orden aleatorio), guardado en `byte[]` que se pone en ceros.
- Contraseña y clave del archivo de llaves en `char[]`/`byte[]` consumidos por `ReadOnceSecret` y `KeyFiles` (se sobrescriben con `Arrays.fill`).
- La llave privada solo se abre para firmar y no se guarda en memoria después.
- Huella del Proxy verificada antes de conectar (`KeyFiles.pinnedProxy`).
