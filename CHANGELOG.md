# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado [SemVer](https://semver.org/lang/es/).

## [1.2.1] - 2026-12-13
Versión de corrección de errores, fruto de una revisión del código centrada en entradas manipuladas por un atacante.

### Seguridad
- **Suplantación de IP en logs SSH.** El nombre de usuario lo elige el atacante. Con `x from 192.0.2.250` como usuario, la alerta (y la blocklist) se atribuía a una IP inocente. Ahora la IP se toma siempre del final de la línea, que es donde la escribe sshd.
- **Evasión en logs web.** Apache escapa las comillas como `\"`. Una petición con comillas, típica de una SQLi, dejaba la línea sin parsear y el ataque desaparecía del análisis. Ahora se aceptan los escapes de Apache (`\"`) y de Nginx (`\x22`).
- La firma de SQLi solo reconocía comillas simples. Ahora detecta también `" OR "1"="1`, y se ha comprobado que no da falsos positivos con URLs legítimas.

### Corregido
- Si el path de la petición contenía espacios sin codificar, se cortaba en el primero y la carga maliciosa no llegaba a los detectores.

## [1.2.0] - 2026-12-12
### Añadido
- Soporte de eventos de seguridad de Windows 4624/4625, tanto en el export propio (JSON Lines o array) como en Winlogbeat/ECS.
- Detecciones `win-brute-force`, `win-user-enumeration` y `win-compromise`, con el tipo de inicio de sesión (RDP, SMB…) en la descripción.
- Script `examples/export-windows-events.ps1`, que comprueba que se ejecuta como administrador.
- Escenarios de Windows en los datos de demo: fuerza bruta RDP con éxito y password spraying por SMB.

### Cambiado
- Los detectores de autenticación son genéricos por fuente (`detect_auth_*`). Los nombres `detect_ssh_*` se mantienen como alias.
- Lectura de ficheros con BOM (`utf-8-sig`).

## [1.1.0] - 2026-12-12
### Añadido
- Comando `watch`: monitorización en tiempo real con soporte de rotación de logs.
- Generación de listas de bloqueo (`--blocklist`): plain, iptables, nftables, fail2ban y csv.
- Fichero de configuración TOML (`-c`): umbrales, allowlist y firmas propias con técnica ATT&CK.
- Opción `--allow` para excluir IPs o redes (IPv4/IPv6, CIDR).
- Variable de entorno `FORCE_COLOR` para forzar la salida en color (logs de CI).

### Cambiado
- La detección de password spraying pasa de O(n²) a O(n).
- Las líneas de evidencia en la terminal se recortan a 120 caracteres.
- Requiere Python 3.11 o superior (por `tomllib`).

## [1.0.0] - 2026-12-12
### Añadido
- Primera versión: parsers de SSH y Apache/Nginx, 12 detecciones con mapeo a MITRE ATT&CK, informes en texto, JSON y HTML, y generador de datos de demo.
