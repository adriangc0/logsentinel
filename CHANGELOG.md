# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado [SemVer](https://semver.org/lang/es/).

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
