# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado [SemVer](https://semver.org/lang/es/).

## [1.3.1] - 2026-12-13
Robustez frente a entradas hostiles y rendimiento.

### Seguridad
- **ReDoS en las firmas web.** Las firmas de XSS, de comentarios SQL y de `$(...)` tenían coste cuadrático: una petición de 30 KB tardaba 1,2 s, y miles de ellas congelaban el análisis o el modo `watch` mientras transcurría el ataque real. Ahora los cuantificadores están acotados y cada campo se inspecciona hasta 16 KB, lo que protege también las firmas propias.
- **Coste cuadrático con muchos ataques de una IP.** 8.000 peticiones SQLi con respuesta 2xx tardaban 42 s, y 50.000 cerca de media hora. Ahora tardan menos de un segundo.
- Un evento JSON anidado miles de niveles, o un `winlog` que no es un objeto, abortaba todo el análisis.

### Mejorado
- **Análisis 2,4 veces más rápido** (360.000 líneas: de 34 s a 14 s), con exactamente las mismas alertas:
  - Parser de fechas propio, con caché, en lugar de `strptime`.
  - Caché de IPs normalizadas.
  - Cada par URL/User-Agent distinto se compara con las firmas una sola vez.
- Eventos de Windows exportados con `ConvertTo-Json` de PowerShell 5.1, que escribe las fechas como `/Date(ms)/`. Antes se descartaban sin avisar.

## [1.3.0] - 2026-12-13
Segunda ronda de revisión del código.

### Seguridad
- **Inyección de secuencias de terminal.** Un atacante podía meter caracteres de control (`\x1b]0;...`, `\x1b[2J`, `\r`) en el usuario SSH o en la URL para cambiar el título del terminal, borrar la pantalla u ocultar líneas del informe y del modo `watch`. Ahora se muestran como texto visible.
- La blocklist solo incluye direcciones públicas. Antes podían colarse direcciones CGNAT (`100.64.0.0/10`) y rangos reservados.

### Corregido
- **Falso positivo crítico en "acceso tras fuerza bruta".** Los fallos no se reiniciaban con un login correcto ni caducaban: equivocarse dos veces al día acababa generando una alerta crítica. Ahora solo cuentan los fallos recientes desde el último acceso correcto (nueva opción `compromise_window_minutes`, 60 por defecto).
- `watch` en Windows bloqueaba la rotación del log que vigilaba (WinError 32).
- En una rotación, `watch` perdía las últimas líneas escritas en el fichero antiguo.
- Un atacante que volvía tras un periodo de calma no generaba alerta nueva, y la memoria de alertas vistas crecía sin límite.
- Una misma IP escrita de dos formas (`2001:DB8::1` / `2001:db8::1`, `::ffff:a.b.c.d`) contaba como dos atacantes.
- Umbrales no numéricos, cero o negativos (en el TOML o la CLI) daban una traza o un análisis absurdo. Ahora se rechazan con un mensaje claro.

### Añadido
- `analyze` y `watch` aceptan carpetas: se analizan todos los logs que contienen, `.gz` rotados incluidos.
- `watch` espera a ficheros que aún no existen.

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
