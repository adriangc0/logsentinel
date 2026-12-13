# 🛡️ logsentinel

**Detección de intrusiones en logs de SSH, eventos de seguridad de Windows y servidores web, con mapeo a MITRE ATT&CK, informes HTML interactivos y monitorización en tiempo real.**

`logsentinel` analiza logs de OpenSSH (`auth.log`), **eventos de seguridad de Windows** (4624/4625, para RDP y SMB) y logs de Apache/Nginx (`access.log`), detecta ataques mediante **análisis de comportamiento** (ventanas temporales por IP) y **firmas**, asocia cada alerta a una técnica de **MITRE ATT&CK** y prioriza las IPs por riesgo. Es el tipo de triaje que hace un analista de SOC, automatizado.

[![CI](https://github.com/adriangc0/logsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/adriangc0/logsentinel/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![Dependencias](https://img.shields.io/badge/dependencias-0-brightgreen) ![Licencia](https://img.shields.io/badge/licencia-MIT-lightgrey)

---

## ✨ Qué detecta

| Detección | Tipo | MITRE ATT&CK | Severidad |
|---|---|---|---|
| **Login correcto tras fuerza bruta** (SSH o Windows: posible compromiso) | Correlación | T1078 Valid Accounts | 🔴 Critical |
| Fuerza bruta SSH / RDP / SMB | Ventana temporal | T1110.001 Password Guessing | 🟠 High |
| Enumeración de usuarios / password spraying | Ventana temporal | T1110.003 Password Spraying | 🟡 Medium |
| Inyección SQL | Firma | T1190 Exploit Public-Facing App | 🟠 High → 🔴 si responde 2xx |
| Cross-Site Scripting (XSS) | Firma | T1190 | 🟡 Medium → 🔴 si responde 2xx |
| Path traversal / LFI | Firma | T1190 | 🟠 High → 🔴 si responde 2xx |
| Inyección de comandos | Firma | T1059 Command and Scripting Interpreter | 🔴 Critical |
| Log4Shell (`${jndi:…}`) | Firma | T1190 | 🔴 Critical |
| Acceso a ficheros sensibles (`.env`, `.git/`…) | Firma | T1595.003 Wordlist Scanning | 🟡 Medium → 🟠 si responde 2xx |
| Herramientas ofensivas (sqlmap, nikto, gobuster…) | User-Agent | T1595 Active Scanning | 🟡 Medium |
| Fuerza bruta de directorios (ráfagas de 404) | Ventana temporal | T1595.003 | 🟡 Medium |
| Flood HTTP | Ventana temporal | T1499 Endpoint DoS | 🟠 High |

**Puntos fuertes:**
- Si un ataque recibe una **respuesta 2xx, la severidad sube**: no es lo mismo un intento bloqueado que uno que pudo funcionar.
- Las URLs se **decodifican dos veces**, así que `%252e%252e%252f` (`../` doblemente codificado) no evade la detección.
- Admite logs rotados **`.gz`**, varios ficheros a la vez y syslog en formato clásico (`Dec 12 10:15:01`) y RFC 3339.
- **Windows**: eventos 4624/4625 exportados con el script de PowerShell incluido o en formato **Winlogbeat/ECS** (Elastic). La alerta indica el tipo de acceso (RDP, SMB…).
- **Monitorización en tiempo real** (`watch`), que sobrevive a la rotación de logs.
- **Respuesta**: genera reglas de bloqueo para **iptables, nftables o fail2ban** con las IPs de mayor riesgo, sin incluir nunca direcciones privadas.
- **Configurable**: fichero TOML con umbrales, *allowlist* de IPs y redes, y **firmas propias** asociadas a técnicas ATT&CK.
- **Cero dependencias**: solo la biblioteca estándar de Python.

## 🚀 Demo

```bash
python -m logsentinel demo sample_logs                 # genera 24 h de tráfico realista con ataques
python -m logsentinel analyze sample_logs             # informe en la terminal (acepta carpetas)
python -m logsentinel analyze sample_logs -f html -o report.html     # dashboard HTML
```

El generador de demo produce unos 5000 eventos de tráfico legítimo más 10 escenarios de ataque, dos de ellos en Windows: fuerza bruta RDP con éxito y password spraying por SMB. Todas las IPs pertenecen a los rangos de documentación del **RFC 5737**, así que ninguna apunta a un host real. Resultado: **se detectan los 10 ataques y ningún usuario legítimo genera una alerta**.

<p align="center"><img src="docs/terminal.png" alt="Salida de logsentinel en la terminal" width="860"></p>

### Informe HTML

Un único fichero autocontenido (sin CDNs ni dependencias externas) con:
- KPIs por severidad.
- Gráfico de actividad por hora que separa el tráfico de las IPs hostiles.
- Ranking de IPs por riesgo.
- Tabla de técnicas ATT&CK con enlaces a la base de MITRE.
- Alertas desplegables con las líneas de log como evidencia y filtro por severidad.

<p align="center"><img src="docs/report.png" alt="Dashboard HTML de logsentinel" width="900"></p>

## 📦 Instalación

```bash
git clone https://github.com/adriangc0/logsentinel.git
cd logsentinel
pip install .          # o sin instalar: python -m logsentinel
```

Con Docker:

```bash
docker build -t logsentinel .
docker run --rm -v /var/log:/logs:ro logsentinel analyze auth.log nginx/access.log
```

## 🛠️ Uso

```bash
logsentinel analyze /var/log/auth.log /var/log/nginx/access.log*.gz
logsentinel analyze /var/log/nginx/                     # una carpeta: todos sus logs, .gz incluidos
logsentinel analyze access.log -f json -o alerts.json     # para integrarlo en un SIEM
logsentinel analyze auth.log --brute-force 5 --window 10  # umbrales a medida
logsentinel analyze auth.log --fail-on critical           # exit 1 solo si hay alertas critical
```

El código de salida (`0` sin alertas, `1` con alertas) permite usarlo en un **cron** que avise por correo o en un pipeline.

### Windows (RDP, SMB)

En una consola de PowerShell **como administrador**:

```powershell
.\examples\export-windows-events.ps1 -Hours 48 -Output security.jsonl
logsentinel analyze security.jsonl
```

El script exporta solo los campos necesarios de los eventos 4624 (inicio de sesión correcto) y 4625 (fallido): fecha en UTC, usuario, IP de origen y tipo de inicio de sesión. Si ya usas **Winlogbeat** o Elastic, logsentinel lee directamente su JSON (ECS). Los inicios de sesión locales, sin IP de origen, se ignoran.

```text
 CRITICAL  Acceso Windows tras fuerza bruta (posible compromiso)  — 203.0.113.60
  Login correcto como 'Administrador' vía RDP después de 40 fallos desde la misma IP.
```

### Monitorización en tiempo real

```bash
logsentinel watch /var/log/auth.log /var/log/nginx/access.log
```
```text
[14:21:03] CRITICAL Inyección de comandos — 203.0.113.88 (T1059) 3 petición(es) con patrones de inyección de comandos.
[14:23:40] HIGH     Fuerza bruta SSH — 192.0.2.77 (T1110.001) 12 intentos fallidos en 5 min...
```

Cada alerta se muestra **una sola vez**, o de nuevo si su severidad sube (por ejemplo, de fuerza bruta a login correcto). Se detecta la rotación de logs (por renombrado o por `copytruncate`) y las líneas a medio escribir se esperan hasta que están completas.

### Respuesta: listas de bloqueo

```bash
logsentinel analyze access.log auth.log --blocklist nftables --min-risk 50
```
```text
table inet logsentinel {
  set blocked4 { type ipv4_addr; elements = { 203.0.113.88, 203.0.113.99, 203.0.113.45 } }
  ...
```

Formatos: `plain`, `iptables`, `nftables`, `fail2ban` y `csv`. Las reglas **se generan pero no se aplican**: una persona las revisa antes. Las IPs privadas, loopback y link-local se descartan siempre, para que una línea de log manipulada no pueda hacerte bloquear tu propia red.

### Fichero de configuración

```bash
logsentinel analyze access.log -c examples/logsentinel.toml --allow 192.168.0.0/16
```

```toml
[thresholds]
brute_force = 10

[allowlist]
networks = ["10.0.0.0/8", "198.51.100.10"]

[[signature]]
id = "web-ssrf-metadata"
title = "SSRF hacia el servicio de metadatos cloud"
severity = "critical"
technique = { id = "T1552.005", name = "Cloud Instance Metadata API", tactic = "Credential Access" }
pattern = '169\.254\.169\.254'
```

Tienes un ejemplo completo y comentado en [`examples/logsentinel.toml`](examples/logsentinel.toml). Los parámetros de la línea de comandos tienen prioridad sobre el fichero.

## 🏗️ Arquitectura

```
logsentinel/
├── parsers.py    # líneas de log → Event normalizado (SSH / Windows / web), autodetección por línea
├── detectors.py  # detectores de comportamiento y de firmas → Alert + técnica ATT&CK
├── report.py     # salida en terminal, JSON y dashboard HTML (SVG inline)
├── watch.py      # modo tiempo real: seguimiento de ficheros y deduplicación de alertas
├── blocklist.py  # generación de reglas iptables / nftables / fail2ban
├── config.py     # carga y validación del fichero TOML
├── sample.py     # generador de datasets de demo con ataques simulados
└── cli.py        # interfaz argparse
```

**Flujo:** ficheros → parsers → `Event` normalizado → detectores independientes → `Alert` → puntuación de riesgo por IP → informe.

Añadir una detección nueva consiste en escribir una función `(events, config) -> list[Alert]` y registrarla en `DETECTORS`.

### Decisiones de diseño

| Decisión | Motivo |
|---|---|
| **Ventana deslizante** (two pointers, O(n)) por IP | Detecta ráfagas reales en lugar de totales diarios: 15 fallos en 2 minutos es un ataque; 15 en un día, no. |
| **Una alerta por IP y regla**, con la evidencia agregada | Evita la fatiga de alertas: 220 peticiones 404 generan una sola alerta, no 220. |
| **Correlación de fallos → éxito** | Es la señal más valiosa en autenticación: un ataque que *funcionó*. |
| Los detectores de autenticación **no mezclan fuentes** | 5 fallos en Windows seguidos de un login SSH correcto desde la misma IP no prueban un compromiso; hay un test que lo garantiza. |
| **Todo el contenido del log se escapa en HTML** y el informe lleva una CSP | Los logs los controla el atacante (contienen payloads XSS por definición): un informe sin escapar sería vulnerable. Hay un test específico para esto. |
| **Ventana deslizante con contador** para el password spraying | Calcula los usuarios distintos por ventana en O(n), en lugar de recalcular el conjunto en cada paso (O(n²)). |
| Las blocklists **solo incluyen IPs públicas** (ni privadas, ni CGNAT, ni reservadas) | Una herramienta de respuesta automática no debe convertirse en un vector de denegación de servicio contra tu propia infraestructura. |
| **Los campos del log no son de fiar** | El usuario SSH lo elige el atacante: la IP se toma del final de la línea (no puede suplantarse) y los caracteres de control se neutralizan para que no manipulen el terminal del analista. Hay tests de cada caso. |
| **Compromiso = fallos recientes + éxito** | Los fallos se reinician con cada login correcto y caducan (`compromise_window_minutes`): equivocarse de contraseña de vez en cuando no es una alerta crítica. |
| **Coste lineal garantizado** frente a entradas hostiles | Los logs los escribe el atacante: las firmas tienen cuantificadores acotados y hay tests de ReDoS y de complejidad (8.000 ataques de una misma IP se analizan en menos de 1 s). |
| `watch` **no bloquea la rotación de logs** | En Windows se abre el fichero con `FILE_SHARE_DELETE`; al rotar se leen primero las últimas líneas del fichero antiguo, como `tail -F`. |
| Tests con **casos benignos** | Una regla SQLi ingenua marcaría `/blog/how-to-select-a-from-scratch-recipe`; hay un test que lo impide. |

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

79 tests: parsers, cada detector, entradas manipuladas por un atacante, rotación de logs, umbrales, falsos positivos, escape de HTML y un test end-to-end sobre el dataset de demo que comprueba que se detectan todos los ataques **y ningún usuario legítimo**.

## 🗺️ Próximos pasos

- [x] Monitorización en tiempo real (`watch`).
- [x] Generar reglas de bloqueo para iptables, nftables o fail2ban.
- [x] Fichero de configuración con firmas propias.
- [ ] Reglas en formato **Sigma**.
- [x] Eventos de seguridad de Windows (4624/4625) y Winlogbeat/ECS.
- [ ] Más fuentes: firewalls (iptables/UFW) y logs de aplicaciones en JSON.
- [ ] Geolocalización de IPs y listas de reputación.

## ⚖️ Uso responsable

Herramienta defensiva para analizar logs de **sistemas propios o autorizados**. Los datos de demo son sintéticos.

## Licencia

MIT
