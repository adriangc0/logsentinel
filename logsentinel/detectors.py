"""Detection logic. Each detector turns normalised events into alerts.

Behavioural detectors (brute force, scanning, flooding) use a sliding time
window per source IP. Signature detectors match known attack payloads in the
requested URL. Every alert is mapped to a MITRE ATT&CK technique.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Iterable

from .parsers import Event

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


T_PASSWORD_GUESSING = Technique("T1110.001", "Brute Force: Password Guessing", "Credential Access")
T_PASSWORD_SPRAYING = Technique("T1110.003", "Brute Force: Password Spraying", "Credential Access")
T_VALID_ACCOUNTS = Technique("T1078", "Valid Accounts", "Initial Access")
T_EXPLOIT_PUBLIC_APP = Technique("T1190", "Exploit Public-Facing Application", "Initial Access")
T_COMMAND_INTERPRETER = Technique("T1059", "Command and Scripting Interpreter", "Execution")
T_ACTIVE_SCANNING = Technique("T1595", "Active Scanning", "Reconnaissance")
T_WORDLIST_SCANNING = Technique("T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance")
T_ENDPOINT_DOS = Technique("T1499", "Endpoint Denial of Service", "Impact")


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    ip: str
    technique: Technique
    description: str
    first_seen: datetime
    last_seen: datetime
    count: int
    evidence: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "ip": self.ip,
            "mitre": {"id": self.technique.id, "name": self.technique.name,
                      "tactic": self.technique.tactic, "url": self.technique.url},
            "description": self.description,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "evidence": self.evidence,
            "details": self.details,
        }


@dataclass
class Config:
    window: timedelta = timedelta(minutes=5)
    brute_force_threshold: int = 10        # failed logins per IP within window
    spraying_users_threshold: int = 5      # distinct usernames per IP within window
    success_after_failures: int = 5        # failures before a successful login
    compromise_window: timedelta = timedelta(hours=1)  # how far back those failures count
    not_found_threshold: int = 30          # 404s per IP within window
    flood_threshold: int = 300             # requests per IP per minute
    max_evidence: int = 5
    allowlist: list[str] = field(default_factory=list)          # IPs / CIDRs never alerted on
    extra_signatures: list["Signature"] = field(default_factory=list)  # from the config file

    def __post_init__(self) -> None:
        self._networks = [ipaddress.ip_network(n, strict=False) for n in self.allowlist]

    def is_allowed(self, ip: str) -> bool:
        if not self._networks:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._networks)


# ------------------------------------------------------------------ helpers


def _group_by_ip(events: Iterable[Event], predicate: Callable[[Event], bool]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if predicate(e):
            groups[e.ip].append(e)
    for evs in groups.values():
        evs.sort(key=lambda e: e.timestamp)
    return groups


def _peak_window(events: list[Event], window: timedelta) -> tuple[int, int, int]:
    """Largest number of events inside any ``window``: (count, start_idx, end_idx)."""
    best = (0, 0, 0)
    start = 0
    for end, ev in enumerate(events):
        while ev.timestamp - events[start].timestamp > window:
            start += 1
        if end - start + 1 > best[0]:
            best = (end - start + 1, start, end)
    return best


def _evidence(events: list[Event], limit: int) -> list[str]:
    return [e.raw[:500] for e in events[:limit]]


# ------------------------------------------------------ authentication rules
# The same logic applies to SSH (auth.log) and Windows logons (4624/4625):
# each source keeps its own rule ids and titles so alerts stay precise.

AUTH_SOURCES = {
    # source: (rule prefix, human label)
    "ssh": ("ssh", "SSH"),
    "windows": ("win", "Windows"),
}


def _logon_label(evs: list[Event]) -> str:
    """For Windows: ' vía RDP, red (SMB)' from the logon types seen."""
    from .parsers import LOGON_TYPES
    types = sorted({e.logon_type for e in evs if e.logon_type is not None})
    if not types:
        return ""
    return " vía " + ", ".join(LOGON_TYPES.get(t, f"tipo {t}") for t in types)


def _auth_events(events: list[Event], source: str) -> list[Event]:
    return [e for e in events if e.source == source]


def detect_auth_brute_force(events: list[Event], cfg: Config) -> list[Alert]:
    alerts = []
    for source, (prefix, label) in AUTH_SOURCES.items():
        groups = _group_by_ip(_auth_events(events, source), lambda e: e.kind == "failed")
        for ip, evs in groups.items():
            peak, s, e = _peak_window(evs, cfg.window)
            if peak < cfg.brute_force_threshold:
                continue
            users = sorted({ev.user for ev in evs if ev.user})
            alerts.append(Alert(
                rule=f"{prefix}-brute-force",
                title=f"Fuerza bruta {label}",
                severity="high",
                ip=ip,
                technique=T_PASSWORD_GUESSING,
                description=(f"{peak} intentos fallidos en {int(cfg.window.total_seconds() // 60)} min "
                             f"({len(evs)} en total) contra {len(users)} usuario(s){_logon_label(evs)}."),
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                count=len(evs),
                evidence=_evidence(evs[s:e + 1], cfg.max_evidence),
                details={"peak_per_window": peak, "users": users[:20]},
            ))
    return alerts


def detect_auth_password_spraying(events: list[Event], cfg: Config) -> list[Alert]:
    alerts = []
    for source, (prefix, label) in AUTH_SOURCES.items():
        groups = _group_by_ip(_auth_events(events, source),
                              lambda e: e.kind in ("failed", "invalid_user"))
        for ip, evs in groups.items():
            window_users: Counter = Counter()
            best: set[str] = set()
            start = 0
            for ev in evs:
                if ev.user:
                    window_users[ev.user] += 1
                while ev.timestamp - evs[start].timestamp > cfg.window:
                    old = evs[start].user
                    if old:
                        window_users[old] -= 1
                        if not window_users[old]:
                            del window_users[old]
                    start += 1
                if len(window_users) > len(best):
                    best = set(window_users)
            if len(best) < cfg.spraying_users_threshold:
                continue
            alerts.append(Alert(
                rule=f"{prefix}-user-enumeration",
                title=f"Enumeración de usuarios / password spraying {label}",
                severity="medium",
                ip=ip,
                technique=T_PASSWORD_SPRAYING,
                description=(f"Se han probado {len(best)} nombres de usuario distintos en una ventana "
                             f"corta{_logon_label(evs)}."),
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                count=len(evs),
                evidence=_evidence(evs, cfg.max_evidence),
                details={"users": sorted(best)[:30]},
            ))
    return alerts


def detect_auth_success_after_failures(events: list[Event], cfg: Config) -> list[Alert]:
    """The most important authentication signal: a brute force that *worked*."""
    alerts = []
    for source, (prefix, label) in AUTH_SOURCES.items():
        # Failures since the last successful login of that IP, and only recent
        # ones: a user who mistypes the password now and then and gets in is
        # not a compromise, however many typos pile up over the weeks.
        failures: dict[str, list[Event]] = defaultdict(list)
        for ev in sorted(_auth_events(events, source), key=lambda e: e.timestamp):
            if ev.kind in ("failed", "invalid_user"):
                failures[ev.ip].append(ev)
                continue
            if ev.kind != "accepted":
                continue
            prior = [f for f in failures.pop(ev.ip, []) if ev.timestamp - f.timestamp <= cfg.compromise_window]
            if len(prior) >= cfg.success_after_failures:
                alerts.append(Alert(
                    rule=f"{prefix}-compromise",
                    title=f"Acceso {label} tras fuerza bruta (posible compromiso)",
                    severity="critical",
                    ip=ev.ip,
                    technique=T_VALID_ACCOUNTS,
                    description=(f"Login correcto como '{ev.user}'{_logon_label([ev])} después de "
                                 f"{len(prior)} fallos desde la misma IP. Revisa la cuenta y la sesión "
                                 "de inmediato."),
                    first_seen=prior[0].timestamp,
                    last_seen=ev.timestamp,
                    count=len(prior) + 1,
                    evidence=_evidence(prior, cfg.max_evidence - 1) + [ev.raw[:500]],
                    details={"user": ev.user, "failures": len(prior)},
                ))
    return alerts


# Backwards-compatible names (v1.0 API).
detect_ssh_brute_force = detect_auth_brute_force
detect_ssh_password_spraying = detect_auth_password_spraying
detect_ssh_success_after_failures = detect_auth_success_after_failures


# --------------------------------------------------------------- Web rules


@dataclass(frozen=True)
class Signature:
    id: str
    title: str
    severity: str
    technique: Technique
    pattern: re.Pattern[str]


def _sig(id, title, severity, technique, pattern):
    return Signature(id, title, severity, technique, re.compile(pattern, re.IGNORECASE))


WEB_SIGNATURES: list[Signature] = [
    _sig("web-sqli", "Inyección SQL", "high", T_EXPLOIT_PUBLIC_APP,
         r"(?:\bunion\b[\s(/*]+(?:all\s+)?select\b|\bselect\s+[\w*,\s().'\"@`]{1,60}?\s+from\s|['\"]\s*(?:or|and)\s*['\"]?\w*['\"]?\s*=\s*['\"]?\w"
         r"|\bor\s+1\s*=\s*1\b|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b"
         r"|information_schema|\bload_file\s*\(|;\s*drop\s+table|--\s*$|/\*.{0,256}?\*/)"),
    _sig("web-xss", "Cross-Site Scripting (XSS)", "medium", T_EXPLOIT_PUBLIC_APP,
         r"(?:<\s*script|javascript:|\bon(?:error|load|mouseover|focus)\s*=|<\s*(?:img|svg|iframe)\b[^>]{0,256}?\bsrc"
         r"|document\.cookie|alert\s*\()"),
    _sig("web-path-traversal", "Path traversal / LFI", "high", T_EXPLOIT_PUBLIC_APP,
         r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self/environ|c:\\windows\\win\.ini|php://filter|file://)"),
    _sig("web-command-injection", "Inyección de comandos", "critical", T_COMMAND_INTERPRETER,
         r"(?:[;|`]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b|\$\([^)]{0,256}\)"
         r"|\bcmd\.exe\b|/bin/(?:ba)?sh\b)"),
    _sig("web-log4shell", "Log4Shell / JNDI injection", "critical", T_EXPLOIT_PUBLIC_APP,
         r"\$\{\s*jndi\s*:"),
    _sig("web-sensitive-files", "Acceso a ficheros sensibles", "medium", T_WORDLIST_SCANNING,
         r"(?:/\.env\b|/\.git/|/\.svn/|/\.htpasswd|/wp-config\.php|/config\.php\.bak|/\.aws/credentials"
         r"|/id_rsa\b|/backup\.(?:sql|zip|tar)|/phpmyadmin|/server-status|/actuator/(?:env|heapdump))"),
]

SCANNER_USER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wfuzz|ffuf|feroxbuster|wpscan"
    r"|nuclei|acunetix|nessus|openvas|w3af|hydra|whatweb|zap)", re.IGNORECASE,
)


# Web servers reject request lines over ~8 KB, so nothing that was actually
# served is lost by inspecting only the first 16 KB of each field.
MAX_SIGNATURE_INPUT = 16 * 1024


def detect_web_signatures(events: list[Event], cfg: Config) -> list[Alert]:
    """One alert per (IP, signature); a 2xx response raises the severity."""
    signatures = WEB_SIGNATURES + list(cfg.extra_signatures)
    hits: dict[tuple[str, str], list[Event]] = defaultdict(list)
    # The same URL and User-Agent repeat thousands of times in real logs:
    # each distinct pair is matched once (bounded, so memory stays bounded).
    memo: dict[tuple[str, str], tuple[str, ...]] = {}
    for ev in events:
        if ev.source != "web":
            continue
        key = (ev.path or "", ev.user_agent or "")
        matched = memo.get(key)
        if matched is None:
            # Bounded input: regexes run on attacker-controlled text, and a few
            # thousand huge requests must not be able to freeze the analysis.
            target = ev.decoded_path[:MAX_SIGNATURE_INPUT] + " " + key[1][:MAX_SIGNATURE_INPUT]
            matched = tuple(sig.id for sig in signatures if sig.pattern.search(target))
            if len(memo) < 100_000:
                memo[key] = matched
        for sig_id in matched:
            hits[(ev.ip, sig_id)].append(ev)

    sigs = {s.id: s for s in signatures}
    alerts = []
    for (ip, sig_id), evs in hits.items():
        sig = sigs[sig_id]
        evs.sort(key=lambda e: e.timestamp)
        successful = [e for e in evs if e.status and 200 <= e.status < 300]
        severity = sig.severity
        description = f"{len(evs)} petición(es) con patrones de {sig.title.lower()}."
        if successful and sig.technique is T_WORDLIST_SCANNING:
            severity = "high"
            exposed = ", ".join(sorted({e.path or "" for e in successful})[:5])
            description += f" Ficheros servidos con 2xx (posible exposición): {exposed}."
        elif successful:
            severity = "critical"
            description += (f" Respuestas 2xx: {len(successful)}. El ataque pudo tener éxito; "
                            "verifica la aplicación.")
        alerts.append(Alert(
            rule=sig_id, title=sig.title, severity=severity, ip=ip, technique=sig.technique,
            description=description, first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp,
            # Successful responses first: they are the ones worth reading.
            # (Partition by status, not "e not in successful", which is O(n²).)
            count=len(evs), evidence=_evidence(successful + [e for e in evs if not (e.status and 200 <= e.status < 300)],
                                               cfg.max_evidence),
            details={"successful_responses": len(successful)},
        ))
    return alerts


def detect_scanner_user_agents(events: list[Event], cfg: Config) -> list[Alert]:
    groups = _group_by_ip(events, lambda e: e.source == "web" and bool(
        e.user_agent and SCANNER_USER_AGENTS.search(e.user_agent)))
    alerts = []
    for ip, evs in groups.items():
        tools = sorted({SCANNER_USER_AGENTS.search(e.user_agent).group(1).lower() for e in evs})
        alerts.append(Alert(
            rule="web-scanner-ua", title="Herramienta de escaneo detectada", severity="medium", ip=ip,
            technique=T_ACTIVE_SCANNING,
            description=f"User-Agent de herramienta ofensiva: {', '.join(tools)} ({len(evs)} peticiones).",
            first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp, count=len(evs),
            evidence=_evidence(evs, cfg.max_evidence), details={"tools": tools},
        ))
    return alerts


def detect_directory_bruteforce(events: list[Event], cfg: Config) -> list[Alert]:
    groups = _group_by_ip(events, lambda e: e.source == "web" and e.status == 404)
    alerts = []
    for ip, evs in groups.items():
        peak, s, e = _peak_window(evs, cfg.window)
        if peak >= cfg.not_found_threshold:
            alerts.append(Alert(
                rule="web-dir-bruteforce", title="Descubrimiento de rutas (fuerza bruta de directorios)",
                severity="medium", ip=ip, technique=T_WORDLIST_SCANNING,
                description=f"{peak} respuestas 404 en {int(cfg.window.total_seconds() // 60)} min "
                            f"({len(evs)} en total).",
                first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp, count=len(evs),
                evidence=_evidence(evs[s:e + 1], cfg.max_evidence), details={"peak_per_window": peak},
            ))
    return alerts


def detect_request_flood(events: list[Event], cfg: Config) -> list[Alert]:
    groups = _group_by_ip(events, lambda e: e.source == "web")
    alerts = []
    for ip, evs in groups.items():
        peak, s, e = _peak_window(evs, timedelta(minutes=1))
        if peak >= cfg.flood_threshold:
            alerts.append(Alert(
                rule="web-request-flood", title="Flood de peticiones HTTP", severity="high", ip=ip,
                technique=T_ENDPOINT_DOS,
                description=f"Pico de {peak} peticiones en 1 minuto desde una sola IP.",
                first_seen=evs[s].timestamp, last_seen=evs[e].timestamp, count=len(evs),
                evidence=_evidence(evs[s:e + 1], cfg.max_evidence), details={"peak_per_minute": peak},
            ))
    return alerts


DETECTORS: list[Callable[[list[Event], Config], list[Alert]]] = [
    detect_auth_success_after_failures,
    detect_auth_brute_force,
    detect_auth_password_spraying,
    detect_web_signatures,
    detect_scanner_user_agents,
    detect_directory_bruteforce,
    detect_request_flood,
]


def run_all(events: list[Event], cfg: Config | None = None) -> list[Alert]:
    cfg = cfg or Config()
    events = [e for e in events if not cfg.is_allowed(e.ip)]
    alerts = [a for detector in DETECTORS for a in detector(events, cfg)]
    alerts.sort(key=lambda a: (-SEVERITY_RANK[a.severity], a.first_seen))
    return alerts


def risk_score(alerts: list[Alert]) -> dict[str, int]:
    """Aggregate risk per IP (0-100), useful to prioritise blocking."""
    weights = {"critical": 40, "high": 20, "medium": 8, "low": 3}
    scores: dict[str, int] = defaultdict(int)
    for a in alerts:
        scores[a.ip] += weights[a.severity]
    return {ip: min(100, s) for ip, s in sorted(scores.items(), key=lambda kv: -kv[1])}
