"""Log parsers: OpenSSH (syslog / auth.log), Apache/Nginx access logs and
Windows Security events (4624/4625) exported as JSON.

Every supported line is normalised into an :class:`Event`, so detectors do
not care where the data came from. The format is detected line by line, which
lets you mix several files in one run.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import unquote_plus

# --------------------------------------------------------------------- model


@dataclass
class Event:
    timestamp: datetime
    source: str            # "ssh" | "windows" | "web"
    kind: str              # ssh: failed | accepted | invalid_user | disconnect ; web: request
    ip: str
    raw: str
    file: str = ""
    line: int = 0
    user: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    size: int | None = None
    user_agent: str | None = None
    logon_type: int | None = None   # Windows only: 3 = red (SMB), 10 = RDP...

    @property
    def decoded_path(self) -> str:
        """URL path decoded twice, to defeat simple double-encoding evasion."""
        if self.path is None:
            return ""
        return unquote_plus(unquote_plus(self.path))


# ---------------------------------------------------------------------- SSH

_SYSLOG_PREFIX = (
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)"   # RFC 3339 (rsyslog)
    r"|(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}))"                # Dec 12 10:15:01
    r"\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+"
)
# The username is chosen by the attacker and may itself contain
# " from 1.2.3.4". sshd always writes the real address LAST, so the user is
# matched greedily and the address must be followed only by the port and the
# usual suffix: an injected address can never be taken for the real one.
_SSH_TAIL = r" from (?P<ip>[\d.:a-fA-F]+)(?: port \d+)?(?: ssh2)?(?: \[preauth\])?\s*$"
_SSH_PATTERNS = [
    ("failed", re.compile(
        _SYSLOG_PREFIX + r"Failed (?:password|publickey|keyboard-interactive/pam) for "
        r"(?:invalid user )?(?P<user>.*?)" + _SSH_TAIL)),
    ("accepted", re.compile(
        _SYSLOG_PREFIX + r"Accepted \S+ for (?P<user>.+?)" + _SSH_TAIL)),
    ("invalid_user", re.compile(
        _SYSLOG_PREFIX + r"Invalid user (?P<user>.*?)" + _SSH_TAIL)),
]


@lru_cache(maxsize=4096)
def _parse_syslog_time(ts: str, year: int) -> datetime:
    if ts[0].isdigit():
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    # BSD syslog has no year or timezone: assume the given year, UTC.
    dt = datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc)


def parse_ssh_line(line: str, year: int) -> Event | None:
    if "sshd" not in line:
        return None
    for kind, pattern in _SSH_PATTERNS:
        m = pattern.match(line)
        if m:
            return Event(
                timestamp=_parse_syslog_time(m.group("ts"), year),
                source="ssh",
                kind=kind,
                ip=m.group("ip"),
                user=m.group("user") or "",
                raw=line,
            )
    return None


# ---------------------------------------------------------------------- Web

# Apache "combined" / Nginx default format:
# 1.2.3.4 - user [10/Oct/2000:13:55:36 -0700] "GET /x HTTP/1.1" 200 2326 "ref" "UA"
# Apache and Nginx escape '"' and '\\' inside quoted fields ("\\x22" in
# Nginx, '\\"' in Apache). Quoted fields accept backslash escapes so that an
# attacker cannot make a line unparseable (and invisible) with a quote.
_Q = r'((?:[^"\\]|\\.)*)'
_ACCESS_RE = re.compile(
    r'^(?P<ip>[\d.:a-fA-F]+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>' + _Q[1:-1] + r')" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>' + _Q[1:-1] + r')" "(?P<ua>' + _Q[1:-1] + r')")?'
)
_UNESCAPE_RE = re.compile(r'\\(x[0-9a-fA-F]{2}|.)')


def _unescape(value: str | None) -> str:
    def sub(m: re.Match[str]) -> str:
        e = m.group(1)
        return chr(int(e[1:], 16)) if len(e) == 3 else e
    return _UNESCAPE_RE.sub(sub, value) if value and "\\" in value else (value or "")


_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}
_CLF_TIME_RE = re.compile(r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$")


@lru_cache(maxsize=4096)
def parse_clf_time(text: str) -> datetime:
    """``10/Oct/2000:13:55:36 -0700`` -> aware datetime.

    ``strptime`` was most of the parsing time; this is ~10x faster, and many
    lines share the same second, so results are cached as well.
    """
    m = _CLF_TIME_RE.match(text)
    if not m or m.group(2) not in _MONTHS:
        raise ValueError(f"fecha no válida: {text!r}")
    d, mon, y, hh, mm, ss, sign, oh, om = m.groups()
    offset = timedelta(hours=int(oh), minutes=int(om))
    tz = timezone(-offset if sign == "-" else offset) if offset else timezone.utc
    return datetime(int(y), _MONTHS[mon], int(d), int(hh), int(mm), int(ss), tzinfo=tz)


def parse_access_line(line: str) -> Event | None:
    m = _ACCESS_RE.match(line)
    if not m:
        return None
    try:
        ts = parse_clf_time(m.group("ts"))
    except ValueError:
        return None
    request = _unescape(m.group("request"))
    # "METHOD path HTTP/x" - the path may contain raw spaces (malformed or
    # malicious requests), so everything between method and protocol is the path.
    method, _, rest = request.partition(" ")
    if not rest:
        method, path = None, request
    else:
        head, sep, proto = rest.rpartition(" ")
        path = head if sep and proto.startswith("HTTP/") else rest
    size = m.group("size")
    return Event(
        timestamp=ts,
        source="web",
        kind="request",
        ip=m.group("ip"),
        method=method,
        path=path,
        status=int(m.group("status")),
        size=int(size) if size.isdigit() else 0,
        user_agent=_unescape(m.group("ua")),
        raw=line,
    )


# ------------------------------------------------------------------ Windows

WINDOWS_EVENT_KINDS = {4625: "failed", 4624: "accepted"}
LOGON_TYPES = {2: "interactivo", 3: "red (SMB)", 7: "desbloqueo", 8: "red en claro",
               10: "RDP", 11: "credenciales en caché"}


def _dict(value) -> dict:
    """Nested JSON objects may be anything in a hand-made or corrupted export."""
    return value if isinstance(value, dict) else {}


# PowerShell 5.1 ConvertTo-Json writes dates as "/Date(1772359200000)/",
# optionally with an offset: "/Date(1772359200000+0100)/".
_MS_DATE_RE = re.compile(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/")


def _event_time(value) -> datetime:
    if isinstance(value, str):
        m = _MS_DATE_RE.fullmatch(value.strip())
        if m:
            return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    raise ValueError(f"fecha no válida: {value!r}")


def _windows_fields(obj: dict) -> dict | None:
    """Normalise the two supported layouts to a flat dict.

    * Flat export (see ``examples/export-windows-events.ps1``):
      ``{"TimeCreated", "Id", "TargetUserName", "IpAddress", "LogonType"}``
    * Winlogbeat / Elastic ECS:
      ``{"@timestamp", "event": {"code"}, "winlog": {"event_data": {...}}}``
    """
    if "winlog" in obj:
        winlog = _dict(obj.get("winlog"))
        data = _dict(winlog.get("event_data"))
        code = _dict(obj.get("event")).get("code") or winlog.get("event_id")
        return {"time": obj.get("@timestamp"), "id": code, "user": data.get("TargetUserName"),
                "ip": data.get("IpAddress"), "logon_type": data.get("LogonType")}
    if "Id" in obj or "EventID" in obj:
        return {"time": obj.get("TimeCreated"), "id": obj.get("Id", obj.get("EventID")),
                "user": obj.get("TargetUserName"), "ip": obj.get("IpAddress"),
                "logon_type": obj.get("LogonType")}
    return None


def parse_windows_event(obj: dict, raw: str) -> Event | None:
    fields = _windows_fields(obj)
    if not fields:
        return None
    try:
        kind = WINDOWS_EVENT_KINDS.get(int(fields["id"]))
        ts = _event_time(fields["time"])
    except (TypeError, ValueError):
        return None
    ip = str(fields["ip"] or "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None  # local logons ("-") carry no source address
    if kind is None:
        return None
    try:
        lt = fields["logon_type"]
        logon_type = None if lt in (None, "") or isinstance(lt, bool) else int(lt)
    except (TypeError, ValueError):
        logon_type = None
    return Event(
        timestamp=ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc),
        source="windows",
        kind=kind,
        ip=ip,
        user=fields["user"] if isinstance(fields["user"], str) else "",
        logon_type=logon_type,
        raw=raw,
    )


def parse_json_line(line: str) -> Event | None:
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, RecursionError):   # deeply nested input is hostile, not a log
        return None
    return parse_windows_event(obj, line) if isinstance(obj, dict) else None


# -------------------------------------------------------------------- input


def parse_lines(lines: Iterable[str], file: str = "<stdin>", year: int | None = None) -> Iterator[Event]:
    year = year or datetime.now(timezone.utc).year
    for lineno, line in enumerate(lines, start=1):
        line = line.rstrip("\r\n").lstrip("\ufeff")
        if not line:
            continue
        event = parse_access_line(line) or parse_json_line(line) or parse_ssh_line(line, year)
        if event:
            event.file, event.line = file, lineno
            event.ip = normalize_ip(event.ip)
            _neutralize(event)
            yield event


# C0/C1 control characters (except tab) and DEL. Log fields are written by
# the attacker: printed as-is, "\x1b]0;...\x07" would retitle the analyst's
# terminal and "\x1b[2J" or "\r" could hide lines of the report.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def _visible(text: str | None) -> str | None:
    if not text or not _CONTROL_RE.search(text):
        return text
    return _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def _neutralize(event: Event) -> None:
    # Fast path: no control character and no escape sequence in the raw line
    # means none can be in the fields parsed (and unescaped) from it.
    if "\\" not in event.raw and not _CONTROL_RE.search(event.raw):
        return
    for name in ("raw", "user", "path", "user_agent", "method"):
        value = getattr(event, name, None)
        if isinstance(value, str):
            setattr(event, name, _visible(value))


@lru_cache(maxsize=65536)
def normalize_ip(ip: str) -> str:
    """Canonical text form, so one address is always counted as one.

    "2001:DB8::0001" and "2001:db8::1" are the same host, and so is the
    IPv4-mapped "::ffff:203.0.113.7" (dual-stack servers log it) and
    "203.0.113.7". Values that are not IPs are returned unchanged.
    """
    try:
        addr = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return ip
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def read_log(path: Path, year: int | None = None) -> Iterator[Event]:
    """Parse a log file; ``.gz`` rotated logs are read transparently.

    A file holding a single JSON array (``ConvertTo-Json`` output) is
    expanded so each element is parsed as a Windows event.
    """
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8-sig", errors="replace") as fh:
        head = fh.read(1)
        fh.seek(0)
        if head == "[":
            try:
                items = json.load(fh)
            except json.JSONDecodeError:
                return
            for i, obj in enumerate(items, start=1):
                if isinstance(obj, dict):
                    ev = parse_windows_event(obj, json.dumps(obj, ensure_ascii=False))
                    if ev:
                        ev.file, ev.line = str(path), i
                        yield ev
            return
        yield from parse_lines(fh, str(path), year)
