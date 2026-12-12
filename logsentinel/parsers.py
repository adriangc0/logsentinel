"""Log parsers: OpenSSH (syslog / auth.log) and Apache/Nginx access logs.

Every supported line is normalised into an :class:`Event`, so detectors do
not care where the data came from. The format is detected line by line, which
lets you mix several files in one run.
"""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import unquote_plus

# --------------------------------------------------------------------- model


@dataclass
class Event:
    timestamp: datetime
    source: str            # "ssh" | "web"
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
_SSH_PATTERNS = [
    ("failed", re.compile(
        _SYSLOG_PREFIX + r"Failed (?:password|publickey|keyboard-interactive/pam) for "
        r"(?:invalid user )?(?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")),
    ("accepted", re.compile(
        _SYSLOG_PREFIX + r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("invalid_user", re.compile(
        _SYSLOG_PREFIX + r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")),
]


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
_ACCESS_RE = re.compile(
    r'^(?P<ip>[\d.:a-fA-F]+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_access_line(line: str) -> Event | None:
    m = _ACCESS_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    parts = m.group("request").split(" ")
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else (None, m.group("request"))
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
        user_agent=m.group("ua") or "",
        raw=line,
    )


# -------------------------------------------------------------------- input


def parse_lines(lines: Iterable[str], file: str = "<stdin>", year: int | None = None) -> Iterator[Event]:
    year = year or datetime.now(timezone.utc).year
    for lineno, line in enumerate(lines, start=1):
        line = line.rstrip("\r\n")
        if not line:
            continue
        event = parse_access_line(line) or parse_ssh_line(line, year)
        if event:
            event.file, event.line = file, lineno
            yield event


def read_log(path: Path, year: int | None = None) -> Iterator[Event]:
    """Parse a log file; ``.gz`` rotated logs are read transparently."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        yield from parse_lines(fh, str(path), year)
