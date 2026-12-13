"""Real-time monitoring (``tail -f`` style).

New lines are parsed as they are appended, kept in a sliding buffer and the
detectors are re-run on every tick. An alert is printed only the first time a
given (rule, IP) pair fires, or again when its severity escalates.
Log rotation (file truncated or replaced) is handled by reopening the file.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import BinaryIO, Callable, Iterable

from .detectors import SEVERITY_RANK, Alert, Config, run_all
from .parsers import Event, parse_lines


def open_shared(path: Path) -> BinaryIO:
    """Open a file for reading without stopping others from renaming or deleting it."""
    if os.name != "nt":
        return open(path, "rb")      # POSIX never locks files
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    generic_read, share_all, open_existing, normal = 0x80000000, 0x1 | 0x2 | 0x4, 3, 0x80
    handle = kernel32.CreateFileW(str(path), generic_read, share_all, None, open_existing, normal, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    return os.fdopen(fd, "rb")


class Follower:
    """Follows one file, returning only the complete lines appended since last call.

    Behaves like ``tail -F``:

    * waits for a file that does not exist yet;
    * on rotation (file renamed and recreated) first drains what was still
      appended to the old file, then reads the new one from the start;
    * on truncation starts again from the beginning;
    * keeps an incomplete last line until the writer finishes it.

    On Windows a file opened by Python cannot be renamed while it is open,
    which would break the log rotation of the program being monitored: there
    it is opened with ``FILE_SHARE_DELETE`` (see ``open_shared``).
    """

    def __init__(self, path: Path, from_start: bool = False):
        self.path = Path(path)
        self._fh = None
        self._id: tuple[int, int] | None = None
        self._pos = 0
        self._pending = b""
        st = self._stat()
        if st is not None:
            self._id = (st.st_dev, st.st_ino)
            self._pos = 0 if from_start else st.st_size
            self._read_ahead_open()

    def _read_ahead_open(self) -> None:
        """Hold the file open so its tail can still be read after a rotation."""
        try:
            self._fh = open_shared(self.path)
            self._fh.seek(self._pos)
        except OSError:
            self._fh = None

    def _stat(self):
        try:
            return os.stat(self.path)
        except OSError:
            return None   # not created yet, or mid-rotation

    def read_new(self) -> list[str]:
        st = self._stat()
        ident = (st.st_dev, st.st_ino) if st is not None else None
        drained = b""
        if self._id is not None and ident != self._id:          # rotated or deleted
            if self._fh is not None:
                drained = self._fh.read()                       # tail of the old file
                self._fh.close()
                self._fh = None
            drained += self._pending
            if drained and not drained.endswith(b"\n"):
                drained += b"\n"                                # old file is finished
            self._id, self._pos, self._pending = None, 0, b""
        if st is None:
            return self._split(drained)
        if self._id is None:
            self._id, self._pos = ident, 0                      # new file: from the start
            self._read_ahead_open()
        elif st.st_size < self._pos:                            # truncated
            self._pos, self._pending = 0, b""
            if self._fh is not None:
                self._fh.seek(0)
        return self._split(drained + self._read())

    def _read(self) -> bytes:
        try:
            if self._fh is None:
                self._fh = open_shared(self.path)
                self._fh.seek(self._pos)
            data = self._fh.read()
        except OSError:
            return b""
        self._pos += len(data)
        return data

    def _split(self, data: bytes) -> list[str]:
        lines = (self._pending + data).split(b"\n")
        self._pending = lines.pop()             # incomplete line (or b"")
        return [line.decode("utf-8", errors="replace") + "\n" for line in lines]

    def close(self) -> None:
        if self._fh:
            self._fh.close()
            self._fh = None


@dataclass
class Monitor:
    """Keeps recent events and reports each attack once.

    An alert is reported the first time a (rule, IP) pair fires, again if its
    severity escalates, and again if the same IP comes back after a quiet
    period (a new episode: its first event is later than the last one already
    reported). Pairs that have been quiet longer than ``retention`` are
    forgotten, so memory does not grow in long-running sessions.
    """

    cfg: Config = field(default_factory=Config)
    retention: timedelta = timedelta(hours=1)
    events: list[Event] = field(default_factory=list)
    _seen: dict[tuple[str, str], tuple[str, datetime]] = field(default_factory=dict)

    def feed(self, new_events: Iterable[Event]) -> list[Alert]:
        """Add events and return alerts that are new (or escalated, or recurring)."""
        new_events = list(new_events)
        if not new_events:
            return []           # nothing changed: no need to run the detectors
        self.events.extend(new_events)
        newest = max(e.timestamp for e in self.events)
        horizon = newest - self.retention
        self.events = [e for e in self.events if e.timestamp >= horizon]
        fresh = []
        for alert in run_all(self.events, self.cfg):
            key = (alert.rule, alert.ip)
            prev = self._seen.get(key)
            if (prev is None
                    or SEVERITY_RANK[alert.severity] > SEVERITY_RANK[prev[0]]
                    or alert.first_seen > prev[1]):
                fresh.append(alert)
                severity = alert.severity
            else:
                severity = max(prev[0], alert.severity, key=SEVERITY_RANK.__getitem__)
            self._seen[key] = (severity, max(alert.last_seen, prev[1]) if prev else alert.last_seen)
        self._seen = {k: v for k, v in self._seen.items() if v[1] >= horizon}
        return fresh


def watch(paths: list[Path], cfg: Config, on_alert: Callable[[Alert], None],
          interval: float = 2.0, from_start: bool = False, year: int | None = None,
          max_ticks: int | None = None) -> None:
    followers = [Follower(p, from_start) for p in paths]
    monitor = Monitor(cfg)
    ticks = 0
    try:
        while max_ticks is None or ticks < max_ticks:
            batch: list[Event] = []
            for f in followers:
                batch.extend(parse_lines(f.read_new(), str(f.path), year))
            for alert in monitor.feed(batch):
                on_alert(alert)
            ticks += 1
            if max_ticks is None or ticks < max_ticks:
                time.sleep(interval)
    finally:
        for f in followers:
            f.close()


def format_alert_line(alert: Alert) -> str:
    now = datetime.now().strftime("%H:%M:%S")
    return (f"[{now}] {alert.severity.upper():<8} {alert.title} — {alert.ip} "
            f"({alert.technique.id}) {alert.description}")
