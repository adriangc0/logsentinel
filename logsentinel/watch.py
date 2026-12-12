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
from typing import Callable, Iterable

from .detectors import SEVERITY_RANK, Alert, Config, run_all
from .parsers import Event, parse_lines


class Follower:
    """Follows one file, returning only the lines appended since last call."""

    def __init__(self, path: Path, from_start: bool = False):
        self.path = path
        self._fh = None
        self._inode = None
        self._open(seek_end=not from_start)

    def _open(self, seek_end: bool) -> None:
        if self._fh:
            self._fh.close()
        self._fh = open(self.path, "rb")
        st = os.fstat(self._fh.fileno())
        self._inode = (st.st_dev, st.st_ino)
        if seek_end:
            self._fh.seek(0, os.SEEK_END)

    def read_new(self) -> list[str]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []  # mid-rotation
        if (st.st_dev, st.st_ino) != self._inode or st.st_size < self._fh.tell():
            self._open(seek_end=False)  # rotated or truncated: read the new file from start
        lines = self._fh.readlines()
        if lines and not lines[-1].endswith(b"\n"):
            # partial line (writer still appending): re-read it complete next time
            self._fh.seek(-len(lines[-1]), os.SEEK_CUR)
            lines.pop()
        return [line.decode("utf-8", errors="replace") for line in lines]

    def close(self) -> None:
        if self._fh:
            self._fh.close()


@dataclass
class Monitor:
    cfg: Config = field(default_factory=Config)
    retention: timedelta = timedelta(hours=1)
    events: list[Event] = field(default_factory=list)
    _seen: dict[tuple[str, str], str] = field(default_factory=dict)

    def feed(self, new_events: Iterable[Event]) -> list[Alert]:
        """Add events and return alerts that are new (or escalated)."""
        self.events.extend(new_events)
        if not self.events:
            return []
        newest = max(e.timestamp for e in self.events)
        self.events = [e for e in self.events if newest - e.timestamp <= self.retention]
        fresh = []
        for alert in run_all(self.events, self.cfg):
            key = (alert.rule, alert.ip)
            prev = self._seen.get(key)
            if prev is None or SEVERITY_RANK[alert.severity] > SEVERITY_RANK[prev]:
                self._seen[key] = alert.severity
                fresh.append(alert)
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
