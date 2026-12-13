"""watch mode: rotation, truncation, late files and recurring attackers."""

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logsentinel.parsers import Event
from logsentinel.watch import Follower, Monitor

T0 = datetime(2026, 3, 1, tzinfo=timezone.utc)


def burst(start, ip="203.0.113.7", n=15):
    return [Event(timestamp=start + timedelta(seconds=i), source="ssh", kind="failed",
                  ip=ip, user="root", raw="") for i in range(n)]


def append(path, text):
    with open(path, "ab") as fh:
        fh.write(text.encode())


class FollowerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.log = self.dir / "auth.log"

    def tearDown(self):
        self._tmp.cleanup()

    def test_rotation_keeps_lines_written_just_before_it(self):
        self.log.write_bytes(b"old\n")
        f = Follower(self.log)
        try:
            append(self.log, "before-rotation\n")
            os.replace(self.log, self.dir / "auth.log.1")   # must not fail while followed
            self.log.write_bytes(b"new\n")
            self.assertEqual(f.read_new(), ["before-rotation\n", "new\n"])
            append(self.log, "more\n")
            self.assertEqual(f.read_new(), ["more\n"])
        finally:
            f.close()

    def test_followed_file_can_be_deleted(self):
        self.log.write_bytes(b"x\n")
        f = Follower(self.log)
        try:
            self.log.unlink()          # e.g. logrotate with "create": must not raise on Windows
            self.assertEqual(f.read_new(), [])
            self.log.write_bytes(b"again\n")
            self.assertEqual(f.read_new(), ["again\n"])
        finally:
            f.close()

    def test_file_created_later(self):
        f = Follower(self.log)
        try:
            self.assertEqual(f.read_new(), [])
            self.log.write_bytes(b"first\n")
            self.assertEqual(f.read_new(), ["first\n"])
        finally:
            f.close()

    def test_truncation_and_partial_lines(self):
        self.log.write_bytes(b"")
        f = Follower(self.log)
        try:
            append(self.log, "complete\nparti")
            self.assertEqual(f.read_new(), ["complete\n"])
            append(self.log, "al\n")
            self.assertEqual(f.read_new(), ["partial\n"])
            self.log.write_bytes(b"after-truncate\n")       # shorter than before
            self.assertEqual(f.read_new(), ["after-truncate\n"])
        finally:
            f.close()

    def test_unfinished_last_line_of_rotated_file_is_flushed(self):
        self.log.write_bytes(b"")
        f = Follower(self.log)
        try:
            append(self.log, "no-newline")
            self.assertEqual(f.read_new(), [])
            os.replace(self.log, self.dir / "auth.log.1")
            self.assertEqual(f.read_new(), ["no-newline\n"])
        finally:
            f.close()


class MonitorTests(unittest.TestCase):
    def test_returning_attacker_is_reported_again(self):
        m = Monitor()
        self.assertEqual(len(m.feed(burst(T0))), 1)
        self.assertEqual(len(m.feed(burst(T0 + timedelta(seconds=20)))), 0)   # same episode
        self.assertEqual(len(m.feed(burst(T0 + timedelta(days=1)))), 1)        # new episode

    def test_memory_is_bounded(self):
        m = Monitor()
        for i in range(50):
            m.feed(burst(T0 + timedelta(hours=2 * i), ip=f"203.0.113.{i + 1}"))
        self.assertLessEqual(len(m._seen), 2)
        self.assertLess(len(m.events), 50)

    def test_no_new_events_no_alerts(self):
        m = Monitor()
        m.feed(burst(T0))
        self.assertEqual(m.feed([]), [])


if __name__ == "__main__":
    unittest.main()
