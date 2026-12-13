"""Detector accuracy: no critical alerts for normal user behaviour."""

import unittest
from datetime import datetime, timedelta, timezone

from logsentinel.detectors import Config, run_all
from logsentinel.parsers import Event

T0 = datetime(2026, 3, 1, 9, tzinfo=timezone.utc)
IP = "198.51.100.20"


def ev(t, kind, user="ana", ip=IP):
    return Event(timestamp=t, source="ssh", kind=kind, ip=ip, user=user, raw=kind)


class CompromiseDetectorTests(unittest.TestCase):
    def rules(self, events, **cfg):
        return {a.rule for a in run_all(events, Config(**cfg))}

    def test_occasional_typos_are_not_a_compromise(self):
        events = []
        for day in range(5):
            t = T0 + timedelta(days=day)
            events += [ev(t, "failed"), ev(t + timedelta(seconds=5), "failed"),
                       ev(t + timedelta(seconds=30), "accepted")]
        self.assertNotIn("ssh-compromise", self.rules(events))

    def test_old_failures_do_not_count(self):
        events = [ev(T0 + timedelta(seconds=i), "failed") for i in range(8)]
        events.append(ev(T0 + timedelta(hours=5), "accepted"))
        self.assertNotIn("ssh-compromise", self.rules(events))

    def test_real_compromise_is_detected(self):
        events = [ev(T0 + timedelta(seconds=i), "failed", user=f"u{i % 3}") for i in range(12)]
        events.append(ev(T0 + timedelta(minutes=2), "accepted", user="u1"))
        self.assertIn("ssh-compromise", self.rules(events))

    def test_window_is_configurable(self):
        events = [ev(T0 + timedelta(seconds=i), "failed") for i in range(8)]
        events.append(ev(T0 + timedelta(hours=5), "accepted"))
        self.assertIn("ssh-compromise", self.rules(events, compromise_window=timedelta(hours=6)))


class ConfigValidationTests(unittest.TestCase):
    def test_bad_values_raise_config_error(self):
        from logsentinel.config import ConfigError, parse_config
        for bad in ({"thresholds": {"brute_force": "abc"}},
                    {"thresholds": {"brute_force": 0}},
                    {"thresholds": {"window_minutes": -5}},
                    {"thresholds": "nope"}):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                parse_config(bad)

    def test_compromise_window_from_toml(self):
        from logsentinel.config import parse_config
        cfg = parse_config({"thresholds": {"compromise_window_minutes": 30}})
        self.assertEqual(cfg.compromise_window, timedelta(minutes=30))


if __name__ == "__main__":
    unittest.main()


class DirectoryInputTests(unittest.TestCase):
    def test_directory_is_expanded_to_its_logs(self):
        import gzip
        import tempfile
        from pathlib import Path
        from logsentinel.cli import _expand_logs
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name in ("auth.log", "access.log", "report.html", ".hidden"):
                (d / name).write_text("x\n", encoding="utf-8")
            with gzip.open(d / "auth.log.1.gz", "wt") as fh:
                fh.write("x\n")
            (d / "sub").mkdir()
            got = [p.name for p in _expand_logs([d])]
            self.assertEqual(got, ["access.log", "auth.log", "auth.log.1.gz"])
            self.assertIsNone(_expand_logs([d / "missing"]))
            (d / "empty").mkdir()
            self.assertIsNone(_expand_logs([d / "empty"]))
