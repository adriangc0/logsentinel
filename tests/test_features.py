"""Tests for config files, allowlists, blocklists and real-time monitoring."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logsentinel import blocklist
from logsentinel.cli import main
from logsentinel.config import ConfigError, load_config, parse_config
from logsentinel.detectors import Config, run_all
from logsentinel.parsers import parse_lines
from logsentinel.watch import Follower, Monitor, watch

T0 = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)


def ssh_fail(t, ip, user="root"):
    return f"{t.isoformat()} srv sshd[1]: Failed password for {user} from {ip} port 1 ssh2"


def web(t, ip, path, status=200, ua="Mozilla/5.0"):
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S %z}] "GET {path} HTTP/1.1" {status} 10 "-" "{ua}"'


def brute(ip, n=15, start=T0):
    return [ssh_fail(start + timedelta(seconds=i), ip) for i in range(n)]


def events(lines):
    return list(parse_lines(lines, year=2026))


class AllowlistTests(unittest.TestCase):
    def test_allowlisted_network_is_ignored(self):
        evs = events(brute("10.1.2.3") + brute("203.0.113.9"))
        ips = {a.ip for a in run_all(evs, Config(allowlist=["10.0.0.0/8"]))}
        self.assertEqual(ips, {"203.0.113.9"})

    def test_single_ip_and_ipv6(self):
        cfg = Config(allowlist=["203.0.113.9", "2001:db8::/32"])
        self.assertTrue(cfg.is_allowed("203.0.113.9"))
        self.assertTrue(cfg.is_allowed("2001:db8::5"))
        self.assertFalse(cfg.is_allowed("203.0.113.10"))
        self.assertFalse(cfg.is_allowed("not-an-ip"))


class ConfigFileTests(unittest.TestCase):
    def test_full_config(self):
        cfg = parse_config({
            "thresholds": {"window_minutes": 10, "brute_force": 3},
            "allowlist": {"networks": ["192.168.0.0/16"]},
            "signature": [{"id": "web-wp-login", "title": "wp-login", "severity": "low",
                           "technique": "T1110.001", "pattern": r"/wp-login\.php"}],
        })
        self.assertEqual(cfg.window, timedelta(minutes=10))
        self.assertEqual(cfg.brute_force_threshold, 3)
        self.assertEqual(cfg.extra_signatures[0].technique.name, "Brute Force: Password Guessing")
        alerts = run_all(events([web(T0, "203.0.113.4", "/wp-login.php")]), cfg)
        self.assertEqual([a.rule for a in alerts], ["web-wp-login"])

    def test_custom_technique(self):
        cfg = parse_config({"signature": [{"id": "x", "title": "x", "pattern": "x",
                                           "technique": {"id": "T9999", "name": "N", "tactic": "T"}}]})
        self.assertEqual(cfg.extra_signatures[0].technique.id, "T9999")

    def test_invalid_configs_are_rejected(self):
        bad = [
            {"thresholds": {"unknown": 1}},
            {"allowlist": {"networks": ["999.1.1.1"]}},
            {"signature": [{"id": "x", "title": "x"}]},
            {"signature": [{"id": "x", "title": "x", "pattern": "("}]},
            {"signature": [{"id": "x", "title": "x", "pattern": "a", "severity": "huge"}]},
            {"signature": [{"id": "x", "title": "x", "pattern": "a", "technique": "nope"}]},
        ]
        for data in bad:
            with self.subTest(data=data), self.assertRaises(ConfigError):
                parse_config(data)

    def test_load_toml_file_and_cli_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "ls.toml"
            conf.write_text('[thresholds]\nbrute_force = 3\n[allowlist]\nnetworks = ["10.0.0.0/8"]\n',
                            encoding="utf-8")
            self.assertEqual(load_config(conf).brute_force_threshold, 3)
            log = Path(tmp) / "auth.log"
            log.write_text("\n".join(brute("203.0.113.9", n=4)) + "\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["analyze", str(log), "-c", str(conf)]), 1)
                self.assertEqual(main(["analyze", str(log), "-c", str(conf), "--brute-force", "50"]), 0)
                self.assertEqual(main(["analyze", str(log), "-c", str(conf), "--allow", "203.0.113.0/24"]), 0)

    def test_shipped_example_config_is_valid(self):
        example = Path(__file__).resolve().parent.parent / "examples" / "logsentinel.toml"
        cfg = load_config(example)
        self.assertTrue(cfg.is_allowed("10.20.30.40"))
        self.assertEqual({s.id for s in cfg.extra_signatures}, {"web-wp-login", "web-ssrf-metadata"})

    def test_broken_toml_gives_exit_code_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "bad.toml"
            conf.write_text("[thresholds\n", encoding="utf-8")
            log = Path(tmp) / "a.log"
            log.write_text("", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["analyze", str(log), "-c", str(conf)]), 2)


class BlocklistTests(unittest.TestCase):
    def setUp(self):
        lines = [web(T0 + timedelta(seconds=i), ip, p, 200)
                 for i, (ip, p) in enumerate([("203.0.113.5", "/a?f=../../etc/passwd"),
                                              ("192.168.1.10", "/a?f=../../etc/passwd"),
                                              ("2001:db8::7", "/a?f=;cat%20/etc/passwd"),
                                              ("198.51.100.3", "/.env")])]
        self.alerts = run_all(events(lines))

    def test_private_addresses_are_never_blocked(self):
        ips = blocklist.select_ips(self.alerts, min_score=1)
        self.assertNotIn("192.168.1.10", ips)
        self.assertIn("203.0.113.5", ips)

    def test_min_score(self):
        self.assertNotIn("198.51.100.3", blocklist.select_ips(self.alerts, min_score=40))

    def test_formats(self):
        ipt = blocklist.render(self.alerts, "iptables")
        self.assertIn("iptables -I INPUT -s 203.0.113.5 -j DROP", ipt)
        self.assertIn("ip6tables -I INPUT -s 2001:db8::7 -j DROP", ipt)
        nft = blocklist.render(self.alerts, "nftables")
        self.assertIn("203.0.113.5", nft)
        self.assertIn("type ipv6_addr; elements = { 2001:db8::7 }", nft)
        self.assertIn("fail2ban-client set logsentinel banip 203.0.113.5",
                      blocklist.render(self.alerts, "fail2ban"))
        csv_out = blocklist.render(self.alerts, "csv").splitlines()
        self.assertEqual(csv_out[0], "ip,risk,rules")
        with self.assertRaises(ValueError):
            blocklist.render(self.alerts, "pf")


class WatchTests(unittest.TestCase):
    def test_monitor_reports_each_alert_once_and_on_escalation(self):
        m = Monitor(Config(brute_force_threshold=5, success_after_failures=5))
        self.assertEqual(m.feed(events(brute("203.0.113.9", n=3))), [])
        first = m.feed(events(brute("203.0.113.9", n=3, start=T0 + timedelta(seconds=3))))
        self.assertEqual([a.rule for a in first], ["ssh-brute-force"])
        self.assertEqual(m.feed(events([ssh_fail(T0 + timedelta(seconds=7), "203.0.113.9")])), [])
        ok = f"{(T0 + timedelta(seconds=9)).isoformat()} srv sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2"
        self.assertEqual([a.rule for a in m.feed(events([ok]))], ["ssh-compromise"])

    def test_retention_drops_old_events(self):
        m = Monitor(retention=timedelta(minutes=10))
        m.feed(events(brute("203.0.113.9", n=2)))
        m.feed(events([ssh_fail(T0 + timedelta(hours=1), "203.0.113.1")]))
        self.assertEqual(len(m.events), 1)

    def test_follower_handles_partial_lines_and_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "auth.log"
            p.write_bytes(b"old line\n")
            f = Follower(p)  # starts at the end
            self.assertEqual(f.read_new(), [])
            with open(p, "ab") as fh:
                fh.write(b"complete\npart")
            self.assertEqual(f.read_new(), ["complete\n"])
            with open(p, "ab") as fh:
                fh.write(b"ial\n")
            self.assertEqual(f.read_new(), ["partial\n"])
            p.write_bytes(b"after rotation\n")  # truncated (copytruncate rotation)
            self.assertEqual(f.read_new(), ["after rotation\n"])
            f.close()

    def test_watch_loop_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "auth.log"
            p.write_text("\n".join(brute("203.0.113.9")) + "\n", encoding="utf-8")
            got = []
            watch([p], Config(), got.append, interval=0, from_start=True, max_ticks=2)
            self.assertEqual([a.rule for a in got], ["ssh-brute-force"])


if __name__ == "__main__":
    unittest.main()
