"""Windows Security events (4624 / 4625): parsing and detection."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logsentinel.detectors import run_all
from logsentinel.parsers import parse_lines, read_log

T0 = datetime(2026, 3, 1, 10, 0, 0, tzinfo=timezone.utc)


def flat(t, event_id, user="Administrador", ip="203.0.113.60", logon_type=10):
    return json.dumps({"TimeCreated": t.isoformat(), "Id": event_id, "TargetUserName": user,
                       "IpAddress": ip, "LogonType": logon_type})


def ecs(t, code, user="admin", ip="203.0.113.61", logon_type="3"):
    return json.dumps({"@timestamp": t.isoformat().replace("+00:00", "Z"),
                       "event": {"code": str(code)},
                       "winlog": {"event_data": {"TargetUserName": user, "IpAddress": ip,
                                                 "LogonType": logon_type}}})


def rules(alerts):
    return {a.rule for a in alerts}


class WindowsParserTests(unittest.TestCase):
    def test_flat_export(self):
        [ev] = parse_lines([flat(T0, 4625)])
        self.assertEqual((ev.source, ev.kind, ev.user, ev.ip, ev.logon_type),
                         ("windows", "failed", "Administrador", "203.0.113.60", 10))
        self.assertEqual(ev.timestamp, T0)

    def test_winlogbeat_ecs(self):
        [ev] = parse_lines([ecs(T0, 4624)])
        self.assertEqual((ev.kind, ev.user, ev.logon_type), ("accepted", "admin", 3))

    def test_local_and_irrelevant_events_are_skipped(self):
        lines = [flat(T0, 4625, ip="-"), flat(T0, 4625, ip=""), flat(T0, 4634),
                 '{"Id": "x"}', "{not json", json.dumps({"hello": "world"}), "[1, 2]"]
        self.assertEqual(list(parse_lines(lines)), [])

    def test_ipv6_source(self):
        [ev] = parse_lines([flat(T0, 4625, ip="2001:db8::9")])
        self.assertEqual(ev.ip, "2001:db8::9")

    def test_json_array_file_with_bom(self):
        # Windows PowerShell's ConvertTo-Json + Set-Content -Encoding utf8 = array with a BOM.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "security.json"
            items = [json.loads(flat(T0 + timedelta(seconds=i), 4625)) for i in range(3)]
            path.write_text(json.dumps(items), encoding="utf-8-sig")
            events = list(read_log(path))
            self.assertEqual(len(events), 3)
            self.assertEqual(events[2].line, 3)

    def test_jsonl_file_with_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "security.jsonl"
            path.write_text(flat(T0, 4625) + "\n" + flat(T0, 4624) + "\n", encoding="utf-8-sig")
            self.assertEqual([e.kind for e in read_log(path)], ["failed", "accepted"])


class WindowsDetectionTests(unittest.TestCase):
    def test_rdp_brute_force_then_success(self):
        lines = [flat(T0 + timedelta(seconds=i * 2), 4625) for i in range(20)]
        lines.append(flat(T0 + timedelta(seconds=60), 4624))
        alerts = run_all(list(parse_lines(lines)))
        self.assertEqual(alerts[0].rule, "win-compromise")
        self.assertIn("vía RDP", alerts[0].description)
        self.assertIn("win-brute-force", rules(alerts))
        self.assertNotIn("ssh-brute-force", rules(alerts))

    def test_smb_spraying(self):
        lines = [ecs(T0 + timedelta(seconds=i), 4625, user=f"user{i}") for i in range(6)]
        alerts = run_all(list(parse_lines(lines)))
        spray = [a for a in alerts if a.rule == "win-user-enumeration"]
        self.assertEqual(len(spray), 1)
        self.assertIn("red (SMB)", spray[0].description)

    def test_sources_do_not_mix(self):
        # 5 Windows failures + an SSH success from the same IP is not a "compromise".
        ssh_ok = f"{(T0 + timedelta(minutes=1)).isoformat()} srv sshd[1]: Accepted password for root from 203.0.113.60 port 1 ssh2"
        lines = [flat(T0 + timedelta(seconds=i), 4625) for i in range(6)] + [ssh_ok]
        self.assertFalse({"ssh-compromise", "win-compromise"} & rules(run_all(list(parse_lines(lines)))))


if __name__ == "__main__":
    unittest.main()


class WindowsRobustnessTests(unittest.TestCase):
    BASE = {"TimeCreated": "2026-03-01T10:00:00Z", "Id": 4625, "IpAddress": "203.0.113.5",
            "TargetUserName": "admin", "LogonType": 10}

    def parse(self, obj):
        import json
        from logsentinel.parsers import parse_lines
        return list(parse_lines([obj if isinstance(obj, str) else json.dumps(obj)]))

    def test_malformed_events_never_crash(self):
        bad = [{"@timestamp": "2026-03-01T10:00:00Z", "event": {"code": 4625}, "winlog": []},
               {"@timestamp": "2026-03-01T10:00:00Z", "event": "4625", "winlog": {"event_data": "x"}},
               {**self.BASE, "TargetUserName": {"x": 1}}, {**self.BASE, "TimeCreated": 17},
               '{"a":' + "[" * 5000 + "]" * 5000 + "}"]
        for obj in bad:
            with self.subTest(obj=str(obj)[:40]):
                self.parse(obj)   # must not raise

    def test_powershell_51_date_format(self):
        [e] = self.parse({**self.BASE, "TimeCreated": "/Date(1772359200000)/"})
        self.assertEqual(e.timestamp.isoformat(), "2026-03-01T10:00:00+00:00")
        [e] = self.parse({**self.BASE, "TimeCreated": "/Date(1772359200000+0100)/"})
        self.assertEqual(e.timestamp.isoformat(), "2026-03-01T10:00:00+00:00")

    def test_non_string_user_is_dropped(self):
        [e] = self.parse({**self.BASE, "TargetUserName": {"x": 1}, "LogonType": True})
        self.assertEqual((e.user, e.logon_type), ("", None))
