"""Regression tests: attacker-controlled log fields must not fool the parsers."""

import unittest

from logsentinel.detectors import Config, run_all
from logsentinel.parsers import parse_lines

SSH = "2026-03-01T10:00:{:02d}+00:00 srv sshd[1]: "


class SSHInjectionTests(unittest.TestCase):
    def test_username_cannot_spoof_source_ip(self):
        line = SSH.format(0) + ("Failed password for invalid user x from 192.0.2.250 "
                                "from 203.0.113.7 port 4242 ssh2")
        [e] = parse_lines([line])
        self.assertEqual(e.ip, "203.0.113.7")
        self.assertEqual(e.user, "x from 192.0.2.250")

    def test_spoofed_brute_force_is_blamed_on_real_ip(self):
        lines = [SSH.format(i) + "Failed password for invalid user a from 192.0.2.250 "
                 f"from 203.0.113.7 port {4000 + i} ssh2" for i in range(12)]
        alerts = run_all(list(parse_lines(lines)), Config())
        self.assertTrue(alerts)
        self.assertEqual({a.ip for a in alerts}, {"203.0.113.7"})

    def test_usual_formats_still_parse(self):
        cases = {
            "Failed password for root from 203.0.113.5 port 22 ssh2": ("failed", "root"),
            "Failed password for invalid user  from 203.0.113.5 port 22 ssh2": ("failed", ""),
            "Accepted publickey for deploy from 2001:db8::7 port 50000 ssh2": ("accepted", "deploy"),
            "Invalid user oracle from 203.0.113.5 port 41234": ("invalid_user", "oracle"),
            "Invalid user test from 203.0.113.5": ("invalid_user", "test"),
        }
        for msg, (kind, user) in cases.items():
            with self.subTest(msg=msg):
                [e] = parse_lines([SSH.format(0) + msg])
                self.assertEqual((e.kind, e.user), (kind, user))


class AccessLogEscapingTests(unittest.TestCase):
    LINE = (r'203.0.113.9 - - [01/Mar/2026:10:00:00 +0000] "GET /q?id=1\" OR \"1\"=\"1 HTTP/1.1" '
            r'200 512 "-" "Mozilla\" (evil)"')

    def test_escaped_quotes_do_not_hide_the_request(self):
        [e] = parse_lines([self.LINE])
        self.assertEqual(e.method, "GET")
        self.assertEqual(e.path, '/q?id=1" OR "1"="1')
        self.assertEqual(e.user_agent, 'Mozilla" (evil)')

    def test_sqli_with_quotes_is_detected(self):
        alerts = run_all(list(parse_lines([self.LINE])), Config())
        self.assertIn("web-sqli", {a.rule for a in alerts})

    def test_nginx_hex_escape(self):
        line = (r'203.0.113.9 - - [01/Mar/2026:10:00:00 +0000] "GET /a\x22b HTTP/1.1" 404 0 "-" "curl"')
        [e] = parse_lines([line])
        self.assertEqual(e.path, '/a"b')

    def test_malformed_request_line(self):
        line = '203.0.113.9 - - [01/Mar/2026:10:00:00 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"'
        [e] = parse_lines([line])
        self.assertIsNone(e.method)
        self.assertEqual(e.status, 400)


if __name__ == "__main__":
    unittest.main()


class IPHandlingTests(unittest.TestCase):
    def test_ip_forms_are_normalised(self):
        from logsentinel.parsers import normalize_ip
        self.assertEqual(normalize_ip("2001:DB8::0001"), "2001:db8::1")
        self.assertEqual(normalize_ip("::ffff:203.0.113.7"), "203.0.113.7")
        self.assertEqual(normalize_ip("-"), "-")

    def test_mixed_forms_count_as_one_attacker(self):
        lines = [SSH.format(i) + f"Failed password for root from {ip} port 22 ssh2"
                 for i, ip in enumerate(["203.0.113.7", "::ffff:203.0.113.7"] * 6)]
        alerts = run_all(list(parse_lines(lines)), Config())
        self.assertEqual({a.ip for a in alerts}, {"203.0.113.7"})

    def test_blocklist_only_contains_public_addresses(self):
        from logsentinel.blocklist import select_ips
        from logsentinel.detectors import Alert, T_PASSWORD_GUESSING
        ips = ["203.0.113.7", "100.64.1.1", "10.0.0.1", "240.0.0.1", "127.0.0.1",
               "169.254.1.1", "224.0.0.1", "8.8.8.8", "fe80::1", "2001:db8::5"]
        alerts = [Alert("ssh-brute-force", "t", "critical", ip, T_PASSWORD_GUESSING, "d", None, None, 1) for ip in ips]
        self.assertEqual(set(select_ips(alerts, 0)), {"203.0.113.7", "8.8.8.8", "2001:db8::5"})


class TerminalInjectionTests(unittest.TestCase):
    ESC = "\x1b]0;pwned\x07\x1b[2J\r"

    def test_control_characters_never_reach_the_output(self):
        from logsentinel.report import render_text
        from logsentinel.watch import format_alert_line
        lines = [SSH.format(i) + f"Failed password for invalid user u{self.ESC}{i} from 203.0.113.7 port 22 ssh2"
                 for i in range(12)]
        lines.append(SSH.format(59) + f"Accepted password for root{self.ESC} from 203.0.113.7 port 22 ssh2")
        events = list(parse_lines(lines))
        alerts = run_all(events, Config())
        self.assertIn("ssh-compromise", {a.rule for a in alerts})
        outputs = [render_text(events, alerts)] + [format_alert_line(a) for a in alerts]
        for out in outputs:
            self.assertNotIn("\x1b]", out)
            self.assertNotIn("\x07", out)
            self.assertNotIn("\r", out)
        self.assertIn("root\\x1b]0;pwned\\x07", alerts[0].description + str(alerts))

    def test_escapes_decoded_from_web_paths_are_neutralised(self):
        line = r'203.0.113.9 - - [01/Mar/2026:10:00:00 +0000] "GET /a\x1b[31mb HTTP/1.1" 404 0 "-" "curl"'
        [e] = parse_lines([line])
        self.assertEqual(e.path, "/a\\x1b[31mb")
