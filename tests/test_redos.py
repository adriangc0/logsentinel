"""Regression: attacker-sized input must not freeze the analysis (ReDoS)."""

import time
import unittest

from logsentinel.detectors import WEB_SIGNATURES, Config, run_all
from logsentinel.parsers import parse_lines

PAYLOADS = ["<img " * 1600, "<svg a" * 1400, "/*a" * 2700, "$(" * 4000, "select x " * 900, "' or '" * 1300]


class ReDoSTests(unittest.TestCase):
    def test_each_signature_is_fast_on_adversarial_input(self):
        for payload in PAYLOADS:
            big = payload * 4                                    # ~32 KB
            for sig in WEB_SIGNATURES:
                start = time.perf_counter()
                sig.pattern.search(big)
                with self.subTest(sig=sig.id, payload=payload[:6]):
                    self.assertLess(time.perf_counter() - start, 0.5)

    def test_flood_of_huge_requests_is_analysed_quickly(self):
        lines = [f'203.0.113.{i % 200 + 1} - - [01/Mar/2026:10:{i // 60 % 60:02d}:{i % 60:02d} +0000] '
                 f'"GET /?q={PAYLOADS[i % len(PAYLOADS)]} HTTP/1.1" 400 0 "-" "x"' for i in range(400)]
        start = time.perf_counter()
        run_all(list(parse_lines(lines)), Config())
        self.assertLess(time.perf_counter() - start, 15)   # ~3 s; minutes before the fix

    def test_bounded_signatures_still_detect_attacks(self):
        cases = {"web-xss": "/p?<img src=x onerror=alert(1)>", "web-sqli": "/p?id=1/**/union/**/select",
                 "web-command-injection": "/p?h=$(id)"}
        for rule, path in cases.items():
            line = f'203.0.113.9 - - [01/Mar/2026:10:00:00 +0000] "GET {path} HTTP/1.1" 200 0 "-" "x"'
            with self.subTest(rule=rule):
                self.assertIn(rule, {a.rule for a in run_all(list(parse_lines([line])), Config())})


if __name__ == "__main__":
    unittest.main()


class AlgorithmicComplexityTests(unittest.TestCase):
    def test_many_successful_attacks_from_one_ip_is_linear(self):
        lines = [f'203.0.113.9 - - [01/Mar/2026:10:{i // 60 % 60:02d}:{i % 60:02d} +0000] '
                 f'"GET /?id={i}%27%20or%20%271%27=%271 HTTP/1.1" {200 if i % 2 else 500} 10 "-" "x"'
                 for i in range(8000)]
        events = list(parse_lines(lines))
        start = time.perf_counter()
        alerts = run_all(events, Config())
        self.assertLess(time.perf_counter() - start, 5)    # 42 s before the fix
        [sqli] = [a for a in alerts if a.rule == "web-sqli"]
        self.assertEqual(sqli.count, 8000)
        self.assertEqual(sqli.severity, "critical")
