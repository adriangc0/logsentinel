"""Turn alerts into blocking rules for common firewalls.

Detection is only half the job: this produces ready-to-review rules. They are
printed, never applied, so a human stays in the loop.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from datetime import datetime, timezone

from .detectors import Alert, risk_score

FORMATS = ("plain", "iptables", "nftables", "fail2ban", "csv")


def select_ips(alerts: list[Alert], min_score: int = 40) -> dict[str, int]:
    """IPs whose aggregated risk is at least ``min_score``.

    Only globally routable addresses are kept: private, loopback, link-local,
    CGNAT (100.64.0.0/10), multicast and reserved ranges are excluded so a
    bad log line can never make you block your own gateway or a whole ISP
    NAT. The RFC 5737/3849 documentation ranges are kept for the demo.
    The output is always a canonical address, safe to paste into a firewall.
    """
    selected = {}
    for ip, score in risk_score(alerts).items():
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (addr.is_global or _is_documentation(addr)) or addr.is_multicast:
            continue
        if score >= min_score:
            selected[str(addr)] = max(score, selected.get(str(addr), 0))
    return selected


def _is_documentation(addr) -> bool:
    # RFC 5737 / RFC 3849 ranges are flagged "private" by ipaddress but are
    # what the demo dataset uses, so keep them.
    docs = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"]
    return any(addr in ipaddress.ip_network(n) for n in docs)


def render(alerts: list[Alert], fmt: str = "plain", min_score: int = 40) -> str:
    if fmt not in FORMATS:
        raise ValueError(f"formato desconocido: {fmt}")
    ips = select_ips(alerts, min_score)
    reasons: dict[str, set[str]] = {}
    for a in alerts:
        reasons.setdefault(a.ip, set()).add(a.rule)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    header = f"# logsentinel blocklist — {stamp} — {len(ips)} IPs (riesgo >= {min_score})"

    if fmt == "plain":
        return "\n".join([header, *ips]) + "\n"
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["ip", "risk", "rules"])
        for ip, score in ips.items():
            w.writerow([ip, score, " ".join(sorted(reasons[ip]))])
        return buf.getvalue()
    if fmt == "iptables":
        lines = [header]
        for ip, score in ips.items():
            tool = "ip6tables" if ":" in ip else "iptables"
            lines.append(f'{tool} -I INPUT -s {ip} -j DROP -m comment --comment "logsentinel risk={score}"')
        return "\n".join(lines) + "\n"
    if fmt == "nftables":
        v4 = [ip for ip in ips if ":" not in ip]
        v6 = [ip for ip in ips if ":" in ip]
        lines = [header, "table inet logsentinel {"]
        lines.append("  set blocked4 { type ipv4_addr; elements = { " + ", ".join(v4) + " } }" if v4
                     else "  set blocked4 { type ipv4_addr; }")
        lines.append("  set blocked6 { type ipv6_addr; elements = { " + ", ".join(v6) + " } }" if v6
                     else "  set blocked6 { type ipv6_addr; }")
        lines += ["  chain input {", "    type filter hook input priority -10; policy accept;",
                  "    ip saddr @blocked4 drop", "    ip6 saddr @blocked6 drop", "  }", "}"]
        return "\n".join(lines) + "\n"
    # fail2ban: one ban command per IP for a "logsentinel" jail
    lines = [header, "# requiere una jail llamada 'logsentinel' en jail.local"]
    lines += [f"fail2ban-client set logsentinel banip {ip}" for ip in ips]
    return "\n".join(lines) + "\n"
