"""Reports: terminal, JSON and a self-contained HTML dashboard.

Security note: log lines are attacker-controlled (they contain XSS payloads
by definition), so every value is HTML-escaped before it reaches the report.
"""

from __future__ import annotations

import html
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from . import __version__
from .detectors import SEVERITY_RANK, Alert, risk_score
from .parsers import Event

SEV_ORDER = ["critical", "high", "medium", "low"]
SEV_COLORS = {"critical": "#d92d20", "high": "#f97316", "medium": "#eab308", "low": "#0ea5e9"}
_ANSI = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m", "low": "\033[1;96m"}


def _summary(events: list[Event], alerts: list[Alert]) -> dict:
    times = [e.timestamp for e in events]
    return {
        "events": len(events),
        "ssh_events": sum(e.source == "ssh" for e in events),
        "windows_events": sum(e.source == "windows" for e in events),
        "web_events": sum(e.source == "web" for e in events),
        "unique_ips": len({e.ip for e in events}),
        "alerts": len(alerts),
        "by_severity": {s: sum(a.severity == s for a in alerts) for s in SEV_ORDER},
        "start": min(times).isoformat() if times else None,
        "end": max(times).isoformat() if times else None,
    }


def _breakdown(s: dict) -> str:
    parts = [f"{s['ssh_events']} SSH"]
    if s["windows_events"]:
        parts.append(f"{s['windows_events']} Windows")
    parts.append(f"{s['web_events']} web")
    return ", ".join(parts)


# ---------------------------------------------------------------- terminal


def render_text(events: list[Event], alerts: list[Alert], stream=None) -> str:
    stream = stream or sys.stdout
    color = "NO_COLOR" not in os.environ and (
        "FORCE_COLOR" in os.environ or (hasattr(stream, "isatty") and stream.isatty()))

    def c(code: str, text: str) -> str:
        return f"{code}{text}\033[0m" if color else text

    s = _summary(events, alerts)
    out = [
        c("\033[1m", f"logsentinel — {s['events']} eventos analizados "
                     f"({_breakdown(s)}) de {s['unique_ips']} IPs"),
        "",
    ]
    if not alerts:
        out.append(c("\033[1;92m", "✔ Sin actividad sospechosa."))
        return "\n".join(out) + "\n"

    for a in alerts:
        out.append(f"{c(_ANSI[a.severity], f' {a.severity.upper()} ')} {c(chr(27) + '[1m', a.title)}  "
                   f"— {a.ip}")
        out.append(f"  {a.description}")
        out.append(f"  MITRE ATT&CK: {a.technique.id} {a.technique.name} ({a.technique.tactic})")
        out.append(f"  {a.first_seen:%Y-%m-%d %H:%M:%S} → {a.last_seen:%Y-%m-%d %H:%M:%S}")
        if a.evidence:
            ev = a.evidence[0]
            out.append(c("\033[2m", f"  ↳ {ev[:117] + '...' if len(ev) > 120 else ev}"))
        out.append("")

    out.append(c("\033[1m", "IPs con mayor riesgo:"))
    for ip, score in list(risk_score(alerts).items())[:5]:
        bar = "█" * (score // 5)
        out.append(f"  {ip:<40} {score:>3}/100 {bar}")
    counts = ", ".join(f"{n} {sev}" for sev, n in s["by_severity"].items() if n)
    out += ["", c("\033[1m", f"✖ {len(alerts)} alertas ({counts}).")]
    return "\n".join(out) + "\n"


# -------------------------------------------------------------------- JSON


def render_json(events: list[Event], alerts: list[Alert]) -> str:
    return json.dumps({
        "tool": "logsentinel",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": _summary(events, alerts),
        "risk_by_ip": risk_score(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }, indent=2, ensure_ascii=False)


# -------------------------------------------------------------------- HTML

e = html.escape


def _timeline_svg(events: list[Event], alerts: list[Alert]) -> str:
    if not events:
        return "<p class='muted'>Sin eventos.</p>"
    buckets: Counter = Counter()
    hostile: Counter = Counter()
    hostile_ips = {a.ip for a in alerts}
    for ev in events:
        key = ev.timestamp.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
        buckets[key] += 1
        if ev.ip in hostile_ips:
            hostile[key] += 1
    keys, cur = [], min(buckets)
    while cur <= max(buckets):  # continuous axis: empty hours are shown too
        keys.append(cur)
        cur += timedelta(hours=1)
    w, h, pad = 900, 220, 30
    bw = max(2, (w - pad * 2) / len(keys))
    peak = max(buckets.values())
    bars = []
    for i, k in enumerate(keys):
        total_h = (h - pad * 2) * buckets[k] / peak
        bad_h = (h - pad * 2) * hostile[k] / peak
        x = pad + i * bw
        tip = f"{k:%d/%m %H:00} — {buckets[k]} eventos, {hostile[k]} de IPs con alertas"
        bars.append(
            f"<g><title>{e(tip)}</title>"
            f"<rect x='{x:.1f}' y='{h - pad - total_h:.1f}' width='{bw * 0.85:.1f}' height='{total_h:.1f}' fill='#334155'/>"
            f"<rect x='{x:.1f}' y='{h - pad - bad_h:.1f}' width='{bw * 0.85:.1f}' height='{bad_h:.1f}' fill='#ef4444'/></g>"
        )
    labels = (f"<text x='{pad}' y='{h - 8}' class='axis'>{keys[0]:%d/%m %H:00}</text>"
              f"<text x='{w - pad}' y='{h - 8}' class='axis' text-anchor='end'>{keys[-1]:%d/%m %H:00}</text>"
              f"<text x='{pad}' y='{pad - 10}' class='axis'>máx. {peak} eventos/hora</text>")
    return (f"<svg viewBox='0 0 {w} {h}' class='chart' role='img' aria-label='Eventos por hora'>"
            f"<line x1='{pad}' y1='{h - pad}' x2='{w - pad}' y2='{h - pad}' stroke='#475569'/>"
            + "".join(bars) + labels + "</svg>"
            "<div class='legend'><span><i style='background:#334155'></i>Tráfico total</span>"
            "<span><i style='background:#ef4444'></i>Tráfico de IPs con alertas</span></div>")


def _alert_card(a: Alert) -> str:
    evidence = "\n".join(e(x) for x in a.evidence)
    return f"""
    <details class="alert sev-{a.severity}" data-sev="{a.severity}">
      <summary>
        <span class="badge" style="background:{SEV_COLORS[a.severity]}">{a.severity.upper()}</span>
        <strong>{e(a.title)}</strong>
        <code>{e(a.ip)}</code>
        <span class="muted right">{a.first_seen:%d/%m %H:%M} → {a.last_seen:%d/%m %H:%M} · {a.count} eventos</span>
      </summary>
      <p>{e(a.description)}</p>
      <p><a href="{e(a.technique.url)}" target="_blank" rel="noopener noreferrer">{e(a.technique.id)} · {e(a.technique.name)}</a>
         <span class="muted">({e(a.technique.tactic)})</span></p>
      <pre>{evidence}</pre>
    </details>"""


def render_html(events: list[Event], alerts: list[Alert], title: str = "Informe de logsentinel") -> str:
    s = _summary(events, alerts)
    risk = risk_score(alerts)
    techniques: dict[str, dict] = {}
    for a in alerts:
        t = techniques.setdefault(a.technique.id, {"t": a.technique, "count": 0, "ips": set(), "sev": "low"})
        t["count"] += 1
        t["ips"].add(a.ip)
        if SEVERITY_RANK[a.severity] > SEVERITY_RANK[t["sev"]]:
            t["sev"] = a.severity

    alerts_per_ip: dict[str, list[str]] = defaultdict(list)
    for a in alerts:
        alerts_per_ip[a.ip].append(a.title)

    sev_cards = "".join(
        f"<div class='kpi' style='border-color:{SEV_COLORS[sev]}'><b>{s['by_severity'][sev]}</b>"
        f"<span>{sev}</span></div>" for sev in SEV_ORDER
    )
    ip_rows = "".join(
        f"<tr><td><code>{e(ip)}</code></td><td><div class='bar'><div style='width:{score}%'></div></div></td>"
        f"<td>{score}</td><td>{e(', '.join(sorted(set(alerts_per_ip[ip]))))}</td></tr>"
        for ip, score in list(risk.items())[:15]
    )
    tech_rows = "".join(
        f"<tr><td><a href='{e(v['t'].url)}' target='_blank' rel='noopener noreferrer'>{e(k)}</a></td>"
        f"<td>{e(v['t'].name)}</td><td>{e(v['t'].tactic)}</td><td>{v['count']}</td><td>{len(v['ips'])}</td>"
        f"<td><span class='badge' style='background:{SEV_COLORS[v['sev']]}'>{v['sev']}</span></td></tr>"
        for k, v in sorted(techniques.items())
    )
    filters = "".join(
        f"<label><input type='checkbox' value='{sev}' checked> {sev}</label>" for sev in SEV_ORDER
    )
    period = (f"{s['start'][:16].replace('T', ' ')} → {s['end'][:16].replace('T', ' ')}"
              if s["start"] else "—")

    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{e(title)}</title>
<style>
  :root {{ color-scheme: dark; --bg:#0b1120; --panel:#111827; --line:#1f2937; --text:#e5e7eb; --muted:#94a3b8; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; font:15px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); }}
  header {{ padding:28px 40px; border-bottom:1px solid var(--line); }}
  header h1 {{ margin:0; font-size:24px; }}
  main {{ padding:24px 40px; max-width:1200px; margin:auto; display:grid; gap:24px; }}
  section {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:20px 24px; }}
  h2 {{ margin:0 0 14px; font-size:17px; }}
  .muted {{ color:var(--muted); }} .right {{ margin-left:auto; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; }}
  .kpi {{ border-left:4px solid #64748b; background:#0f172a; padding:12px 16px; border-radius:8px; }}
  .kpi b {{ display:block; font-size:26px; }} .kpi span {{ color:var(--muted); text-transform:capitalize; }}
  .chart {{ width:100%; height:auto; }} .axis {{ fill:var(--muted); font-size:11px; }}
  .legend {{ display:flex; gap:18px; font-size:13px; color:var(--muted); }}
  .legend i {{ display:inline-block; width:10px; height:10px; margin-right:6px; border-radius:2px; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:middle; }}
  th {{ color:var(--muted); font-weight:600; }}
  .bar {{ background:#1e293b; height:8px; border-radius:4px; width:140px; }}
  .bar div {{ background:linear-gradient(90deg,#f97316,#d92d20); height:100%; border-radius:4px; }}
  .badge {{ color:#fff; font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; text-transform:uppercase; }}
  details.alert {{ border:1px solid var(--line); border-radius:10px; margin-bottom:10px; background:#0f172a; }}
  details.alert summary {{ display:flex; gap:12px; align-items:center; padding:12px 16px; cursor:pointer; flex-wrap:wrap; }}
  details.alert > :not(summary) {{ margin:0 16px 12px; }}
  pre {{ background:#020617; padding:12px; border-radius:8px; overflow-x:auto; font-size:12px; white-space:pre-wrap; word-break:break-all; }}
  a {{ color:#60a5fa; }} code {{ color:#fca5a5; }}
  .filters {{ display:flex; gap:14px; margin-bottom:12px; text-transform:capitalize; }}
</style></head>
<body>
<header>
  <h1>🛡️ {e(title)}</h1>
  <div class="muted">Periodo: {e(period)} · {s['events']} eventos ({e(_breakdown(s))})
   · {s['unique_ips']} IPs únicas · generado por logsentinel {__version__}</div>
</header>
<main>
  <section><h2>Resumen de alertas ({s['alerts']})</h2><div class="kpis">{sev_cards}</div></section>
  <section><h2>Actividad por hora</h2>{_timeline_svg(events, alerts)}</section>
  <section><h2>IPs con mayor riesgo</h2>
    <table><thead><tr><th>IP</th><th>Riesgo</th><th></th><th>Alertas</th></tr></thead><tbody>{ip_rows or "<tr><td colspan=4 class='muted'>Ninguna</td></tr>"}</tbody></table></section>
  <section><h2>Técnicas MITRE ATT&amp;CK observadas</h2>
    <table><thead><tr><th>ID</th><th>Técnica</th><th>Táctica</th><th>Alertas</th><th>IPs</th><th>Máx. severidad</th></tr></thead>
    <tbody>{tech_rows or "<tr><td colspan=6 class='muted'>Ninguna</td></tr>"}</tbody></table></section>
  <section><h2>Alertas</h2><div class="filters">{filters}</div>
    <div id="alerts">{"".join(_alert_card(a) for a in alerts) or "<p class='muted'>Sin actividad sospechosa.</p>"}</div></section>
</main>
<script>
  document.querySelectorAll('.filters input').forEach(cb => cb.addEventListener('change', () => {{
    const on = new Set([...document.querySelectorAll('.filters input:checked')].map(i => i.value));
    document.querySelectorAll('#alerts .alert').forEach(a => a.hidden = !on.has(a.dataset.sev));
  }}));
</script>
</body></html>
"""
