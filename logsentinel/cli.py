"""Command line interface.

Exit codes: 0 = sin alertas, 1 = alertas por encima de --fail-on, 2 = error.
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from . import __version__
from .detectors import SEVERITY_RANK, Config, run_all
from .parsers import read_log
from .report import render_html, render_json, render_text


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Detecta intrusiones en logs de SSH y de servidores web (Apache/Nginx).",
    )
    p.add_argument("--version", action="version", version=f"logsentinel {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analizar uno o varios ficheros de log")
    a.add_argument("logs", nargs="+", type=Path, help="ficheros de log (admite .gz)")
    a.add_argument("-f", "--format", choices=["text", "json", "html"], default="text")
    a.add_argument("-o", "--output", type=Path, help="guardar el informe en un fichero")
    a.add_argument("--year", type=int, help="año de los logs syslog sin año (por defecto, el actual)")
    a.add_argument("--fail-on", choices=list(SEVERITY_RANK), default="low",
                   help="severidad mínima que provoca código de salida 1 (útil en CI/cron)")
    g = a.add_argument_group("umbrales de detección")
    g.add_argument("--window", type=int, default=5, metavar="MIN", help="ventana de tiempo en minutos (5)")
    g.add_argument("--brute-force", type=int, default=10, metavar="N", help="fallos SSH por ventana (10)")
    g.add_argument("--spray-users", type=int, default=5, metavar="N", help="usuarios distintos por ventana (5)")
    g.add_argument("--not-found", type=int, default=30, metavar="N", help="respuestas 404 por ventana (30)")
    g.add_argument("--flood", type=int, default=300, metavar="N", help="peticiones por minuto (300)")

    d = sub.add_parser("demo", help="generar logs de ejemplo con ataques simulados")
    d.add_argument("outdir", type=Path, nargs="?", default=Path("sample_logs"))
    d.add_argument("--seed", type=int, default=42)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = _build_parser().parse_args(argv)

    if args.command == "demo":
        from .sample import write_samples
        for path in write_samples(args.outdir, seed=args.seed):
            print(f"Generado {path}")
        return 0

    events = []
    for path in args.logs:
        if not path.is_file():
            print(f"error: no existe {path}", file=sys.stderr)
            return 2
        events.extend(read_log(path, args.year))
    if not events:
        print("aviso: no se ha reconocido ninguna línea (¿formato no soportado?)", file=sys.stderr)

    cfg = Config(
        window=timedelta(minutes=args.window),
        brute_force_threshold=args.brute_force,
        spraying_users_threshold=args.spray_users,
        not_found_threshold=args.not_found,
        flood_threshold=args.flood,
    )
    alerts = run_all(events, cfg)

    if args.format == "json":
        output = render_json(events, alerts)
    elif args.format == "html":
        output = render_html(events, alerts)
    else:
        output = render_text(events, alerts)

    if args.output:
        args.output.write_text(output, encoding="utf-8")
        print(f"Informe guardado en {args.output} ({len(alerts)} alertas)", file=sys.stderr)
    else:
        sys.stdout.write(output)

    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[a.severity] >= threshold for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
