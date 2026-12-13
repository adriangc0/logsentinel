"""Command line interface.

Exit codes: 0 = sin alertas, 1 = alertas por encima de --fail-on, 2 = error.
"""

from __future__ import annotations

import argparse
import dataclasses
import sys
from datetime import timedelta
from pathlib import Path

from . import __version__, blocklist
from .config import ConfigError, load_config
from .detectors import SEVERITY_RANK, Config, run_all
from .parsers import read_log
from .report import render_html, render_json, render_text


def _add_detection_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("-c", "--config", type=Path, help="fichero TOML con umbrales, allowlist y firmas propias")
    p.add_argument("--allow", action="append", default=[], metavar="IP/CIDR",
                   help="IP o red que nunca genera alertas (repetible)")
    p.add_argument("--year", type=_positive_int, help="año de los logs syslog sin año (por defecto, el actual)")
    g = p.add_argument_group("umbrales de detección (sobrescriben el fichero de configuración)")
    g.add_argument("--window", type=_positive_int, metavar="MIN", help="ventana de tiempo en minutos (5)")
    g.add_argument("--brute-force", type=_positive_int, metavar="N", help="inicios de sesión fallidos por ventana (10)")
    g.add_argument("--spray-users", type=_positive_int, metavar="N", help="usuarios distintos por ventana (5)")
    g.add_argument("--not-found", type=_positive_int, metavar="N", help="respuestas 404 por ventana (30)")
    g.add_argument("--flood", type=_positive_int, metavar="N", help="peticiones por minuto (300)")


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"no es un número: {text!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"debe ser mayor que 0: {value}")
    return value


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Detecta intrusiones en logs de SSH, eventos de seguridad de Windows y servidores web (Apache/Nginx).",
    )
    p.add_argument("--version", action="version", version=f"logsentinel {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analizar uno o varios ficheros de log")
    a.add_argument("logs", nargs="+", type=Path, help="ficheros de log (admite .gz)")
    a.add_argument("-f", "--format", choices=["text", "json", "html"], default="text")
    a.add_argument("-o", "--output", type=Path, help="guardar el informe en un fichero")
    a.add_argument("--fail-on", choices=list(SEVERITY_RANK), default="low",
                   help="severidad mínima que provoca código de salida 1 (útil en CI/cron)")
    a.add_argument("--blocklist", choices=blocklist.FORMATS, metavar="FORMATO",
                   help=f"generar reglas de bloqueo: {', '.join(blocklist.FORMATS)}")
    a.add_argument("--blocklist-output", type=Path, help="fichero para la blocklist (por defecto, stdout)")
    a.add_argument("--min-risk", type=int, default=40, help="riesgo mínimo (0-100) para bloquear una IP (40)")
    _add_detection_options(a)

    w = sub.add_parser("watch", help="monitorizar logs en tiempo real (como tail -f)")
    w.add_argument("logs", nargs="+", type=Path)
    w.add_argument("--interval", type=float, default=2.0, help="segundos entre lecturas (2)")
    w.add_argument("--from-start", action="store_true", help="procesar también el contenido existente")
    w.add_argument("--retention", type=_positive_int, default=60, metavar="MIN",
                   help="minutos de eventos que se mantienen en memoria (60)")
    _add_detection_options(w)

    d = sub.add_parser("demo", help="generar logs de ejemplo con ataques simulados")
    d.add_argument("outdir", type=Path, nargs="?", default=Path("sample_logs"))
    d.add_argument("--seed", type=int, default=42)
    return p


def build_config(args: argparse.Namespace) -> Config:
    cfg = load_config(args.config) if args.config else Config()
    overrides = {
        "brute_force_threshold": args.brute_force,
        "spraying_users_threshold": args.spray_users,
        "not_found_threshold": args.not_found,
        "flood_threshold": args.flood,
    }
    changes = {k: v for k, v in overrides.items() if v is not None}
    if args.window is not None:
        changes["window"] = timedelta(minutes=args.window)
    if args.allow:
        changes["allowlist"] = cfg.allowlist + args.allow
    return dataclasses.replace(cfg, **changes) if changes else cfg


_NOT_LOGS = {".html", ".htm", ".png", ".jpg", ".jpeg", ".svg", ".pdf", ".zip", ".toml", ".md"}


def _expand_logs(paths: list[Path]) -> list[Path] | None:
    """Files as given; a directory stands for the log files directly inside it
    (rotated ``.gz`` included, reports and hidden files skipped)."""
    files: list[Path] = []
    for path in paths:
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            found = sorted(f for f in path.iterdir() if f.is_file() and not f.name.startswith(".")
                           and f.suffix.lower() not in _NOT_LOGS)
            if not found:
                print(f"error: {path} no contiene ficheros de log", file=sys.stderr)
                return None
            files.extend(found)
        else:
            print(f"error: no existe {path}", file=sys.stderr)
            return None
    return files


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

    try:
        cfg = build_config(args)
    except (ConfigError, ValueError, OSError) as exc:
        print(f"error de configuración: {exc}", file=sys.stderr)
        return 2
    args.logs = _expand_logs(args.logs)
    if args.logs is None:
        return 2

    if args.command == "watch":
        from .watch import format_alert_line, watch
        print(f"Monitorizando {', '.join(map(str, args.logs))} (Ctrl+C para salir)...", file=sys.stderr)
        try:
            watch(args.logs, cfg, lambda a: print(format_alert_line(a), flush=True),
                  interval=args.interval, from_start=args.from_start, year=args.year)
        except KeyboardInterrupt:
            print("\nDetenido.", file=sys.stderr)
        return 0

    events = []
    for path in args.logs:
        events.extend(read_log(path, args.year))
    if not events:
        print("aviso: no se ha reconocido ninguna línea (¿formato no soportado?)", file=sys.stderr)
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

    if args.blocklist:
        rules = blocklist.render(alerts, args.blocklist, args.min_risk)
        if args.blocklist_output:
            args.blocklist_output.write_text(rules, encoding="utf-8")
            print(f"Blocklist guardada en {args.blocklist_output}", file=sys.stderr)
        else:
            sys.stdout.write("\n" + rules)

    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[a.severity] >= threshold for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
