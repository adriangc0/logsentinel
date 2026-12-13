"""Load thresholds, allowlist and custom signatures from a TOML file.

Example (``logsentinel.toml``)::

    [thresholds]
    window_minutes = 10
    brute_force = 8

    [allowlist]
    networks = ["10.0.0.0/8", "198.51.100.10"]

    [[signature]]
    id = "web-wp-login"
    title = "Ataque a wp-login.php"
    severity = "medium"
    technique = "T1110.001"
    pattern = "/wp-login\\\\.php"
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from datetime import timedelta
from pathlib import Path

from . import detectors as d
from .detectors import SEVERITY_RANK, Config, Signature, Technique

KNOWN_TECHNIQUES = {
    t.id: t for t in vars(d).values() if isinstance(t, Technique)
}

_THRESHOLDS = {
    "brute_force": "brute_force_threshold",
    "spray_users": "spraying_users_threshold",
    "success_after_failures": "success_after_failures",
    "not_found": "not_found_threshold",
    "flood": "flood_threshold",
    "max_evidence": "max_evidence",
}


class ConfigError(ValueError):
    pass


def _technique(value) -> Technique:
    if isinstance(value, str):
        if value in KNOWN_TECHNIQUES:
            return KNOWN_TECHNIQUES[value]
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", value):
            raise ConfigError(f"técnica ATT&CK no válida: {value!r}")
        return Technique(value, value, "Unknown")
    if isinstance(value, dict) and {"id", "name", "tactic"} <= value.keys():
        return Technique(value["id"], value["name"], value["tactic"])
    raise ConfigError(f"técnica no válida: {value!r}")


def _positive_int(key: str, value) -> int:
    # bool is an int subclass in Python: "true" must not become threshold 1.
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"{key} debe ser un entero mayor que 0 (es {value!r})")
    return value


def parse_config(data: dict) -> Config:
    kwargs: dict = {}
    thresholds = data.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ConfigError("[thresholds] debe ser una tabla")
    for key, value in thresholds.items():
        if key == "window_minutes":
            kwargs["window"] = timedelta(minutes=_positive_int(key, value))
        elif key == "compromise_window_minutes":
            kwargs["compromise_window"] = timedelta(minutes=_positive_int(key, value))
        elif key in _THRESHOLDS:
            kwargs[_THRESHOLDS[key]] = _positive_int(key, value)
        else:
            raise ConfigError(f"umbral desconocido: {key!r}")

    networks = data.get("allowlist", {}).get("networks", [])
    for net in networks:
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError as exc:
            raise ConfigError(f"red no válida en allowlist: {net!r}") from exc
    kwargs["allowlist"] = list(networks)

    sigs = []
    for i, raw in enumerate(data.get("signature", []), start=1):
        missing = {"id", "title", "pattern"} - raw.keys()
        if missing:
            raise ConfigError(f"firma #{i}: faltan campos {sorted(missing)}")
        severity = raw.get("severity", "medium")
        if severity not in SEVERITY_RANK:
            raise ConfigError(f"firma {raw['id']!r}: severidad no válida {severity!r}")
        try:
            pattern = re.compile(raw["pattern"], re.IGNORECASE)
        except re.error as exc:
            raise ConfigError(f"firma {raw['id']!r}: regex no válida ({exc})") from exc
        sigs.append(Signature(raw["id"], raw["title"], severity,
                              _technique(raw.get("technique", "T1190")), pattern))
    kwargs["extra_signatures"] = sigs
    return Config(**kwargs)


def load_config(path: Path) -> Config:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: TOML no válido ({exc})") from exc
    return parse_config(data)
