"""Pure-Python CVSS v3.1 base score calculator (FIRST specification).

Only base metrics are supported. Temporal and environmental metrics are
intentionally out of scope: pentest reports conventionally use base scores.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

__all__ = ["CVSSError", "CVSSResult", "calculate", "parse_vector", "severity_for"]


class CVSSError(ValueError):
    """Raised when a CVSS vector is malformed or contains invalid values."""


_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privilege Required depends on Scope: (scope unchanged, scope changed)
_PR_WEIGHTS = {"N": (0.85, 0.85), "L": (0.62, 0.68), "H": (0.27, 0.5)}
_SCOPE = {"U", "C"}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_LABELS = {
    "AV": ("Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack Complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User Interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"H": "High", "L": "Low", "N": "None"}),
    "I": ("Integrity", {"H": "High", "L": "Low", "N": "None"}),
    "A": ("Availability", {"H": "High", "L": "Low", "N": "None"}),
}


@dataclass(frozen=True)
class CVSSResult:
    vector: str
    base_score: float
    severity: str
    impact: float
    exploitability: float
    metrics: dict

    def describe(self) -> list[tuple[str, str]]:
        """Human-readable (metric name, value) pairs, e.g. ('Attack Vector', 'Network')."""
        return [(_LABELS[k][0], _LABELS[k][1][self.metrics[k]]) for k in _REQUIRED]


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest number, to 1 decimal, >= value (float-safe)."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_for(score: float) -> str:
    """Map a base score to the qualitative rating from the specification."""
    if score == 0:
        return "Informational"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector: str) -> dict:
    """Parse and validate a vector string into a metric dict."""
    if not isinstance(vector, str) or not vector.strip():
        raise CVSSError("CVSS vector must be a non-empty string")
    parts = vector.strip().split("/")
    if parts[0].startswith("CVSS:"):
        if parts[0] not in ("CVSS:3.1", "CVSS:3.0"):
            raise CVSSError(f"Unsupported CVSS version prefix: {parts[0]!r}")
        parts = parts[1:]

    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise CVSSError(f"Malformed metric {part!r} (expected KEY:VALUE)")
        key, value = part.split(":", 1)
        if key in metrics:
            raise CVSSError(f"Duplicate metric {key!r}")
        if key not in _REQUIRED:
            raise CVSSError(f"Unknown or unsupported metric {key!r}")
        metrics[key] = value

    missing = [k for k in _REQUIRED if k not in metrics]
    if missing:
        raise CVSSError(f"Missing base metric(s): {', '.join(missing)}")

    for key, value in metrics.items():
        allowed = _SCOPE if key == "S" else (_PR_WEIGHTS if key == "PR" else _WEIGHTS[key])
        if value not in allowed:
            raise CVSSError(f"Invalid value {value!r} for {key}; allowed: {', '.join(sorted(allowed))}")
    return metrics


def calculate(vector: str) -> CVSSResult:
    """Compute the CVSS v3.1 base score for a vector string."""
    m = parse_vector(vector)
    changed = m["S"] == "C"

    iss = 1 - (1 - _WEIGHTS["C"][m["C"]]) * (1 - _WEIGHTS["I"][m["I"]]) * (1 - _WEIGHTS["A"][m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    pr = _PR_WEIGHTS[m["PR"]][1 if changed else 0]
    exploitability = 8.22 * _WEIGHTS["AV"][m["AV"]] * _WEIGHTS["AC"][m["AC"]] * pr * _WEIGHTS["UI"][m["UI"]]

    if impact <= 0:
        base = 0.0
    elif changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))

    normalized = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _REQUIRED)
    return CVSSResult(
        vector=normalized,
        base_score=base,
        severity=severity_for(base),
        impact=round(impact, 1),
        exploitability=round(exploitability, 1),
        metrics=m,
    )
