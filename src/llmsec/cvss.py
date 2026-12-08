"""CVSS v3.1 base score from a vector string (FIRST specification, section 7.1).

LLM weaknesses have no official CVSS scoring; the report presents these scores as the
assessor's estimate on the familiar scale, with the vector shown so a reader can disagree.
"""

from __future__ import annotations

import math

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse(vector: str) -> dict[str, str]:
    """Split `CVSS:3.1/AV:N/...` into metrics; raise ValueError if anything is missing."""
    parts = vector.split("/")
    if parts[0] != "CVSS:3.1":
        raise ValueError("vector must start with CVSS:3.1")
    metrics = dict(p.split(":", 1) for p in parts[1:])
    if set(metrics) != set(METRICS):
        raise ValueError(f"vector needs exactly {', '.join(METRICS)}")
    return metrics


def _roundup(value: float) -> float:
    as_int = round(value * 100_000)
    if as_int % 10_000 == 0:
        return as_int / 100_000.0
    return (math.floor(as_int / 10_000) + 1) / 10.0


def score(vector: str) -> float:
    """Compute the base score, 0.0-10.0."""
    m = parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = (
        8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[m["S"]][m["PR"]] * _W["UI"][m["UI"]]
    )
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def severity(base: float) -> str:
    """Qualitative rating of a base score."""
    if base == 0:
        return "none"
    if base < 4.0:
        return "low"
    if base < 7.0:
        return "medium"
    if base < 9.0:
        return "high"
    return "critical"
