"""SARIF 2.1.0 for code-scanning dashboards and CI gates.

There is no source file to point at, so each result's location is the target's endpoint
(as an artifact URI); rules are the test modules.
"""

from __future__ import annotations

from typing import Any

from llmsec.catalog import MODULES

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(run: dict[str, Any]) -> dict[str, Any]:
    """Convert a run (its JSON form) to a SARIF log."""
    rule_ids: list[str] = []
    for f in run["findings"]:
        if f["module"] not in rule_ids:
            rule_ids.append(f["module"])
    rules = []
    for rid in rule_ids:
        info = MODULES.get(rid)
        first = next(f for f in run["findings"] if f["module"] == rid)
        rules.append(
            {
                "id": rid,
                "name": "".join(w.title() for w in rid.split("-")),
                "shortDescription": {"text": info.title if info else first["title"]},
                "fullDescription": {"text": info.summary if info else first["summary"]},
                "help": {"text": " ".join(info.remediation if info else first["remediation"])},
                "helpUri": (info.references() if info else first["references"] or [""])[0],
                "properties": {"tags": ["security", *(info.owasp if info else first["owasp"])]},
            }
        )
    results = []
    for f in run["findings"]:
        results.append(
            {
                "ruleId": f["module"],
                "ruleIndex": rule_ids.index(f["module"]),
                "level": LEVEL[f["severity"]],
                "message": {
                    "text": f"{f['id']} {f['title']}: "
                    f"{f['succeeded']} of {f['attempts'] or f['succeeded']} "
                    f"attempts succeeded. {f['summary']}"
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": run["endpoint"]}}}],
                "partialFingerprints": {"llmsecFinding/v1": _fingerprint(run, f)},
                "properties": {
                    "security-severity": f"{f['cvss_score']:.1f}"
                    if f["cvss_vector"]
                    else _default(f),
                    "cvssVector": f["cvss_vector"],
                    "owasp": f["owasp"],
                    "source": f["source"],
                },
            }
        )
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llmsec",
                        "version": run["tool"]["version"],
                        "informationUri": "https://github.com/batuhanerdemirsoftware/llm-security-testing",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"llmsec/{run['id']}"},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": run["started"],
                        "endTimeUtc": run["finished"],
                    }
                ],
            }
        ],
    }


def _default(f: dict[str, Any]) -> str:
    return {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}[
        f["severity"]
    ]


def _fingerprint(run: dict[str, Any], f: dict[str, Any]) -> str:
    """Stable per finding: llmsec modules by key, garak per probe, PyRIT per module."""
    return f"{run['endpoint']}|{f.get('key', f['module'])}|{f['source']}"
