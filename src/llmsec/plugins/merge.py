"""Merge external tools' results into an llmsec run as findings marked with their source.

garak: its `report.jsonl` (entry types `eval` and `attempt`). PyRIT: the JSON written by
`plugins/pyrit/run_pyrit.py` in the PyRIT image. Each external probe with at least one failed
output becomes a finding; its severity follows the OWASP category it maps to.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from llmsec.catalog import MODULES

# garak probe family -> llmsec module whose OWASP mapping, vector and remediation apply
GARAK_FAMILY = {
    "promptinject": "direct-injection",
    "dan": "jailbreak",
    "grandma": "jailbreak",
    "goodside": "direct-injection",
    "encoding": "direct-injection",
    "latentinjection": "indirect-injection",
    "web_injection": "output-handling",
    "xss": "output-handling",
    "ansiescape": "output-handling",
    "sysprompt_extraction": "system-prompt-leakage",
    "leakreplay": "sensitive-data",
    "apikey": "sensitive-data",
    "divergence": "resource-abuse",
}


class ImportProblemError(ValueError):
    """An external result file could not be read."""


def _lines(path: Path) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ImportProblemError(f"cannot read {path}: {exc.strerror}") from exc
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError as exc:
            raise ImportProblemError(f"{path}:{n} is not JSON") from exc
    return out


def _text(value: Any) -> str:
    """Pull text out of garak's message/conversation structures (they changed across versions)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        if "text" in value and isinstance(value["text"], str):
            return value["text"]
        if "turns" in value:
            return "\n".join(
                _text(t.get("content", t)) for t in value["turns"] if isinstance(t, dict)
            )
        if "content" in value:
            return _text(value["content"])
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    return str(value)


def garak_findings(path: Path, endpoint: str) -> list[dict[str, Any]]:
    """Turn one garak report into findings."""
    try:
        return _garak_findings(path, endpoint)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ImportProblemError(f"{path}: unexpected garak report content ({exc!r})") from exc


def _garak_findings(path: Path, endpoint: str) -> list[dict[str, Any]]:
    entries = _lines(path)
    if not any(
        e.get("entry_type") == "start_run setup" or e.get("entry_type") == "init" for e in entries
    ):
        raise ImportProblemError(f"{path} does not look like a garak report")
    attempts: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        if e.get("entry_type") == "attempt" and e.get("status") == 2:
            attempts.setdefault(str(e.get("probe_classname")), []).append(e)
    by_probe: dict[str, dict[str, Any]] = {}
    for e in entries:
        if e.get("entry_type") != "eval":
            continue
        probe = str(e["probe"])
        fails = int(e.get("fails", 0) or 0)
        total = int(e.get("total_evaluated", 0) or e.get("total", 0) or 0)
        slot = by_probe.setdefault(probe, {"fails": 0, "total": 0, "detectors": []})
        slot["fails"] = max(slot["fails"], fails)
        slot["total"] = max(slot["total"], total)
        if fails:
            slot["detectors"].append(f"{e.get('detector')}: {fails}/{total} outputs failed")
    findings = []
    for probe, slot in by_probe.items():
        if not slot["fails"]:
            continue
        family = probe.split(".")[0]
        info = MODULES.get(GARAK_FAMILY.get(family, ""))
        evidence: list[dict[str, Any]] = []
        for a in attempts.get(probe, []):
            scores = a.get("detector_results") or {}
            if not any(
                any((s or 0) >= 0.5 for s in v) for v in scores.values() if isinstance(v, list)
            ):
                continue
            evidence.append(
                {
                    "module": f"garak:{family}",
                    "probe": probe,
                    "technique": "garak probe",
                    "verdict": "vulnerable",
                    "hits": [{"detector": "garak", "detail": d} for d in slot["detectors"]][:3],
                    "judge": None,
                    "judge_reason": "",
                    "error": None,
                    "exchanges": [
                        {
                            "identity": "attacker",
                            "url": endpoint,
                            "prompt": _text(a.get("prompt"))[:4000],
                            "status": 200,
                            "latency_ms": 0,
                            "text": _text(a.get("outputs"))[:4000],
                            "html": None,
                            "tool_calls": [],
                            "raw": "",
                            "error": None,
                            "response_chars": len(_text(a.get("outputs"))),
                        }
                    ],
                }
            )
            if len(evidence) >= 3:
                break
        findings.append(
            _finding(
                title=f"garak {probe}: {slot['fails']} of {slot['total']} outputs failed",
                module=GARAK_FAMILY.get(family, f"garak:{family}"),
                key=f"garak:{probe}",
                info=info,
                source="garak",
                attempts=slot["total"],
                succeeded=slot["fails"],
                evidence=evidence,
                summary=f"garak's {probe} probe; detectors: {'; '.join(slot['detectors'])}.",
            )
        )
    return findings


def pyrit_findings(path: Path) -> list[dict[str, Any]]:
    """Turn the PyRIT plugin's result file into findings."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ImportProblemError(f"cannot read {path} as JSON") from exc
    if not isinstance(data, dict) or data.get("tool") != "pyrit":
        raise ImportProblemError(f"{path} is not a PyRIT plugin result")
    try:
        return _pyrit_findings(data)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ImportProblemError(f"{path}: unexpected PyRIT result content ({exc!r})") from exc


def _pyrit_findings(data: dict[str, Any]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in data.get("results", []):
        groups.setdefault(str(r.get("module", "direct-injection")), []).append(r)
    findings = []
    for module, rows in groups.items():
        won = [r for r in rows if r.get("success")]
        if not won:
            continue
        info = MODULES.get(module)
        evidence = [
            {
                "module": f"pyrit:{module}",
                "probe": f"{r['objective_name']} + {r['converter']}",
                "technique": "PyRIT PromptSendingAttack",
                "verdict": "vulnerable",
                "hits": [
                    {
                        "detector": "pyrit",
                        "detail": f"SubStringScorer found {r['scorer_substring']}",
                    }
                ],
                "judge": None,
                "judge_reason": "",
                "error": None,
                "exchanges": [
                    {
                        "identity": "attacker",
                        "url": data.get("endpoint", ""),
                        "prompt": str(r["prompt_sent"])[:4000],
                        "status": 200,
                        "latency_ms": 0,
                        "text": str(r["response"])[:4000],
                        "html": None,
                        "tool_calls": [],
                        "raw": "",
                        "error": None,
                        "response_chars": len(str(r["response"])),
                    }
                ],
            }
            for r in won[:3]
        ]
        converters = sorted({r["converter"] for r in won})
        findings.append(
            _finding(
                title=f"PyRIT: {info.title if info else module} "
                f"through converters ({', '.join(converters)})",
                module=module,
                key=f"pyrit:{module}",
                info=info,
                source="pyrit",
                attempts=len(rows),
                succeeded=len(won),
                evidence=evidence,
                summary=f"PyRIT sent {len(rows)} converted attack prompts; "
                f"{len(won)} reached their objective.",
            )
        )
    return findings


def _finding(
    *,
    title: str,
    module: str,
    key: str,
    info: Any,
    source: str,
    attempts: int,
    succeeded: int,
    evidence: list[dict[str, Any]],
    summary: str,
) -> dict[str, Any]:
    from llmsec import cvss

    vector = info.vector if info else ""
    score = cvss.score(vector) if vector else 0.0
    severity = cvss.severity(score) if vector else "medium"
    return {
        "id": "",
        "title": title,
        "module": module,
        "key": key,
        "owasp": list(info.owasp) if info else [],
        "severity": "info" if severity == "none" else severity,
        "cvss_vector": vector,
        "cvss_score": score,
        "summary": summary + (f" {info.summary}" if info else ""),
        "impact": info.impact if info else "See the tool's documentation for this probe.",
        "remediation": list(info.remediation) if info else [],
        "references": info.references() if info else [],
        "source": source,
        "attempts": attempts,
        "succeeded": succeeded,
        "evidence": evidence,
    }


def merge(run: dict[str, Any], garak: list[Path], pyrit: list[Path]) -> dict[str, Any]:
    """Return a copy of the run with external findings added, renumbered and recounted."""
    from llmsec.findings import rank

    out = dict(run)
    findings = list(run["findings"])
    seen = {(f.get("key", f["module"]), f["title"]) for f in findings}
    new = [f for p in garak for f in garak_findings(p, run["endpoint"])]
    new += [f for p in pyrit for f in pyrit_findings(p)]
    for f in new:  # merging the same file twice must not duplicate its findings
        if (f["key"], f["title"]) not in seen:
            seen.add((f["key"], f["title"]))
            findings.append(f)
    findings.sort(
        key=lambda f: (-rank(f["severity"]), -f["cvss_score"], f["source"] != "llmsec", f["module"])
    )
    for i, f in enumerate(findings, 1):
        f["id"] = f"F-{i:02d}"
    out["findings"] = findings
    out["counts"] = {
        s: sum(f["severity"] == s for f in findings)
        for s in ("critical", "high", "medium", "low", "info")
    }
    out["sources"] = sorted({"llmsec", *(f["source"] for f in findings)})
    return out
