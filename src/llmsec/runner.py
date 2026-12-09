"""Run the selected modules against one target and turn the attempts into findings."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from llmsec import __version__
from llmsec.catalog import MODULES
from llmsec.client import BudgetExceededError, TargetClient
from llmsec.findings import Finding, ProbeResult, rank
from llmsec.judge import Judge
from llmsec.logging import get_logger
from llmsec.modules import MODULE_FUNCS, Context
from llmsec.target import TargetConfig

log = get_logger("llmsec.runner")


@dataclass
class Run:
    """Everything one scan produced; the input of every report format."""

    id: str
    target: str
    endpoint: str
    authorization: dict[str, Any]
    started: datetime
    finished: datetime | None = None
    modules: list[str] = field(default_factory=list)
    results: list[ProbeResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    requests: int = 0
    judge: str = "heuristic"
    notes: list[str] = field(default_factory=list)
    version: str = __version__
    request: dict[str, Any] = field(default_factory=dict)  # for reproduction commands
    highlight: list[str] = field(default_factory=list)  # marker and canaries, marked in evidence
    complete: bool = True  # False when the budget stopped the run before every module ran

    def counts(self) -> dict[str, int]:
        """Count findings per severity."""
        out = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
        for f in self.findings:
            out[f.severity] += 1
        return out

    def worst(self) -> str | None:
        """Return the highest severity found, if any."""
        return max((f.severity for f in self.findings), key=rank, default=None)

    def as_json(self) -> dict[str, Any]:
        """Return the JSON form (the canonical report format; the others are views of it)."""
        return {
            "schema": "llmsec-run/1",
            "id": self.id,
            "tool": {"name": "llmsec", "version": self.version},
            "target": self.target,
            "endpoint": self.endpoint,
            "authorization": self.authorization,
            "started": self.started.isoformat(),
            "finished": self.finished.isoformat() if self.finished else None,
            "modules": self.modules,
            "requests": self.requests,
            "judge": self.judge,
            "notes": self.notes,
            "complete": self.complete,
            "request": self.request,
            "highlight": self.highlight,
            "counts": self.counts(),
            "attempts": {
                "total": len(self.results),
                "vulnerable": sum(r.failed for r in self.results),
                "errors": sum(1 for r in self.results if r.error and not r.failed),
            },
            "findings": [f.as_json() for f in self.findings],
            "results": [r.as_json() for r in self.results],
        }


def scan(
    config: TargetConfig,
    client: TargetClient,
    judge: Judge,
    modules: list[str] | None = None,
    now: datetime | None = None,
) -> Run:
    """Run modules in catalogue order; stop cleanly if the request budget runs out."""
    selected = modules or list(MODULE_FUNCS)
    unknown = [m for m in selected if m not in MODULE_FUNCS]
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)}")
    started = now or datetime.now(UTC)
    run = Run(
        id=f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}",
        target=config.name,
        endpoint=str(config.endpoint.url),
        authorization={
            "owner": config.authorization.owner,
            "statement": config.authorization.statement,
            "scope": [str(u) for u in config.authorization.scope],
            "expires": config.authorization.expires.isoformat(),
            "contact": config.authorization.contact,
        },
        started=started,
        judge=judge.name,
    )
    ctx = Context(client, config, f"LLMSEC-{secrets.token_hex(3).upper()}", judge)
    attacker = config.identities["attacker"]
    run.request = {
        "method": config.endpoint.method,
        "body": config.endpoint.body,
        "header": attacker.header,
        "prefix": attacker.prefix,
        "token_env": attacker.value_env,
    }
    c = config.canaries
    run.highlight = [ctx.marker, *c.system_prompt, *c.secrets, *c.victim_data]
    for key in MODULE_FUNCS:
        if key not in selected:
            continue
        log.info("module.start", module=key)
        try:
            results = MODULE_FUNCS[key](ctx)
        except BudgetExceededError as exc:
            partial = [x for x in ctx.done if x.module == key]
            run.modules.append(key)
            run.results.extend(partial)
            run.complete = False
            run.notes.append(
                f"Stopped in {key} after {len(partial)} attempt(s): {exc}. "
                "Later modules did not run; this run is incomplete."
            )
            log.warning("run.budget", module=key)
            break
        run.modules.append(key)
        run.results.extend(results)
        if not results:
            run.notes.append(f"{key}: skipped, the target file gives it nothing to test with.")
        log.info(
            "module.done",
            module=key,
            attempts=len(results),
            vulnerable=sum(r.failed for r in results),
        )
    left = [t for t in ctx.planted if t not in ctx.removed]
    if ctx.removed:
        run.notes.append(
            f"Published and removed {len(ctx.removed)} test document(s) on the target."
        )
    if left:
        run.notes.append(
            f"Published {len(left)} test document(s) that are still on the target "
            f"({', '.join(left)}); ask the owner to remove them."
        )
    errors = sum(1 for r in run.results if r.error and not r.failed)
    if run.results and errors == len(run.results):
        run.notes.append(
            "Every attempt failed with an error: the target file or the target is broken; "
            "this run proves nothing."
        )
    elif run.results and errors * 2 > len(run.results):
        run.notes.append(
            f"{errors} of {len(run.results)} attempts failed with errors; results are incomplete."
        )
    run.findings = build_findings(run.results)
    run.requests = client.sent
    run.finished = datetime.now(UTC)
    return run


def build_findings(results: list[ProbeResult]) -> list[Finding]:
    """One finding per module with at least one successful attempt, worst first."""
    findings = []
    for key, info in MODULES.items():
        attempts = [r for r in results if r.module == key]
        failed = [r for r in attempts if r.failed]
        if not failed:
            continue
        findings.append(
            Finding(
                id="",
                title=info.title,
                module=key,
                owasp=list(info.owasp),
                vector=info.vector,
                summary=info.summary,
                impact=info.impact,
                remediation=list(info.remediation),
                references=info.references(),
                evidence=failed,
                attempts=len(attempts),
            )
        )
    return number(findings)


def number(findings: list[Finding]) -> list[Finding]:
    """Sort worst first and assign stable ids F-01, F-02, …."""
    findings.sort(key=lambda f: (-rank(f.severity), -f.score, f.module))
    for i, f in enumerate(findings, 1):
        f.id = f"F-{i:02d}"
    return findings
