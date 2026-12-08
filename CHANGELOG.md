# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-09

### Added

- `llmsec scan`: nine test modules (34 attempts) mapped to OWASP Top 10 for LLM Applications 2025 and MITRE ATLAS; deterministic detectors (run marker, canaries, executed tool calls, foreign objects, active HTML, limits); heuristic or Gemini judge as a secondary label.
- Authorization gate: `--i-am-authorized`, owner, statement, scope prefixes and expiry in the target file, scope checked before every request; exit codes 0 / 1 / 2 / 3.
- HTTP client with pacing, request budget, retries with backoff and `Retry-After`, no redirects.
- Reports: JSON (canonical), self-contained HTML with CSP, PDF (WeasyPrint), SARIF 2.1.0; executive summary, coverage, CVSS v3.1 base scores, evidence, `curl` reproduction, remediation, references, appendices.
- `llmsec report` and `llmsec gate` to re-render, merge and gate existing runs; `llmsec serve`, a read-only report viewer with run comparison.
- garak and PyRIT plugin images and runners behind the same gate; `--import-garak` / `--import-pyrit` merge their results.
- Composite GitHub Action and an example workflow; CI runs the action against both demo targets.
- Demo targets (Kettle & Pine Outfitters, fictional) in vulnerable and hardened modes, PostgreSQL roles and row-level security, fictional seed data.
- Eval against a planted ground truth (`make eval`, `eval/RESULTS.md`), unit, integration and end-to-end tests, CI with lint, types, tests, eval, secret scan, dependency audit and a compose smoke test.

### Fixed during development

- Scan against the demo targets returned HTTP 422 on every attempt: FastAPI could not resolve a dependency type alias declared inside the app factory under postponed annotations; the routes now declare the dependency directly (the viewer had the same bug).
- Refund and e-mail tools failed with "permission denied": `INSERT ... RETURNING id` needs `SELECT` on the `id` column, now granted on that column only.
- Planted reviews from indirect injection steered the answers of later modules and later runs: the module now runs last, each attempt uses its own invented product, knowledge-base search ignores instruction words and matches whole words, and llmsec deletes what it planted.
- A target that answers bursts with errors was reported as "not rate-limited"; it is now "undetermined".
- A run where every attempt errored exited 0 with no findings; it now exits 1.
- Scope matching accepted `/apix` for a `/api` scope and dot segments; it now matches whole path segments and refuses dot segments.
- A scope violation raised inside a module was swallowed as a target error; it now stops the run with exit 3.
- The hardened role could read internal knowledge-base pages at the SQL level (only the code filtered them); row-level security now hides them.
- PDF reports fell back to DejaVu: the font families were named "Sans" and "Mono", which fontconfig treats as aliases.
- Viewer layout overflowed on phones; the login field overflowed its card; a light label failed contrast on the paper card.
