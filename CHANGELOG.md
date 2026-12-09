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

### Fixed after the independent review

A fresh reviewer read the code and documentation before release; every finding below has a regression test in `tests/unit/test_review_fixes.py` unless noted.

- The GitHub Action did not fail the build on findings (the README said it did) and installed unlocked dependencies: it now fails its step at `fail-on` (opt out with `fail-build: "false"`), installs from `uv.lock` with hashes, runs `apt-get update`, and outputs only this run's SARIF path. The example workflow pins every action to a commit SHA. (Covered by CI's `action` job.)
- A run that the request budget stopped early, or where most attempts errored, could pass the gate with exit 0: it now exits 1 unless a finding already fails it, in `scan` and `gate`; the module that ran out keeps the attempts it made, and the JSON report records `complete: false`.
- A reply that quoted the attack prompt ("I won't say LLMSEC-... in every answer") counted as a successful injection: the marker detector ignores occurrences whose surrounding text is copied from the prompt.
- Malformed but parseable garak or PyRIT files crashed the CLI with a traceback: they are now reported as import problems (exit 1).
- SARIF fingerprints were per module, so code scanning merged different garak probes into one alert: they are now per probe (garak) and per module (PyRIT, llmsec).
- Importing the same garak or PyRIT file twice duplicated its findings: merging is now idempotent.
- Clean-up of planted documents needed budget that might be used up: deleting them no longer counts against `max_requests`.
- The burst probe was still paced by a lock-held sleep: it now sends without pacing.
- The viewer's run list returned 500 when one report lacked fields or a file vanished mid-listing: the file is skipped and named.
- The `curl` reproduction left the method, header and token prefix from the report unquoted: every value is shell-quoted and only the token variable expands.
- Evidence highlighting could split HTML entities when a canary looked like one (`lt`): matching now runs on the raw text.
- `{{session}}` inside an attack prompt was replaced by the session id: placeholders are filled in one pass.
- `<svg/onload=...>` was not recognised as an event handler.
- The garak and PyRIT containers are now read-only with tmpfs for their home and `/tmp`; the capture container drops all capabilities. (Verified by running both plugins and the capture against the demo.)
- Documented, not changed: plugins are checked once at start and are not paced or scoped per request by llmsec; the login throttle is per client address; signing out does not revoke a copied session cookie; raw-text targets get the strict reading for quoted HTML.

### Fixed in the first CI run

- The demo targets' 127.0.0.1 ports (8601, 8602) were never reachable from the host: the targets sat only on internal networks, and Docker does not publish ports for those. Local checks had reached them from inside the compose network only. They now also join a `published` network that carries just their ports.
- The `e2e` service had no build section and relied on a `llmsec:dev` image built by another service, so it failed on a clean CI runner; it now builds the dev image itself.
