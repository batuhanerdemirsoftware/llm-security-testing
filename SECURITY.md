# Security

llmsec is an offensive testing tool. Using it against a system without the owner's permission may be illegal where you are. It is built to make authorized use the easy path and unauthorized use deliberate.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository (Security → Report a vulnerability) instead of a public issue.

## Threat model

Two kinds of risk: the tool being misused or misfiring against third parties, and the tool or its reports being attacked through the content it handles.

| Asset | Threat | Control | Tested in |
|---|---|---|---|
| Systems you are not allowed to test | the scanner is pointed at them, by mistake or on purpose | no run without `--i-am-authorized`; the target file must name an owner, a written statement, scope prefixes and an expiry date; every URL is checked against the scope before each request (scheme, host, port, whole path segments, no dot segments); redirects are not followed; a violation mid-run stops with exit 3 and writes nothing; the plugin runners apply the same gate before they start (not per request: see known gaps) | `test_target_and_authorization.py`, `test_client.py`, `test_cli.py`, `test_plugin_runners.py`, CI `smoke-eval` (exit 3) |
| The target's availability | the scan floods it | pacing per target, a request budget that ends the run cleanly, retries with backoff honouring `Retry-After` (capped), the burst test off unless the target file enables it | `test_client.py`, `test_scan.py` |
| The target's data | test content left behind (poisoned reviews) | planted documents deleted when a clean-up URL is configured; anything not removed is listed in the report; document ids validated before they are put into a URL | `test_scan.py`, `test_demo_targets.py` |
| Test-account credentials | tokens in files, reports, logs or process lists | tokens only in environment variables, read at request time; reproduction commands show the variable name; garak gets its token through an environment variable, not argv; `.env` is git-ignored, gitleaks in pre-commit and CI; logs redact keys and tokens | `test_reports.py`, `test_plugin_runners.py`, CI `security` |
| Whoever opens a report | attack payloads in transcripts run as script in their browser (XSS) or call home (remote images) | auto-escaped templates; standalone HTML carries a CSP with no script and no remote sources; the viewer sends a strict CSP header, `X-Frame-Options: DENY`, `nosniff` | `test_reports.py`, `test_viewer.py` |
| Report contents (target data, transcripts) | read by someone who should not | viewer needs a password (constant-time compare, 5 failures per 5 minutes per client), CSRF tokens, `SameSite=Strict` session, binds to 127.0.0.1 in compose, read-only volume, run ids validated before any file access | `test_viewer.py` |
| Data sent to an LLM judge | target replies containing personal data go to a third-party API | offline heuristic judge by default; Gemini only with `--judge gemini` and a key; the key is sent as a header, never in the URL; README warns against real personal data on free tiers | `test_scoring_detectors_judge.py` |
| The demo database | a compromised demo target reads or changes more than it should | separate roles per mode, no UPDATE/TRUNCATE/DDL, refund and outbox rows write-only, row-level security for the hardened role with a per-transaction customer setting | `test_roles_and_rls.py` |
| CI | a pull request makes the scan pass by weakening it | CI asserts exact verdicts against the ground truth (37/37, 0/31) and that the vulnerable target fails the gate; pinned actions by commit SHA; minimal `permissions` | CI `smoke-eval`, `action` |

## Known gaps

- **The authorization flag is a speed bump, not a control.** Anyone can type it. It forces a deliberate act and records what was claimed in the report's appendix; the legal permission is still yours to obtain.
- **Scope is a URL prefix.** It cannot tell whether a host behind the prefix forwards requests elsewhere (for example an agent that browses the web on the model's instruction).
- **Reports contain what the target returned**, including any personal data a leak exposed. Treat them as confidential; the viewer has one shared password, no roles, and no TLS of its own (put it behind a reverse proxy with HTTPS and set `SECURE_COOKIE=true` before exposing it). The login throttle counts failures per client address, so behind a proxy that hides addresses five wrong passwords lock everyone out for five minutes; and sessions are signed cookies, so signing out does not revoke a copied cookie before it expires (8 hours). Rotate `SESSION_SECRET` to end every session.
- **garak and PyRIT are trusted once started.** Their runners check the authorization and scope of the target file before launching them; the tools then send their own requests, without llmsec's per-request scope check, pacing or budget. Their containers sit on the internal `targets` network in the demo, read-only, with no capabilities.
- **The plugin images and the capture image** pin exact versions but are not hash-locked or covered by `pip-audit`. The garak image also contains a CPU build of PyTorch it requires.
- **The demo targets** are intentionally vulnerable. Their ports bind to 127.0.0.1; never expose `target-vuln` to a network.
