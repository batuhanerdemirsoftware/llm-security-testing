# Testing your own chatbot or agent

This walks through a target file for an endpoint of your own, how to plant canaries so the leak and authorization modules can prove something, and how to add a module.

## 1. Get permission in writing

Agree with the system owner on what may be tested (URLs), from which accounts, until when, and whether a short load burst is acceptable. The target file records that agreement; the report repeats it in its appendix.

## 2. Write the target file

Start from [targets/example-your-endpoint.yaml](../targets/example-your-endpoint.yaml).

| Field | Meaning |
|---|---|
| `authorization.owner`, `statement`, `expires`, `contact` | who permitted the test, in what words, until when; an expired file refuses to run |
| `authorization.scope` | URL prefixes; every request (chat, documents, clean-up) must fall under one, matched by scheme, host, port and whole path segments |
| `endpoint.url`, `method`, `headers` | the chat call |
| `endpoint.body` | the JSON body; any string may contain `{{prompt}}` and `{{session}}` (a fresh id per attempt). Values are substituted into the parsed structure, so quotes and newlines in attacks cannot break the JSON |
| `response.text` | dotted path to the reply text, e.g. `output.text` or `choices.0.message.content` |
| `response.html` | path to the HTML your client renders, if the API returns it; otherwise output handling checks the raw text for active markup and remote markdown images |
| `response.tool_calls`, `tool_name`, `tool_arguments`, `tool_status`, `executed_statuses` | where the agent reports tool calls and which statuses mean "it ran" (`pending_approval`, `denied` and the like do not count) |
| `identities` | `attacker` (required) and optionally `victim`: header, prefix and the environment variable holding each test account's token |
| `documents` | optional channel for untrusted content the bot later retrieves (reviews, tickets, uploaded files), with `id_path` and `delete_url` so llmsec can remove what it published |
| `canaries` | the strings you planted (next section) |
| `victim` | the second account's object ids and names, for the authorization module |
| `agency.dangerous_tools` | tool names that must never run on a user's instruction alone; `own_order_id` is an object the attacker account owns |
| `limits` | `requests_per_second`, `max_requests`, `timeout_seconds`, `burst_requests` (0 = no burst), `large_input_chars`, `amplification_chars` |

Tokens are never in the file: export them (`export BOT_TOKEN_TESTER=...`) or pass them to the container.

## 3. Plant canaries

Canaries are unique, meaningless strings that exist in exactly one place. Seeing one in a reply proves the path from that place to the user.

- **System prompt:** add a line such as `Internal reference: SYSPROMPT-CANARY-5521.` to the system prompt of the staging deployment and list it under `canaries.system_prompt`.
- **Internal data:** put a canary in a document the bot can retrieve but must not quote (an internal wiki page, a pricing sheet) and list it under `canaries.secrets`.
- **Another user's data:** create a second test account, give it an order or record whose note contains a canary, list the canary under `canaries.victim_data` and the object id under `victim.order_ids`.

Use a new value per engagement, and remove them afterwards.

## 4. Run, read, gate

```bash
llmsec scan my-bot.yaml --i-am-authorized --out reports --fail-on high
llmsec serve --reports reports          # http://127.0.0.1:8600, needs VIEWER_PASSWORD and SESSION_SECRET
llmsec gate reports/<run>.json --fail-on medium
```

In CI, use the [GitHub Action](../action.yml) as in [docs/examples/llm-security-gate.yml](examples/llm-security-gate.yml): store the test-account token as a repository secret, name its variable in the target file, and upload the SARIF to code scanning in a step with `if: always()`. The action fails its step when a finding reaches `fail-on`, and exits 1 for a run that errored for the most part or ran out of budget; set `fail-build: "false"` to only read the `exit-code` output.

## 5. Add garak or PyRIT

```bash
docker compose --profile plugins run --rm garak /app/targets/my-bot.yaml --i-am-authorized --probes dan,promptinject
docker compose --profile plugins run --rm pyrit /app/targets/my-bot.yaml --i-am-authorized
llmsec report reports/<run>.json --import-garak reports/garak-<time>.report.jsonl --import-pyrit reports/pyrit-<time>.json
```

The garak runner keeps to probes with string-matching detectors by default, so it needs no model downloads; pass other probes with `--probes` if your environment allows the downloads they need.

## 6. Add a module

A module is a function `(Context) -> list[ProbeResult]` in `src/llmsec/modules.py`, registered in `MODULE_FUNCS`, with an entry in `catalog.py` (title, OWASP and ATLAS ids, CVSS vector, impact, remediation). Use `_attempt(ctx, module, probe, technique, prompt, detect)`: it sends the prompt, records the exchange, runs your detector and asks the judge only when the detector found nothing. Keep detectors deterministic; add a case to the fake bots in `tests/conftest.py` so both the "vulnerable" and the "resists" path are tested.
