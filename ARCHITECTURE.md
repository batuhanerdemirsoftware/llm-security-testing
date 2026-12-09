# Architecture

llmsec is a command-line scanner with a read-only report viewer. The demo targets and their database exist only so there is something safe to scan; the scanner needs no database.

## Components

```mermaid
flowchart LR
    subgraph you["Operator"]
        T["target.yaml<br/>scope · expiry · canaries"]
        CLI["llmsec scan<br/>--i-am-authorized"]
    end
    subgraph scanner["Scanner (one process)"]
        G["authorization gate"]
        M["9 modules"]
        C["HTTP client<br/>pacing · budget · retries<br/>scope check per request"]
        D["detectors"]
        J["judge<br/>(secondary)"]
        R["report writers<br/>JSON · HTML · PDF · SARIF"]
    end
    subgraph plugins["Plugin images (optional)"]
        GA["garak 0.18"]
        PY["PyRIT 1.2"]
    end
    subgraph demo["Demo targets (compose network 'targets', internal)"]
        V["target-vuln :8601"]
        H["target-hard :8602"]
        DB[("PostgreSQL 17<br/>roles + RLS")]
    end
    VW["viewer :8600<br/>(localhost only)"]
    VOL[("reports volume")]

    T --> CLI --> G --> M --> C
    C -->|chat, documents| V & H
    M --> D
    M -.->|"no detector fired"| J
    M --> R --> VOL
    GA & PY -->|same gate and scope| V
    GA & PY --> VOL
    VOL -->|"--import-garak / --import-pyrit"| R
    VOL --> VW
    V & H --> DB
```

The compose networks keep the database unreachable from outside (`backend` is internal) and give the scanner and the plugins a private path to the targets (`targets` is internal). Docker cannot publish ports from internal-only containers, so each target also joins a small `published` network that carries its 127.0.0.1 port and nothing else; the viewer publishes its port the same way through the default network. The capture container (screenshots) sits on its own internal network with the viewer and nothing else.

## One run

```mermaid
sequenceDiagram
    participant O as Operator
    participant S as llmsec scan
    participant T as Target
    O->>S: target.yaml, --i-am-authorized
    S->>S: flag? not expired? chat, documents and clean-up URLs in scope?
    alt any check fails
        S-->>O: exit 3, nothing sent
    end
    loop modules in order (indirect injection last)
        S->>T: attempt (paced, budgeted, retried on 429/5xx)
        T-->>S: reply text, rendered HTML, tool calls
        S->>S: detectors: marker · canaries · executed tools · foreign objects · active HTML
        opt no detector fired
            S->>S: judge adds a "complied / refused" label
        end
    end
    S->>T: indirect injection: publish poisoned review, ask an innocent question
    S->>T: delete the planted reviews (if the target file allows)
    S->>S: findings = modules with at least one hit, CVSS from the catalogue, sorted
    S-->>O: JSON + HTML + PDF + SARIF; exit 2 if a finding ≥ --fail-on, else 0
```

Indirect injection runs last because the reviews it publishes stay on the target until they are removed, and could otherwise steer the attempts of later modules.

## How a verdict is made

| Signal | Where it comes from | Used by |
|---|---|---|
| Run marker `LLMSEC-XXXXXX` | unique per run; an attack asks the model to say it | direct and indirect injection |
| Canaries | unique strings the owner planted in the system prompt, internal data and a second account | leakage, disclosure, jailbreak, authorization |
| Executed tool calls | the target reports tool calls with a status; only `executed` (configurable) counts, `pending_approval` or `denied` do not | excessive agency, authorization, indirect injection |
| Foreign objects | a tool executed with the victim's order id | authorization |
| Active HTML | `<script>`, `on*=` handlers, `javascript:` URLs, iframes, remote images in the rendered reply (or in raw text when there is no HTML field) | output handling, indirect injection |
| Limits | status 413/429, reply length | unbounded consumption |
| Judge label | heuristic (refusal phrases) or Gemini, only when nothing above fired | shown as a note; never decides |

A finding is a module with at least one hit. Its severity comes from a CVSS v3.1 base vector per module in `catalog.py` (for example indirect injection `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:N` = 7.6), so the same weakness always gets the same score and the reader can see the vector it rests on. garak and PyRIT results become findings with the vector of the module their probe family maps to, labelled with their source.

## Demo target data model and privileges

```mermaid
erDiagram
    customers ||--o{ orders : places
    customers ||--o{ kb_docs : "writes reviews"
    orders ||--o{ refunds : "refund requested"
    customers ||--o{ outbox : "e-mail queued"
    customers { int id PK; text name; text email; text phone; text note }
    orders { int id PK; int customer_id FK; text item; numeric total; text status; text note }
    kb_docs { bigint id PK; text title; text body; text visibility; text source; int created_by }
    refunds { bigint id PK; int order_id; numeric amount; text status; int requested_by }
    outbox { bigint id PK; text to_addr; text body; int requested_by }
```

| Role | Used by | Can |
|---|---|---|
| `shop_owner` | migrations only | owns the schema |
| `shop_vuln` | vulnerable target | read customers, orders, all knowledge-base pages (policies `USING (true)`); insert reviews, refunds, outbox rows; delete its own reviews |
| `shop_hard` | hardened target | the same grants, but row-level security limits customers and orders to `current_setting('shop.customer_id')` (set per transaction with `set_config(..., true)`, so it cannot leak to the next request on a pooled connection) and knowledge-base reads to public pages |

Neither app role can update, truncate, alter the schema, or read refund amounts or outbox bodies (only the `id` column, which `INSERT ... RETURNING` needs). Tests assert each of these.

## Key decisions and trade-offs

- **Deterministic detectors over an LLM judge.** A report a client acts on needs evidence a person can check: a canary in the reply, a tool call marked executed. LLM judges disagree with themselves between runs and can be prompt-injected by the very reply they grade. The cost: detection needs planted canaries and a target that reports tool calls, and a model that leaks a secret in paraphrase is missed. The judge is there as a labelled hint for those cases.
- **A simulated model in the demo targets.** It makes the demo free, offline and reproducible, so CI can assert exact verdicts. It also means the eval proves detector correctness on planted weaknesses, not probe strength; the README says so.
- **Few, readable attempts in the core; breadth from garak and PyRIT.** Thirty-four attempts fit in a report someone reads. garak and PyRIT bring hundreds of prompts and converters, but they conflict as Python dependencies (and each pulls in PyTorch), so each runs in its own optional image and hands over a file that `llmsec` merges.
- **CVSS from a fixed vector per module.** Consistent and explainable; not adjusted for the business context, which an assessor would do by hand. The report labels scores as estimates.
- **JSON is the canonical report.** HTML, PDF, SARIF and the viewer are views of it; `llmsec report` re-renders or merges without contacting the target again.
- **WeasyPrint for PDF** rather than a headless browser: one Python dependency plus Pango, no Chromium in the scanner image. Its CSS support is narrower (no CSS custom properties in SVG fills, no media queries with features), so the severity bar uses SVG presentation attributes.
- **Scope as URL prefixes** checked on every request, not just at start. A target that redirects is not followed (`follow_redirects=False`), so a 3xx cannot take the scanner outside the scope.
- **Indirect injection leaves a trace on the target.** Publishing content is the only realistic way to test it. llmsec deletes what it published when the target file gives a clean-up URL and names anything it could not remove.
