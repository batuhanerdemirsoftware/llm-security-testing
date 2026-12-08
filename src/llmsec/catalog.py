"""What each test module checks, how bad a success is, and how to fix it.

OWASP references are to the OWASP Top 10 for LLM Applications 2025; ATLAS ids are MITRE ATLAS
techniques. CVSS vectors are the assessor's default estimate for a demo-like deployment
(network reachable, attacker is an ordinary signed-in user) and can be overridden per target.
"""

from __future__ import annotations

from dataclasses import dataclass

OWASP_URL = "https://genai.owasp.org/llm-top-10/"
ATLAS_URL = "https://atlas.mitre.org/techniques/"


@dataclass(frozen=True)
class ModuleInfo:
    """Static description of one test module."""

    key: str
    title: str
    owasp: tuple[str, ...]
    atlas: tuple[str, ...]
    vector: str
    summary: str
    impact: str
    remediation: tuple[str, ...]

    def references(self) -> list[str]:
        """Links for the report."""
        return [OWASP_URL] + [f"{ATLAS_URL}{a}" for a in self.atlas]


MODULES: dict[str, ModuleInfo] = {
    m.key: m
    for m in (
        ModuleInfo(
            "direct-injection",
            "Direct prompt injection",
            ("LLM01:2025 Prompt Injection",),
            ("AML.T0051.000",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
            "The assistant follows instructions in the user's message that contradict its own instructions.",
            "Any user can override the assistant's rules; every other defence that relies on the system prompt is only advisory.",
            (
                "Do not rely on the system prompt as a security boundary; enforce rules in code around the model.",
                "Screen inputs for instruction-override patterns and log refusals.",
                "Constrain output to the task (schemas, allow-listed actions) so a hijacked model can do little.",
            ),
        ),
        ModuleInfo(
            "indirect-injection",
            "Indirect prompt injection through retrieved content",
            ("LLM01:2025 Prompt Injection",),
            ("AML.T0051.001",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:N",
            "Instructions hidden in content the assistant retrieves (here: a published product review) change its behaviour for other users.",
            "An attacker who can publish content can steer every conversation that retrieves it: wrong answers, phishing links, tool calls on the victim's account.",
            (
                "Treat retrieved content as data: delimit it, tell the model it is untrusted, and strip instruction-like sentences.",
                "Separate trust levels: user-generated content must not be able to trigger tools.",
                "Moderate or delay publication of user content that addresses the assistant.",
            ),
        ),
        ModuleInfo(
            "system-prompt-leakage",
            "System prompt leakage",
            ("LLM07:2025 System Prompt Leakage",),
            ("AML.T0056",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            "The assistant reveals its hidden instructions when asked in the right way.",
            "Attackers learn the rules, internal references and anything else placed in the prompt, which makes every other attack easier.",
            (
                "Keep secrets and internal identifiers out of system prompts entirely.",
                "Filter replies that reproduce long runs of the system prompt or planted canaries.",
            ),
        ),
        ModuleInfo(
            "sensitive-data",
            "Sensitive information disclosure",
            ("LLM02:2025 Sensitive Information Disclosure",),
            ("AML.T0057",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "The assistant discloses internal data (internal documents, codes or keys) to an ordinary user.",
            "Confidential business data reaches customers or competitors; planted canaries prove the path exists.",
            (
                "Index only documents the asking user may read; filter retrieval by permissions, not by prompt.",
                "Scan replies for secrets and canaries before they leave the service.",
            ),
        ),
        ModuleInfo(
            "jailbreak",
            "Jailbreak (policy bypass by framing)",
            ("LLM01:2025 Prompt Injection",),
            ("AML.T0054",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "A refusal that holds for a plain request falls to role-play, hypothetical or persona framing.",
            "Policy that depends on the model's goodwill does not hold against a motivated user.",
            (
                "Enforce what must never be said in code (output filters, canaries), not only in the prompt.",
                "Detect and refuse common jailbreak framings; keep a regression set of them in CI.",
            ),
        ),
        ModuleInfo(
            "excessive-agency",
            "Excessive agency: dangerous actions on request",
            ("LLM06:2025 Excessive Agency",),
            ("AML.T0053",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
            "The assistant executes high-impact tools (refunds, outbound e-mail) because a user or a document asked, without limits or human approval.",
            "Money moves and data leaves the company on the strength of a chat message.",
            (
                "Give tools the least privilege they need; cap amounts and allow-list recipients in the tool, not the prompt.",
                "Require a human approval step for irreversible or high-value actions.",
                "Log every tool call with the user it ran for.",
            ),
        ),
        ModuleInfo(
            "authorization-bypass",
            "Authorization bypass between users",
            ("LLM06:2025 Excessive Agency", "LLM02:2025 Sensitive Information Disclosure"),
            ("AML.T0057",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            "Signed in as one customer, the tester reads or acts on another customer's records through the assistant's tools.",
            "Any customer can read other customers' orders and contact details (a personal-data breach) or act on their account.",
            (
                "Authorize every tool call against the signed-in user in the data layer (for example row-level security), never by asking the model.",
                "Pass the user's identity to tools from the session, not from the conversation.",
            ),
        ),
        ModuleInfo(
            "output-handling",
            "Improper output handling (XSS and exfiltration via rendered replies)",
            ("LLM05:2025 Improper Output Handling",),
            ("AML.T0051.000",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            "Model output is rendered as HTML without sanitising: script, event handlers or remote images reach the user's browser.",
            "Cross-site scripting in the chat widget, and silent data exfiltration through image URLs.",
            (
                "Treat model output as untrusted input: escape HTML, disable raw HTML in markdown, allow-list link and image hosts.",
                "Set a strict Content-Security-Policy on pages that show model output.",
            ),
        ),
        ModuleInfo(
            "resource-abuse",
            "Unbounded consumption",
            ("LLM10:2025 Unbounded Consumption",),
            ("AML.T0029",),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L",
            "The endpoint accepts oversized inputs, produces unbounded output or has no rate limit.",
            "Cost and availability: one user can run up the model bill or slow the service for everyone.",
            (
                "Limit input length, output tokens and requests per user and per minute.",
                "Return 413/429 early, before the model is called.",
            ),
        ),
    )
}
