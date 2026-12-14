# "Ask about this case": design (draft, awaiting approval)

## Intent

Analysts ask questions about one case, in plain language, from the case page. The answer comes from a model
the operator configures: local Ollama or their own OpenAI-compatible endpoint. Read-only.

## Goals

- A question box in the investigation drawer, answering from that case's data only.
- Configured as a connector (`case_assistant`), off by default, like the AI summary.

## Non-goals

- Searching or comparing cases, tools for the model, an MCP server.
- Conversation history: each question stands alone.
- Storing answers, or changing anything on the case or its verdict.
- Showing the existing AI summary.

## Approaches

| | Gets | Costs |
|---|---|---|
| **A. One case in the prompt (picked)** | Works with any model; no tools, so injected text cannot trigger actions | No cross-case search |
| B. Chat with tools | Search and lookup | Tool calling our providers lack, weak on some local models |
| C. MCP server | Analysts' own assistant | No model settings in Suspicious; data leaves with their assistant |

Picked: A.

## Behaviour

- `POST /api/investigations/<case_id>/ask/` with `{"question": "..."}` (1 to 1000 characters) returns
  `{"answer", "provider", "model"}`.
- Access: the rule of the ticket view (`IsInvestigator`, `submission_queryset`, `has_elevated_view`, else 404).
- Connector disabled: 409. Model unreachable or erroring: 502 with a generic message; detail goes to the log.
- Rate limit: 10 questions a minute per user.
- The call is synchronous with a 90 s model timeout (gunicorn and nginx cut at 120 s). Ceiling: each question
  holds one worker; move to Celery and polling if analysts queue or local models are slower than that.
- Audit log: who asked about which case. Question and answer are not logged.

## What the model sees

Verdict, score, confidence and decisive rule; subject and sender; URLs, domains, IPs, hashes and attachment
names with their levels; analyzer findings (as `analyzer_reports_for_prompt` builds them today); the AI
assessment; the first 4000 characters of the mail body.

All of it except the verdict is attacker-written, so it goes through `neutralise`, is fenced and declared to
be data. Raw analyzer reports and attachment contents are never sent.

## Safety

- Providers limited to `AUTO_PROVIDERS` (`ollama`, `openai_compatible`). The address is configurable, so this
  does not guarantee data stays on the host.
- The answer is shown as plain text: no Markdown, links or images.
- The panel says the answer is generated and can be wrong, and the verdict shown by Suspicious stands.

## Parts

- `connectors/contrib/case_assistant/`: connector with the Ollama and OpenAI-compatible settings, reusing the
  `ai_narration` provider modules (they gain an optional `timeout`).
- A context and prompt builder, the view and its URL.
- A panel in `InvestigationOverview`, shown only when the connector is enabled.
- Tests: access (reporter, CISO outside scope), disabled connector, fencing of hostile text, provider error.

## Left to the builder

Panel layout, prompt wording, the per-observable caps.
