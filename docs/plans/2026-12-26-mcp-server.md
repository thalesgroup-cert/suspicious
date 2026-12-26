# MCP Server Implementation Plan

> Executed inline, TDD per task, one whole-branch review at the end.

**Goal:** an analyst's assistant can look cases and campaigns up with a key that cannot change anything.

**Spec:** [design](../specs/2026-12-26-mcp-server-design.md)

## Global Constraints

- Server: `mcp>=2.4,<3`, Python >=3.11, stdio only, HTTP with the standard library.
- Every output is built field by field. No API answer is passed through.
- The key is sent only to `SUSPICIOUS_URL`; no redirects; `http` for localhost only; certificate checks always on.
- Nothing is pushed or merged.

## Review Focus

- A recipient or reporter address inside a URL (`%40`), a file name or a subject.
- A `GET` or `OPTIONS` request that writes.
- An API answer with a missing, null or wrong-typed field: a tool error, never a traceback with data.
- An error message that carries the key.
- A huge case (thousands of values): the output stays bounded and says it was cut.

## Tasks

### 1. Read-only API keys (backend)
- `APIKey.read_only` (bool, default False), migration `profiles/0022`.
- Admin form: "Read only" at creation, hidden and unchanged on edit; shown in the list.
- `api/authentication._keep_to_scope`: method outside GET/HEAD/OPTIONS with a read-only key → `PermissionDenied`.
- `/api/auth/me/` gains `read_only_key: bool` (the token of this request).
- Test `api/tests/test_read_only_key.py`: GET 200; POST/PUT/PATCH/DELETE 403 by header and cookie; normal key and
  login token unchanged; admin creates a read-only key.

### 2. Private addresses on the case detail (backend)
- `InvestigationDetailsSerializer.private_addresses: list[str]`: reporter's address, `Mail.to`, `Mail.reportedBy`,
  lowercased, deduplicated. Test in the same file.

### 3. `mcp-server/` package
- `suspicious_mcp/client.py`: `Client(url, key, ca_bundle)`, `get(path, **params) -> dict`, `ApiError(str)`,
  `check_read_only()`.
- `suspicious_mcp/shape.py`: `clean(text, limit)`, `scrub(text, private)`, `search_result`, `case_result`,
  `campaigns_result`, `campaign_result`.
- `suspicious_mcp/server.py`: `build(client) -> MCPServer`, four tools, `main()`.
- Tests `mcp-server/tests/`: made-up API answers with a body, reporter, recipient and an unknown field, none in any
  output; write-capable key stops the start; redirect and plain http refused; tools through the in-memory client.

### 4. Docs and end to end
- `mcp-server/README.md`, CHANGELOG, backlog, spec status. One run against the dev stack with a throwaway key,
  deleted afterwards.

## Rulings made while planning

- The API gives no recipient, so the detail answer gains `private_addresses` (the design said no other backend change).
- Subjects and titles have **every** address replaced: lists carry no recipient to match against.
- `campaigns/<ref>/` has no shared indicators; `get_campaign` returns members only.
