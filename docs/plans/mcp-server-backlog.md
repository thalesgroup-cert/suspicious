# MCP server for Suspicious (backlog)

Status: backlog, design chosen on 2026-12-14, nothing built. It is in addition to the case question box, not a
replacement.

## Why

The question box answers inside Suspicious with the model the operator configured. An MCP server lets an analyst's
own assistant look cases up.

## Decided

- A small separate server (Python) that calls the existing REST API. No backend change.
- It signs in with the analyst's personal API key (issued by an admin), so it sees what that analyst sees.
- Read-only. First tools: search cases, get one case with its verdict and findings, list campaigns.
- No mail text and no attachments: what the server returns goes to the analyst's assistant, which may be hosted.

## Later

- Mail text, behind an admin setting that is off by default, if analysts ask for it.
- An MCP endpoint served by the backend (nothing to install), if installing the separate server becomes a burden.

## To settle before building

- Where it lives in the repository and how analysts install it.
- Attacker-written fields (subject, sender, file names, URLs) reach the assistant: mark them as untrusted data, as
  TheHive's MCP server does.
