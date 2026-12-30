# Suspicious MCP server

Lets an analyst's assistant look cases and campaigns up in Suspicious. It reads only.

## Get a key

An admin creates it in the Django admin under **API Keys**, with **Read only** ticked. The server refuses to start
with a key that can write. Make it for an analyst's own account, not for a superuser or the feeder account.

## Install

Python 3.11 or newer:

```bash
pipx install ./mcp-server      # from a checkout of this repository
```

## Configure the assistant

Most assistants take an entry like this:

```json
{
  "mcpServers": {
    "suspicious": {
      "command": "suspicious-mcp",
      "env": {
        "SUSPICIOUS_URL": "https://suspicious.example.com",
        "SUSPICIOUS_API_KEY": "the key"
      }
    }
  }
}
```

For a private certificate authority, add `SUSPICIOUS_CA_BUNDLE` with the path of the CA file. Certificate checks
cannot be switched off, and plain `http` is accepted for `localhost` only.

The key sits in that file in clear text: keep the file readable by you only, and give the key a short lifetime.

## Tools

| Tool | Gives |
| --- | --- |
| `search_cases` | Cases matching a text, 20 a page |
| `get_case` | Verdict, score, analyzers, observables and extracted values of one case |
| `list_campaigns` | Recent campaigns |
| `get_campaign` | One campaign and its cases |

## What reaches the assistant

Your assistant may be a hosted service, so what these tools return can leave your network.

- **Never sent:** mail body and headers, attachments, screenshots, analyzer reports, comments, the reporter's note
  and challenge, the AI narration.
- **Removed:** the reporter's address and the mail's recipients (To, Cc, Bcc as far as Suspicious kept them), wherever
  they appear as text, also URL-encoded or inside a bounce address. In subjects, titles and sender names, every
  address is removed.
- **Still sent:** URLs, domains, file names, hashes, IP addresses, subjects, sender addresses and names, and the other
  values extracted from a mail (phone numbers, bank accounts, wallets, message ids, user agents). A person's name, or
  an address hidden by another encoding (base64, for instance), is not recognised.
- `search_cases` also matches the reporter, so someone who already knows an address can learn which cases it reported.

Those values are written by whoever sent the mail. The server marks them as data, but an assistant can still be
talked into things by text it reads: do not let it open the URLs or act on them unasked.

A read-only key still reads what its owner can, mail text and downloads included, if something other than this server
uses it. It is refused the service configuration (which holds other credentials), the profile pages and mail previews.
