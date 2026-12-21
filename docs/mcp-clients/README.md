# Connect an AI client to JoeLog

Last checked: 2026-11-23.

**Availability:** Server-side automatic OAuth registration is implemented behind
the operator's opt-in DCR flag. This is not a production deployment or vendor
certification. Claude Desktop's manually configured OAuth connection has a
user-reported successful production pilot; new automatic connections in every
client and Claude web still need real-client acceptance testing. Consumer Gemini
remains compatibility-gated, especially for refresh tokens.

In the app sidebar, open **MCP** for the connection overview and each client's
setup guide. Help remains available even when MCP connections are disabled.

| Your client | Setup guide | JoeLog status |
| --- | --- | --- |
| VS Code with Copilot | [VS Code](vscode.md) | Production pilot successful 2026-12-21; URL-only setup after the callback fix is deployed |
| ChatGPT | [ChatGPT](chatgpt.md) | Server ready for opt-in pilot; account/workspace eligibility and testing pending |
| Consumer Gemini app | [Gemini](gemini.md) | Callback profile implemented; account eligibility and token compatibility gates remain |
| Claude Desktop or web | [Claude](claude.md) | Desktop static pilot reported successful; automatic onboarding and web pilot pending |

## Before connecting

- Have an active JoeLog account, verified email, and access to a collection.
  Be ready to enter your password and, if enabled, your current MFA code.
- Use a dedicated test collection with fictional, non-regulated data first.
- Review your AI provider's privacy, retention, training, and workspace settings.
  Tool results can be sent to that provider and retained in your conversation.
  Disconnecting does not erase previously shared results or transcripts.
- Do not share passwords, MFA codes, tokens, private keys, or the JoeLog
  environment file in chat. Sign in only on the real JoeLog website.
- JoeLog is not approved ATF-compliant recordkeeping. Connecting an AI client
  does not change that status. Sensitive forms are not part of this pilot.

## Server details

For the hosted JoeLog service:

```text
Server name: JoeLog
Server URL:  https://www.joelog.com/mcp
Transport:   Streamable HTTP
Sign-in:     OAuth through JoeLog
```

Use the full `/mcp` path, not the homepage, an administration host, or
`/oauth/authorize`. Self-hosted users must use their operator's canonical HTTPS
URL. You do not need database credentials or local server software.

## Choose permissions in JoeLog

After adding the connection, the provider opens JoeLog in your browser:

1. Sign in and verify the requesting client and callback destination.
2. Select only your test collection.
3. Start with **Account identity** (`identity:read`), **Collection access**
   (`organizations:read`), and **Inventory reads** (`inventory:read`).
4. Confirm your identity and choose **Authorize selected access**.
5. Return to the client and enable JoeLog for the conversation.

Unselected collections are not accessible through that connection, even if you
can open them on the website. Consent does not override your role or plan.

## Test the connection without changing data

Paste this into a new conversation with JoeLog enabled:

> Use JoeLog to make fresh `current_access` and `list_organizations` tool calls.
> Report whether both succeeded, the granted scope names, and the number of
> accessible collections. Do not repeat private collection details, fetch
> inventory, or make changes. Do not substitute an earlier answer for a tool call.

Then, using the test collection returned by the tool:

> Call `get_organization` and `dashboard_stats` for my selected test collection
> using its explicit organization ID and the discovered schemas. Summarize
> success and counts only. Do not make changes.

Expected: actual successful tool calls and website-consistent counts. A
"Connected" badge alone does not establish that tool calls work.

## Optional write access

Writes require both operator enablement and your explicit consent. Reconnect
and authorize **Inventory changes** only for your test collection; an existing
read-only connection does not acquire extra permissions automatically.

`inventory:write` is a scope, not an `inventory_write` tool. Check:

> Call `current_access`. Report `mutations_enabled` and whether the granted
> `scopes` contains `inventory:write`, not just `supported_scopes`. Do not modify
> any records.

Only after that succeeds should you review and approve a specific test change.
Do not ask an AI to create, dispose, correct, or bulk-edit production records as
a connectivity test. Provider approval dialogs do not replace JoeLog's own
confirmation, version, or idempotency requirements.

## Disconnect and verify

1. Open [Connected clients in JoeLog](https://www.joelog.com/account/connections).
2. Revoke the particular connection; use revoke-all only if that is your intent.
3. Ask the client for a fresh `current_access` call without reconnecting.
4. Expect an authentication failure or reconnect request, not fresh account data.
5. Remove or disconnect the entry in the AI client as well.

Client-side removal may not notify JoeLog. JoeLog-side revocation is the
authoritative way to stop future access. Other clients' grants should remain
usable when you revoke just one connection. Connections currently expire after
30 days; access-token refresh does not extend that absolute grant lifetime.

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| Custom connection option missing | Check the vendor guide, account/region eligibility, and workspace administrator policy. JoeLog cannot enable a vendor feature for your account. |
| Registration unsupported or unknown client | The new binary is not deployed, registration is disabled, or this client's callback/authentication method is unsupported. Only public clients explicitly requesting method `none` with PKCE S256 are accepted. Contact the operator; do not bypass OAuth. |
| Consent reloads without completing | Look for a visible error; request only needed scopes and collections. A browser `form-action` error needs the operator's callback/CSP fix and a fresh connection attempt. |
| Invalid redirect or PKCE | Report client/version and sanitized error. Do not modify callback URLs or disable PKCE. |
| Connected but no tools | Enable JoeLog for this conversation, refresh the tool list, and start a new conversation. |
| Writes unavailable | Check actual granted scopes and `mutations_enabled`, re-consent if needed, and refresh tools. There is no `inventory_write` tool. |
| Permission denied for a collection | Ensure the collection was selected during consent and your current role/plan allows the operation. |
| Reconnect needed after time passes | The grant may have expired or been revoked. Sign in again; report repeated immediate refresh failures. |
| Rate limited | Wait for the retry interval; do not continuously retry or open many connections. |

When requesting support, include client/version, date/time, tool name, safe error
code/message, HTTP status, and request ID if shown. Never include full OAuth
callback URLs/query strings, codes, authorization headers, cookies, tokens,
request bodies, environment files, or private record contents.
