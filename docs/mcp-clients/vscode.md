# Connect VS Code / GitHub Copilot to JoeLog

**Status:** Production pilot succeeded on 2026-12-21 with VS Code 1.151.1 and
Copilot: sign-in, consent, and read-only tool calls worked. That pilot needed a
manually entered client ID because JoeLog rejected two of VS Code's automatic
registration callbacks. With that fix deployed, setup needs only the server URL.
Last documentation check: 2026-12-21.

## Requirements

- A current VS Code installation with Copilot chat/tools and permission to add
  remote MCP servers. Organization policy may restrict this.
- Complete the [JoeLog prerequisites and privacy review](README.md#before-connecting).

## Connect (URL only)

1. Open **Chat: Open Customizations** -> **MCP Servers** and add a server, or
   merge this entry into `~/.copilot/mcp-config.json`:

   ```json
   {
     "mcpServers": {
       "JoeLog": {
         "type": "http",
         "url": "https://www.joelog.com/mcp",
         "tools": ["*"]
       }
     }
   }
   ```

2. Start or restart the server. When prompted, trust it and allow sign-in.
   VS Code registers itself automatically; you do not need a client ID or secret.
3. In the browser, sign in to JoeLog and complete
   [consent](README.md#choose-permissions-in-joelog).
4. Return to VS Code and run the
   [read-only tests](README.md#test-the-connection-without-changing-data).

Do not overwrite other servers when editing the file. `tools: ["*"]` makes tools
visible to Copilot; it does not grant JoeLog permissions or bypass approvals.
Trusting the server, signing in, and approving a tool call are separate steps.

## Troubleshooting

### VS Code asks for a client ID ("Client ID is required")

The **Add Client Registration Details** prompt means automatic registration
failed. Usually, the JoeLog deployment predates support for all VS Code
callbacks, or the operator disabled registration. Ask the operator to deploy the
current release. Do not reuse a client ID from Claude, ChatGPT, or another user.

Until the operator updates JoeLog, cancel the prompt and register a VS Code
client once:

```sh
curl -sS -X POST https://www.joelog.com/oauth/register \
  -H 'Content-Type: application/json' \
  --data '{"client_name":"VS Code Copilot","token_endpoint_auth_method":"none",
    "redirect_uris":["http://127.0.0.1:33418/","https://vscode.dev/redirect"]}'
```

Copy only the returned `client_id`. It is a public identifier, not a secret.
Add it to the server entry as `"oauthClientId": "<client_id>"`, restart the
server, and leave the client secret blank if prompted. Keep the callback URIs
exact, including the trailing `/` after the port.

### Browser shows "invalid authorization request"

The callback URI or client ID sent by VS Code does not match a JoeLog
registration. This happens if a manually registered loopback callback lacks
the trailing slash or an ID belongs to another client. Use the registration
command above to get a new ID, update `oauthClientId`, and retry. When sharing
the URL with support, include only `redirect_uri`; never include `state`,
`code`, or tokens.

### Configuration seems ignored

Copilot reads `~/.copilot/mcp-config.json` on the host where it runs. VS Code's
editor-level `.vscode/mcp.json` uses a different `servers` schema, and its
`oauth.clientId` setting is not passed to the Copilot agent harness. Do not mix
formats. For Remote SSH or containers, edit the file on the remote host.

### A wrong client ID is saved

Remove its saved registration from the **Accounts** menu: **Manage Dynamic
Authentication Providers...** (or **Remove Dynamic Authentication Providers**).
Then remove any stale `oauthClientId`, restart the server, and sign in again.

### Other problems

- **Local callback port unavailable:** close the failed attempt and retry once.
  JoeLog accepts any loopback port for VS Code registrations. Do not change
  firewalls or expose a local listener publicly.
- **Connected but no tools:** enable JoeLog in the chat tool picker, restart the
  server, and start a new chat. Additional permissions require JoeLog consent.
- **Repeated authentication prompts:** report the VS Code version, time, and
  request ID shown. Do not paste a browser cookie or token into configuration.

## Disconnecting

Use [JoeLog-side revocation](README.md#disconnect-and-verify) first, then remove
the server entry. See [shared troubleshooting](README.md#troubleshooting).

Official references:
[configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration),
[adding and using servers](https://code.visualstudio.com/docs/agent-customization/mcp-servers).
