# Connect VS Code / GitHub Copilot to JoeLog

**Status: Server implemented for opt-in pilots, not yet JoeLog-certified.**
The operator must deploy, migrate, and enable automatic registration first.
The existing Claude registration is not a VS Code registration.
Last documentation check: 2026-11-23.

## Requirements

- A current VS Code installation with Copilot chat/tools and permission to add
  remote MCP servers. Organization policy may restrict this.
- Complete the [JoeLog prerequisites and privacy review](README.md#before-connecting).

## Add the remote server

1. With **Copilot** selected in Chat, open **Chat: Open Customizations** and
   choose **MCP Servers**.
2. Add a server in the user/Copilot Global group.
3. Select **HTTP**, enter `https://www.joelog.com/mcp`, and name it `joelog`.
4. Review the server trust prompt and authenticate when prompted.
5. Complete [JoeLog consent](README.md#choose-permissions-in-joelog) in the browser.
6. Enable JoeLog tools for your chat and run the
   [read-only tests](README.md#test-the-connection-without-changing-data).

When enabled, DCR registers the client automatically; no client secret or
manually supplied bearer token is needed.

### Optional configuration file

Current Copilot uses the native `mcpServers` format. Merge this entry into your
personal `~/.copilot/mcp-config.json` on the host where Copilot runs:

```json
{
  "mcpServers": {
    "joelog": {
      "type": "http",
      "url": "https://www.joelog.com/mcp",
      "tools": ["*"]
    }
  }
}
```

Prefer the UI if you are unsure which host/profile owns the configuration. Do
not overwrite unrelated servers. `tools: ["*"]` makes discovered tools available
to the client; it does not grant JoeLog permissions or bypass approvals.

Older editor-managed configurations use a different `servers` schema, commonly
in `.vscode/mcp.json`. Do not mix formats. For an operator-approved static pilot,
the native field is `oauthClientId`; the older editor equivalent is
`oauth.clientId`. Use only the operator-provided VS Code registration, not
`claude-desktop`. Static-pilot setup is not the self-service path.

## Using and disconnecting

- Choose a tool-enabled/agent chat mode and enable JoeLog in the tool picker.
  Approve the initial read-only calls individually while testing.
- Trusting the server, signing in, and approving a tool are separate decisions.
- If tool availability changes, restart/refresh the MCP server through its
  actions and start a fresh chat. Additional permissions require JoeLog consent.
- Use [JoeLog-side revocation](README.md#disconnect-and-verify) before removing
  the server configuration.

## Troubleshooting

- **Browser returns to an invalid callback:** report the error and VS Code
  version. The operator must support the correct loopback or HTTPS callback;
  you should not edit redirect URLs.
- **Local callback port unavailable:** retry once after closing the failed
  connection. The integration must handle permitted port fallback; do not change
  firewalls or expose a local listener publicly.
- **Remote SSH/container workspace:** configuration and credentials may live on
  a different host. Follow the VS Code remote configuration guidance.
- **Authentication required repeatedly:** report a sanitized error/request ID;
  do not paste a browser cookie or token into configuration.

See [shared troubleshooting](README.md#troubleshooting).

Official references:
[configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration),
[adding and using servers](https://code.visualstudio.com/docs/agent-customization/mcp-servers).
