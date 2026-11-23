# Connect Claude Desktop or Claude web to JoeLog

**Status:** The operator reported a successful Claude Desktop static-client
production pilot on 2026-11-23. Automatic registration is now implemented behind
an opt-in operator flag; real automatic Desktop and separate web pilots remain
pending. Follow the correct setup path below.

This is a remote custom connector, not a local stdio server or a
`claude_desktop_config.json` installation. Claude's hosted remote connectors
connect from Anthropic infrastructure, even when used in Desktop.

## Requirements

- A Claude account with custom connectors enabled. For Team/Enterprise,
  an organization Owner may need to add the connector before members connect.
  Current account limits and policy can differ.
- Complete the [JoeLog prerequisites and privacy review](README.md#before-connecting).

## Add the connector

1. Open Claude's **Connectors** page in Desktop settings or
   [Claude web](https://claude.ai/customize/connectors).
2. Choose **Add -> Add custom connector** (organization Owners may use
   **Organization settings -> Connectors -> Add -> Custom**).
3. Name it **JoeLog** and enter `https://www.joelog.com/mcp`.
4. Choose **Sign in now**, with OAuth client settings below.
5. Complete [JoeLog consent](README.md#choose-permissions-in-joelog).
6. Start a new chat, enable JoeLog in the connector/tool picker, and run the
   [read-only tests](README.md#test-the-connection-without-changing-data).

### Current manually configured pilot

Until automatic registration is deployed:

- Under **OAuth client**, choose **Use your own OAuth client**, sometimes found
  under **Advanced settings**.
- Client ID: `claude-desktop`.
- Client secret: leave blank.
- This requires the operator's existing matching registration with callback
  `https://claude.ai/api/mcp/auth_callback`. End users do not edit the callback.
- Do not use this ID against another JoeLog deployment without its operator's
  confirmation.

The same hosted callback is documented for Claude web, but that is not a
completed JoeLog web acceptance test.

### Opt-in self-service setup

After JoeLog enables DCR, choose **Register automatically** or the automatically
detected dynamic registration option. Do not choose **Claude's published
identity** unless JoeLog has separately released CIMD support. Leave manually
entered OAuth credentials blank.

Existing working static connections should continue to work; switching them to
DCR should not be required. New registrations still require explicit user
consent and do not inherit another connection's permissions.

## Writes, refresh, and disconnect

- Use [optional write access](README.md#optional-write-access) to re-consent
  for **Inventory changes**. The scope is `inventory:write`; there is no
  `inventory_write` tool.
- Start a fresh conversation after reconnecting. If tools remain stale, use any
  available refresh action or remove/re-add the connector after revoking its
  old JoeLog grant.
- Revoke in JoeLog, verify a fresh call fails, and remove/disconnect the
  connector in Claude. See [revocation](README.md#disconnect-and-verify).

## Troubleshooting

- **Works locally but fails in Claude:** the operator must check HTTPS,
  proxy/GeoIP rules and Anthropic's outbound network path. Desktop's remote
  connector does not necessarily originate from your computer.
- **Automatic registration unsupported:** use the explicitly approved static
  pilot until DCR is released; do not remove authentication.
- **Consent stays open:** look for a visible error; report any sanitized CSP
  `form-action` failure without the callback query string.

See [shared troubleshooting](README.md#troubleshooting).

Official references:
[custom connector steps](https://claude.com/docs/connectors/custom/add-unlisted),
[OAuth and registration](https://claude.com/docs/connectors/building/authentication),
[remote connection network behavior](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).
