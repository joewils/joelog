# Connect ChatGPT to JoeLog

**Status: Server implemented for opt-in pilots, not yet JoeLog-certified.**
The operator must deploy, migrate, and enable DCR, and a real ChatGPT pilot must
pass before this connection is certified.
Last documentation check: 2026-11-23.

This guide covers a custom remote MCP connection in ChatGPT, not GPT Actions,
an OpenAI API integration, or a published directory listing.

## Requirements

- A ChatGPT account/workspace that permits custom MCP apps/plugins. Features,
  menu labels, plan availability, and administrator approvals can vary.
- Complete the [JoeLog prerequisites and privacy review](README.md#before-connecting).
- If custom MCP setup is unavailable, ask your workspace administrator and check
  current OpenAI documentation. An OpenAI API key does not enable that UI.

## Add JoeLog

Current OpenAI documentation uses **Plugins -> Add custom MCP server**. Some
accounts may still present the equivalent flow under Apps or developer settings.
Follow the current official setup page if labels differ.

1. Open [ChatGPT Plugins](https://chatgpt.com/plugins).
2. Choose the plus button, then **Add custom MCP server**.
3. Enter the name **JoeLog** and a description such as "My private collection
   records."
4. Choose a public remote connection and enter
   `https://www.joelog.com/mcp`.
5. Choose **OAuth**. Select automatic/dynamic client registration if offered.
   The enabled server supplies registration metadata; no user-created client
   ID, client secret, API key, or copied token is required.
6. Review the risk warning and create the custom connection/plugin.
7. Connect/sign in when prompted and complete
   [JoeLog consent](README.md#choose-permissions-in-joelog).
8. Review the discovered tools. Start a new conversation and use `@` to select
   JoeLog, or enable it using your account's app/tool selector.
9. Run the [read-only tests](README.md#test-the-connection-without-changing-data).

Do not select "no authentication" to work around a sign-in error. If setup asks
for credentials that this guide does not provide, stop and report the mismatch.
Never reuse the Claude client's callback or client ID.

## Refresh, writes, and disconnect

- After a server tool/schema update, open the custom connection and choose
  **Refresh**, inspect the updated tools, and start a new conversation.
- For writes, follow [optional write access](README.md#optional-write-access).
  Check granted scopes first; do not rely on a "Connected" badge or the presence
  of a write tool alone.
- Revoke the grant in JoeLog, then disconnect/remove the custom connection in
  ChatGPT. See [revocation verification](README.md#disconnect-and-verify).

## Troubleshooting

- **No custom MCP option:** check account/workspace eligibility and permissions.
  JoeLog cannot bypass an administrator's app policy.
- **Callback/issuer mismatch:** report the safe error and connection stage.
  Callback values are determined by ChatGPT; do not rewrite them.
- **Tools missing after enablement:** refresh metadata and start a new
  conversation. A client approval dialog cannot add missing JoeLog permissions.
- **Unexpected request for a broad data read:** decline it. Repeat the test
  prompt with the desired test collection and minimal output.

See [shared troubleshooting](README.md#troubleshooting).

Official references:
[connect and test](https://developers.openai.com/plugins/deploy/connect-chatgpt),
[OAuth requirements](https://developers.openai.com/plugins/build/auth).
