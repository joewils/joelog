# Connect the consumer Gemini app to JoeLog

**Status: Server callback profile implemented; compatibility-gated and not yet
JoeLog-certified.** Google documents custom MCP apps, but JoeLog's token/refresh
interoperability still requires a real pilot. Operators must not claim Gemini
support until registration, PKCE, resource binding, authentication method, and
two rotating refresh cycles pass.
Last documentation check: 2026-11-23.

This guide is for the consumer Gemini app at `gemini.google.com` and its mobile
app. It is not a Gemini CLI, Gemini Enterprise, or Gemini API guide.

## Eligibility

Google's current custom-app help page requires:

- Age 18 or older and located in the United States.
- A personal Google Account, not a work or school account.
- Gemini History turned on.
- English; custom apps are currently documented as English-only.

You add a custom app in the **web app**. Once connected, Google says it is
available in both web and mobile. Eligibility and availability can change;
check the [official requirements](https://support.google.com/gemini/answer/17209137?co=GENIE.Platform%3DDesktop&hl=en).

Review the privacy implications of History and your Google settings before
proceeding. Do not enable a setting you are uncomfortable with just to run a
test. Also complete the [JoeLog privacy review](README.md#before-connecting).

## Add JoeLog after its Gemini rollout is enabled

1. On a computer, open [Gemini Connected Apps](https://gemini.google.com/apps)
   using your eligible personal account.
2. Find **Custom apps** and choose **Add a custom app**, or the field inviting
   you to add a custom app link.
3. Enter `https://www.joelog.com/mcp` and follow the connection prompts.
4. Sign in on the JoeLog website when prompted and complete
   [minimal read-only consent](README.md#choose-permissions-in-joelog).
5. Return to Gemini. In a new conversation, type `@` and select JoeLog to ensure
   Gemini uses the app.
6. Run the [read-only tests](README.md#test-the-connection-without-changing-data).
7. Only after web succeeds, repeat the read-only test in the mobile app with
   the same account.

No client secret, Google Cloud project, API key, or Gemini CLI installation is
required by this end-user path. If your account asks you to provision
these, stop: it is not the tested consumer setup.

## Writes and repeated sign-in

Google currently documents manual confirmation for custom-app writes. Read the
proposed action before approving it, and follow JoeLog's
[write-access instructions](README.md#optional-write-access). Google confirmation
does not replace JoeLog's permission or consequential-operation requirements.

JoeLog must first validate Gemini's access-token refresh behavior. If a connection
works initially but repeatedly asks you to relink shortly afterward, report the
time and safe error. Do not copy tokens or ask an operator to disable rotation,
PKCE, or resource validation as a workaround.

## Disconnect

Revoke the connection in [JoeLog Connected clients](https://www.joelog.com/account/connections)
and verify a fresh call fails.

Then return to [Gemini Connected Apps](https://gemini.google.com/apps), select
JoeLog, and unlink/disconnect or remove it. Google also provides linked-app
management in your Google Account. Removing an app or revoking a grant does not
erase previously shared conversation data.

## Troubleshooting

- **Custom apps missing:** check the eligibility list, History setting, language,
  account type, and Google's current rollout. Do not switch to Enterprise/CLI
  instructions and assume they apply.
- **Registration/linking failure:** JoeLog may not yet have released the Gemini
  path. Report the stage and sanitized error.
- **Need detailed diagnostics:** use Google's Developer Mode only with a test
  collection; its telemetry can contain full tool arguments and results.
  Do not export production payloads or credentials to a support chat.

See [shared troubleshooting](README.md#troubleshooting).

Official references:
[consumer setup and risks](https://support.google.com/gemini/answer/17209137?co=GENIE.Platform%3DDesktop&hl=en),
[Developer Mode](https://developers.google.com/connected-apps/mcp/dev-mode),
[operator OAuth requirements](https://developers.google.com/connected-apps/mcp/oauth).
