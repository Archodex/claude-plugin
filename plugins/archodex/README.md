# Archodex for Claude Code Cloud

Archodex observes Claude Messages, process activity and AWS requests in supported Linux x86_64 Claude Code Cloud
sessions. In [Claude Plugins](https://claude.ai/plugins), choose **Add → Add marketplace → Add from a repository**.
Enter `Archodex/claude-plugin`, sync and add **Archodex**. Select **Connect** and sign in with your invited email
address. The plugin starts a local worker with the session. Ask Claude to query recent activity or filter by process,
service, operation, or time.

## What gets recorded

**Version 0.1.15 includes conversation content and attributed tool activity.** A supported worker records Messages API inputs, system instructions,
assistant outputs, tool arguments and results alongside process and AWS activity. These can include sensitive data,
including secrets pasted into a conversation or printed by a tool. The model profile excludes authentication
headers. It applies the agent's content limits, including truncation of oversized history and omission of inline
binary data. Traces are stored in a bounded local file and can disappear with the environment.

Ask Claude to use `query_activity` with service `anthropic`. For the conversation fields, request
`include_content: true` and limit the number of results. This sends the selected content back to Claude. A query
can itself add new model calls. The worker currently knows the verified Linux x86_64 Claude 2.1.353 executable.
If the build differs, check the worker's readiness before relying on model traces.

This version also observes supported Rustls clients using AWS-LC or ring on Linux x86_64. Coverage depends on
the client's symbols, build and TLS implementation. A very short-lived program can connect before its first
inspection finishes. Only requests recognized by the agent's existing API parsers appear as API spans.

The agent follows the usual Claude session, tool call and process hierarchy. A matched AWS request appears under the
process that made it. The plugin leaves the CLI installation and credential configuration to the task. Protect is off.
Process spans can include command arguments. Avoid putting secrets on command lines.

## Direct export

Export is off by default. **A configured OTLP destination receives conversation content too.** Only use a
destination authorized to hold that data. Ask Claude to “Connect Archodex to Dash0.” Open the secure setup
page, enter your Dash0 OTLP/HTTP endpoint and ingestion-only token, then choose **Test and enable export**. Set a
dataset in Advanced settings if you need to override the token default. Enter tokens only on the Archodex page.
The setup check sends one synthetic trace. Return to Claude and choose **I’m done, continue** if prompted.

In a Limited environment, allow the exact regional Dash0 ingress hostname under Cloud network access.
The setup trace originates at Archodex. It cannot check the worker’s network access.

In a **fresh Cloud task**, ask Claude to use the local `test_export` tool. It sends one synthetic trace from that
worker to the enrolled destination. Follow its trace link or look up the ID under service `archodex-export-check`. For a custom
collector, ask for Archodex OTLP settings and supply an HTTPS endpoint.

Ask Claude to check Archodex export status, pause, resume or disable export, update the Dash0 dataset or rotate
the token. Changes apply to new tasks. End existing tasks to stop their delivery. Disable the plugin to stop
recording in new tasks.
