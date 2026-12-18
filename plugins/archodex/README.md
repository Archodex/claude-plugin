# Archodex for Claude Code Cloud

Archodex observes Claude Messages, process activity and AWS requests in supported Linux x86_64 Claude Code Cloud
sessions. In [Claude Plugins](https://claude.ai/plugins), choose **Add → Add marketplace → Add from a repository**.
Enter `Archodex/claude-plugin`, sync and add **Archodex**. Select **Connect** and sign in with your invited email
address. The plugin starts a local worker with the session. Ask Claude to query recent activity or filter by process,
service, operation, or time.

## What gets recorded

**Version 0.1.11 adds conversation content.** A supported worker records Messages API inputs, system instructions,
assistant outputs, tool arguments and results alongside process and AWS activity. These can include sensitive data,
including secrets pasted into a conversation or printed by a tool. The model profile excludes authentication
headers. It applies the agent's content limits, including truncation of oversized history and omission of inline
binary data. Traces are stored in a bounded local file and can disappear with the environment.

Ask Claude to use `query_activity` with service `anthropic`. For the conversation fields, request
`include_content: true` and limit the number of results. This sends the selected content back to Claude. A query
can itself add new model calls. The worker currently knows the verified Linux x86_64 Claude 2.1.353 executable.
If the build differs, check the startup tags before relying on model traces.

## Direct export

Export is off by default. **A configured OTLP destination receives conversation content too.** Only use a
destination authorized to hold that data. Ask Claude to open Archodex export settings, then configure your HTTPS
OTLP endpoint and optional ingestion headers in the browser. New workers send the same model spans they record
locally directly to that endpoint. Disable export in the settings and end existing tasks to stop delivery.
Disable the plugin to stop recording in new tasks.

## Installation check

In a new disposable Claude Code Cloud web task, send the exact prompt **Check my Archodex installation.** The test
stages a pinned AWS CLI in temporary storage and sets synthetic AWS credentials for that task. Expect STS to reject
them. Claude should report the observed API operation, HTTP outcome and local trace ID. End this task before using your
own AWS account. Ordinary prompts leave your AWS installation and credentials alone.
