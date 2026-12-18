# Archodex for Claude Code Cloud

Archodex observes Claude Messages, process activity and AWS requests in supported Linux x86_64 Claude Code Cloud
sessions. In [Claude Plugins](https://claude.ai/plugins), choose **Add → Add marketplace → Add from a repository**.
Enter `Archodex/claude-plugin`, sync and add **Archodex**. Select **Connect** and sign in with your invited email
address. The plugin starts a local worker with the session. Ask Claude to query recent activity or filter by process,
service, operation, or time.

Activity is stored in a bounded local trace file and can disappear with the Cloud environment. The query tool returns
selected activity metadata to Claude. Raw prompts, command arguments, request bodies, headers, and credentials are
excluded. Observed identities and outcomes are reported when available. Unobserved identities remain unknown.

Export is off by default. Ask Claude to open Archodex export settings to configure an HTTPS OTLP destination and
optional headers. The worker obtains settings on its next activation and sends new traces directly to that destination.
Disable export in the settings or disable the plugin to stop collection in future sessions.

## Claude Messages

Ask Claude to query Archodex activity with service `anthropic`. On supported Linux x86_64 builds the plugin attaches at
startup and checks again before the prompt. The local results include the Messages route template, response status,
process ID, prompt and request numbers. A response status marks the start of a response. The Stop hook indicates that
Claude finished replying. The query itself can add a new model request.

This preview recognizes the verified Claude Code 2.1.353 runtime. Check `status.messages` for probe availability. An
unsupported runtime leaves process and AWS observation available. Model request metadata stays local, including when
process and AWS export is enabled. No conversation text or thread identifiers are recorded.

## Installation check

In a new disposable Claude Code Cloud web task, send the exact prompt **Check my Archodex installation.** The test
stages a pinned AWS CLI in temporary storage and sets synthetic AWS credentials for that task. Expect STS to reject
them. Claude should report the observed API operation, HTTP outcome and local trace ID. End this task before using your
own AWS account. Ordinary prompts leave your AWS installation and credentials alone.
