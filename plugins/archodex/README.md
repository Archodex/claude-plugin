# Archodex for Claude Code Cloud

Archodex observes process activity and AWS requests in supported Linux x86_64
Claude Code Cloud sessions. In [Claude Plugins](https://claude.ai/plugins), choose **Add → Add marketplace → Add from a repository**. Enter
`Archodex/claude-plugin`, sync and add **Archodex**. Select **Connect** and sign in with your invited email address. The plugin starts a local
worker with the session. Ask Claude to query recent activity or filter by
process, service, operation, or time.

Activity is stored in a bounded local trace file and can disappear with the
Cloud environment. The query tool returns selected activity metadata to
Claude. Raw prompts, command arguments, request bodies, headers, and
credentials are excluded. Observed identities and outcomes are reported when
available. Unobserved identities remain unknown.

Export is off by default. Ask Claude to open Archodex export settings to
configure an HTTPS OTLP destination and optional headers. The worker obtains
settings on its next activation and sends new traces directly to that
destination. Disable export in the settings or disable the plugin to stop
collection in future sessions.

## Installation check

In a new disposable Claude Code Cloud web task, send the exact prompt
**Check my Archodex installation.** The test stages a pinned AWS CLI in
temporary storage and sets synthetic AWS credentials for that task. Expect
STS to reject them. Claude should report the observed API operation, HTTP
outcome and local trace ID. End this task before using your own AWS account.
Ordinary prompts leave your AWS installation and credentials alone.
