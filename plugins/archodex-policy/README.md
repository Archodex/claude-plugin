# Archodex Policy for Claude Code Cloud

Invite-only development service for disposable Linux x86_64 tasks. This
plugin can block tool network access, including when enrollment fails.
Only add it if you have an invitation to the Archodex policy trial.
Use a dedicated test environment with no production credentials.
Disable it before returning to everyday work. Do not run both Archodex collectors
in a single session.

In Claude Plugins, sync the GitHub marketplace `Archodex/claude-plugin`
and add **Archodex Policy**. The marketplace also offers a separate passive
plugin. Select only the policy plugin for your trial task.

Connect **ArchodexPolicy** to the isolated development workspace and start a new
task with the AWS CLI already installed. Ask Claude to run an STS identity lookup.
You can request changes before taking an action or after a block. Ask Claude
to read the current rules, propose the access needed for the task and explain
why. Review the Dogwood translation, exact rules and requested duration on the
signed-in owner page. Approve or deny with feedback.

In the link experiment, Claude shows a review link and waits up to 45
seconds by default. The link alone grants no access. If the wait ends
first, ask Claude to check that same review after you decide. Native URL
review remains available on request and requires returning to Claude to
continue. Only a verified worker receipt activates a temporary grant.

Temporary rules cover all matching requests in this conversation until the
requested interval from approval expires or the standing policy changes.
Standing prohibitions still apply. A standing approval replaces the entire
workspace policy. To undo a change, ask Claude to submit the previous source
for review. Neither operation requires a failed request.

The initial enforcement client is the AWS CLI v2 using its bundled CPython TLS
extension. Unsupported tool connections can be denied even for public reads.
The guard admits the native Claude process separately and adopts existing
launcher descendants at startup. Pre-existing sockets and independent launchers
remain limitations. A required-inspection event may carry Claude's PID, and
multiple events can come from one connection. Match the operation, host and time
before attributing a block to the CLI. The guard assumes a cooperative workload
and cannot protect against a privileged user who controls the guest.

Local activity includes tool and conversation content. Direct OTLP export stays
off unless configured separately. Do not put secrets in proposals or feedback.
