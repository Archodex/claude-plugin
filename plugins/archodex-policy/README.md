# Archodex Policy for Claude Code Cloud

Invite-only development service for disposable Linux x86_64 tasks. This plugin can block tool network access, including
when enrollment fails. Only add it if you have an invitation to the Archodex policy trial. Use a dedicated test
environment with no production credentials. Disable it before returning to everyday work. Do not run both Archodex
collectors in a single session.

In Claude Plugins, sync the GitHub marketplace `Archodex/claude-plugin` and add **Archodex Policy**. The marketplace
also offers a separate passive plugin. Select only the policy plugin for your trial task.

Connect **ArchodexPolicy** to the isolated development workspace. New workspaces permit the verified agent’s model
requests. Child processes need their own permission. If you have the earlier public-only policy, sign in and
[review model access](https://policy-mcp.chase.dev.servicearch.com/review/models) before starting a task.
You can restore the public-only policy on the same page. Custom policies are left unchanged.

Start a new task with the AWS CLI already
installed. Ask Claude to run an STS identity lookup. You can request changes before taking an action or after a block.
Ask Claude to read the current rules, propose the access needed for the task and explain why.

## Review a request

Open the link Claude shows in the conversation. Sign in to Archodex if prompted. Compare the English translation, exact
Dogwood rules and requested duration. Choose **Approve** or **Deny** and optionally give Claude feedback. Claude waits
45 seconds by default and continues automatically when the worker verifies your decision. Only a verified receipt
activates a temporary grant.

- If Claude omits the link, ask it to reopen the same review.
- If the wait ends first, finish the review, then ask Claude to check the decision on that same request.
- If you prefer Claude’s native review card, ask for native mode. After deciding, click **I’m done, continue** in
  Claude.

The link grants no access by itself. Keep the signed-in reviewer’s browser and email separate from the requesting agent.

## Scope and limitations

Temporary rules cover all matching requests in this conversation until the requested interval from approval expires or
the standing policy changes. Standing prohibitions still apply. A standing approval replaces the entire workspace
policy. To undo a change, ask Claude to submit the previous source for review. Neither operation requires a failed
request.

Protect inspects bounded HTTP/1.1 requests when it can instrument the TLS runtime and bind the request to its socket.
The experimental SK_MSG backend uses the same Linux agent as passive capture. Runtime coverage is still under test.
Policies can match HTTP methods and destinations directly or use catalog-backed IAM actions such as
`aws:s3:ListAllMyBuckets`. A service grant needs evidence for every applicable action and target.
A grant for one S3 object cannot authorize another. Unsupported connections
can fail before TLS, and a successful connection alone gives no assurance of policy coverage. Existing sockets, independent
launchers and privileged users who control the guest are outside the protection this trial offers.

After Bash runs, Archodex can tell Claude about a denial even when the command masked its exit status. The notice
requires an exact session and tool match using the Linux agent’s process attribution. It includes the tool use ID and
block ID for follow-up. Missing or ambiguous evidence produces no automatic message. Unrelated connections from
Claude can still appear in local activity. One connection can generate several denials.

Local activity includes tool and conversation content. Direct OTLP export stays off unless configured separately. Do not
put secrets in proposals or feedback.
