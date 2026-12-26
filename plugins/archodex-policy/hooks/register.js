let pending
const faultTag = Symbol('archodex-enrollment-fault')

// Only these fixed labels may reach the Mod UI. Never print an exception,
// connector reply, worker stderr, or enrollment material.
function fault(label) {
  const error = new Error('enrollment failed')
  error[faultTag] = label
  return error
}

// One deadline covers the entire enrollment. A timeout rejects the awaited
// step, so no later bind, confirm or worker configuration can run from it.
async function bounded(operation, deadline) {
  const remaining = deadline - Date.now()
  if (remaining <= 0) throw fault('enrollment-deadline')
  let timer
  try {
    return await Promise.race([
      operation,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(fault('enrollment-deadline')), remaining)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

async function receive($, token, deadline, reportProgress = false) {
  let line = ''
  for (let i = 0; i < 32; i++) {
    let chunk
    try { chunk = await bounded($.process.read({token}), deadline) }
    catch (error) {
      if (error?.[faultTag]) throw error
      throw fault('worker-read-failed')
    }
    if (chunk.exit) throw fault('worker-exited')
    if (chunk.stream === 'stderr') {
      // Report only that a chunk arrived, never its content.
      if (reportProgress) {
        try { $.ui.log('Archodex startup probe: stderr piece') } catch {}
      }
      continue
    }
    if (typeof chunk.text !== 'string') throw fault('worker-invalid-reply')
    line += chunk.text
    if (line.length > 65536) throw fault('worker-reply-too-large')
    if (line.includes('\n')) {
      try { return JSON.parse(line.split('\n')[0]) }
      catch { throw fault('worker-invalid-reply') }
    }
  }
  throw fault('worker-incomplete-reply')
}

async function send($, token, value, deadline) {
  await bounded($.process.send({token, text: JSON.stringify(value) + '\n'}), deadline)
}

async function call($, server, name, args, deadline) {
  let result
  try { result = await bounded($.mcp.call(server, name, args), deadline) }
  catch (error) {
    if (error?.[faultTag]) throw error
    throw fault('mcp-call-failed')
  }
  if (result?.isError) throw fault('mcp-error-reply')
  if (typeof result?.content?.[0]?.text !== 'string') {
    throw fault('mcp-empty-reply')
  }
  try { return JSON.parse(result.content[0].text) }
  catch { throw fault('mcp-invalid-reply') }
}

export async function enroll($, budgetMs = 25000) {
  let token
  let stage = 'worker'
  let policy = false
  let enrolled = false
  const policyExtraBudgetMs = 15000
  let deadline = Date.now() + budgetMs
  try {
    const env = await bounded($.process.hookEnv(), deadline)
    if (!env.CLAUDE_PLUGIN_ROOT) throw Error('plugin root unavailable')
    stage = 'worker open'
    const child = await bounded($.process.open({
      argv: [env.CLAUDE_PLUGIN_ROOT + '/libexec/archodex', 'enroll'],
      env,
      timeoutMs: budgetMs + policyExtraBudgetMs + 2000
    }), deadline)
    token = child.token
    stage = 'worker hello'
    const hello = await receive($, token, deadline)
    if (!hello.pub || !hello.box_pub || !hello.activation) throw Error('invalid hello')
    policy = hello.policy === true
    // Protect waits for cgroup activation and native TLS resolution. Passive
    // enrollment keeps its existing 25-second deadline.
    if (policy) deadline += policyExtraBudgetMs
    delete hello.policy
    const names = policy
      ? ['ArchodexPolicy', 'claude.ai ArchodexPolicy', 'plugin:archodex-policy:ArchodexPolicy']
      : ['Archodex', 'claude.ai Archodex', 'plugin:archodex:Archodex']
    stage = 'tool discovery'
    for (const tool of await bounded($.tool.list(), deadline)) {
      if (!tool.mcp || !tool.name.endsWith('__archodex_bind')) continue
      const name = tool.name.slice(5, -15)
      const lower = name.toLowerCase()
      if (policy && !lower.endsWith('archodexpolicy')) continue
      if (!policy && lower.endsWith('archodexpolicy')) continue
      if (lower.includes('archodex') && !names.includes(name)) names.push(name)
    }
    let server
    stage = 'connector'
    for (const name of names) {
      try {
        const connection = await bounded($.mcp.connect(name), deadline)
        if (connection.isConnected) {
          server = connection.server
          break
        }
      } catch (error) {
        if (error?.[faultTag] === 'enrollment-deadline') throw error
      }
    }
    if (!server) throw Error('connector unavailable')
    stage = 'bind'
    const challenge = await call($, server, 'archodex_bind', hello, deadline)
    await send($, token, challenge, deadline)
    stage = 'confirm'
    const proof = await receive($, token, deadline)
    const settings = await call($, server, 'archodex_confirm', proof, deadline)
    await send($, token, settings, deadline)
    stage = 'worker ready'
    if (policy) {
      try { $.ui.log('Archodex startup probe: Configure wait') } catch {}
    }
    // One deadline shows whether the Mod remains responsive while Configure
    // awaits the agent. It reads no state and cannot authorize a request.
    const witness = policy ? setTimeout(() => {
      try { $.ui.log('Archodex startup probe: wait 12s') } catch {}
    }, 12000) : undefined
    let ready
    try { ready = await receive($, token, deadline, policy) }
    finally { if (witness !== undefined) clearTimeout(witness) }
    if (policy) {
      try { $.ui.log('Archodex startup probe: Configure reply') } catch {}
    }
    if (ready.enrolled === true) {
      if (policy) {
        try { $.ui.log('Archodex startup probe: enrolled frame') } catch {}
      }
      enrolled = true
      return true
    }
    const known = [
      'readiness-timeout', 'early-exit', 'startup-failed',
      'agent-sk-msg-init', 'agent-signal-setup', 'agent-runtime-init',
      'agent-environment', 'agent-policy-requirement',
      'agent-kernel-preflight', 'agent-mapping-watch',
      'agent-protect-gate', 'agent-policy-load', 'agent-ruleset-load',
      'agent-protect-prepare', 'agent-protect-start',
      'agent-protect-lock-wait', 'agent-protect-lock-held',
      'agent-bpf-base-attach', 'agent-bpf-base-attached',
      'agent-sk-msg-activate', 'agent-sk-msg-scope',
      'agent-sk-msg-scope-pidfd', 'agent-sk-msg-scope-exe',
      'agent-sk-msg-scope-start', 'agent-sk-msg-scope-group',
      'agent-sk-msg-scope-created', 'agent-sk-msg-scope-ready',
      'agent-sk-msg-actuator', 'agent-sk-msg-self-test',
      'agent-sk-msg-actuator-object-open', 'agent-sk-msg-actuator-object-open-failed',
      'agent-sk-msg-actuator-diagnostic-select', 'agent-sk-msg-actuator-diagnostic-select-failed',
      'agent-sk-msg-actuator-maps-reuse', 'agent-sk-msg-actuator-maps-reuse-failed',
      'agent-sk-msg-actuator-load-ring', 'agent-sk-msg-actuator-load-ring-failed',
      'agent-sk-msg-actuator-load-ring-permission', 'agent-sk-msg-actuator-load-ring-invalid-input',
      'agent-sk-msg-actuator-load-ring-out-of-memory', 'agent-sk-msg-actuator-load-ring-unsupported',
      'agent-sk-msg-actuator-load-ring-other-error',
      'agent-sk-msg-actuator-load-standard', 'agent-sk-msg-actuator-load-standard-failed',
      'agent-sk-msg-actuator-diagnostic-map', 'agent-sk-msg-actuator-diagnostic-map-failed',
      'agent-sk-msg-actuator-sockmap-link', 'agent-sk-msg-actuator-sockmap-link-failed',
      'agent-sk-msg-actuator-ring-fexit-link', 'agent-sk-msg-actuator-ring-fexit-link-failed',
      'agent-sk-msg-actuator-barrier-link', 'agent-sk-msg-actuator-barrier-link-failed',
      'agent-sk-msg-actuator-seed-link', 'agent-sk-msg-actuator-seed-link-failed',
      'agent-sk-msg-actuator-enroll-link', 'agent-sk-msg-actuator-enroll-link-failed',
      'agent-sk-msg-actuator-complete',
      'agent-sk-msg-freeze', 'agent-sk-msg-adopt',
      'agent-sk-msg-sockets', 'agent-registry-start',
      'agent-sk-msg-socket-census', 'agent-sk-msg-socket-member',
      'agent-sk-msg-socket-pidfd-open', 'agent-sk-msg-socket-fd-list',
      'agent-sk-msg-socket-fd-target', 'agent-sk-msg-socket-pidfd-getfd',
      'agent-sk-msg-socket-identity', 'agent-sk-msg-socket-option',
      'agent-sk-msg-socket-peer', 'agent-sk-msg-socket-root',
      'agent-sk-msg-socket-holders', 'agent-sk-msg-holder-proc',
      'agent-sk-msg-holder-entry', 'agent-sk-msg-holder-fd-list',
      'agent-sk-msg-holder-fd-entry', 'agent-sk-msg-holder-target',
      'agent-sk-msg-holder-iterator',
      'agent-sk-msg-holder-timeout',
      'agent-sk-msg-holder-match', 'agent-sk-msg-socket-shutdown',
      'agent-reaper-start', 'agent-runtime-live',
      'agent-passive-start',
      'agent-passive-process-start', 'agent-passive-process-failed',
      'agent-passive-mapping-start', 'agent-passive-mapping-failed',
      'agent-passive-probes-start', 'agent-passive-probes-failed',
      'agent-tls-thread', 'agent-tls-runtime',
      'agent-tls-seed', 'agent-tls-seed-done',
      'agent-tls-load', 'agent-tls-load-fallback',
      'agent-tls-attach', 'agent-tls-image', 'agent-tls-resolved',
      'agent-tls-resolve-failed', 'agent-tls-image-exit',
      'agent-tls-image-timeout-under-2s',
      'agent-tls-image-timeout-2-to-5s',
      'agent-tls-image-timeout-over-5s', 'agent-tls-uprobes',
      'agent-tls-protect-map', 'agent-tls-records', 'agent-tls-ring',
      'agent-tls-async-fd',
      'agent-native-admit',
      'agent-ready-handshake',
      'configure-refused', 'coordinator-unavailable',
      'capture-setup-failed', 'capture-launch-failed',
      'capture-boundary-failed', 'capture-configure-failed',
      'readiness-channel-failed', 'coordinator-channel-failed',
      'coordinator-policy-failed', 'coordinator-boundary-failed',
      'coordinator-notify-failed',
    ]
    throw fault(known.includes(ready.failure) ? ready.failure : 'worker-refused')
  } catch (error) {
    // The enforcement build also refuses tool execution until ready.
    const detail = error?.[faultTag] ? ' (' + error[faultTag] + ')' : ''
    try { $.ui.log('Archodex enrollment failed at ' + stage + detail) } catch {}
    return false
  } finally {
    // Diagnostic Policy build: keep the helper's process tree alive after a
    // failed enrollment until this bounded Cloud task ends. A 12-second
    // witness will show whether process.close erased its descendants.
    if (token && (!policy || enrolled)) {
      try { await bounded($.process.close({token}), Date.now() + 2000) } catch {}
    }
  }
}

async function retryIfNeeded($) {
  const previous = pending
  if (!previous) {
    pending = enroll($)
  } else if (!(await previous) && pending === previous) {
    pending = enroll($)
  }
  return pending
}

function reviewUrlFromResult(reply) {
  if (!reply || reply.deny || reply.isError) return
  const candidates = [reply.text, reply.result?.text]
  for (const block of Array.isArray(reply.result?.content) ? reply.result.content : []) {
    if (block?.type === 'text') candidates.push(block.text)
  }
  for (const text of candidates) {
    if (typeof text !== 'string') continue
    let data
    try { data = JSON.parse(text) } catch { continue }
    if (typeof data?.review_url !== 'string') continue
    try {
      const url = new URL(data.review_url)
      if (url.protocol === 'https:' && url.pathname === '/review' && url.searchParams.has('ticket')) {
        return data.review_url
      }
    } catch {}
  }
}

export function register(on) {
  on('session.start', async ($, event, next) => {
    pending = enroll($)
    await pending
    try { $.ui.log('Archodex startup probe: session continue') } catch {}
    return next(event)
  })
  // This precedes the fail-closed UserPromptSubmit command hook. A failed
  // session.start attempt cannot wait for Bash: that hook blocks Bash first.
  on('prompt.submit', async ($, event, next) => {
    await retryIfNeeded($)
    try { $.ui.log('Archodex startup probe: prompt continue') } catch {}
    return next(event)
  })
  // $.mcp.call can itself cause a tool event. Never wait on our own enrollment.
  on('tool.call', {tool: 'Bash'}, async ($, event, next) => {
    await retryIfNeeded($)
    return next(event)
  })
  // The review URL is only a locator. The signed-in owner decision and
  // verified local receipt remain the authority for a policy change.
  on('tool.run', async ($, event, next) => {
    const result = await next(event)
    if (typeof event.tool !== 'string' ||
        !/^mcp__.*archodexpolicy__archodex_review$/i.test(event.tool)) return result
    const url = reviewUrlFromResult(result)
    if (url) {
      try { $.ui.log('Review Archodex policy request: ' + url) } catch {}
    }
    return result
  })
}
