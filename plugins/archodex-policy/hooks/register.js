let pending, retried = false

async function receive($, token) {
  let line = ''
  for (let i = 0; i < 32; i++) {
    const chunk = await $.process.read({token})
    if (chunk.exit) throw Error('worker exited')
    if (chunk.stream === 'stderr') continue
    line += chunk.text
    if (line.length > 65536) throw Error('worker response too large')
    if (line.includes('\n')) return JSON.parse(line.split('\n')[0])
  }
  throw Error('incomplete worker response')
}

async function send($, token, value) {
  await $.process.send({token, text: JSON.stringify(value) + '\n'})
}

async function call($, server, name, args) {
  const result = await $.mcp.call(server, name, args)
  if (result.isError) throw Error('connector call failed')
  return JSON.parse(result.content[0].text)
}

async function enroll($) {
  let token
  try {
    const env = await $.process.hookEnv()
    if (!env.CLAUDE_PLUGIN_ROOT) return false
    const child = await $.process.open({
      argv: [env.CLAUDE_PLUGIN_ROOT + '/libexec/archodex', 'enroll'],
      env,
      timeoutMs: 120000
    })
    token = child.token
    const hello = await receive($, token)
    if (!hello.pub || !hello.box_pub || !hello.activation) return false
    const policy = hello.policy === true
    delete hello.policy
    const names = policy
      ? ['ArchodexPolicy', 'claude.ai ArchodexPolicy', 'plugin:archodex-policy:ArchodexPolicy']
      : ['Archodex', 'claude.ai Archodex', 'plugin:archodex:Archodex']
    for (const tool of await $.tool.list()) {
      if (!tool.mcp || !tool.name.endsWith('__archodex_bind')) continue
      const name = tool.name.slice(5, -15)
      const lower = name.toLowerCase()
      if (policy && !lower.endsWith('archodexpolicy')) continue
      if (!policy && lower.endsWith('archodexpolicy')) continue
      if (lower.includes('archodex') && !names.includes(name)) names.push(name)
    }
    let server
    for (const name of names) {
      try {
        const connection = await $.mcp.connect(name)
        if (connection.isConnected) {
          server = connection.server
          break
        }
      } catch {}
    }
    if (!server) return false
    const challenge = await call($, server, 'archodex_bind', hello)
    await send($, token, challenge)
    const proof = await receive($, token)
    const settings = await call($, server, 'archodex_confirm', proof)
    await send($, token, settings)
    return Boolean((await receive($, token)).enrolled)
  } catch {
    // The enforcement build also refuses tool execution until ready.
    return false
  } finally {
    if (token) {
      try { await $.process.close({token}) } catch {}
    }
  }
}

export function register(on) {
  on('session.start', async ($, event, next) => {
    retried = false
    pending = enroll($)
    await pending
    return next(event)
  })
  // $.mcp.call can itself cause a tool event. Never wait on our own enrollment.
  on('tool.call', {tool: 'Bash'}, async ($, event, next) => {
    if (pending && !(await pending) && !retried) {
      retried = true
      pending = enroll($)
      await pending
    }
    return next(event)
  })
}
