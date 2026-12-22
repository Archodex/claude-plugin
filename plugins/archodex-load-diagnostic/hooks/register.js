export function register(on) {
  on('session.start', async ($, event, next) => {
    const start = Date.now()
    const child = await $.process.open({
      argv: ['/bin/sh', '-c', 'sleep 5; echo first-tick >&2; sleep 7; echo second-tick >&2; sleep 3; echo final-reply'],
      timeoutMs: 20000,
    })
    let final = false
    try {
      for (let i = 0; i < 5; i++) {
        const chunk = await $.process.read({token: child.token})
        $.ui.log(`mod-read-probe ${chunk.stream ?? 'exit'} ${Date.now() - start}ms`)
        if (chunk.stream === 'stdout' && chunk.text?.includes('final-reply')) {
          final = true
          break
        }
      }
    } finally {
      try { await $.process.close({token: child.token}) } catch {}
    }
    if (!final) throw new Error('mod-read-probe did not receive final stdout')
    $.ui.log('mod-read-probe complete')
    return next(event)
  })
}
