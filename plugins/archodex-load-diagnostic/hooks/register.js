export function register(on) {
  on('session.start', async ($, event, next) => {
    const start = Date.now()
    const childLog = '/tmp/archodex-mod-probe-child'
    const child = await $.process.open({
      argv: ['/bin/sh', '-c',
        'echo child-start > "$1"; sleep 5; echo child-5 >> "$1"; echo first-tick >&2; sleep 7; echo child-12 >> "$1"; echo second-tick >&2; sleep 3; echo child-15 >> "$1"; echo final-reply',
        'archodex-probe', childLog],
      timeoutMs: 20000,
    })
    let final = false
    try {
      for (let i = 0; i < 5; i++) {
        $.ui.log(`mod-read-probe before-read-${i + 1} ${Date.now() - start}ms`)
        let chunk
        try {
          chunk = await $.process.read({token: child.token})
        } catch (error) {
          const kind = /timeout|timed out|deadline/i.test(String(error))
            ? 'timeout' : 'rejected'
          $.ui.log(`mod-read-probe read-${i + 1}-${kind} ${Date.now() - start}ms`)
          throw error
        }
        $.ui.log(`mod-read-probe ${chunk.stream ?? 'exit'} ${Date.now() - start}ms`)
        if (chunk.stream === 'stdout' && chunk.text?.includes('final-reply')) {
          final = true
          break
        }
      }
    } finally {
      $.ui.log(`mod-read-probe before-close ${Date.now() - start}ms`)
      try { await $.process.close({token: child.token}) } catch {}
      $.ui.log(`mod-read-probe after-close ${Date.now() - start}ms`)
    }
    if (!final) throw new Error('mod-read-probe did not receive final stdout')
    $.ui.log('mod-read-probe complete')
    return next(event)
  })
}
