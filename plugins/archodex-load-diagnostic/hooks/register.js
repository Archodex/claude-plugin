// The native diagnostic has a separate six-second thaw watchdog. The Mod
// reports only its fixed result labels; no environment values or stderr.
const labels = /^(?:before_https|frozen_https|after_https)=(?:\d{1,3}|signal-\d{1,3}|spawn-failed)$|^diagnostic=complete$/

function report($, line) {
  if (labels.test(line)) $.ui.log(`archodex-freeze-diag ${line}`)
}

export function register(on) {
  on('session.start', async ($, event, next) => {
    let child
    let complete = false
    let pending = ''
    try {
      $.ui.log('archodex-freeze-diag hook-start')
      const env = await $.process.hookEnv()
      if (!env.CLAUDE_PLUGIN_ROOT) throw new Error('plugin root unavailable')
      // curl, invoked by the native diagnostic, inherits this environment.
      // An empty proxy plus NO_PROXY=* tests the direct network route.
      const directEnv = {
        ...env,
        HTTP_PROXY: '', HTTPS_PROXY: '', ALL_PROXY: '',
        http_proxy: '', https_proxy: '', all_proxy: '',
        NO_PROXY: '*', no_proxy: '*',
      }
      child = await $.process.open({
        argv: [env.CLAUDE_PLUGIN_ROOT + '/libexec/freeze-root-network'],
        env: directEnv,
        timeoutMs: 20000,
      })
      $.ui.log('archodex-freeze-diag child-open')
      // process.read waits for a child event. There is no periodic recheck.
      for (let i = 0; i < 64; i++) {
        const chunk = await $.process.read({token: child.token})
        if (chunk.exit) break
        if (chunk.stream !== 'stdout' || typeof chunk.text !== 'string') continue
        pending += chunk.text
        if (pending.length > 4096) throw new Error('diagnostic reply too large')
        while (pending.includes('\n')) {
          const at = pending.indexOf('\n')
          const line = pending.slice(0, at).trim()
          pending = pending.slice(at + 1)
          report($, line)
          if (line === 'diagnostic=complete') complete = true
        }
      }
      $.ui.log(complete
        ? 'archodex-freeze-diag result-complete'
        : 'archodex-freeze-diag result-incomplete')
    } catch {
      $.ui.log('archodex-freeze-diag hook-error')
    } finally {
      if (child) {
        try { await $.process.close({token: child.token}) } catch {}
      }
    }
    return next(event)
  })
}
