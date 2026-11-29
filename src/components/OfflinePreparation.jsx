import { useEffect, useState } from 'react'

const supported = import.meta.env.PROD && typeof navigator !== 'undefined' && 'serviceWorker' in navigator
const messages = {
  idle: 'Offline assets not prepared',
  preparing: 'Preparing offline assets',
  ready: 'Offline assets ready',
  offlineReady: 'Offline and ready',
  missing: 'Offline with missing required assets',
  failed: 'Offline preparation failed',
  checking: 'Checking offline assets',
}
const size = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 })

function ask(worker, type, timeout = 5000) {
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel()
    function finish(callback, value) {
      clearTimeout(timer)
      channel.port1.close()
      callback(value)
    }
    const timer = setTimeout(() => finish(reject, new Error('The offline worker did not respond.')), timeout)
    channel.port1.onmessage = ({ data }) => finish(resolve, data)
    try {
      worker.postMessage(type, [channel.port2])
    } catch (error) {
      finish(reject, error)
    }
  })
}

function watchInstallation(worker) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(reject, new Error('Offline preparation timed out.')), 120000)
    function finish(callback, value) {
      clearTimeout(timer)
      worker.removeEventListener('statechange', check)
      callback(value)
    }
    function check() {
      if (worker.state === 'activated') finish(resolve, worker)
      if (worker.state === 'redundant') finish(reject, new Error('Offline preparation failed.'))
    }
    worker.addEventListener('statechange', check)
    check()
  })
}

async function getRunningWorker() {
  const serviceWorkers = navigator.serviceWorker
  const registration = await serviceWorkers.register('/service-worker.js', { updateViaCache: 'none' })
  return serviceWorkers.controller ?? registration.active ?? await watchInstallation(registration.installing ?? registration.waiting)
}

function OfflinePreparation() {
  const [online, setOnline] = useState(() => navigator.onLine)
  const [status, setStatus] = useState({ phase: 'checking' })

  useEffect(() => {
    if (!supported) return
    const workers = navigator.serviceWorker
    let refreshes = 0
    let closed = false

    async function refresh() {
      const version = ++refreshes
      setOnline(navigator.onLine)
      let next = { phase: 'idle' }
      try {
        const controller = workers.controller
        if (controller) {
          const result = await ask(controller, 'VEILTRACE_OFFLINE_STATUS')
          if (result?.ready) next = { phase: 'ready', bytes: result.bytes }
        }
      } catch {
        next = { phase: 'failed' }
      }
      if (!closed && version === refreshes) {
        setStatus((previous) => previous.phase === 'preparing' ? previous : next)
      }
    }

    void refresh()
    if (navigator.onLine) {
      void workers.getRegistration()
        .then((registration) => registration?.update())
        .catch(() => {})
    }
    window.addEventListener('online', refresh)
    window.addEventListener('offline', refresh)
    window.addEventListener('focus', refresh)
    workers.addEventListener('controllerchange', refresh)
    return () => {
      closed = true
      window.removeEventListener('online', refresh)
      window.removeEventListener('offline', refresh)
      window.removeEventListener('focus', refresh)
      workers.removeEventListener('controllerchange', refresh)
    }
  }, [])

  async function prepare() {
    setStatus({ phase: 'preparing' })
    try {
      const worker = await getRunningWorker()
      const result = await ask(worker, 'VEILTRACE_OFFLINE_PREPARE', 120000)
      if (!result?.ready) throw new Error('The static cache is incomplete.')
      setStatus({ phase: 'ready', bytes: result.bytes })
    } catch {
      setStatus({ phase: 'failed' })
    }
  }

  if (!supported) return null

  const phase = online ? status.phase : status.phase === 'ready' ? 'offlineReady'
    : status.phase === 'checking' ? 'checking' : 'missing'
  const canPrepare = online && ['idle', 'failed'].includes(phase)
  return (
    <section className="offline-preparation panel" aria-label="Offline preparation">
      <div role="status">
        <strong>{messages[phase]}</strong>
        {status.phase === 'ready' && <span>{size.format(status.bytes / 1048576)} MiB of static assets</span>}
        {phase === 'idle' && <span>Prepare the app and local Python engine while connected.</span>}
        {phase === 'failed' && <span>Check your connection and available storage, then try again.</span>}
        {phase === 'missing' && <span>Reconnect to prepare or repair required assets.</span>}
      </div>
      {canPrepare && <button className="button button-secondary" type="button" onClick={prepare}>Prepare offline assets</button>}
    </section>
  )
}

export default OfflinePreparation
