import { act, StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import InvestigationProvider from './InvestigationProvider'
import useInvestigation from './useInvestigation'

function deferred() {
  let resolve
  const promise = new Promise((resolvePromise) => {
    resolve = resolvePromise
  })
  return { promise, resolve }
}

function createResult(investigationId) {
  return {
    ok: true,
    status: 'success',
    investigationId,
    source: 'OpenSSH',
    events: [],
    alerts: [
      {
        alert_id: `alert-${investigationId}`,
        severity: 'medium',
        rule_id: 'R01',
        rule_name: 'Synthetic deterministic finding',
        evidence_event_ids: [],
      },
    ],
    statistics: {
      eventCount: 0,
      alertCount: 0,
      malformedRecordCount: 0,
    },
    malformedRecords: [],
    timings: { totalMs: 1 },
  }
}

function record(checks, name, passed) {
  checks.push({ name, passed })
}

export async function runInvestigationProviderDevTests() {
  const checks = []
  const requests = new Map([
    ['older request', deferred()],
    ['newer request', deferred()],
    ['replacement request', deferred()],
  ])
  const cleared = []
  const sanitizedSelections = []
  const previewSelections = []
  const listeners = new Set()
  let subscribeCount = 0
  let unsubscribeCount = 0
  let initializeCount = 0
  const engine = {
    getStatus: () => ({
      status: 'idle',
      errorCode: null,
      stage: null,
      completed: 0,
      total: 0,
    }),
    subscribeStatus(listener) {
      subscribeCount += 1
      listeners.add(listener)
      return () => {
        unsubscribeCount += 1
        listeners.delete(listener)
      }
    },
    async initialize() {
      initializeCount += 1
      return { ok: true, status: 'ready' }
    },
    analyzeLogText: ({ text }) => requests.get(text).promise,
    async clearInvestigation(id) {
      cleared.push(id)
      return { ok: true, status: 'cleared', investigationId: id }
    },
    async sanitizeSelectedRecords(id, selection) {
      sanitizedSelections.push({ id, selection })
      return { ok: true, status: 'success', events: [], alerts: [] }
    },
    async previewCloudPayloadLocally(id, alertId) {
      previewSelections.push({ id, alertId })
      return { ok: true, status: 'success', localOnly: true }
    },
  }

  let context
  function Probe() {
    context = useInvestigation()
    return null
  }

  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  const previousActEnvironment = globalThis.IS_REACT_ACT_ENVIRONMENT
  globalThis.IS_REACT_ACT_ENVIRONMENT = true
  try {
    await act(async () => {
      root.render(
        <StrictMode>
          <InvestigationProvider engine={engine}>
            <Probe />
          </InvestigationProvider>
        </StrictMode>,
      )
    })
    record(
      checks,
      'StrictMode subscribes once after its development remount and does not eagerly initialize',
      subscribeCount === 2 &&
        unsubscribeCount === 1 &&
        listeners.size === 1 &&
        initializeCount === 0 &&
        context.runtimeStatus.status === 'idle',
    )

    await act(async () => {
      await context.initializeRuntime()
    })
    record(
      checks,
      'Explicit runtime initialization is callable without duplicate mount initialization',
      initializeCount === 1,
    )

    let older
    let newer
    await act(async () => {
      older = context.analyzeLogText({
        source: 'OpenSSH',
        text: 'older request',
      })
      newer = context.analyzeLogText({
        source: 'Linux',
        text: 'newer request',
      })
      await Promise.resolve()
    })
    await act(async () => {
      requests.get('newer request').resolve(createResult('newer-id'))
      await newer
    })
    await act(async () => {
      requests.get('older request').resolve(createResult('older-id'))
      await older
    })
    record(
      checks,
      'A stale provider response cannot replace a newer investigation',
      context.activeInvestigationId === 'newer-id' &&
        cleared.includes('older-id'),
    )

    await act(async () => {
      record(
        checks,
        'Selected incident state accepts only alert identifiers in the active investigation',
        context.selectIncident('unknown-alert') === false &&
          context.selectIncident('alert-newer-id') === true,
      )
    })
    record(
      checks,
      'The selected incident is shared independently of the current route',
      context.selectedIncident?.alert_id === 'alert-newer-id',
    )

    await act(async () => {
      await context.sanitizeSelectedRecords({
        eventIds: [],
        alertIds: ['alert-newer-id'],
      })
      await context.previewCloudPayloadLocally('alert-newer-id')
    })
    record(
      checks,
      'Privacy operations are scoped to the active investigation and selected alert',
      sanitizedSelections[0]?.id === 'newer-id' &&
        sanitizedSelections[0]?.selection.alertIds[0] === 'alert-newer-id' &&
        previewSelections[0]?.id === 'newer-id' &&
        previewSelections[0]?.alertId === 'alert-newer-id',
    )

    let replacement
    await act(async () => {
      replacement = context.analyzeLogText({
        source: 'Apache',
        text: 'replacement request',
      })
      await Promise.resolve()
    })
    record(
      checks,
      'Starting a replacement investigation resets the selected incident',
      context.selectedIncidentId === null &&
        context.selectedIncident === null &&
        context.activeInvestigationId === null,
    )
    await act(async () => {
      requests.get('replacement request').resolve(
        createResult('replacement-id'),
      )
      await replacement
    })

    await act(async () => {
      await context.clearInvestigation()
    })
    record(
      checks,
      'Explicit clearing removes shared result state and adapter data',
      context.activeInvestigationId === null &&
        context.events.length === 0 &&
        context.alerts.length === 0 &&
        context.selectedIncidentId === null &&
        context.selectedIncident === null &&
        context.statistics === null &&
        cleared.includes('newer-id') &&
        cleared.includes('replacement-id'),
    )
  } finally {
    await act(async () => {
      root.unmount()
    })
    container.remove()
    if (previousActEnvironment === undefined) {
      delete globalThis.IS_REACT_ACT_ENVIRONMENT
    } else {
      globalThis.IS_REACT_ACT_ENVIRONMENT = previousActEnvironment
    }
  }

  const passed = checks.filter((check) => check.passed).length
  return {
    ok: passed === checks.length,
    total: checks.length,
    passed,
    failed: checks.length - passed,
    checks,
  }
}

if (import.meta.env.DEV && !import.meta.env.PROD) {
  window.__veiltraceInvestigationProviderTest =
    runInvestigationProviderDevTests
}
