import { act, useEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { Link, MemoryRouter, Route, Routes } from 'react-router-dom'
import { INFERENCE_SOURCES, OPERATING_MODES, investigateIncident } from '../ai/investigationService'
import InvestigationProvider from '../context/InvestigationProvider'
import useInvestigation from '../context/useInvestigation'
import { securityEngine } from '../security/securityEngine'
import syntheticLog from '../security/fixtures/synthetic-openssh.log?raw'
import ReportsPage from './ReportsPage'
import { simulatedAiResult } from '../reports/reportDevFixtures'

export function ReportTestContext({ onContext }) {
  const context = useInvestigation()
  useEffect(() => { onContext(context) }, [context, onContext])
  return null
}

async function runReportsPageChecks() {
  const checks = []
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  const previousAct = globalThis.IS_REACT_ACT_ENVIRONMENT
  globalThis.IS_REACT_ACT_ENVIRONMENT = true
  let context
  const onContext = (snapshot) => { context = snapshot }
  const record = (name, passed) => checks.push({ name, passed: Boolean(passed) })
  const txt = () => container.textContent
  const findButton = (title) => [...container.querySelectorAll('button')].find((button) => button.textContent.trim() === title)
  const click = (element) => act(async () => element.click())
  const navigate = (to) => click(container.querySelector(`a[href="${to}"]`))

  try {
    await act(async () => root.render(
      <MemoryRouter initialEntries={['/reports']}>
        <InvestigationProvider>
          <ReportTestContext onContext={onContext} />
          <Link to="/">Home</Link><Link to="/reports">Reports</Link>
          <Routes><Route path="/" element={<p>Test home</p>} /><Route path="/reports" element={<ReportsPage />} /></Routes>
        </InvestigationProvider>
      </MemoryRouter>,
    ))
    record('empty reports page', txt().includes('No completed reports'))
    await act(async () => { await context.analyzeLogText({ source: 'OpenSSH', text: syntheticLog }) })
    const originalDataset = context.activeInvestigationId
    const incident = context.alerts[0]
    const evidence = new Set(incident.evidence_event_ids)
    const events = context.events.filter((event) => evidence.has(event.event_id))
    let deterministic
    await act(async () => {
      deterministic = await investigateIncident({
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        incident: { incidentSummary: incident.description, evidence: [], events },
      }, { ruleEngine: securityEngine.createRuleEngine() })
    })
    const save = (result, signal = new AbortController().signal, datasetId = originalDataset) =>
      context.saveCompletedReport({ datasetId, incidentId: incident.alert_id, signal, result })
    const signal = new AbortController().signal
    await act(async () => save(deterministic, signal))
    record('genuine completed Python investigation appears with incident and provenance',
      context.reports.length === 1 && txt().includes(incident.rule_name) && txt().includes('Not AI-generated') &&
      txt().includes('Deterministic Python rule engine') && txt().includes(incident.rule_id))
    await act(async () => save(deterministic, signal))
    await navigate('/')
    await navigate('/reports')
    record('navigation retains exactly one report for the original run', context.reports.length === 1 && !txt().includes('No completed reports'))
    const cancelled = new AbortController()
    cancelled.abort()
    for (const status of ['cancelled', 'blocked', 'invalid_response', 'error']) {
      await act(async () => save({ ...deterministic, ok: false, status }))
      record(`${status} creates no report`, context.reports.length === 1)
    }
    await act(async () => save(deterministic, cancelled.signal))
    record('a late success after cancellation is discarded', context.reports.length === 1)
    await act(async () => save({ ...deterministic, ruleAnalysis: null }))
    record('missing valid report payload is ignored', context.reports.length === 1)

    const hostileText = '<img src=x onerror="window.__veiltraceReportXss = true">'
    await act(async () => save(simulatedAiResult(
      incident.evidence_event_ids[0], INFERENCE_SOURCES.ON_DEVICE,
      `Simulated AI fixture. ${hostileText}`,
    )))
    record('simulated validated on-device report preserves AI provenance',
      context.reports.length === 2 && txt().includes('On-device AI') && txt().includes('Simulated AI fixture'))
    record('untrusted report HTML is visible only as text',
      txt().includes(hostileText) && !container.querySelector('.report-document img'))
    await act(async () => save(simulatedAiResult(
      incident.evidence_event_ids[0], INFERENCE_SOURCES.IN_CLOUD,
      'Simulated AI fixture mentioning 192.0.2.249.',
    )))
    record('simulated cloud report preserves actual cloud provenance', context.reports.length === 3 && txt().includes('Cloud AI'))
    await click(findButton('Prepare export preview'))
    for (let attempt = 0; attempt < 100 && !container.querySelector('.report-error'); attempt += 1) {
      await act(async () => new Promise((resolve) => setTimeout(resolve, 20)))
    }
    record('sensitive free text blocks preview, download and print',
      container.querySelector('.report-error') && !container.querySelector('.report-preview') &&
      !findButton('Download JSON') && !findButton('Print / Save as PDF'))
    await act(async () => save({
      ...deterministic, selectedMode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      status: 'fallback', fallbackReason: 'fetch-error (HTTP 503)',
      attemptedInferenceSource: INFERENCE_SOURCES.IN_CLOUD, attemptedModel: 'simulated-model',
    }))
    record('deterministic fallback preserves attempted source, model and reason',
      context.reports.length === 4 && txt().includes('fetch-error (HTTP 503)') && txt().includes('simulated-model') &&
      txt().includes('Not AI-generated'))

    await click(findButton('Clear report history'))
    record('clear history requires confirmation', container.querySelector('dialog')?.open && context.reports.length === 4)
    await click(findButton('Cancel'))
    record('cancelling clear preserves reports', context.reports.length === 4 && !container.querySelector('dialog'))
    await click(findButton('Clear report history'))
    await click(findButton('Clear reports'))
    record('confirmed clear removes reports and keeps imported evidence',
      context.reports.length === 0 && context.activeInvestigationId === originalDataset && txt().includes('No completed reports'))
    await act(async () => save(deterministic, signal))
    record('clearing history never recreates an already-recorded run', context.reports.length === 0)

    await act(async () => save(deterministic))
    await act(async () => { await context.analyzeLogText({ source: 'OpenSSH', text: syntheticLog }) })
    await act(async () => save(deterministic))
    record('dataset replacement clears history and rejects a stale result',
      context.activeInvestigationId !== originalDataset && context.reports.length === 0 && txt().includes('No completed reports'))
    await act(async () => { await context.clearInvestigation() })
    record('clearing the investigation keeps the reports empty', context.activeInvestigationId === null && context.reports.length === 0)
  } catch (error) {
    record(error.message, false)
  } finally {
    await act(async () => root.unmount())
    container.remove()
    globalThis.IS_REACT_ACT_ENVIRONMENT = previousAct
  }
  return { ok: checks.every(({ passed }) => passed), checks }
}

if (import.meta.env.DEV && !import.meta.env.PROD) {
  window.__veiltraceReportsPageTest = runReportsPageChecks
}
