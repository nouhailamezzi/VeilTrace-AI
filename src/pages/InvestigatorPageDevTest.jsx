import { CLOUD_SUMMARY_EVIDENCE_ID } from '../ai/prompts.js'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import {
  createInvestigationService,
  INFERENCE_SOURCES,
  OPERATING_MODES,
} from '../ai/investigationService.js'
import { routeInference } from '../ai/hybridRouter.js'
import InvestigationProvider from '../context/InvestigationProvider'
import useInvestigation from '../context/useInvestigation'
import { createSyntheticCloudSnapshot } from '../security/securityDevTestHelpers.js'
import InvestigatorPage from './InvestigatorPage'

function record(checks, name, passed) {
  checks.push({ name, passed })
}

function deferred() {
  let resolve
  const promise = new Promise((resolvePromise) => {
    resolve = resolvePromise
  })
  return { promise, resolve }
}

function makeTriage(evidenceId) {
  return JSON.stringify({
    summary: 'Repeated attempts were observed.',
    riskLevel: 'low',
    explanation: 'The selected evidence shows repeated failure.',
    recommendation: 'Review the local access policy.',
    evidenceIds: [evidenceId],
  })
}

function makeReport(evidenceId) {
  return JSON.stringify({
    incidentSummary: 'Synthetic repeated authentication failures.',
    riskAssessment: {
      level: 'medium',
      rationale: 'Synthetic evidence shows repeated failures.',
      evidenceReferences: [evidenceId],
    },
    observedFacts: [
      {
        statement: 'Repeated authentication failures were recorded.',
        evidenceReferences: [evidenceId],
      },
    ],
    possibleExplanations: [
      {
        hypothesis: 'The activity may be automated probing.',
        evidenceReferences: [evidenceId],
      },
    ],
    evidenceReferences: [evidenceId],
    relevantVulnerabilities: [],
    recommendedDefensiveActions: [
      {
        action: 'Review authentication controls.',
        evidenceReferences: [evidenceId],
      },
    ],
    limitationsAndUncertainty: [
      'This synthetic assessment is limited to supplied evidence.',
    ],
  })
}

function createFixture(snapshot, secondIncident = false) {
  const references = snapshot.localEvidenceReferences
  const alert = {
    alert_id: references.alertId,
    rule_id: 'R01',
    rule_name: 'Synthetic failed-login finding',
    severity: 'high',
    category: 'security',
    source: 'OpenSSH',
    description: 'Repeated synthetic authentication failures.',
    recommended_action: 'Review access controls.',
    event_count: references.eventIds.length,
    evidence_event_ids: references.eventIds,
    source_ip: '192.0.2.10',
    username: 'local-synthetic-user',
  }
  const events = references.eventIds.map((eventId, index) => ({
    event_id: eventId,
    source: 'OpenSSH',
    timestamp: `2025-01-01T00:00:${String(index).padStart(2, '0')}Z`,
    event_type: 'authentication_failure',
    username: 'local-synthetic-user',
    source_ip: '192.0.2.10',
    status: 'failure',
    message: `LOCAL-SYNTHETIC-EVIDENCE ${index}`,
    metadata: {},
  }))
  const otherAlert = secondIncident
    ? {
      ...alert,
      alert_id: 'synthetic-second-alert',
      rule_id: 'R02',
      rule_name: 'Second synthetic finding',
    }
    : null
  return {
    investigationId: references.investigationId,
    alert,
    otherAlert,
    events,
  }
}

function createEngine(fixture, previewSnapshot = null) {
  return {
    getStatus: () => ({
      status: 'ready',
      errorCode: null,
      stage: null,
      completed: 0,
      total: 0,
    }),
    subscribeStatus: () => () => { },
    async initialize() {
      return { ok: true, status: 'ready' }
    },
    async clearInvestigation() {
      return { ok: true, status: 'cleared' }
    },
    async analyzeLogText() {
      return {
        ok: true,
        status: 'success',
        investigationId: fixture.investigationId,
        events: fixture.events,
        alerts: [fixture.alert, ...(fixture.otherAlert ? [fixture.otherAlert] : [])],
        statistics: {
          eventCount: fixture.events.length,
          alertCount: fixture.otherAlert ? 2 : 1,
          malformedRecordCount: 0,
        },
        timings: { totalMs: 4 },
      }
    },
    async previewCloudPayloadLocally(investigationId, alertId) {
      if (
        !previewSnapshot ||
        investigationId !== fixture.investigationId ||
        alertId !== fixture.alert.alert_id
      ) {
        return {
          ok: false,
          status: 'error',
          error: {
            code: 'securityEngine/invalid-cloud-preview',
            message: 'Synthetic preview was rejected.',
          },
        }
      }
      return {
        ok: true,
        status: 'success',
        investigationId,
        snapshot: previewSnapshot,
        payload: previewSnapshot.payload,
        privacyStatistics: previewSnapshot.privacyStatistics,
        localEvidenceReferences: previewSnapshot.localEvidenceReferences,
        validated: true,
        localOnly: true,
        cloudAnalysisStatus: 'blocked',
      }
    },
  }
}

async function waitFor(container, predicate) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (predicate()) {
      return true
    }
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  return false
}

function clickButton(container, label) {
  return [...container.querySelectorAll('button')].find((button) =>
    button.textContent.includes(label),
  )
}

export async function runInvestigatorPageDevTests() {
  const checks = []
  const snapshotContext = await createSyntheticCloudSnapshot()
  const snapshot = snapshotContext.snapshot
  const fixture = createFixture(snapshot, true)
  const engine = createEngine(fixture, snapshot)
  const routeCalls = []
  let privateBehavior = 'success'
  let pendingPrivateResult = null
  const service = createInvestigationService({
    routeInference: async (payload, options) => {
      routeCalls.push({ payload, options })
      if (options.mode === OPERATING_MODES.CLOUD_ASSISTED_AI) {
        return routeInference(payload, {
          ...options,
          allowMockCloudExecutorForTests: true,
          hybridExecutor: async () => ({
            text: makeReport(CLOUD_SUMMARY_EVIDENCE_ID),
            model: 'gemini-3.5-flash-lite',
            inferenceSource: INFERENCE_SOURCES.IN_CLOUD,
          }),
        })
      }
      if (options.mode === OPERATING_MODES.ESSENTIAL_SECURITY) {
        return {
          ok: true,
          status: 'success',
          selectedMode: options.mode,
          inferenceSource: INFERENCE_SOURCES.RULE_ENGINE,
          model: null,
          durationMs: 3,
          fallbackReason: 'essential-security-deterministic-mode',
          text: 'Synthetic deterministic result.',
          ruleAnalysis: {
            source: 'python_deterministic_rules',
            summary: 'One deterministic synthetic finding.',
            findings: [
              {
                rule_id: 'R01',
                rule_name: 'Synthetic failed-login finding',
                description: 'Python rules identified repeated failures.',
                evidence_event_ids: fixture.events.map((event) => event.event_id),
              },
            ],
          },
        }
      }
      if (privateBehavior === 'unavailable') {
        return {
          ok: false,
          status: 'unavailable',
          selectedMode: options.mode,
          inferenceSource: INFERENCE_SOURCES.NONE,
          durationMs: 2,
          fallbackReason: 'localAI/unavailable',
          code: 'localAI/unavailable',
          message: 'Synthetic local model unavailable.',
          text: null,
        }
      }
      if (privateBehavior === 'invalid-response') {
        return {
          ok: true,
          status: 'success',
          selectedMode: options.mode,
          inferenceSource: INFERENCE_SOURCES.ON_DEVICE,
          model: 'synthetic-on-device-model',
          durationMs: 2,
          fallbackReason: null,
          text: 'not valid report JSON',
        }
      }
      if (privateBehavior === 'pending') {
        return pendingPrivateResult.promise
      }
      return {
        ok: true,
        status: 'success',
        selectedMode: options.mode,
        inferenceSource: INFERENCE_SOURCES.ON_DEVICE,
        model: 'synthetic-on-device-model',
        durationMs: 12,
        fallbackReason: null,
        text: makeTriage(fixture.events[0].event_id),
      }
    },
  })
  let context
  function Probe() {
    context = useInvestigation()
    return null
  }

  const container = document.createElement('div')
  document.body.append(container)
  const root = createRoot(container)
  const previousActEnvironment = globalThis.IS_REACT_ACT_ENVIRONMENT
  const fetchDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'fetch')
  const onlineDescriptor =
    typeof navigator === 'undefined'
      ? undefined
      : Object.getOwnPropertyDescriptor(navigator, 'onLine')
  globalThis.IS_REACT_ACT_ENVIRONMENT = true
  try {
    await act(async () => {
      root.render(
        <InvestigationProvider engine={engine}>
          <MemoryRouter initialEntries={['/investigator']}>
            <Probe />
            <InvestigatorPage
              service={service}
              checkLocalAvailability={async () => ({
                status: 'ready',
                canInfer: true,
                requiresDownload: false,
                reason: 'Synthetic on-device availability.',
              })}
              initializeModel={async () => ({
                ok: true,
                status: 'ready',
                availability: {
                  status: 'ready',
                  canInfer: true,
                  requiresDownload: false,
                  reason: 'Synthetic model ready.',
                },
              })}
            />
          </MemoryRouter>
        </InvestigationProvider>,
      )
    })
    record(
      checks,
      'Investigator handles an empty investigation state',
      container.textContent.includes('No active investigation'),
    )
    await act(async () => {
      await context.analyzeLogText({ source: 'OpenSSH', text: 'synthetic-only' })
      await Promise.resolve()
    })

    let firstSelected = false
    await act(async () => {
      firstSelected = context.selectIncident(fixture.alert.alert_id)
    })
    record(
      checks,
      'Existing incident selection shows real shared statistics and local evidence timeline',
      firstSelected === true &&
      container.textContent.includes('Events analyzed') &&
      container.textContent.includes(String(fixture.events.length)) &&
      container.textContent.includes('LOCAL-SYNTHETIC-EVIDENCE') &&
      container.textContent.includes('Evidence timeline · local only'),
    )
    record(
      checks,
      'All three explicit modes are available with no cloud mode preselected',
      [...container.querySelectorAll('.investigator-mode-card')].length === 3 &&
      container.textContent.includes('Private AI') &&
      container.textContent.includes('Cloud-assisted AI') &&
      container.textContent.includes('Essential Security'),
    )

    await act(async () => {
      clickButton(container, 'Private AI')?.click()
    })
    await act(async () => {
      clickButton(container, 'Run investigation')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Private AI uses only its selected mode, preserves validated report and actual mock metadata',
      routeCalls.at(-1)?.options.mode === OPERATING_MODES.PRIVATE_AI &&
      routeCalls.at(-1)?.options.initializeIfDownloadable === false &&
      container.textContent.includes('Validated on-device triage') &&
      routeCalls.at(-1)?.payload.prompt.length <= 1_200 &&
      !routeCalls.at(-1)?.payload.prompt.includes('LOCAL-SYNTHETIC-EVIDENCE') &&
      container.textContent.includes('synthetic-on-device-model') &&
      container.textContent.includes('12 ms'),
    )
    record(
      checks,
      'Private triage distinguishes Python facts, AI risk, evidence, and recommendation',
      container.textContent.includes('Python-detected facts') &&
      container.textContent.includes('Deterministic severity') &&
      container.textContent.includes('AI risk level: low') &&
      container.textContent.includes('Evidence:') &&
      container.textContent.includes('AI-generated recommendation'),
    )

    privateBehavior = 'invalid-response'
    await act(async () => {
      clickButton(container, 'Run investigation')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Malformed model output is shown as invalid and never rendered as a report',
      container.textContent.includes(
        'The response did not pass investigation report validation.',
      ) &&
      !container.textContent.includes('Validated on-device triage'),
    )

    privateBehavior = 'unavailable'
    await act(async () => {
      clickButton(container, 'Run investigation')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Unavailable local inference is surfaced without a cloud fallback',
      container.textContent.includes('The selected inference source is unavailable.') &&
      container.textContent.includes('localAI/unavailable'),
    )

    pendingPrivateResult = deferred()
    privateBehavior = 'pending'
    await act(async () => {
      clickButton(container, 'Run investigation')?.click()
      await waitFor(container, () =>
        container.textContent.includes('Running selected local analysis'),
      )
    })
    record(
      checks,
      'Loading analysis exposes progress and an explicit cancellation action',
      Boolean(clickButton(container, 'Cancel')) &&
      container.textContent.includes('Running selected local analysis'),
    )
    await act(async () => {
      clickButton(container, 'Cancel')?.click()
      pendingPrivateResult.resolve({
        ok: true,
        status: 'success',
        selectedMode: OPERATING_MODES.PRIVATE_AI,
        inferenceSource: INFERENCE_SOURCES.ON_DEVICE,
        model: 'cancelled-synthetic-model',
        durationMs: 2,
        fallbackReason: null,
        text: makeTriage(fixture.events[0].event_id),
      })
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Cancelled inference is not retained or rendered as a successful report',
      container.textContent.includes('Investigation cancelled') &&
      !container.textContent.includes('cancelled-synthetic-model') &&
      !container.textContent.includes('Validated on-device triage'),
    )

    await act(async () => {
      clickButton(container, 'Essential Security')?.click()
    })
    await act(async () => {
      clickButton(container, 'Run investigation')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Essential Security is labeled deterministic and receives selected normalized events only',
      routeCalls.at(-1)?.options.mode === OPERATING_MODES.ESSENTIAL_SECURITY &&
      routeCalls.at(-1)?.options.ruleEngine &&
      routeCalls.at(-1)?.payload.events.length === fixture.events.length &&
      container.textContent.includes('Python security analysis') &&
      container.textContent.includes('Not AI-generated'),
    )

    const staleResponses = [deferred(), deferred()]
    const staleCalls = []
    let staleContext
    const staleService = createInvestigationService({
      routeInference: async (payload, options) => {
        const pending = staleResponses[staleCalls.length]
        staleCalls.push({ payload, options })
        return pending.promise
      },
    })
    function StaleProbe() {
      staleContext = useInvestigation()
      return null
    }
    const staleContainer = document.createElement('div')
    document.body.append(staleContainer)
    const staleRoot = createRoot(staleContainer)
    await act(async () => {
      staleRoot.render(
        <InvestigationProvider engine={createEngine(fixture)}>
          <MemoryRouter>
            <StaleProbe />
            <InvestigatorPage
              service={staleService}
              checkLocalAvailability={async () => ({
                status: 'ready',
                canInfer: true,
                requiresDownload: false,
                reason: 'Synthetic on-device availability.',
              })}
            />
          </MemoryRouter>
        </InvestigationProvider>,
      )
    })
    await act(async () => {
      await staleContext.analyzeLogText({ source: 'OpenSSH', text: 'synthetic-only' })
      await Promise.resolve()
    })
    let staleSelectedFirst = false
    await act(async () => {
      staleSelectedFirst = staleContext.selectIncident(fixture.alert.alert_id)
    })
    await act(async () => {
      clickButton(staleContainer, 'Run investigation')?.click()
      await waitFor(staleContainer, () => staleCalls.length === 1)
    })
    await act(async () => {
      staleContext.selectIncident(fixture.otherAlert.alert_id)
    })
    await act(async () => {
      staleResponses[0].resolve({
        ok: true,
        status: 'success',
        selectedMode: OPERATING_MODES.PRIVATE_AI,
        inferenceSource: INFERENCE_SOURCES.ON_DEVICE,
        model: 'stale-synthetic-model',
        durationMs: 1,
        fallbackReason: null,
        text: makeTriage(fixture.events[0].event_id),
      })
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'A private result is discarded after the selected incident changes',
      staleSelectedFirst === true &&
      staleCalls.length === 1 &&
      !staleContainer.textContent.includes('stale-synthetic-model') &&
      !staleContainer.textContent.includes('Validated on-device triage'),
    )
    let staleSelectedSecond = false
    await act(async () => {
      staleSelectedSecond = staleContext.selectIncident(fixture.alert.alert_id)
    })
    await act(async () => {
      clickButton(staleContainer, 'Run investigation')?.click()
      await waitFor(staleContainer, () => staleCalls.length === 2)
    })
    await act(async () => {
      clickButton(staleContainer, 'Essential Security')?.click()
    })
    await act(async () => {
      staleResponses[1].resolve({
        ok: true,
        status: 'success',
        selectedMode: OPERATING_MODES.ESSENTIAL_SECURITY,
        inferenceSource: INFERENCE_SOURCES.RULE_ENGINE,
        model: null,
        durationMs: 1,
        fallbackReason: 'essential-security-deterministic-mode',
        text: 'Stale deterministic result.',
        ruleAnalysis: { summary: 'Stale deterministic result.', findings: [] },
      })
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'A pending result is discarded after the selected operating mode changes',
      staleSelectedSecond === true &&
      staleCalls.length === 2 &&
      !staleContainer.textContent.includes('Stale deterministic result.') &&
      !staleContainer.textContent.includes('Python security analysis'),
    )
    await act(async () => {
      staleRoot.unmount()
    })
    staleContainer.remove()

    const downloadableEngine = createEngine(fixture)
    let initializeCalls = 0
    const downloadContainer = document.createElement('div')
    document.body.append(downloadContainer)
    const downloadRoot = createRoot(downloadContainer)
    await act(async () => {
      downloadRoot.render(
        <InvestigationProvider engine={downloadableEngine}>
          <MemoryRouter>
            <InvestigatorPage
              service={service}
              checkLocalAvailability={async () => ({
                status: 'downloadable',
                canInfer: false,
                requiresDownload: true,
                reason: 'Synthetic download required.',
              })}
              initializeModel={async ({ onDownloadProgress }) => {
                initializeCalls += 1
                onDownloadProgress(0.5)
                return { ok: true, status: 'ready' }
              }}
            />
          </MemoryRouter>
        </InvestigationProvider>,
      )
    })
    await act(async () => {
      await waitFor(downloadContainer, () =>
        downloadContainer.textContent.includes('Download available'),
      )
    })
    record(
      checks,
      'Downloadable model is not initialized until the user activates the download action',
      initializeCalls === 0 &&
      Boolean(clickButton(downloadContainer, 'Initialize on-device model')),
    )
    await act(async () => {
      clickButton(downloadContainer, 'Initialize on-device model')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'User-initiated model initialization reports its real progress and refreshes availability',
      initializeCalls === 1 &&
      downloadContainer.textContent.includes('initialization completed'),
    )
    await act(async () => {
      downloadRoot.unmount()
    })
    downloadContainer.remove()

    if (typeof navigator !== 'undefined') {
      Object.defineProperty(navigator, 'onLine', {
        configurable: true,
        value: false,
      })
      await act(async () => {
        window.dispatchEvent(new Event('offline'))
      })
      record(
        checks,
        'Offline network state is displayed without changing the selected route',
        container.textContent.includes('Offline'),
      )
      if (onlineDescriptor) {
        Object.defineProperty(navigator, 'onLine', onlineDescriptor)
      } else {
        delete navigator.onLine
      }
      await act(async () => {
        window.dispatchEvent(new Event('online'))
      })
    }

    let outboundRequests = 0
    Object.defineProperty(globalThis, 'fetch', {
      configurable: true,
      writable: true,
      value: async () => {
        outboundRequests += 1
        throw new Error('Investigator test blocked outbound access.')
      },
    })
    await act(async () => {
      clickButton(container, 'Cloud-assisted AI')?.click()
    })
    await act(async () => {
      clickButton(container, 'Review sanitized cloud request')?.click()
      await waitFor(container, () => container.querySelector('dialog')?.open === true)
    })
    const dialog = container.querySelector('dialog')
    const consentCheckbox = dialog?.querySelector('input[type="checkbox"]')
    const approveButton = clickButton(dialog, 'Approve this snapshot')
    record(
      checks,
      'Cloud consent displays exact final content and fingerprint with approval unselected',
      dialog?.open === true &&
      dialog.textContent.includes('Google Gemini through Firebase AI Logic') &&
      dialog.textContent.includes('Hybrid analysis of this incident') &&
      dialog.textContent.includes(snapshot.payload.rule_id) &&
      dialog.textContent.includes('Content fingerprint') &&
      consentCheckbox?.checked === false &&
      approveButton?.disabled === true,
    )
    await act(async () => {
      clickButton(dialog, 'Cancel')?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Cancelling cloud consent prevents any outbound request',
      dialog?.open === false && outboundRequests === 0,
    )

    await act(async () => {
      clickButton(container, 'Review sanitized cloud request')?.click()
    })
    await act(async () => {
      await waitFor(container, () => container.querySelector('dialog')?.open === true)
    })
    const approvalDialog = container.querySelector('dialog')
    await act(async () => {
      approvalDialog?.querySelector('input[type="checkbox"]')?.click()
    })
    await act(async () => {
      clickButton(approvalDialog, 'Approve this snapshot')?.click()
    })
    for (let attempt = 0; attempt < 100 && !container.textContent.includes('Schema and evidence validated'); attempt += 1) {
      await act(async () => new Promise((resolve) => setTimeout(resolve, 10)))
    }
    record(
      checks,
      'Fresh cloud approval executes through the hybrid router and renders validated report',
      approvalDialog?.open === false &&
      container.textContent.includes('Schema and evidence validated') &&
      container.textContent.includes('Cloud AI') &&
      container.textContent.includes('gemini-3.5-flash-lite') &&
      container.textContent.includes('on-device-unavailable-cloud-fallback') &&
      outboundRequests === 0,
    )

    const pendingPreview = deferred()
    const cloudCancelEngine = {
      ...createEngine(fixture, snapshot),
      previewCloudPayloadLocally: async () => pendingPreview.promise,
    }
    const cloudRouteCalls = []
    let cloudCancelContext
    const cloudCancelService = createInvestigationService({
      routeInference: async (payload, options) => {
        cloudRouteCalls.push({ payload, options })
        return routeInference(payload, options)
      },
    })
    function CloudCancelProbe() {
      cloudCancelContext = useInvestigation()
      return null
    }
    const cloudCancelContainer = document.createElement('div')
    document.body.append(cloudCancelContainer)
    const cloudCancelRoot = createRoot(cloudCancelContainer)
    await act(async () => {
      cloudCancelRoot.render(
        <InvestigationProvider engine={cloudCancelEngine}>
          <MemoryRouter>
            <CloudCancelProbe />
            <InvestigatorPage
              service={cloudCancelService}
              checkLocalAvailability={async () => ({
                status: 'ready',
                canInfer: true,
                requiresDownload: false,
                reason: 'Synthetic on-device availability.',
              })}
            />
          </MemoryRouter>
        </InvestigationProvider>,
      )
    })
    await act(async () => {
      await cloudCancelContext.analyzeLogText({ source: 'OpenSSH', text: 'synthetic-only' })
      await Promise.resolve()
    })
    let cloudCancelSelected = false
    await act(async () => {
      cloudCancelSelected = cloudCancelContext.selectIncident(fixture.alert.alert_id)
    })
    await act(async () => {
      clickButton(cloudCancelContainer, 'Cloud-assisted AI')?.click()
    })
    await act(async () => {
      clickButton(cloudCancelContainer, 'Review sanitized cloud request')?.click()
      await waitFor(cloudCancelContainer, () =>
        cloudCancelContainer.textContent.includes('Validating minimized content locally'),
      )
    })
    await act(async () => {
      clickButton(cloudCancelContainer, 'Cancel')?.click()
      pendingPreview.resolve({
        ok: true,
        status: 'success',
        investigationId: fixture.investigationId,
        snapshot,
        payload: snapshot.payload,
        privacyStatistics: snapshot.privacyStatistics,
        localEvidenceReferences: snapshot.localEvidenceReferences,
        validated: true,
        localOnly: true,
        cloudAnalysisStatus: 'blocked',
      })
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Cancellation during cloud snapshot preparation prevents consent dialog and inference',
      cloudCancelSelected === true &&
      cloudCancelContainer.querySelector('dialog')?.open !== true &&
      cloudRouteCalls.length === 0 &&
      cloudCancelContainer.textContent.includes('Investigation cancelled') &&
      !cloudCancelContainer.textContent.includes('Schema and evidence validated'),
    )
    await act(async () => {
      cloudCancelRoot.unmount()
    })
    cloudCancelContainer.remove()
  } finally {
    if (fetchDescriptor) {
      Object.defineProperty(globalThis, 'fetch', fetchDescriptor)
    } else {
      delete globalThis.fetch
    }
    if (onlineDescriptor) {
      Object.defineProperty(navigator, 'onLine', onlineDescriptor)
    } else if (typeof navigator !== 'undefined') {
      delete navigator.onLine
    }
    await act(async () => {
      root.unmount()
    })
    container.remove()
    await snapshotContext.dispose()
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
  window.__veiltraceInvestigatorPageTest = runInvestigatorPageDevTests
}
