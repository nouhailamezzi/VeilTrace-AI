import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import InvestigationProvider from '../context/InvestigationProvider'
import useInvestigation from '../context/useInvestigation'
import { createSyntheticCloudSnapshot } from '../security/securityDevTestHelpers.js'
import PrivacyFirewallPage from './PrivacyFirewallPage'

function record(checks, name, passed) {
  checks.push({ name, passed })
}

async function waitForConsentDialog(container) {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const dialog = container.querySelector('dialog')
    if (dialog?.open) {
      return dialog
    }
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
  return null
}

function createFixture(snapshot) {
  const references = snapshot.localEvidenceReferences
  const alert = {
    alert_id: references.alertId,
    rule_id: 'R01',
    rule_name: 'Synthetic failed-login finding',
    severity: 'high',
    category: 'security',
    source: 'OpenSSH',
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
  const sanitizedEvents = events.map((event, index) => ({
    ...event,
    username: 'USER_11111111_001',
    source_ip: 'IP_11111111_001',
    message: `PYTHON-SANITIZED-EVIDENCE ${index}`,
  }))
  const sanitizedAlert = {
    ...alert,
    source_ip: 'IP_11111111_001',
    username: 'USER_11111111_001',
  }
  return {
    investigationId: references.investigationId,
    alert,
    events,
    sanitizedEvents,
    sanitizedAlert,
    invalidAlert: {
      alert_id: `invalid-${references.alertId}`,
      rule_id: 'R07',
      rule_name: 'Synthetic operational anomaly',
      severity: 'low',
      category: 'operational_anomaly',
      source: 'OpenSSH',
      event_count: 0,
      evidence_event_ids: [],
    },
  }
}

export async function runPrivacyFirewallDevTests() {
  const checks = []
  const snapshotContext = await createSyntheticCloudSnapshot()
  const snapshot = snapshotContext.snapshot
  const fixture = createFixture(snapshot)
  let context
  let sanitizeCalls = 0
  let previewCalls = 0
  let outboundRequests = 0
  const fetchDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'fetch')
  const engine = {
    getStatus: () => ({
      status: 'ready',
      errorCode: null,
      stage: null,
      completed: 0,
      total: 0,
    }),
    subscribeStatus: () => () => {},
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
        alerts: [fixture.alert, fixture.invalidAlert],
        statistics: { eventCount: fixture.events.length, alertCount: 1 },
        timings: { totalMs: 1 },
      }
    },
    async sanitizeSelectedRecords(investigationId, selection) {
      sanitizeCalls += 1
      if (investigationId !== fixture.investigationId) {
        return {
          ok: false,
          status: 'error',
          error: { code: 'securityEngine/investigation-not-found' },
        }
      }
      if (
        selection.alertIds[0] !== fixture.alert.alert_id ||
        selection.eventIds.length !== fixture.events.length
      ) {
        return {
          ok: false,
          status: 'error',
          error: { code: 'securityEngine/invalid-selection' },
        }
      }
      return {
        ok: true,
        status: 'success',
        events: fixture.sanitizedEvents,
        alerts: [fixture.sanitizedAlert],
        localOnly: true,
      }
    },
    async previewCloudPayloadLocally(investigationId, alertId) {
      previewCalls += 1
      if (
        investigationId !== fixture.investigationId ||
        alertId !== fixture.alert.alert_id
      ) {
        return {
          ok: false,
          status: 'error',
          error: { code: 'securityEngine/invalid-cloud-preview' },
        }
      }
      return {
        ok: true,
        status: 'success',
        investigationId,
        snapshot,
        payload: snapshot.payload,
        privacyStatistics: snapshot.privacyStatistics,
        localEvidenceReferences: snapshot.localEvidenceReferences,
        validated: true,
        localOnly: true,
        cloudAnalysisStatus: 'blocked',
      }
    },
  }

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
        <InvestigationProvider engine={engine}>
          <MemoryRouter initialEntries={['/privacy-firewall']}>
            <Probe />
            <Routes>
              <Route path="/privacy-firewall" element={<PrivacyFirewallPage />} />
            </Routes>
          </MemoryRouter>
        </InvestigationProvider>,
      )
    })
    record(
      checks,
      'Privacy Firewall is empty before an investigation is selected',
      container.textContent.includes('No active investigation'),
    )

    await act(async () => {
      await context.analyzeLogText({ source: 'OpenSSH', text: 'synthetic-only' })
    })
    await act(async () => {
      context.selectIncident(fixture.alert.alert_id)
      await Promise.resolve()
      await Promise.resolve()
    })
    record(
      checks,
      'Selected incident uses the engine-produced sanitized evidence and cloud payload',
      container.textContent.includes('Validated outbound preview') &&
        container.textContent.includes('PYTHON-SANITIZED-EVIDENCE') &&
        container.textContent.includes(JSON.stringify(snapshot.payload, null, 2)),
    )
    record(
      checks,
      'Original evidence is visibly marked local-only beside sanitized output',
      container.textContent.includes('LOCAL-SYNTHETIC-EVIDENCE') &&
        container.textContent.includes('Original evidence · local only'),
    )
    record(
      checks,
      'Real privacy counts and validation outcomes are rendered',
      container.textContent.includes(
        String(snapshot.privacyStatistics.detectedValueCount),
      ) &&
        container.textContent.includes('cloudPayloadV1: passed'),
    )
    const callsBeforeInvalidSelection = { sanitizeCalls, previewCalls }
    await act(async () => {
      context.selectIncident(fixture.invalidAlert.alert_id)
      await Promise.resolve()
    })
    record(
      checks,
      'Unsupported incident categories are rejected before Python preview or consent',
      container.textContent.includes(
        'Cloud-payload-v1 previews are limited to security-category alerts.',
      ) &&
        sanitizeCalls === callsBeforeInvalidSelection.sanitizeCalls &&
        previewCalls === callsBeforeInvalidSelection.previewCalls,
    )
    await act(async () => {
      context.selectIncident(fixture.alert.alert_id)
      await Promise.resolve()
      await Promise.resolve()
    })

    Object.defineProperty(globalThis, 'fetch', {
      configurable: true,
      writable: true,
      value: async () => {
        outboundRequests += 1
        throw new Error('Privacy Firewall test blocked an outbound request.')
      },
    })

    const reviewButton = [...container.querySelectorAll('button')].find(
      (button) => button.textContent.includes('Review outbound content'),
    )
    await act(async () => {
      reviewButton?.click()
      await waitForConsentDialog(container)
    })
    const dialog = container.querySelector('dialog')
    const checkbox = dialog?.querySelector('input[type="checkbox"]')
    const approveButton = [...(dialog?.querySelectorAll('button') ?? [])].find(
      (button) => button.textContent.includes('Confirm review'),
    )
    record(
      checks,
      'Local review shows the exact immutable payload without authorization controls',
      dialog?.open === true &&
        dialog.textContent.includes('Review on this device') &&
        dialog.textContent.includes('Exact final outbound content') &&
        dialog.textContent.includes(snapshot.payload.rule_id) &&
        !dialog.textContent.includes('Content fingerprint') &&
        checkbox?.checked === false &&
        approveButton?.disabled === true,
    )

    const cancelButton = [...(dialog?.querySelectorAll('button') ?? [])].find(
      (button) => button.textContent.includes('Cancel'),
    )
    await act(async () => {
      cancelButton?.click()
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Cancelling consent is reported as local-only',
      dialog?.open === false &&
        container.textContent.includes(
          'Review cancelled. No content was transmitted.',
        ) &&
        outboundRequests === 0,
    )

    await act(async () => {
      reviewButton?.click()
      await waitForConsentDialog(container)
    })
    const invalidationDialog = container.querySelector('dialog')
    await act(async () => {
      context.selectIncident(fixture.invalidAlert.alert_id)
      await new Promise((resolve) => setTimeout(resolve, 0))
    })
    record(
      checks,
      'Changing selected incident invalidates an open consent snapshot',
      invalidationDialog?.open === false &&
        container.textContent.includes(
          'Cloud-payload-v1 previews are limited to security-category alerts.',
        ) &&
        outboundRequests === 0,
    )
    await act(async () => {
      context.selectIncident(fixture.alert.alert_id)
      await Promise.resolve()
      await Promise.resolve()
    })
    const currentReviewButton = [...container.querySelectorAll('button')].find(
      (button) => button.textContent.includes('Review outbound content'),
    )
    await act(async () => {
      currentReviewButton?.click()
      await waitForConsentDialog(container)
    })
    const approvalDialog = container.querySelector('dialog')
    const approvalCheckbox = approvalDialog?.querySelector('input[type="checkbox"]')
    const approvalButton = [
      ...(approvalDialog?.querySelectorAll('button') ?? []),
    ].find((button) => button.textContent.includes('Confirm review'))
    await act(async () => {
      approvalCheckbox?.click()
    })
    await act(async () => {
      approvalButton?.click()
    })
    record(
      checks,
      'Local approval records review without creating authorization or sending requests',
      approvalDialog?.open === false &&
        container.textContent.includes('Review confirmed on this device.') &&
        container.textContent.includes('Local review only') &&
        outboundRequests === 0,
    )
    await act(async () => {
      currentReviewButton?.click()
      await waitForConsentDialog(container)
    })
    const repeatedDialog = container.querySelector('dialog')
    const repeatedCheckbox = repeatedDialog?.querySelector('input')
    const repeatedButton = [...(repeatedDialog?.querySelectorAll('button') ?? [])]
      .find((button) => button.textContent.includes('Confirm review'))
    const freshReview = repeatedCheckbox?.checked === false && repeatedButton?.disabled === true
    await act(async () => { repeatedCheckbox?.click() })
    await act(async () => { repeatedButton?.click() })
    record(
      checks,
      'Repeated local review requires a new confirmation and remains network-free',
      freshReview && repeatedDialog?.open === false && outboundRequests === 0,
    )
  } finally {
    if (fetchDescriptor) {
      Object.defineProperty(globalThis, 'fetch', fetchDescriptor)
    } else {
      delete globalThis.fetch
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
  window.__veiltracePrivacyFirewallTest = runPrivacyFirewallDevTests
}
