import { Link } from 'react-router-dom'
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import {
  Activity,
  Bot,
  CheckCircle2,
  CircleAlert,
  Cloud,
  Cpu,
  LockKeyhole,
  Shield,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react'
import ConsentDialog from '../components/ConsentDialog'
import EmptyState from '../components/EmptyState'
import useInvestigation from '../context/useInvestigation'
import {
  investigateIncident,
  INFERENCE_SOURCES,
  OPERATING_MODES,
} from '../ai/investigationService.js'
import { CLOUD_EXECUTION_ENABLED } from '../ai/hybridRouter.js'
import {
  detectLocalAIAvailability,
  initializeLocalModel,
} from '../ai/localAI.js'
import {
  isVerifiedCloudSnapshot,
  securityEngine,
} from '../security/securityEngine.js'
import { buildEvidenceTimeline } from './incidentModel'

const DESTINATION = 'Google Gemini through Firebase AI Logic (PREFER_ON_DEVICE)'
const PURPOSE =
  'Hybrid analysis of this incident using only the minimized, validated cloud-payload-v1 content.'
const EMPTY_EVENTS = Object.freeze([])
const MODE_OPTIONS = [
  {
    id: OPERATING_MODES.PRIVATE_AI,
    title: 'Private AI',
    description:
      'Use Firebase Hybrid SDK with ONLY_ON_DEVICE inference. This mode never falls back to cloud.',
    icon: Cpu,
  },
  {
    id: OPERATING_MODES.CLOUD_ASSISTED_AI,
    title: 'Cloud-assisted AI',
    description:
      'Review the Python-validated minimized snapshot and explicitly approve its exact content before Firebase PREFER_ON_DEVICE execution.',
    icon: Cloud,
  },
  {
    id: OPERATING_MODES.ESSENTIAL_SECURITY,
    title: 'Essential Security',
    description:
      'Run the existing deterministic Python security rules locally. Results are not AI-generated.',
    icon: Shield,
  },
]

function getOnlineState() {
  return typeof navigator !== 'undefined' &&
    typeof navigator.onLine === 'boolean'
    ? navigator.onLine
    : null
}

function formatValue(value) {
  return value === null || value === undefined || value === ''
    ? 'Not reported'
    : String(value)
}

function getErrorMessage(error, fallback) {
  return typeof error?.message === 'string' && error.message.trim()
    ? error.message
    : fallback
}

function buildIncidentSummary(alert) {
  return [
    `Finding: ${alert.rule_name}`,
    `Rule: ${alert.rule_id}`,
    `Severity: ${alert.severity}`,
    `Category: ${alert.category}`,
    `Source: ${alert.source}`,
    `Description: ${alert.description}`,
    `Recommended action: ${alert.recommended_action}`,
    ...(alert.source_ip ? [`Source IP: ${alert.source_ip}`] : []),
    ...(alert.username ? [`Username: ${alert.username}`] : []),
  ].join('\n')
}

function isValidSnapshotPreview(preview, investigationId, alert) {
  const snapshot = preview?.snapshot
  const evidenceIds = alert.evidence_event_ids
  return (
    preview?.ok === true &&
    preview.investigationId === investigationId &&
    preview.validated === true &&
    preview.localOnly === true &&
    preview.cloudAnalysisStatus === 'blocked' &&
    snapshot &&
    isVerifiedCloudSnapshot(snapshot) &&
    snapshot.contract === 'cloud-payload-v1' &&
    Object.isFrozen(snapshot) &&
    Object.isFrozen(snapshot.payload) &&
    Object.isFrozen(snapshot.localEvidenceReferences) &&
    Object.isFrozen(snapshot.privacyStatistics) &&
    preview.payload === snapshot.payload &&
    preview.privacyStatistics === snapshot.privacyStatistics &&
    preview.localEvidenceReferences === snapshot.localEvidenceReferences &&
    snapshot.localEvidenceReferences?.investigationId === investigationId &&
    snapshot.localEvidenceReferences?.alertId === alert.alert_id &&
    snapshot.privacyStatistics?.remainingSensitiveValueCount === 0 &&
    JSON.stringify(snapshot.localEvidenceReferences?.eventIds) ===
      JSON.stringify(evidenceIds)
  )
}

function InferenceMetadata({ result }) {
  const sourceLabel =
    result.inferenceSource === INFERENCE_SOURCES.ON_DEVICE
      ? 'On-device AI'
      : result.inferenceSource === INFERENCE_SOURCES.IN_CLOUD
        ? 'Cloud AI'
        : result.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE
          ? 'Deterministic Python rule engine'
          : 'No inference source'
  const isDeterministic =
    result.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE

  return (
    <dl className="investigator-metadata">
      <div>
        <dt>Status</dt>
        <dd>{formatValue(result.status)}</dd>
      </div>
      <div>
        <dt>Inference source</dt>
        <dd>
          {sourceLabel}
          {isDeterministic ? ' · not AI-generated' : ''}
        </dd>
      </div>
      <div>
        <dt>Model</dt>
        <dd>{formatValue(result.model)}</dd>
      </div>
      <div>
        <dt>Inference duration</dt>
        <dd>
          {Number.isFinite(result.durationMs)
            ? `${result.durationMs} ms`
            : 'Not reported'}
        </dd>
      </div>
      <div>
        <dt>Fallback reason</dt>
        <dd>{formatValue(result.fallbackReason)}</dd>
      </div>
      {result.attemptedInferenceSource && (
        <div>
          <dt>Attempted inference source</dt>
          <dd>{result.attemptedInferenceSource === INFERENCE_SOURCES.IN_CLOUD
            ? 'Cloud AI'
            : 'On-device AI'}</dd>
        </div>
      )}
      {result.attemptedModel && (
        <div>
          <dt>Attempted model</dt>
          <dd>{result.attemptedModel}</dd>
        </div>
      )}
    </dl>
  )
}

function ReportSection({ title, children }) {
  return (
    <section className="investigator-report-section">
      <h4>{title}</h4>
      {children}
    </section>
  )
}

function InvestigationReport({ result, incident }) {
  if (result.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE) {
    const findings = result.ruleAnalysis?.findings ?? result.ruleAnalysis?.alerts ?? []
    return (
      <section className="panel investigator-result" data-investigation-outcome={result.status === 'fallback' ? 'fallback' : 'deterministic'} aria-labelledby="investigator-result-title">
        <div className="panel-heading">
          <div>
            <p className="section-eyebrow">DETERMINISTIC RESULT</p>
            <h3 id="investigator-result-title">Python security analysis</h3>
          </div>
          <span className="investigator-result-badge">
            <ShieldCheck size={14} aria-hidden="true" />
            Not AI-generated
          </span>
        </div>
        <InferenceMetadata result={result} />
        {result.ruleAnalysis?.summary && <p>{result.ruleAnalysis.summary}</p>}
        {findings.length > 0 ? (
          <ul className="investigator-report-list">
            {findings.map((finding, index) => (
              <li key={finding.alert_id ?? `${finding.rule_id}-${index}`}>
                <strong>{finding.rule_name ?? finding.rule_id ?? 'Python rule finding'}</strong>
                <span>{finding.description ?? 'No additional description was returned.'}</span>
                {Array.isArray(finding.evidence_event_ids) &&
                  finding.evidence_event_ids.length > 0 && (
                    <small>
                      Evidence: {finding.evidence_event_ids.join(', ')}
                    </small>
                  )}
              </li>
            ))}
          </ul>
        ) : (
          <p>No deterministic findings were returned for this evidence.</p>
        )}
      </section>
    )
  }

  if (!result.report) {
    return null
  }

  const report = result.report
  if (result.triage) {
    const triage = result.triage
    return (
      <section className="panel investigator-result" data-investigation-outcome="validated-ai" aria-labelledby="investigator-result-title">
        <div className="panel-heading">
          <h3 id="investigator-result-title">Local AI Analysis</h3>
          <span className="investigator-result-badge">Validated on-device triage</span>
        </div>
        <InferenceMetadata result={result} />
        <ReportSection title="Python-detected facts">
          <p>Deterministic severity: {incident?.severity}</p>
          <p>{incident?.description}</p>
        </ReportSection>
        <ReportSection title="AI-generated assessment">
          <p>{triage.summary}</p>
          <p>AI risk level: {triage.riskLevel}</p>
          <p>{triage.explanation}</p>
          <EvidenceReferences references={triage.evidenceIds} />
        </ReportSection>
        <ReportSection title="AI-generated recommendation">
          <p>{triage.recommendation}</p>
        </ReportSection>
      </section>
    )
  }
  return (
    <section className="panel investigator-result" data-investigation-outcome="validated-ai" aria-labelledby="investigator-result-title">
      <div className="panel-heading">
        <div>
          <p className="section-eyebrow">VALIDATED AI REPORT</p>
          <h3 id="investigator-result-title">Investigation assessment</h3>
        </div>
        <span className="investigator-result-badge">
          <CheckCircle2 size={14} aria-hidden="true" />
          Schema and evidence validated
        </span>
      </div>
      <InferenceMetadata result={result} />
      <ReportSection title="Summary">
        <p>{report.incidentSummary}</p>
      </ReportSection>
      <ReportSection title={`Threat assessment · ${report.riskAssessment.level}`}>
        <p>{report.riskAssessment.rationale}</p>
        <EvidenceReferences references={report.riskAssessment.evidenceReferences} />
      </ReportSection>
      <ReportSection title="Observed facts">
        <ReportEntries entries={report.observedFacts} textKey="statement" />
      </ReportSection>
      <ReportSection title="Possible explanations">
        <ReportEntries entries={report.possibleExplanations} textKey="hypothesis" />
      </ReportSection>
      <ReportSection title="Evidence references">
        <EvidenceReferences references={report.evidenceReferences} />
      </ReportSection>
      <ReportSection title="Recommendations">
        <ReportEntries
          entries={report.recommendedDefensiveActions}
          textKey="action"
        />
      </ReportSection>
      {report.relevantVulnerabilities.length > 0 && (
        <ReportSection title="Relevant vulnerabilities">
          <ul className="investigator-report-list">
            {report.relevantVulnerabilities.map((vulnerability) => (
              <li key={vulnerability.cveId}>
                <Link
                  className="intel-report-link"
                  to="/threat-intelligence"
                  state={{ cveId: vulnerability.cveId }}
                >
                  {vulnerability.cveId}
                </Link>
                <span>{vulnerability.relevance}</span>
                <EvidenceReferences references={vulnerability.evidenceReferences} />
              </li>
            ))}
          </ul>
        </ReportSection>
      )}
      <ReportSection title="Limitations and uncertainty">
        <ul className="investigator-report-list">
          {report.limitationsAndUncertainty.map((limitation, index) => (
            <li key={`${index}-${limitation}`}>{limitation}</li>
          ))}
        </ul>
      </ReportSection>
      <p className="investigator-nvd-note">
        NVD lookups are not part of this investigation. Any vulnerability lookup
        requires separate approval.
      </p>
    </section>
  )
}

function ReportEntries({ entries, textKey }) {
  if (entries.length === 0) {
    return <p>None reported.</p>
  }
  return (
    <ul className="investigator-report-list">
      {entries.map((entry, index) => (
        <li key={`${index}-${entry[textKey]}`}>
          <span>{entry[textKey]}</span>
          <EvidenceReferences references={entry.evidenceReferences} />
        </li>
      ))}
    </ul>
  )
}

function EvidenceReferences({ references }) {
  return references.length > 0 ? (
    <small>Evidence: {references.join(', ')}</small>
  ) : (
    <small>No evidence reference supplied.</small>
  )
}

function InvestigationOutcome({ result, incident }) {
  if (!result) {
    return null
  }
  if (result.ok) {
    if (result.report || result.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE) {
      return <InvestigationReport result={result} incident={incident} />
    }
    return (
      <div className="investigator-message investigator-message-warning" data-investigation-outcome="error" role="status">
        <TriangleAlert size={18} aria-hidden="true" />
        <div>
          <strong>Inference completed without a validated report</strong>
          <p>The result did not contain a validated AI report or deterministic analysis.</p>
          <InferenceMetadata result={result} />
        </div>
      </div>
    )
  }

  const message =
    result.status === 'timeout'
      ? 'Private AI timed out.'
      : result.status === 'output_limit'
        ? 'Private AI output limit reached.'
        : result.status === 'cancelled'
          ? 'Investigation cancelled. The result was not retained.'
          : result.status === 'blocked'
        ? 'The router blocked execution. No cloud inference request was made.'
        : result.status === 'unavailable'
          ? 'The selected inference source is unavailable.'
          : result.status === 'invalid_response'
            ? 'The response did not pass investigation report validation.'
            : result.status === 'invalid_request'
              ? 'The selected incident or request did not pass validation.'
              : result.status === 'rejected'
                ? 'The request was rejected before inference.'
                : 'The investigation could not be completed.'

  return (
    <div
      className={`investigator-message ${
        result.status === 'blocked' || result.status === 'cancelled'
          ? 'investigator-message-warning'
          : 'investigator-message-error'
      }`}
      data-investigation-outcome={
        result.status === 'rejected' ? 'blocked' : result.status
      }
      role="alert"
    >
      <CircleAlert size={18} aria-hidden="true" />
      <div>
        <strong>{message}</strong>
        <p>{result.message ?? result.code ?? 'No inference result was produced.'}</p>
        <InferenceMetadata result={result} />
      </div>
    </div>
  )
}

function LocalModelStatus({ availability, initialization, onInitialize, onCancel }) {
  const statusLabels = {
    checking: 'Checking this device',
    ready: 'Available on this device',
    downloadable: 'Download available',
    downloading: 'Model is downloading',
    'unsupported-browser': 'Browser not supported',
    'unsupported-environment': 'Browser environment unavailable',
    unavailable: 'Unavailable on this device',
    error: 'Availability check failed',
  }
  const currentStatus = initialization.status === 'loading'
    ? 'initializing'
    : availability.status

  return (
    <section className="panel investigator-model-panel" aria-labelledby="local-model-title">
      <div className="investigator-model-copy">
        <span className="investigator-icon investigator-icon-local" aria-hidden="true">
          <Cpu size={18} />
        </span>
        <div>
          <p className="section-eyebrow">ON-DEVICE MODEL</p>
          <h3 id="local-model-title">Private AI availability</h3>
          <p>{initialization.message ?? availability.reason}</p>
        </div>
      </div>
      <div className="investigator-model-actions">
        <span
          className={`investigator-model-status investigator-status-${currentStatus}`}
          role="status"
        >
          {initialization.status === 'loading'
            ? `Initializing · ${Math.round(initialization.progress)}%`
            : initialization.status === 'error'
              ? 'Initialization failed'
              : statusLabels[availability.status] ?? availability.status}
        </span>
        {availability.status === 'downloadable' &&
          initialization.status !== 'loading' && (
            <button
              className="button button-secondary"
              type="button"
              onClick={onInitialize}
            >
              Initialize on-device model
            </button>
          )}
        {initialization.status === 'loading' && (
          <button
            className="button button-secondary"
            type="button"
            onClick={onCancel}
          >
            Cancel initialization
          </button>
        )}
      </div>
    </section>
  )
}

function InvestigatorPage({
  service = { investigateIncident },
  checkLocalAvailability = detectLocalAIAvailability,
  initializeModel = initializeLocalModel,
}) {
  const {
    activeInvestigationId,
    alerts,
    events,
    selectedIncident,
    selectedIncidentId,
    selectIncident,
    previewCloudPayloadLocally,
    saveCompletedReport,
    statistics,
  } = useInvestigation()
  const [mode, setMode] = useState(OPERATING_MODES.PRIVATE_AI)
  const [online, setOnline] = useState(getOnlineState)
  const [availabilityVersion, setAvailabilityVersion] = useState(0)
  const [availabilityResult, setAvailabilityResult] = useState(null)
  const [initialization, setInitialization] = useState({
    status: 'idle',
    progress: 0,
    message: null,
  })
  const [runState, setRunState] = useState(null)
  const [consentRequest, setConsentRequest] = useState(null)
  const [contextRevision, setContextRevision] = useState(0)
  const activeRequest = useRef(null)
  const requestSequence = useRef(0)
  const pendingConsent = useRef(null)
  const cloudSnapshotContext = useRef(null)
  const selectionContext = useRef(null)
  const initializationController = useRef(null)
  const previousBaseContextKey = useRef(null)

  const baseContextKey = JSON.stringify([
    activeInvestigationId,
    selectedIncidentId,
    mode,
  ])
  const runKey = JSON.stringify([baseContextKey, contextRevision])
  const timelineResult = useMemo(
    () =>
      selectedIncident
        ? buildEvidenceTimeline(selectedIncident, events)
        : {
            timeline: [],
            missingEvidenceIds: [],
            invalidReferenceCount: 0,
            invalidTimestampCount: 0,
          },
    [events, selectedIncident],
  )
  const timeline = timelineResult.timeline
  const evidenceIds = Array.isArray(selectedIncident?.evidence_event_ids)
    ? selectedIncident.evidence_event_ids
    : EMPTY_EVENTS
  const evidenceIsValid =
    Boolean(selectedIncident) &&
    evidenceIds.length > 0 &&
    timeline.length === evidenceIds.length &&
    timelineResult.missingEvidenceIds.length === 0 &&
    timelineResult.invalidReferenceCount === 0 &&
    new Set(evidenceIds).size === evidenceIds.length
  const cloudEvidenceIsValid =
    evidenceIsValid && selectedIncident?.category === 'security'
  const availability =
    availabilityResult?.version === availabilityVersion
      ? availabilityResult.value
      : {
          status: 'checking',
          canInfer: false,
          requiresDownload: false,
          reason: 'Checking Chrome on-device model availability.',
        }
  const activeRunState = runState?.key === runKey ? runState : null
  const runResult = activeRunState?.result ?? null
  const isRunning = activeRunState?.status === 'loading'
  const canRun =
    Boolean(activeInvestigationId && selectedIncident && evidenceIsValid) &&
    (mode !== OPERATING_MODES.PRIVATE_AI || availability.canInfer === true) &&
    (mode !== OPERATING_MODES.CLOUD_ASSISTED_AI || cloudEvidenceIsValid) &&
    !isRunning

  const resolvePendingConsent = useCallback((approved) => {
    const pending = pendingConsent.current
    if (!pending) {
      return
    }
    pendingConsent.current = null
    setConsentRequest(null)
    pending.resolve(
      Object.freeze({
        approved,
        contentFingerprint: pending.contentFingerprint,
        consentChallenge: pending.consentChallenge,
      }),
    )
  }, [])

  useEffect(() => {
    let active = true
    Promise.resolve()
      .then(() => checkLocalAvailability())
      .then((value) => {
        if (active) {
          setAvailabilityResult({ version: availabilityVersion, value })
        }
      })
      .catch((error) => {
        if (active) {
          setAvailabilityResult({
            version: availabilityVersion,
            value: {
              status: 'error',
              canInfer: false,
              requiresDownload: false,
              reason: getErrorMessage(
                error,
                'Failed to query on-device model availability.',
              ),
            },
          })
        }
      })
    return () => {
      active = false
    }
  }, [availabilityVersion, checkLocalAvailability])

  useEffect(() => {
    const updateOnlineState = () => setOnline(getOnlineState())
    window.addEventListener('online', updateOnlineState)
    window.addEventListener('offline', updateOnlineState)
    return () => {
      window.removeEventListener('online', updateOnlineState)
      window.removeEventListener('offline', updateOnlineState)
    }
  }, [])

  useLayoutEffect(() => {
    if (
      previousBaseContextKey.current !== null &&
      previousBaseContextKey.current !== baseContextKey
    ) {
      setContextRevision((revision) => revision + 1)
    }
    previousBaseContextKey.current = baseContextKey
    selectionContext.current = {
      key: runKey,
      activeInvestigationId,
      selectedIncidentId,
      mode,
    }
    const request = activeRequest.current
    if (request && request.key !== runKey) {
      request.controller.abort()
      if (pendingConsent.current?.attempt === request.attempt) {
        resolvePendingConsent(false)
      }
    }
  }, [
    activeInvestigationId,
    baseContextKey,
    mode,
    resolvePendingConsent,
    runKey,
    selectedIncidentId,
  ])

  useEffect(
    () => () => {
      activeRequest.current?.controller.abort()
      initializationController.current?.abort()
      resolvePendingConsent(false)
    },
    [resolvePendingConsent],
  )

  async function handleInitializeModel() {
    if (availability.status !== 'downloadable' || initialization.status === 'loading') {
      return
    }
    const controller = new AbortController()
    initializationController.current = controller
    setInitialization({ status: 'loading', progress: 0, message: null })
    try {
      const result = await initializeModel({
        signal: controller.signal,
        onDownloadProgress: (progress) => {
          if (initializationController.current === controller) {
            setInitialization({
              status: 'loading',
              progress: Math.max(0, Math.min(1, progress)) * 100,
              message: null,
            })
          }
        },
      })
      if (initializationController.current !== controller) {
        return
      }
      setInitialization({
        status: 'ready',
        progress: 100,
        message: 'The on-device model initialization completed.',
      })
      setAvailabilityVersion((version) => version + 1)
      if (!result?.ok) {
        setInitialization({
          status: 'error',
          progress: 0,
          message: 'Model initialization did not return a ready status.',
        })
      }
    } catch (error) {
      if (initializationController.current === controller) {
        setInitialization({
          status: controller.signal.aborted ? 'cancelled' : 'error',
          progress: 0,
          message: getErrorMessage(
            error,
            'The on-device model could not be initialized.',
          ),
        })
      }
    } finally {
      if (initializationController.current === controller) {
        initializationController.current = null
      }
    }
  }

  function cancelInitialization() {
    initializationController.current?.abort()
  }

  async function handleRunInvestigation() {
    if (!canRun || !selectedIncident || !activeInvestigationId ||
        (mode === OPERATING_MODES.PRIVATE_AI && activeRequest.current)) {
      return
    }

    const attempt = ++requestSequence.current
    const requestKey = runKey
    const controller = new AbortController()
    activeRequest.current = { key: requestKey, attempt, controller }
    cloudSnapshotContext.current = null
    setRunState({
      key: requestKey,
      status: 'loading',
      stage:
        mode === OPERATING_MODES.CLOUD_ASSISTED_AI
          ? 'Validating minimized content locally'
          : 'Running selected local analysis',
      result: null,
    })

    try {
      const incidentSummary = buildIncidentSummary(selectedIncident)
      let request
      const options = { signal: controller.signal }

      const localEvents = timeline.map(({ event }) => event)
      const localFallbackRuleEngine =
        localEvents.length > 0
          ? {
              analyze: (_payload, context = {}) =>
                securityEngine
                  .createRuleEngine()
                  .analyze({ events: localEvents }, context),
            }
          : null

      if (mode === OPERATING_MODES.PRIVATE_AI) {
        request = {
          mode,
          incident: {
            incidentSummary: [
              selectedIncident.rule_id, selectedIncident.rule_name,
              selectedIncident.severity, selectedIncident.source, `${timeline.length} evidence events`,
            ].join(' | '),
            evidence: timeline.slice(0, 5).map(({ evidenceId, event }) => ({
              id: evidenceId,
              content: [
                event.event_type, event.status,
                event.metadata?.relative_time?.elapsed_seconds == null
                  ? null
                  : `elapsed=${event.metadata.relative_time.elapsed_seconds}s`,
              ].filter(Boolean).join(' | '),
            })),
          },
        }
        options.initializeIfDownloadable = false
      } else if (mode === OPERATING_MODES.ESSENTIAL_SECURITY) {
        request = {
          mode,
          incident: {
            incidentSummary,
            evidence: [],
            events: localEvents,
          },
        }
        options.ruleEngine = securityEngine.createRuleEngine()
      } else {
        if (localFallbackRuleEngine) {
          options.ruleEngine = localFallbackRuleEngine
        }
        const preview = await previewCloudPayloadLocally(selectedIncident.alert_id)
        if (
          requestSequence.current !== attempt ||
          selectionContext.current?.key !== requestKey
        ) {
          return
        }
        if (controller.signal.aborted) {
          setRunState({
            key: requestKey,
            status: 'cancelled',
            result: {
              ok: false,
              status: 'cancelled',
              selectedMode: mode,
              inferenceSource: INFERENCE_SOURCES.NONE,
              model: null,
              durationMs: null,
              fallbackReason: 'investigation/cancelled',
              code: 'investigation/cancelled',
              message:
                'The investigation was cancelled. Any returned inference result was discarded.',
            },
          })
          return
        }
        if (!isValidSnapshotPreview(preview, activeInvestigationId, selectedIncident)) {
          const error = preview?.error
          setRunState({
            key: requestKey,
            status:
              error?.code?.startsWith('securityEngine/invalid-')
                ? 'invalid_request'
                : 'unavailable',
            result: {
              ok: false,
              status:
                error?.code?.startsWith('securityEngine/invalid-')
                  ? 'invalid_request'
                  : 'unavailable',
              selectedMode: mode,
              inferenceSource: INFERENCE_SOURCES.NONE,
              model: null,
              durationMs: null,
              fallbackReason: error?.code ?? 'privacy-preview-invalid',
              code: error?.code ?? 'investigation/invalid-cloud-snapshot',
              message:
                error?.message ??
                'The Python runtime did not return the exact validated local snapshot for this incident. No inference was started.',
            },
          })
          return
        }
        const snapshot = preview.snapshot
        cloudSnapshotContext.current = {
          key: requestKey,
          attempt,
          investigationId: activeInvestigationId,
          incidentId: selectedIncident.alert_id,
          snapshot,
        }
        request = { mode, cloudSnapshot: snapshot }
        options.consentHandler = (
          outboundSnapshot,
          { contentFingerprint, consentChallenge },
        ) =>
          new Promise((resolve) => {
            const current = cloudSnapshotContext.current
            if (
              controller.signal.aborted ||
              current?.key !== requestKey ||
              current.attempt !== attempt ||
              current.snapshot !== snapshot ||
              selectionContext.current?.key !== requestKey ||
              !Object.isFrozen(outboundSnapshot) ||
              typeof contentFingerprint !== 'string' ||
              typeof consentChallenge !== 'string'
            ) {
              resolve(
                Object.freeze({
                  approved: false,
                  contentFingerprint,
                  consentChallenge,
                }),
              )
              return
            }
            pendingConsent.current = {
              resolve,
              contentFingerprint,
              consentChallenge,
              key: requestKey,
              attempt,
              snapshot,
            }
            setConsentRequest({
              outboundSnapshot,
              contentFingerprint,
              key: requestKey,
              attempt,
              snapshot,
            })
          })
      }

      const result = await service.investigateIncident(request, options)
      if (
        requestSequence.current !== attempt ||
        selectionContext.current?.key !== requestKey
      ) {
        return
      }
      if (controller.signal.aborted) {
        setRunState({
          key: requestKey,
          status: 'cancelled',
          result: {
            ok: false,
            status: 'cancelled',
            selectedMode: mode,
            inferenceSource: INFERENCE_SOURCES.NONE,
            model: null,
            durationMs: null,
            fallbackReason: 'investigation/cancelled',
            code: 'investigation/cancelled',
            message:
              'The investigation was cancelled. Any returned inference result was discarded.',
          },
        })
        return
      }
      saveCompletedReport({
        datasetId: activeInvestigationId,
        incidentId: selectedIncident.alert_id,
        signal: controller.signal,
        result,
      })
      setRunState({
        key: requestKey,
        status: result?.status ?? 'error',
        result:
          result && typeof result === 'object'
            ? result
            : {
                ok: false,
                status: 'error',
                selectedMode: mode,
                inferenceSource: INFERENCE_SOURCES.NONE,
                model: null,
                durationMs: null,
                fallbackReason: 'investigation/invalid-result',
                message: 'Investigation service returned an invalid result.',
              },
      })
    } catch (error) {
      if (
        requestSequence.current === attempt &&
        selectionContext.current?.key === requestKey
      ) {
        setRunState({
          key: requestKey,
          status: 'error',
          result: {
            ok: false,
            status: controller.signal.aborted ? 'cancelled' : 'error',
            selectedMode: mode,
            inferenceSource: INFERENCE_SOURCES.NONE,
            model: null,
            durationMs: null,
            fallbackReason: error?.code ?? 'investigation/failed',
            code: error?.code ?? 'investigation/failed',
            message: getErrorMessage(
              error,
              'The investigation could not be completed.',
            ),
          },
        })
      }
    } finally {
      if (activeRequest.current?.attempt === attempt) {
        activeRequest.current = null
      }
      if (cloudSnapshotContext.current?.attempt === attempt) {
        cloudSnapshotContext.current = null
      }
      if (pendingConsent.current?.attempt === attempt) {
        resolvePendingConsent(false)
      }
    }
  }

  function cancelInvestigation() {
    const request = activeRequest.current
    if (!request) {
      return
    }
    if (pendingConsent.current?.attempt === request.attempt) {
      resolvePendingConsent(false)
    }
    request.controller.abort()
  }

  function approveConsent() {
    const pending = pendingConsent.current
    const currentSnapshot = cloudSnapshotContext.current
    if (
      !pending ||
      pending.key !== selectionContext.current?.key ||
      pending.attempt !== activeRequest.current?.attempt ||
      pending.snapshot !== currentSnapshot?.snapshot ||
      currentSnapshot?.key !== pending.key
    ) {
      resolvePendingConsent(false)
      return
    }
    resolvePendingConsent(true)
  }

  function cancelConsent() {
    resolvePendingConsent(false)
  }

  const onlineLabel =
    online === null ? 'Network status unknown' : online ? 'Online' : 'Offline'
  const incidentStats = [
    ['Evidence events', timeline.length],
    ['Referenced events', evidenceIds.length],
    ['Events analyzed', statistics?.eventCount ?? events.length],
    ['Total findings', statistics?.alertCount ?? alerts.length],
    ['Malformed records', statistics?.malformedRecordCount ?? 'Not reported'],
  ]

  return (
    <div className="investigator-page">
      <section className="overview-intro investigator-intro">
        <div>
          <p className="section-eyebrow">LOCAL INVESTIGATION WORKSPACE</p>
          <h2>AI Investigator</h2>
          <p className="overview-description">
            Review an existing finding and its evidence. Each run uses the
            selected mode only; raw evidence stays in this browser.
          </p>
        </div>
        <span className="firewall-blocked-badge">
          <LockKeyhole size={15} aria-hidden="true" />
          {CLOUD_EXECUTION_ENABLED
            ? 'Hybrid cloud consent-gated'
            : 'Production cloud execution disabled'}
        </span>
      </section>

      <div className="firewall-safety-note" role="note">
        <ShieldCheck size={18} aria-hidden="true" />
        <p>
          Private AI is pinned to on-device inference and will not fall back to
          cloud. Essential Security runs deterministic Python rules and is not
          AI-generated. Cloud-assisted analysis uses Firebase PREFER_ON_DEVICE
          only after fresh approval of the exact validated snapshot; cancelling
          after dispatch cannot retract data already transmitted. NVD approval
          is separate.
        </p>
      </div>

      <LocalModelStatus
        availability={availability}
        initialization={initialization}
        onInitialize={handleInitializeModel}
        onCancel={cancelInitialization}
      />

      <section className="panel investigator-selection-panel">
        <div className="panel-heading">
          <div>
            <p className="section-eyebrow">SHARED INVESTIGATION STATE</p>
            <h3>Incident and evidence</h3>
          </div>
          <span
            className={`investigator-network-status ${
              online === false ? 'investigator-network-offline' : ''
            }`}
          >
            <Activity size={14} aria-hidden="true" />
            {onlineLabel}
          </span>
        </div>

        {!activeInvestigationId ? (
          <EmptyState
            icon={Bot}
            title="No active investigation"
            description="Import and analyze a log file first. The Investigator uses only findings and evidence held in the shared in-memory investigation."
          />
        ) : alerts.length === 0 ? (
          <EmptyState
            icon={Shield}
            title="No findings to investigate"
            description="The active investigation contains no selectable incidents."
          />
        ) : (
          <>
            <label className="investigator-select-label" htmlFor="investigator-incident">
              Select an existing incident
            </label>
            <select
              id="investigator-incident"
              value={selectedIncidentId ?? ''}
              onChange={(event) => selectIncident(event.currentTarget.value || null)}
            >
              <option value="">Choose an incident</option>
              {alerts.map((alert) => (
                <option key={alert.alert_id} value={alert.alert_id}>
                  {alert.severity.toUpperCase()} · {alert.rule_name} · {alert.source}
                </option>
              ))}
            </select>
            {selectedIncident ? (
              <div className="investigator-incident-details">
                <div className="investigator-incident-heading">
                  <div>
                    <span className={`severity-label severity-${selectedIncident.severity}`}>
                      {selectedIncident.severity}
                    </span>
                    <h4>{selectedIncident.rule_name}</h4>
                  </div>
                  <code>{selectedIncident.rule_id}</code>
                </div>
                <p>{selectedIncident.description}</p>
                <dl className="investigator-stat-grid">
                  {incidentStats.map(([label, value]) => (
                    <div key={label}>
                      <dt>{label}</dt>
                      <dd>{value}</dd>
                    </div>
                  ))}
                </dl>
                <div className="investigator-timeline">
                  <div className="investigator-subheading">
                    <h4>Evidence timeline · local only</h4>
                    <span>{timeline.length} event{timeline.length === 1 ? '' : 's'}</span>
                  </div>
                  {timeline.length > 0 ? (
                    <ol>
                      {timeline.map(({ evidenceId, event }) => (
                        <li key={evidenceId}>
                          <div>
                            <strong>{event.event_type ?? 'Evidence event'}</strong>
                            <time>{event.timestamp ?? 'Timestamp unavailable'}</time>
                          </div>
                          <code>{evidenceId}</code>
                          <pre>{JSON.stringify(event, null, 2)}</pre>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    <p className="investigator-empty-evidence">
                      No resolvable evidence events are associated with this incident.
                    </p>
                  )}
                  {timelineResult.missingEvidenceIds.length > 0 && (
                    <p className="investigator-data-warning" role="alert">
                      Missing evidence references:{' '}
                      {timelineResult.missingEvidenceIds.join(', ')}
                    </p>
                  )}
                  {timelineResult.invalidReferenceCount > 0 && (
                    <p className="investigator-data-warning" role="alert">
                      {timelineResult.invalidReferenceCount} invalid evidence reference(s).
                    </p>
                  )}
                </div>
              </div>
            ) : (
              <p className="investigator-empty-evidence">
                Choose an incident to inspect its severity, evidence, timeline,
                and statistics.
              </p>
            )}
          </>
        )}
      </section>

      <section className="investigator-mode-section" aria-labelledby="investigator-mode-title">
        <div>
          <p className="section-eyebrow">EXPLICIT OPERATING MODE</p>
          <h3 id="investigator-mode-title">Choose how to investigate</h3>
        </div>
        <div className="investigator-mode-grid">
          {MODE_OPTIONS.map(({ id, title, description, icon: Icon }) => (
            <button
              key={id}
              className={`investigator-mode-card${mode === id ? ' investigator-mode-card-active' : ''}`}
              type="button"
              aria-pressed={mode === id}
              onClick={() => setMode(id)}
            >
              <span className="investigator-icon" aria-hidden="true">
                <Icon size={18} />
              </span>
              <strong>{title}</strong>
              <span>{description}</span>
            </button>
          ))}
        </div>
        {mode === OPERATING_MODES.PRIVATE_AI &&
          availability.status !== 'ready' && (
            <p className="investigator-mode-hint" role="status">
              Private AI is unavailable until this device reports the model
              ready. No cloud fallback will be attempted.
            </p>
          )}
        {mode === OPERATING_MODES.CLOUD_ASSISTED_AI && !cloudEvidenceIsValid && (
          <p className="investigator-mode-hint" role="status">
            Cloud-payload-v1 preview requires a security incident with all
            evidence references resolved.
          </p>
        )}
      </section>

      <section className="panel investigator-run-panel">
        <div className="investigator-run-copy">
          <p className="section-eyebrow">READY TO RUN</p>
          <h3>{MODE_OPTIONS.find((option) => option.id === mode)?.title}</h3>
          <p>
            {mode === OPERATING_MODES.CLOUD_ASSISTED_AI
              ? 'The local Python engine will validate a minimized snapshot first. The consent dialog shows the exact final content before Firebase PREFER_ON_DEVICE execution.'
              : mode === OPERATING_MODES.ESSENTIAL_SECURITY
                ? 'Only the selected incident’s normalized evidence events are passed to the deterministic Python rules.'
                : 'Only the selected incident and its evidence are passed to the on-device-only route.'}
          </p>
        </div>
        <div className="investigator-run-actions">
          <button
            className="button button-primary"
            type="button"
            disabled={!canRun}
            onClick={handleRunInvestigation}
          >
            {mode === OPERATING_MODES.CLOUD_ASSISTED_AI
              ? 'Review sanitized cloud request'
              : 'Run investigation'}
          </button>
          {isRunning && (
            <button
              className="button button-secondary"
              type="button"
              onClick={cancelInvestigation}
            >
              Cancel
            </button>
          )}
        </div>
      </section>

      {isRunning && (
        <div className="investigator-progress" role="status" aria-live="polite">
          <span className="state-dot" aria-hidden="true" />
          {activeRunState.stage ?? 'Investigation in progress'}
        </div>
      )}
      <InvestigationOutcome result={runResult} incident={selectedIncident} />

      {consentRequest && (
        <ConsentDialog
          outboundSnapshot={consentRequest.outboundSnapshot}
          contentFingerprint={consentRequest.contentFingerprint}
          destination={DESTINATION}
          purpose={PURPOSE}
          onApprove={approveConsent}
          onCancel={cancelConsent}
        />
      )}
    </div>
  )
}

export default InvestigatorPage
