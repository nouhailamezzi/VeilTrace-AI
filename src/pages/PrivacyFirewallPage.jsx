import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import {
  ArrowUpRight,
  Fingerprint,
  LockKeyhole,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import ConsentDialog from '../components/ConsentDialog'
import EmptyState from '../components/EmptyState'
import useInvestigation from '../context/useInvestigation'
import { isVerifiedCloudSnapshot } from '../security/securityEngine.js'

const DESTINATION = 'Google Gemini through Firebase AI Logic (disabled in this build)'
const PURPOSE =
  'Potential cloud-assisted analysis of the selected security incident using only the minimized, validated cloud-payload-v1 content.'
const EVIDENCE_PAGE_SIZE = 20
const EMPTY_EVIDENCE_IDS = Object.freeze([])

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return 'Unavailable'
  }
  if (bytes < 1000) {
    return `${bytes} B`
  }
  return `${(bytes / 1000).toFixed(1)} KB`
}

function formatCategory(category) {
  return category.replaceAll('_', ' ')
}

function getErrorMessage(error, fallback) {
  if (typeof error?.message === 'string' && error.message.trim()) {
    return error.message
  }
  return fallback
}

function classifyPreviewError(result, runtimeStatus) {
  const code = result?.error?.code ?? ''
  if (
    runtimeStatus === 'unavailable' ||
    code.startsWith('securityRuntime/worker-') ||
    code === 'securityRuntime/runtime-unavailable'
  ) {
    return 'unavailable'
  }
  if (code.startsWith('securityEngine/invalid-')) {
    return 'invalid'
  }
  return 'rejected'
}

function Stat({ label, value, detail }) {
  return (
    <div className="firewall-stat">
      <span>{label}</span>
      <strong>{value}</strong>
      {detail && <small>{detail}</small>}
    </div>
  )
}

function EvidenceComparison({ event, sanitizedEvent }) {
  return (
    <article className="firewall-evidence-card">
      <div className="firewall-evidence-heading">
        <strong>{event.event_type || 'Evidence event'}</strong>
        <code>{event.event_id}</code>
      </div>
      <div className="firewall-evidence-columns">
        <section>
          <h4>Original evidence · local only</h4>
          <pre>{JSON.stringify(event, null, 2)}</pre>
        </section>
        <section>
          <h4>Python-sanitized result</h4>
          <pre>{JSON.stringify(sanitizedEvent, null, 2)}</pre>
        </section>
      </div>
    </article>
  )
}

function PreviewState({ status, error, runtimeStatus }) {
  if (status === 'loading') {
    return (
      <div className="firewall-state" role="status">
        <span className="state-dot" aria-hidden="true" />
        Sanitizing selected evidence and validating the local payload…
      </div>
    )
  }
  if (status === 'unavailable') {
    return (
      <div className="firewall-message firewall-message-warning" role="alert">
        <TriangleAlert size={18} aria-hidden="true" />
        <div>
          <strong>Local Python privacy runtime unavailable</strong>
          <p>{error || `Runtime status: ${runtimeStatus}.`}</p>
        </div>
      </div>
    )
  }
  if (status === 'invalid' || status === 'rejected') {
    return (
      <div className="firewall-message firewall-message-error" role="alert">
        <TriangleAlert size={18} aria-hidden="true" />
        <div>
          <strong>
            {status === 'invalid'
              ? 'Selected incident or evidence is invalid'
              : 'Privacy preview was rejected'}
          </strong>
          <p>{error || 'No payload was approved or transmitted.'}</p>
          <p>No cloud executor was called.</p>
        </div>
      </div>
    )
  }
  return null
}

function PrivacyFirewallPage() {
  const {
    activeInvestigationId,
    analysisStatus,
    analysisError,
    alerts,
    events,
    selectedIncident,
    selectedIncidentId,
    selectIncident,
    sanitizeSelectedRecords,
    previewCloudPayloadLocally,
    runtimeStatus,
  } = useInvestigation()
  const [previewState, setPreviewState] = useState(null)
  const [evidencePaging, setEvidencePaging] = useState(null)
  const [consentRequest, setConsentRequest] = useState(null)
  const [consentOutcome, setConsentOutcome] = useState(null)
  const [isCheckingConsent, setIsCheckingConsent] = useState(false)
  const previewSequence = useRef(0)
  const consentSequence = useRef(0)
  const pendingConsent = useRef(null)
  const currentConsentContext = useRef(null)

  const eventsById = useMemo(
    () => new Map(events.map((event) => [event.event_id, event])),
    [events],
  )
  const selectionKey = JSON.stringify([activeInvestigationId, selectedIncidentId])
  const selectedEvidenceIds = Array.isArray(selectedIncident?.evidence_event_ids)
    ? selectedIncident.evidence_event_ids
    : EMPTY_EVIDENCE_IDS
  const evidenceIsValid =
    selectedIncident?.category === 'security' &&
    selectedEvidenceIds.length > 0 &&
    selectedEvidenceIds.every(
      (id) => typeof id === 'string' && id.length > 0 && eventsById.has(id),
    ) &&
    new Set(selectedEvidenceIds).size === selectedEvidenceIds.length
  const evidenceError =
    selectedIncident?.category !== 'security'
      ? 'Cloud-payload-v1 previews are limited to security-category alerts.'
      : 'Every selected alert evidence reference must resolve uniquely in the active investigation.'
  const activePreviewState =
    previewState?.selectionKey === selectionKey
      ? previewState
      : selectedIncident && evidenceIsValid
        ? { status: 'loading' }
        : selectedIncident
          ? { status: 'invalid', error: evidenceError }
          : { status: 'idle' }
  const activeSnapshot =
    activePreviewState.status === 'ready'
      ? activePreviewState.preview.snapshot
      : null
  const visibleEvidenceCount =
    evidencePaging?.selectionKey === selectionKey
      ? evidencePaging.count
      : EVIDENCE_PAGE_SIZE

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
      }),
    )
  }, [])

  useLayoutEffect(() => {
    currentConsentContext.current = {
      activeInvestigationId,
      selectedIncidentId,
      snapshot: activeSnapshot,
    }
    const pending = pendingConsent.current
    if (
      pending &&
      (pending.alertId !== selectedIncidentId ||
        pending.investigationId !== activeInvestigationId ||
        pending.snapshot !== currentConsentContext.current.snapshot)
    ) {
      pendingConsent.current = null
      pending.resolve(
        Object.freeze({
          approved: false,
          contentFingerprint: pending.contentFingerprint,
        }),
      )
    }
  }, [
    activeInvestigationId,
    activeSnapshot,
    selectedIncidentId,
  ])

  useEffect(() => {
    const sequence = ++previewSequence.current
    if (!activeInvestigationId || !selectedIncidentId || !selectedIncident) {
      return undefined
    }

    const alert = selectedIncident
    const evidenceIds = [...selectedEvidenceIds]
    if (!evidenceIsValid) {
      return undefined
    }

    let active = true
    async function buildPreview() {
      const sanitized = await sanitizeSelectedRecords({
        eventIds: evidenceIds,
        alertIds: [alert.alert_id],
      })
      if (!active || sequence !== previewSequence.current) {
        return
      }
      if (!sanitized?.ok) {
        setPreviewState({
          selectionKey,
          status: classifyPreviewError(sanitized, runtimeStatus.status),
          error: getErrorMessage(
            sanitized?.error,
            'The Python privacy engine rejected the selected records.',
          ),
        })
        return
      }

      const preview = await previewCloudPayloadLocally(alert.alert_id)
      if (!active || sequence !== previewSequence.current) {
        return
      }
      if (!preview?.ok) {
        setPreviewState({
          selectionKey,
          status: classifyPreviewError(preview, runtimeStatus.status),
          error: getErrorMessage(
            preview?.error,
            'The Python privacy engine rejected the cloud payload preview.',
          ),
        })
        return
      }
      const references = preview.localEvidenceReferences
      if (
        preview.investigationId !== activeInvestigationId ||
        preview.validated !== true ||
        preview.localOnly !== true ||
        preview.cloudAnalysisStatus !== 'blocked' ||
        !preview.snapshot ||
        !isVerifiedCloudSnapshot(preview.snapshot) ||
        preview.snapshot.contract !== 'cloud-payload-v1' ||
        !Object.isFrozen(preview.snapshot) ||
        !Object.isFrozen(preview.snapshot.payload) ||
        !Object.isFrozen(preview.snapshot.localEvidenceReferences) ||
        !Object.isFrozen(preview.snapshot.privacyStatistics) ||
        preview.payload !== preview.snapshot.payload ||
        preview.privacyStatistics !== preview.snapshot.privacyStatistics ||
        preview.localEvidenceReferences !==
          preview.snapshot.localEvidenceReferences ||
        preview.snapshot.privacyStatistics?.remainingSensitiveValueCount !== 0 ||
        references?.investigationId !== activeInvestigationId ||
        references?.alertId !== alert.alert_id ||
        JSON.stringify(references?.eventIds) !== JSON.stringify(evidenceIds)
      ) {
        setPreviewState({
          selectionKey,
          status: 'invalid',
          error:
            'The Python runtime did not return a validated, local-only snapshot for this exact incident and evidence selection.',
        })
        return
      }
      const sanitizedById = new Map(
        (sanitized.events ?? []).map((event) => [event.event_id, event]),
      )
      if (evidenceIds.some((id) => !sanitizedById.has(id))) {
        setPreviewState({
          selectionKey,
          status: 'invalid',
          error:
            'The Python sanitizer did not return every selected evidence event.',
        })
        return
      }
      setPreviewState({
        selectionKey,
        status: 'ready',
        sanitized,
        preview,
        sanitizedById,
      })
    }

    buildPreview().catch((error) => {
      if (active && sequence === previewSequence.current) {
        setPreviewState({
          selectionKey,
          status:
            runtimeStatus.status === 'unavailable' ? 'unavailable' : 'rejected',
          error: getErrorMessage(
            error,
            'Local privacy processing failed. No payload was approved or transmitted.',
          ),
        })
      }
    })
    return () => {
      active = false
    }
  }, [
    activeInvestigationId,
    evidenceIsValid,
    eventsById,
    previewCloudPayloadLocally,
    runtimeStatus.status,
    sanitizeSelectedRecords,
    selectedIncident,
    selectedEvidenceIds,
    selectedIncidentId,
    selectionKey,
  ])

  async function requestConsent() {
    if (
      activePreviewState.status !== 'ready' ||
      isCheckingConsent ||
      consentRequest
    ) {
      return
    }
    const snapshot = activePreviewState.preview.snapshot
    const selectedAlertId = selectedIncidentId
    const selectedInvestigationId = activeInvestigationId
    const attempt = ++consentSequence.current
    setConsentOutcome(null)
    setIsCheckingConsent(true)

    try {
      const { OPERATING_MODES, routeInference } = await import(
        '../ai/hybridRouter.js'
      )
      const result = await routeInference(snapshot, {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        consentHandler: (outboundSnapshot, { contentFingerprint }) =>
          new Promise((resolve) => {
            if (
              !Object.isFrozen(outboundSnapshot) ||
              typeof contentFingerprint !== 'string' ||
              currentConsentContext.current?.selectedIncidentId !== selectedAlertId ||
              currentConsentContext.current?.activeInvestigationId !==
                selectedInvestigationId ||
              currentConsentContext.current?.snapshot !== snapshot
            ) {
              resolve(
                Object.freeze({
                  approved: false,
                  contentFingerprint,
                }),
              )
              return
            }
            pendingConsent.current = {
              resolve,
              contentFingerprint,
              snapshot,
              alertId: selectedAlertId,
              investigationId: selectedInvestigationId,
              attempt,
            }
            setConsentRequest({
              outboundSnapshot,
              contentFingerprint,
              snapshot,
              alertId: selectedAlertId,
              investigationId: selectedInvestigationId,
            })
          }),
      })
      if (attempt !== consentSequence.current) {
        return
      }
      if (
        currentConsentContext.current?.selectedIncidentId !== selectedAlertId ||
        currentConsentContext.current?.activeInvestigationId !==
          selectedInvestigationId ||
        currentConsentContext.current?.snapshot !== snapshot
      ) {
        return
      }
      if (result.code === 'hybridRouter/consent-denied') {
        setConsentOutcome({
          snapshot,
          status: 'cancelled',
          message: 'Consent was cancelled. No content was transmitted.',
        })
      } else if (result.code === 'hybridRouter/cloud-analysis-disabled') {
        setConsentOutcome({
          snapshot,
          status: 'blocked',
          message:
            'The router accepted the single-use consent receipt for this exact snapshot, then blocked execution. No inference request was made.',
        })
      } else {
        setConsentOutcome({
          snapshot,
          status: 'rejected',
          message:
            result.message ||
            'The router rejected this approval. No inference request was made.',
        })
      }
    } catch (error) {
      if (attempt === consentSequence.current) {
        setConsentOutcome({
          snapshot,
          status: 'rejected',
          message: getErrorMessage(
            error,
            'Consent validation failed. No inference request was made.',
          ),
        })
      }
    } finally {
      if (attempt === consentSequence.current) {
        setConsentRequest(null)
        setIsCheckingConsent(false)
      }
    }
  }

  function approveConsent() {
    const pending = pendingConsent.current
    if (!pending) {
      return
    }
    if (
      pending.snapshot !== activeSnapshot ||
      pending.alertId !== currentConsentContext.current?.selectedIncidentId ||
      pending.investigationId !==
        currentConsentContext.current?.activeInvestigationId
    ) {
      resolvePendingConsent(false)
      setConsentOutcome({
        snapshot: pending.snapshot,
        status: 'cancelled',
        message:
          'The selected content changed. This approval was invalidated; nothing was transmitted.',
      })
      return
    }
    resolvePendingConsent(true)
  }

  function cancelConsent() {
    const pending = pendingConsent.current
    if (pending) {
      resolvePendingConsent(false)
      setConsentOutcome({
        snapshot: pending.snapshot,
        status: 'cancelled',
        message: 'Consent was cancelled. No content was transmitted.',
      })
    }
  }

  const stats = activePreviewState.preview?.privacyStatistics
  const sanitizedAlert = activePreviewState.sanitized?.alerts?.find(
    (alert) => alert.alert_id === selectedIncidentId,
  )
  const evidenceIds = selectedEvidenceIds
  const originalBytes = stats?.originalSelectionBytes
  const payloadBytes = stats?.cloudPayloadBytes
  const reductionPercent =
    Number.isFinite(originalBytes) &&
    originalBytes > 0 &&
    Number.isFinite(payloadBytes)
      ? Math.round((1 - payloadBytes / originalBytes) * 100)
      : null
  const reduction = reductionPercent === null
    ? 'Unavailable'
    : reductionPercent >= 0
      ? `${reductionPercent}%`
      : `-${Math.abs(reductionPercent)}%`
  const hasInvestigation = Boolean(activeInvestigationId)
  const selectableAlerts = alerts

  return (
    <div className="privacy-firewall-page">
      <section className="overview-intro firewall-intro">
        <div>
          <p className="section-eyebrow">LOCAL PRIVACY CONTROLS</p>
          <h2>Privacy Firewall</h2>
          <p className="overview-description">
            Inspect Python-sanitized evidence and the exact validated
            cloud-payload-v1 preview before any potential external use. Original
            evidence stays in this browser.
          </p>
        </div>
        <span className="firewall-blocked-badge">
          <LockKeyhole size={15} aria-hidden="true" />
          Cloud execution disabled
        </span>
      </section>

      <div className="firewall-safety-note" role="note">
        <ShieldCheck size={18} aria-hidden="true" />
        <p>
          Raw logs, original evidence, pseudonym mappings, and consent receipts
          are not sent or persisted by this page. Threat-intelligence lookups
          require separate NVD approval. Detection is coverage-limited; a clean
          result is not a guarantee of anonymity.
        </p>
      </div>

      {!hasInvestigation ? (
        <section className="panel firewall-empty">
          <EmptyState
            icon={analysisStatus === 'processing' ? Fingerprint : ShieldAlert}
            title={
              analysisStatus === 'processing'
                ? 'Local analysis in progress'
                : runtimeStatus.status === 'unavailable' ||
                    analysisStatus === 'error'
                  ? 'Local privacy engine unavailable'
                  : 'No active investigation'
            }
            description={
              analysisStatus === 'processing'
                ? 'Existing incidents and evidence will be available when local analysis completes.'
                : analysisError?.message ??
                  'Import logs and run the local Python security engine to select an incident.'
            }
            action={
              <Link className="text-button" to="/import-logs">
                Open Import Logs <ArrowUpRight size={14} aria-hidden="true" />
              </Link>
            }
          />
        </section>
      ) : selectableAlerts.length === 0 ? (
        <section className="panel firewall-empty">
          <EmptyState
            icon={ShieldCheck}
            title="No incidents to protect"
            description="The active local investigation has no deterministic alerts to preview."
            action={
              <Link className="text-button" to="/incidents">
                Review investigation <ArrowUpRight size={14} aria-hidden="true" />
              </Link>
            }
          />
        </section>
      ) : (
        <>
          <section className="panel firewall-selection" aria-labelledby="firewall-selection-title">
            <div className="panel-heading">
              <div>
                <p className="section-eyebrow">SHARED INVESTIGATION</p>
                <h2 id="firewall-selection-title">Select an incident</h2>
              </div>
              <span className="panel-state">
                <span className="state-dot state-dot-muted" aria-hidden="true" />
                {alerts.length} finding{alerts.length === 1 ? '' : 's'}
              </span>
            </div>
            <label className="firewall-select-label" htmlFor="firewall-incident">
              Incident and associated evidence
            </label>
            <select
              id="firewall-incident"
              value={selectedIncidentId ?? ''}
              onChange={(event) => selectIncident(event.currentTarget.value || null)}
            >
              <option value="">Choose an incident</option>
              {selectableAlerts.map((alert) => (
                <option key={alert.alert_id} value={alert.alert_id}>
                  {alert.rule_name} · {alert.severity} · {alert.event_count} evidence event
                  {alert.event_count === 1 ? '' : 's'}
                </option>
              ))}
            </select>
            {selectedIncident && (
              <p className="firewall-selection-summary">
                <strong>{selectedIncident.rule_name}</strong>
                <span>
                  {selectedIncident.rule_id} · {selectedIncident.category} ·{' '}
                  {evidenceIds.length} associated event
                  {evidenceIds.length === 1 ? '' : 's'}
                </span>
              </p>
            )}
          </section>

          {!selectedIncident ? (
            <section className="panel firewall-empty">
              <EmptyState
                icon={Fingerprint}
                title="Choose an incident to inspect"
                description="The Python runtime will sanitize that incident and all of its associated evidence locally."
                compact
              />
            </section>
          ) : (
            <>
              <PreviewState
                status={activePreviewState.status}
                error={activePreviewState.error}
                runtimeStatus={runtimeStatus.status}
              />

              {activePreviewState.status === 'ready' && (
                <>
                  <section className="firewall-stats" aria-label="Privacy statistics">
                    <Stat
                      label="Sensitive values detected"
                      value={stats.detectedValueCount}
                      detail={`${Object.values(stats.detectedCategories).reduce((sum, count) => sum + count, 0)} categorized match(es)`}
                    />
                    <Stat
                      label="Values protected"
                      value={stats.protectedValueCount}
                      detail={`${stats.remainingSensitiveValueCount} engine-recognized sensitive value(s) remain`}
                    />
                    <Stat
                      label="Payload reduction"
                      value={reduction}
                      detail={`${formatBytes(originalBytes)} selected → ${formatBytes(payloadBytes)} payload${
                        reductionPercent === null
                          ? ''
                          : reductionPercent >= 0
                            ? ' (smaller)'
                            : ' (larger)'
                      }`}
                    />
                    <Stat
                      label="Validation"
                      value="Passed"
                      detail="Event · sanitization · cloud-payload-v1"
                    />
                  </section>

                  <section className="panel firewall-categories" aria-labelledby="firewall-categories-title">
                    <div className="panel-heading">
                      <div>
                        <p className="section-eyebrow">LOCAL PYTHON ENGINE</p>
                        <h2 id="firewall-categories-title">Privacy findings</h2>
                      </div>
                      <span className="firewall-validated">
                        <ShieldCheck size={15} aria-hidden="true" />
                        Snapshot validated
                      </span>
                    </div>
                    <div className="firewall-category-grid">
                      <div>
                        <h3>Detected sensitive categories</h3>
                        {Object.keys(stats.detectedCategories).length > 0 ? (
                          <ul>
                            {Object.entries(stats.detectedCategories).map(
                              ([category, count]) => (
                                <li key={category}>
                                  <span>{formatCategory(category)}</span>
                                  <strong>{count}</strong>
                                </li>
                              ),
                            )}
                          </ul>
                        ) : (
                          <p>No sensitive categories were detected.</p>
                        )}
                      </div>
                      <div>
                        <h3>Protected entities</h3>
                        {Object.keys(stats.protectedCategories).length > 0 ? (
                          <ul>
                            {Object.entries(stats.protectedCategories).map(
                              ([category, count]) => (
                                <li key={category}>
                                  <span>{formatCategory(category)}</span>
                                  <strong>{count}</strong>
                                </li>
                              ),
                            )}
                          </ul>
                        ) : (
                          <p>No protected entities were reported.</p>
                        )}
                        {sanitizedAlert && (
                          <div className="firewall-aliases">
                            {[
                              ['Source IP', sanitizedAlert.source_ip],
                              ['Username', sanitizedAlert.username],
                            ]
                              .filter(([, value]) => typeof value === 'string')
                              .map(([label, value]) => (
                                <span key={label}>
                                  <small>{label}</small>
                                  <code>{value}</code>
                                </span>
                              ))}
                          </div>
                        )}
                      </div>
                    </div>
                    <ul className="firewall-validation-list" aria-label="Validation checks">
                      {Object.entries(stats.validationOutcome).map(([name, value]) => (
                        <li key={name}>
                          <ShieldCheck size={14} aria-hidden="true" />
                          {formatCategory(name)}: {value}
                        </li>
                      ))}
                    </ul>
                  </section>

                  <section className="panel firewall-evidence" aria-labelledby="firewall-evidence-title">
                    <div className="panel-heading">
                      <div>
                        <p className="section-eyebrow">LOCAL EVIDENCE ONLY</p>
                        <h2 id="firewall-evidence-title">
                          Original and sanitized evidence
                        </h2>
                      </div>
                      <span>{evidenceIds.length} associated</span>
                    </div>
                    <p className="firewall-panel-description">
                      Original records are displayed locally for comparison.
                      The validated outbound payload below does not contain
                      event IDs, raw messages, timestamps, or metadata.
                    </p>
                    <div className="firewall-evidence-list">
                      {evidenceIds.slice(0, visibleEvidenceCount).map((id) => (
                        <EvidenceComparison
                          key={id}
                          event={eventsById.get(id)}
                          sanitizedEvent={activePreviewState.sanitizedById.get(id)}
                        />
                      ))}
                    </div>
                    {evidenceIds.length > visibleEvidenceCount && (
                      <button
                        className="text-button"
                        type="button"
                        onClick={() => {
                          setEvidencePaging({
                            selectionKey,
                            count: Math.min(
                              visibleEvidenceCount + EVIDENCE_PAGE_SIZE,
                              evidenceIds.length,
                            ),
                          })
                        }}
                      >
                        Show next{' '}
                        {Math.min(
                          EVIDENCE_PAGE_SIZE,
                          evidenceIds.length - visibleEvidenceCount,
                        )}{' '}
                        evidence event(s)
                      </button>
                    )}
                  </section>

                  <section className="panel firewall-payload" aria-labelledby="firewall-payload-title">
                    <div className="panel-heading">
                      <div>
                        <p className="section-eyebrow">CLOUD-PAYLOAD-V1</p>
                        <h2 id="firewall-payload-title">
                          Validated outbound preview
                        </h2>
                      </div>
                      <span className="firewall-blocked-badge">
                        <LockKeyhole size={14} aria-hidden="true" />
                        Local only
                      </span>
                    </div>
                    <p className="firewall-panel-description">
                      Validation passed in the existing Python runtime. This
                      JSON is a preview only; production cloud inference is
                      disabled.
                    </p>
                    <pre className="firewall-payload-json">
                      {JSON.stringify(activePreviewState.preview.payload, null, 2)}
                    </pre>
                    <div className="firewall-consent-action">
                      <div>
                        <strong>Consent is scoped to the exact final content</strong>
                        <p>
                          Every attempt uses a fresh, single-use router receipt.
                          Approval does not enable cloud execution.
                        </p>
                      </div>
                      <button
                        className="button button-primary"
                        type="button"
                        onClick={requestConsent}
                        disabled={isCheckingConsent || Boolean(consentRequest)}
                      >
                        {isCheckingConsent
                          ? 'Waiting for consent…'
                          : 'Review outbound content'}
                      </button>
                    </div>
                    {consentOutcome?.snapshot === activeSnapshot && (
                      <div
                        className={`firewall-consent-outcome firewall-consent-${consentOutcome.status}`}
                        role={consentOutcome.status === 'rejected' ? 'alert' : 'status'}
                      >
                        {consentOutcome.message}
                      </div>
                    )}
                  </section>
                </>
              )}
            </>
          )}
        </>
      )}

      {consentRequest?.snapshot === activeSnapshot &&
        consentRequest.alertId === selectedIncidentId &&
        consentRequest.investigationId === activeInvestigationId && (
          <ConsentDialog
            key={consentRequest.contentFingerprint}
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

export default PrivacyFirewallPage
