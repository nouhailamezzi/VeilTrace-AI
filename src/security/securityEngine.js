import { createPythonSecurityRuntime } from './pythonRuntime.js'
import { validateCloudPayloadV1 } from './cloudPayloadV1.js'

const RULE_ENGINE_INFERENCE_SOURCE = 'rule_engine'

export const SECURITY_LOG_SOURCES = Object.freeze([
  'OpenSSH',
  'Linux',
  'Apache',
])

export const SECURITY_ENGINE_LIMITS = Object.freeze({
  maxLogBytes: 600_000,
  maxRequestBytes: 900_000,
  maxLineChars: 16_384,
  maxLines: 5_000,
  maxOutputBytes: 2_400_000,
  maxEvents: 5_000,
  maxActiveInvestigations: 2,
  maxStoredInvestigations: 10,
})

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const VERIFIED_CLOUD_SNAPSHOTS = new WeakSet()
const EMPTY_STATUS = Object.freeze({
  status: 'idle',
  errorCode: null,
  stage: null,
  completed: 0,
  total: 0,
})

export class SecurityEngineError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'SecurityEngineError'
    this.code = code
  }
}

function cloneJson(value) {
  return JSON.parse(JSON.stringify(value))
}

function freezeDeep(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const child of Object.values(value)) {
      freezeDeep(child)
    }
  }
  return value
}

function isNonNegativeInteger(value) {
  return Number.isInteger(value) && value >= 0
}

function normalizePrivacyStatistics(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new SecurityEngineError(
      'securityEngine/invalid-privacy-statistics',
      'The local privacy engine returned invalid statistics.',
    )
  }
  const allowedKeys = new Set([
    'detectedCategories',
    'protectedCategories',
    'detectedValueCount',
    'protectedValueCount',
    'remainingSensitiveValueCount',
    'validationOutcome',
    'originalSelectionBytes',
    'sanitizedSelectionBytes',
    'cloudPayloadBytes',
  ])
  if (Object.keys(value).some((key) => !allowedKeys.has(key))) {
    throw new SecurityEngineError(
      'securityEngine/invalid-privacy-statistics',
      'The local privacy engine returned unsupported statistics.',
    )
  }
  const {
    detectedCategories,
    protectedCategories,
    detectedValueCount,
    protectedValueCount,
    remainingSensitiveValueCount,
    validationOutcome,
    originalSelectionBytes,
    sanitizedSelectionBytes,
    cloudPayloadBytes,
  } = value
  const normalizeCategories = (categories) => {
    if (!categories || typeof categories !== 'object' || Array.isArray(categories)) {
      throw new SecurityEngineError(
        'securityEngine/invalid-privacy-statistics',
        'The local privacy engine returned invalid category counts.',
      )
    }
    return Object.fromEntries(
      Object.entries(categories).map(([category, count]) => {
        if (!/^[a-z0-9_]{1,40}$/.test(category) || !isNonNegativeInteger(count)) {
          throw new SecurityEngineError(
            'securityEngine/invalid-privacy-statistics',
            'The local privacy engine returned invalid category counts.',
          )
        }
        return [category, count]
      }),
    )
  }
  if (
    !isNonNegativeInteger(detectedValueCount) ||
    !isNonNegativeInteger(protectedValueCount) ||
    !isNonNegativeInteger(remainingSensitiveValueCount) ||
    !isNonNegativeInteger(originalSelectionBytes) ||
    !isNonNegativeInteger(sanitizedSelectionBytes) ||
    !isNonNegativeInteger(cloudPayloadBytes) ||
    detectedValueCount !==
      protectedValueCount + remainingSensitiveValueCount ||
    !validationOutcome ||
    validationOutcome.eventContracts !== 'passed' ||
    validationOutcome.sanitization !== 'passed' ||
    validationOutcome.cloudPayloadV1 !== 'passed'
  ) {
    throw new SecurityEngineError(
      'securityEngine/invalid-privacy-statistics',
      'The local privacy engine returned invalid validation statistics.',
    )
  }
  return {
    detectedCategories: normalizeCategories(detectedCategories),
    protectedCategories: normalizeCategories(protectedCategories),
    detectedValueCount,
    protectedValueCount,
    remainingSensitiveValueCount,
    validationOutcome: {
      eventContracts: 'passed',
      sanitization: 'passed',
      cloudPayloadV1: 'passed',
    },
    originalSelectionBytes,
    sanitizedSelectionBytes,
    cloudPayloadBytes,
  }
}

export function isVerifiedCloudSnapshot(snapshot) {
  return Boolean(snapshot && VERIFIED_CLOUD_SNAPSHOTS.has(snapshot))
}

function makeErrorResult(error, investigationId = null) {
  const code =
    typeof error?.code === 'string'
      ? error.code
      : 'securityEngine/processing-failed'
  const status =
    code === 'securityRuntime/cancelled'
      ? 'cancelled'
      : code === 'securityEngine/too-many-active-investigations' ||
          code === 'securityEngine/too-many-investigations'
        ? 'busy'
      : code.startsWith('securityEngine/invalid-') ||
          code.startsWith('securityRuntime/invalid-') ||
          code === 'securityRuntime/input-too-large' ||
          code === 'securityRuntime/empty-input'
        ? 'invalid_input'
        : code === 'securityRuntime/worker-unavailable' ||
            code === 'securityRuntime/pyodide-version-mismatch' ||
            code === 'securityRuntime/python-version-mismatch'
          ? 'unavailable'
          : 'error'
  return {
    ok: false,
    status,
    investigationId,
    error: {
      code,
      message:
        typeof error?.message === 'string'
          ? error.message
          : 'Local security processing failed.',
    },
  }
}

function getNowMs() {
  return typeof performance !== 'undefined' &&
    typeof performance.now === 'function'
    ? performance.now()
    : Date.now()
}

function createInvestigationId() {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) {
    return crypto.randomUUID()
  }
  if (typeof crypto === 'undefined' || !crypto.getRandomValues) {
    throw new SecurityEngineError(
      'securityEngine/secure-random-unavailable',
      'Secure randomness is required for investigation identifiers.',
    )
  }
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return [...bytes]
    .map((value) => value.toString(16).padStart(2, '0'))
    .join('')
}

function createContextTag() {
  if (typeof crypto === 'undefined' || !crypto.getRandomValues) {
    throw new SecurityEngineError(
      'securityEngine/secure-random-unavailable',
      'Secure randomness is required for investigation-scoped privacy mappings.',
    )
  }
  const bytes = new Uint8Array(4)
  crypto.getRandomValues(bytes)
  return [...bytes]
    .map((value) => value.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase()
}

function validateLogInput({ source, text, investigationId }) {
  if (!SECURITY_LOG_SOURCES.includes(source)) {
    throw new SecurityEngineError(
      'securityRuntime/invalid-source',
      'Select OpenSSH, Linux, or Apache as the log source.',
    )
  }
  if (typeof text !== 'string' || text.trim().length === 0) {
    throw new SecurityEngineError(
      'securityRuntime/empty-input',
      'Select a non-empty log file to analyze.',
    )
  }
  if (
    investigationId !== undefined &&
    (typeof investigationId !== 'string' || !ID_PATTERN.test(investigationId))
  ) {
    throw new SecurityEngineError(
      'securityEngine/invalid-investigation-id',
      'Investigation identifier has an invalid format.',
    )
  }

  const byteLength = new TextEncoder().encode(text).byteLength
  if (byteLength > SECURITY_ENGINE_LIMITS.maxLogBytes) {
    throw new SecurityEngineError(
      'securityRuntime/input-too-large',
      'Log file exceeds the local processing size limit.',
    )
  }

  const lines = text.split(/\r\n|\n|\r/)
  if (lines.at(-1) === '' && /(?:\r\n|\n|\r)$/.test(text)) {
    lines.pop()
  }
  if (lines.length > SECURITY_ENGINE_LIMITS.maxLines) {
    throw new SecurityEngineError(
      'securityRuntime/input-too-large',
      'Log file contains too many records for local processing.',
    )
  }
  if (lines.some((line) => line.length > SECURITY_ENGINE_LIMITS.maxLineChars)) {
    throw new SecurityEngineError(
      'securityRuntime/input-too-large',
      'A log record exceeds the local processing size limit.',
    )
  }
  const requestSize = new TextEncoder().encode(
    JSON.stringify({ operation: 'parse_logs', source, lines }),
  ).byteLength
  if (requestSize > SECURITY_ENGINE_LIMITS.maxRequestBytes) {
    throw new SecurityEngineError(
      'securityRuntime/input-too-large',
      'Encoded log data exceeds the local processing request limit.',
    )
  }
  return { lines, inputBytes: byteLength }
}

function buildStatistics(events, alerts, malformedEventCount, unsupportedRecords) {
  const eventsBySource = {}
  const eventsByType = {}
  const eventsByStatus = { success: 0, failure: 0, unknown: 0 }
  const alertsBySeverity = { low: 0, medium: 0, high: 0, critical: 0 }
  const alertsByCategory = {}

  for (const event of events) {
    eventsBySource[event.source] = (eventsBySource[event.source] ?? 0) + 1
    eventsByType[event.event_type] = (eventsByType[event.event_type] ?? 0) + 1
    eventsByStatus[event.status ?? 'unknown'] += 1
  }
  for (const alert of alerts) {
    alertsBySeverity[alert.severity] =
      (alertsBySeverity[alert.severity] ?? 0) + 1
    alertsByCategory[alert.category] =
      (alertsByCategory[alert.category] ?? 0) + 1
  }
  return {
    eventCount: events.length,
    alertCount: alerts.length,
    malformedRecordCount:
      malformedEventCount + unsupportedRecords.length,
    malformedEventCount,
    unsupportedRecordCount: unsupportedRecords.length,
    eventsBySource,
    eventsByType,
    eventsByStatus,
    alertsBySeverity,
    alertsByCategory,
  }
}

function getUnsupportedRecords(events) {
  return events.flatMap((event, index) =>
    event.metadata?.raw_parse_matched === false
      ? [
          {
            lineNumber: index + 1,
            eventId: event.event_id,
            reason: event.metadata.parse_error ?? 'unsupported log format',
          },
        ]
      : [],
  )
}

function validateOutputSize(events, alerts, unsupportedRecords) {
  const size = new TextEncoder().encode(
    JSON.stringify({ events, alerts, unsupportedRecords }),
  ).byteLength
  if (size > SECURITY_ENGINE_LIMITS.maxOutputBytes) {
    throw new SecurityEngineError(
      'securityRuntime/output-too-large',
      'Analysis output exceeds the local result size limit.',
    )
  }
}

function normalizeStatus(runtimeStatus) {
  if (runtimeStatus.status === 'error') {
    return runtimeStatus.errorCode === 'securityRuntime/worker-unavailable'
      ? 'unavailable'
      : 'error'
  }
  if (
    runtimeStatus.status === 'initializing' ||
    runtimeStatus.status === 'loading-runtime' ||
    runtimeStatus.status === 'loading-security-modules'
  ) {
    return 'initializing'
  }
  return runtimeStatus.status === 'ready' ? 'ready' : 'idle'
}

/**
 * Creates a local-only security engine around the shared Pyodide Worker.
 * The worker accepts fixed JSON operations only; imported text is never persisted.
 */
export function createSecurityEngine(options = {}) {
  const runtime = options.runtime ?? createPythonSecurityRuntime()
  const makeId = options.createInvestigationId ?? createInvestigationId
  const makeTag = options.createContextTag ?? createContextTag
  const investigations = new Map()
  const activeInvestigations = new Map()
  const statusListeners = new Set()
  let initPromise = null
  let initialized = false
  let runtimeDetails = null
  let latestRequestId = 0
  let status = { ...EMPTY_STATUS }
  let disposed = false

  function publishStatus(nextStatus) {
    status = { ...status, ...nextStatus }
    for (const listener of statusListeners) {
      try {
        listener({ ...status })
      } catch {
        // Status listeners cannot interrupt local processing.
      }
    }
  }

  const unsubscribeRuntime = runtime.subscribeStatus?.((runtimeStatus) => {
    const mapped = normalizeStatus(runtimeStatus)
    if (runtimeStatus.status === 'error') {
      initialized = false
      runtimeDetails = null
      for (const investigation of investigations.values()) {
        investigation._contextTag = makeTag()
      }
    }
    if (status.status !== 'processing') {
      publishStatus({
        status: mapped,
        errorCode: runtimeStatus.errorCode ?? null,
      })
    }
  })

  async function initialize() {
    if (disposed) {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/disposed',
          'The local security engine has been disposed.',
        ),
      )
    }
    if (initialized) {
      return {
        ok: true,
        status: 'ready',
        ...runtimeDetails,
        coldStart: false,
        durationMs: 0,
      }
    }
    if (initPromise) {
      return initPromise
    }

    publishStatus({
      status: 'initializing',
      errorCode: null,
      stage: 'runtime',
      completed: 0,
      total: 1,
    })
    const startedAt = getNowMs()
    initPromise = runtime
      .initialize()
      .then((result) => {
        initialized = true
        runtimeDetails = {
          runtimeVersion: result.runtimeVersion,
          pythonVersion: result.pythonVersion,
        }
        publishStatus({
          status: 'ready',
          errorCode: null,
          stage: 'runtime-ready',
          completed: 1,
          total: 1,
        })
        return {
          ok: true,
          status: 'ready',
          runtimeVersion: result.runtimeVersion,
          pythonVersion: result.pythonVersion,
          coldStart: true,
          durationMs: Math.round(getNowMs() - startedAt),
        }
      })
      .catch((error) => {
        initialized = false
        runtimeDetails = null
        const failure = makeErrorResult(error)
        publishStatus({
          status: 'unavailable',
          errorCode: failure.error.code,
          stage: null,
          completed: 0,
          total: 0,
        })
        return { ...failure, status: 'unavailable' }
      })
      .finally(() => {
        initPromise = null
      })
    return initPromise
  }

  function getStatus() {
    return { ...status }
  }

  function subscribeStatus(listener) {
    if (typeof listener !== 'function') {
      throw new SecurityEngineError(
        'securityEngine/invalid-listener',
        'Status listener must be a function.',
      )
    }
    statusListeners.add(listener)
    return () => statusListeners.delete(listener)
  }

  function getInvestigation(investigationId) {
    const result = investigations.get(investigationId)
    if (!result) {
      return null
    }
    const publicResult = { ...result }
    delete publicResult._contextTag
    return cloneJson(publicResult)
  }

  function getEvents(investigationId) {
    return getInvestigation(investigationId)?.events ?? null
  }

  function getAlerts(investigationId) {
    return getInvestigation(investigationId)?.alerts ?? null
  }

  function getStatistics(investigationId) {
    return getInvestigation(investigationId)?.statistics ?? null
  }

  /**
   * Parse and analyze explicitly selected log text locally.
   * Returns normalized events, deterministic alerts, diagnostics, timings,
   * and an in-memory investigation identifier; it never invokes AI services.
   */
  async function analyzeLogText(input) {
    let requestInput
    let normalizedInput
    try {
      if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw new SecurityEngineError(
          'securityEngine/invalid-input',
          'Provide an object with an explicit source and log text.',
        )
      }
      if (
        Object.getPrototypeOf(input) !== Object.prototype &&
        Object.getPrototypeOf(input) !== null
      ) {
        throw new SecurityEngineError(
          'securityEngine/invalid-input',
          'Log analysis options must be a plain object.',
        )
      }
      const allowedKeys = new Set([
        'source',
        'text',
        'investigationId',
        'signal',
      ])
      if (Object.getOwnPropertySymbols(input).length > 0) {
        throw new SecurityEngineError(
          'securityEngine/invalid-input',
          'Log analysis options must not contain symbol properties.',
        )
      }
      requestInput = {}
      for (const [key, descriptor] of Object.entries(
        Object.getOwnPropertyDescriptors(input),
      )) {
        if (
          !allowedKeys.has(key) ||
          !descriptor.enumerable ||
          !Object.prototype.hasOwnProperty.call(descriptor, 'value')
        ) {
          throw new SecurityEngineError(
            'securityEngine/invalid-input',
            'Log analysis options contain an unsupported property.',
          )
        }
        Object.defineProperty(requestInput, key, {
          value: descriptor.value,
          enumerable: true,
        })
      }
      normalizedInput = validateLogInput(requestInput)
      if (
        requestInput.signal !== undefined &&
        (typeof requestInput.signal?.addEventListener !== 'function' ||
          typeof requestInput.signal?.removeEventListener !== 'function')
      ) {
        throw new SecurityEngineError(
          'securityEngine/invalid-signal',
          'Cancellation requires a valid AbortSignal.',
        )
      }
      if (disposed) {
        throw new SecurityEngineError(
          'securityEngine/disposed',
          'The local security engine has been disposed.',
        )
      }
      if (
        requestInput.investigationId &&
        (investigations.has(requestInput.investigationId) ||
          activeInvestigations.has(requestInput.investigationId))
      ) {
        throw new SecurityEngineError(
          'securityEngine/investigation-exists',
          'Clear the existing investigation before reusing its identifier.',
        )
      }
      if (
        investigations.size >=
        SECURITY_ENGINE_LIMITS.maxStoredInvestigations
      ) {
        throw new SecurityEngineError(
          'securityEngine/too-many-investigations',
          'Clear a completed local investigation before starting another.',
        )
      }
      if (
        activeInvestigations.size >=
        SECURITY_ENGINE_LIMITS.maxActiveInvestigations
      ) {
        throw new SecurityEngineError(
          'securityEngine/too-many-active-investigations',
          'Wait for or cancel an active local investigation before continuing.',
        )
      }
    } catch (error) {
      return makeErrorResult(error)
    }

    let investigationId
    let contextTag
    try {
      investigationId = requestInput.investigationId ?? makeId()
      contextTag = makeTag()
    } catch (error) {
      return makeErrorResult(error)
    }
    const requestId = ++latestRequestId
    const abortController = new AbortController()
    const relayAbort = () => abortController.abort()
    if (requestInput.signal?.aborted) {
      abortController.abort()
    } else {
      requestInput.signal?.addEventListener('abort', relayAbort, { once: true })
    }
    activeInvestigations.set(investigationId, {
      requestId,
      abortController,
      contextTag,
    })

    const startedAt = getNowMs()
    try {
      const initialization = await initialize()
      if (!initialization.ok) {
        return initialization
      }
      if (!initialized) {
        throw new SecurityEngineError(
          'securityEngine/runtime-not-ready',
          'The local security runtime is not ready.',
        )
      }
      const coldInitializationMs = initialization.coldStart
        ? initialization.durationMs
        : 0

      if (abortController.signal.aborted) {
        throw new SecurityEngineError(
          'securityRuntime/cancelled',
          'Local security processing was cancelled.',
        )
      }
      publishStatus({
        status: 'processing',
        errorCode: null,
        stage: 'parsing',
        completed: 0,
        total: 2,
      })
      const parseStartedAt = getNowMs()
      const parsed = await runtime.parseLogs(
        requestInput.source,
        normalizedInput.lines,
        { signal: abortController.signal },
      )
      const parseDurationMs = Math.round(getNowMs() - parseStartedAt)
      const unsupportedRecords = getUnsupportedRecords(parsed.events)

      publishStatus({
        status: 'processing',
        errorCode: null,
        stage: 'detection',
        completed: 1,
        total: 2,
      })
      const detectionStartedAt = getNowMs()
      const detection = await runtime.detect(parsed.events, {
        signal: abortController.signal,
      })
      const detectionDurationMs = Math.round(getNowMs() - detectionStartedAt)
      validateOutputSize(parsed.events, detection.alerts, unsupportedRecords)

      if (requestId !== latestRequestId) {
        return {
          ok: false,
          status: 'stale',
          investigationId,
          error: {
            code: 'securityEngine/stale-result',
            message: 'A newer investigation superseded this result.',
          },
        }
      }

      const statistics = buildStatistics(
        parsed.events,
        detection.alerts,
        detection.malformedEventCount,
        unsupportedRecords,
      )
      const result = {
        ok: true,
        status: 'success',
        inferenceSource: RULE_ENGINE_INFERENCE_SOURCE,
        analysisSource: 'python_deterministic_rules',
        investigationId,
        source: requestInput.source,
        events: parsed.events,
        alerts: detection.alerts,
        malformedRecords: unsupportedRecords,
        unsupportedRecords,
        malformedEventCount: detection.malformedEventCount,
        statistics,
        timings: {
          coldInitializationMs,
          parseMs: parseDurationMs,
          detectionMs: detectionDurationMs,
          totalMs: Math.round(getNowMs() - startedAt),
        },
        localOnly: true,
      }
      investigations.set(investigationId, {
        ...result,
        _contextTag: contextTag,
      })
      publishStatus({
        status: 'ready',
        errorCode: null,
        stage: 'complete',
        completed: 2,
        total: 2,
      })
      return cloneJson(result)
    } catch (error) {
      const failure = makeErrorResult(error, investigationId)
      if (
        error?.code === 'securityRuntime/worker-failed' ||
        error?.code === 'securityRuntime/request-timeout' ||
        error?.code === 'securityRuntime/worker-terminated' ||
        (error?.code === 'securityRuntime/cancelled' &&
          runtime.getStatus?.().status === 'error')
      ) {
        initialized = false
        runtimeDetails = null
      }
      publishStatus({
        status:
          failure.status === 'cancelled'
            ? initialized
              ? 'ready'
              : 'idle'
            : failure.status === 'unavailable'
              ? 'unavailable'
              : 'error',
        errorCode: failure.error.code,
        stage: null,
        completed: 0,
        total: 0,
      })
      return failure
    } finally {
      requestInput.signal?.removeEventListener('abort', relayAbort)
      activeInvestigations.delete(investigationId)
    }
  }

  async function sanitizeSelectedRecords(
    investigationId,
    { eventIds = [], alertIds = [] } = {},
  ) {
    const investigation = investigations.get(investigationId)
    if (!investigation) {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/investigation-not-found',
          'The requested local investigation is not available.',
        ),
        investigationId,
      )
    }
    if (!Array.isArray(eventIds) || !Array.isArray(alertIds)) {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/invalid-selection',
          'Select event and alert identifiers using arrays.',
        ),
        investigationId,
      )
    }
    const eventMap = new Map(
      investigation.events.map((event) => [event.event_id, event]),
    )
    const alertMap = new Map(
      investigation.alerts.map((alert) => [alert.alert_id, alert]),
    )
    if (
      eventIds.some((id) => !eventMap.has(id)) ||
      alertIds.some((id) => !alertMap.has(id))
    ) {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/invalid-selection',
          'Selection contains an event or alert outside this investigation.',
        ),
        investigationId,
      )
    }
    const selectedEvents = [...new Set(eventIds)].map((id) => eventMap.get(id))
    const selectedAlerts = [...new Set(alertIds)].map((id) => alertMap.get(id))
    try {
      const result = await runtime.sanitizeRecords(
        selectedEvents,
        selectedAlerts,
        investigation._contextTag,
      )
      return {
        ok: true,
        status: 'success',
        investigationId,
        events: result.events,
        alerts: result.alerts,
        localOnly: true,
      }
    } catch (error) {
      return makeErrorResult(error, investigationId)
    }
  }

  async function prepareCloudPayloadLocally(investigationId, alertId) {
    const investigation = investigations.get(investigationId)
    const alert = investigation?.alerts.find((item) => item.alert_id === alertId)
    if (!investigation || !alert || alert.category !== 'security') {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/invalid-cloud-preview',
          'A security alert from this investigation is required for a local payload preview.',
        ),
        investigationId,
      )
    }
    const eventsById = new Map(
      investigation.events.map((event) => [event.event_id, event]),
    )
    const evidenceEvents = alert.evidence_event_ids.map((eventId) =>
      eventsById.get(eventId),
    )
    if (
      evidenceEvents.length === 0 ||
      evidenceEvents.some((event) => !event) ||
      new Set(alert.evidence_event_ids).size !== alert.evidence_event_ids.length
    ) {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/invalid-cloud-evidence',
          'Every alert evidence reference must resolve within this investigation.',
        ),
        investigationId,
      )
    }
    try {
      const result = await runtime.prepareCloudPayloadLocally(
        alert,
        evidenceEvents,
        {
          contextTag: investigation._contextTag,
        },
      )
      if (
        result.validated !== true ||
        result.localOnly !== true ||
        result.privacyStatistics?.remainingSensitiveValueCount !== 0 ||
        result.localEvidenceReferences?.alertId !== alert.alert_id ||
        JSON.stringify(result.localEvidenceReferences?.eventIds) !==
          JSON.stringify(alert.evidence_event_ids)
      ) {
        throw new SecurityEngineError(
          'securityEngine/invalid-cloud-preview',
          'The local privacy engine did not validate the selected alert snapshot.',
        )
      }
      validateCloudPayloadV1(result.payload)
      const privacyStatistics = normalizePrivacyStatistics(
        result.privacyStatistics,
      )
      const localEvidenceReferences = freezeDeep({
        investigationId,
        alertId: alert.alert_id,
        eventIds: [...alert.evidence_event_ids],
      })
      const snapshot = freezeDeep({
        contract: 'cloud-payload-v1',
        payload: cloneJson(result.payload),
        localEvidenceReferences,
        privacyStatistics,
      })
      VERIFIED_CLOUD_SNAPSHOTS.add(snapshot)
      return {
        ok: true,
        status: 'success',
        investigationId,
        snapshot,
        payload: snapshot.payload,
        privacyStatistics: snapshot.privacyStatistics,
        sanitizedPayloadPreview: snapshot.payload,
        localEvidenceReferences,
        validated: true,
        localOnly: true,
        cloudAnalysisStatus: 'blocked',
      }
    } catch (error) {
      return makeErrorResult(error, investigationId)
    }
  }

  async function previewCloudPayloadLocally(investigationId, alertId) {
    return prepareCloudPayloadLocally(investigationId, alertId)
  }

  function cancelInvestigation(investigationId) {
    const active = activeInvestigations.get(investigationId)
    if (!active) {
      return {
        ok: false,
        status: 'not_active',
        investigationId,
        error: {
          code: 'securityEngine/investigation-not-active',
          message: 'No active investigation matched the supplied identifier.',
        },
      }
    }
    if (active.requestId === latestRequestId) {
      latestRequestId += 1
    }
    active.abortController.abort()
    return { ok: true, status: 'cancelling', investigationId }
  }

  async function clearInvestigation(investigationId) {
    cancelInvestigation(investigationId)
    const investigation = investigations.get(investigationId)
    const active = activeInvestigations.get(investigationId)
    const contextTag =
      investigation?._contextTag ?? active?.contextTag ?? null
    investigations.delete(investigationId)
    if (contextTag && runtime.getStatus?.().status === 'ready') {
      try {
        await runtime.clearContext(contextTag)
      } catch {
        runtime.terminate()
        initialized = false
        runtimeDetails = null
      }
    }
    if (investigations.size === 0 && activeInvestigations.size === 0) {
      publishStatus(
        initialized
          ? {
              status: 'ready',
              errorCode: null,
              stage: null,
              completed: 0,
              total: 0,
            }
          : { ...EMPTY_STATUS },
      )
    }
    return { ok: true, status: 'cleared', investigationId }
  }

  async function clearAllInvestigations() {
    for (const active of activeInvestigations.values()) {
      active.abortController.abort()
    }
    activeInvestigations.clear()
    investigations.clear()
    runtime.terminate()
    initialized = false
    runtimeDetails = null
    latestRequestId += 1
    publishStatus({ ...EMPTY_STATUS })
    return { ok: true, status: 'cleared' }
  }

  async function recover() {
    if (disposed) {
      return makeErrorResult(
        new SecurityEngineError(
          'securityEngine/disposed',
          'A disposed security engine cannot be recovered; create a new engine.',
        ),
      )
    }
    await clearAllInvestigations()
    return initialize()
  }

  async function dispose() {
    await clearAllInvestigations()
    disposed = true
    unsubscribeRuntime?.()
    statusListeners.clear()
    return { ok: true, status: 'disposed' }
  }

  function createRuleEngine() {
    return {
      async analyze(payload, context = {}) {
        const events = payload?.events
        if (!Array.isArray(events) || events.length === 0) {
          throw new SecurityEngineError(
            'securityEngine/rule-engine-events-required',
            'Essential Security requires normalized local events.',
          )
        }
        const initializedResult = await initialize()
        if (!initializedResult.ok) {
          throw new SecurityEngineError(
            initializedResult.error.code,
            initializedResult.error.message,
          )
        }
        publishStatus({
          status: 'processing',
          stage: 'deterministic-detection',
          completed: 0,
          total: 1,
        })
        try {
          const detection = await runtime.detect(events, {
            signal: context.signal,
          })
          const summary =
            `${detection.alerts.length} deterministic finding(s) from ` +
            `${events.length} normalized event(s); ` +
            `${detection.malformedEventCount} malformed event(s).`
          publishStatus({
            status: 'ready',
            stage: 'complete',
            completed: 1,
            total: 1,
          })
          return {
            source: 'python_deterministic_rules',
            summary,
            alerts: detection.alerts,
            findings: detection.alerts,
            evidenceEventIds: [
              ...new Set(
                detection.alerts.flatMap((alert) => alert.evidence_event_ids),
              ),
            ],
            malformedEventCount: detection.malformedEventCount,
            selectedMode: context.selectedMode ?? 'ESSENTIAL_SECURITY',
            fallbackReason: context.fallbackReason ?? null,
          }
        } catch (error) {
          if (
            error?.code === 'securityRuntime/worker-failed' ||
            error?.code === 'securityRuntime/request-timeout' ||
            error?.code === 'securityRuntime/worker-terminated' ||
            (error?.code === 'securityRuntime/cancelled' &&
              runtime.getStatus?.().status === 'error')
          ) {
            initialized = false
            runtimeDetails = null
          }
          publishStatus({
            status:
              error?.code === 'securityRuntime/cancelled'
                ? initialized
                  ? 'ready'
                  : 'idle'
                : 'error',
            errorCode: error?.code ?? 'securityEngine/rule-engine-failed',
            stage: null,
            completed: 0,
            total: 0,
          })
          throw error
        }
      },
    }
  }

  return {
    initialize,
    getStatus,
    getNetworkStats: () => runtime.getNetworkStats?.() ?? null,
    subscribeStatus,
    analyzeLogText,
    getInvestigation,
    getEvents,
    getAlerts,
    getStatistics,
    sanitizeSelectedRecords,
    async screenReportText(texts, signal) {
      const result = await runtime.screenReportText(texts, { signal })
      return result?.safe === true
    },
    prepareCloudPayloadLocally,
    previewCloudPayloadLocally,
    cancelInvestigation,
    clearInvestigation,
    clearAllInvestigations,
    createRuleEngine,
    recover,
    dispose,
  }
}

export const securityEngine = createSecurityEngine()

export async function registerEssentialSecurityRuleEngine(engine = securityEngine) {
  if (typeof engine?.createRuleEngine !== 'function') {
    throw new SecurityEngineError(
      'securityEngine/invalid-rule-engine',
      'A compatible local security engine is required.',
    )
  }
  const { registerRuleEngine } = await import('../ai/hybridRouter.js')
  return registerRuleEngine(engine.createRuleEngine())
}
