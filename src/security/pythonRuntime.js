const PROTOCOL_VERSION = 1
const MAX_REQUEST_BYTES = 1_000_000
const MAX_LOG_LINES = 5_000
const MAX_LOG_LINE_CHARS = 16_384
const MAX_EVENTS = 5_000
const DEFAULT_INITIALIZATION_TIMEOUT_MS = 120_000
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000

export class PythonSecurityRuntimeError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'PythonSecurityRuntimeError'
    this.code = code
  }
}

function isTimeout(value) {
  return Number.isInteger(value) && value >= 10 && value <= 180_000
}

function serializeRequest(value) {
  let serialized
  try {
    serialized = JSON.stringify(value)
  } catch {
    throw new PythonSecurityRuntimeError(
      'securityRuntime/invalid-input',
      'Request must contain JSON-compatible data.',
    )
  }

  if (
    typeof serialized !== 'string' ||
    new TextEncoder().encode(serialized).byteLength > MAX_REQUEST_BYTES
  ) {
    throw new PythonSecurityRuntimeError(
      'securityRuntime/input-too-large',
      'Request exceeds the local processing size limit.',
    )
  }
  return serialized
}

function createModuleWorker() {
  return new Worker(new URL('./security.worker.js', import.meta.url), {
    type: 'module',
    name: 'veiltrace-python-security',
  })
}

/**
 * Provides fixed local security operations through an isolated module worker.
 * The worker accepts data operations only and never accepts Python source code.
 *
 * `workerFactory` is an internal test seam for deterministic timeout tests.
 */
export function createPythonSecurityRuntime(options = {}) {
  const initializationTimeoutMs =
    options.initializationTimeoutMs ?? DEFAULT_INITIALIZATION_TIMEOUT_MS
  const requestTimeoutMs =
    options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS
  const workerFactory = options.workerFactory ?? createModuleWorker

  if (!isTimeout(initializationTimeoutMs) || !isTimeout(requestTimeoutMs)) {
    throw new PythonSecurityRuntimeError(
      'securityRuntime/invalid-timeout',
      'Worker timeouts must be between 10 and 180000 milliseconds.',
    )
  }
  if (typeof workerFactory !== 'function') {
    throw new PythonSecurityRuntimeError(
      'securityRuntime/invalid-worker-factory',
      'Worker factory must be a function.',
    )
  }

  let worker = null
  let initializationPromise = null
  let readyResult = null
  let queue = Promise.resolve()
  let nextRequestId = 0
  let lifecycleGeneration = 0
  let currentStatus = { status: 'idle', errorCode: null }
  let currentNetworkStats = {
    runtimeAssetRequests: [],
    processingFetchCount: 0,
    externalRuntimeFetchCount: 0,
    externalProcessingFetchCount: 0,
  }
  const pending = new Map()
  const listeners = new Set()
  if (typeof options.onStatus === 'function') {
    listeners.add(options.onStatus)
  }

  function setStatus(status, errorCode = null) {
    currentStatus = { status, errorCode }
    for (const listener of listeners) {
      try {
        listener({ ...currentStatus })
      } catch {
        // Status observers must not interrupt runtime state transitions.
      }
    }
  }

  function getStatus() {
    return { ...currentStatus }
  }

  function getNetworkStats() {
    return {
      ...currentNetworkStats,
      runtimeAssetRequests: currentNetworkStats.runtimeAssetRequests.map(
        (request) => ({ ...request }),
      ),
    }
  }

  function terminateWorker(error, excludedRequestId = null) {
    const activeWorker = worker
    worker = null
    initializationPromise = null
    readyResult = null
    if (activeWorker) {
      activeWorker.terminate()
    }
    for (const [requestId, entry] of pending) {
      clearTimeout(entry.timer)
      entry.signal?.removeEventListener('abort', entry.abortListener)
      pending.delete(requestId)
      if (requestId !== excludedRequestId) {
        entry.reject(
          new PythonSecurityRuntimeError(
            'securityRuntime/worker-terminated',
            'The local Python worker stopped before completing the request.',
          ),
        )
      }
    }
    if (error) {
      setStatus('error', error.code ?? 'securityRuntime/worker-failed')
    }
  }

  function onWorkerMessage(event) {
    const message = event.data
    if (
      !message ||
      typeof message !== 'object' ||
      message.protocolVersion !== PROTOCOL_VERSION
    ) {
      return
    }

    if (message.networkStats && typeof message.networkStats === 'object') {
      currentNetworkStats = message.networkStats
    }

    if (message.type === 'status') {
      setStatus(message.status, message.errorCode ?? null)
      return
    }

    const entry = pending.get(message.id)
    if (!entry) {
      return
    }
    pending.delete(message.id)
    clearTimeout(entry.timer)
    entry.signal?.removeEventListener('abort', entry.abortListener)

    if (message.ok === true) {
      entry.resolve({
        result: message.result,
        durationMs: message.durationMs,
      })
      return
    }

    const error = message.error
    entry.reject(
      new PythonSecurityRuntimeError(
        typeof error?.code === 'string'
          ? error.code
          : 'securityRuntime/worker-failed',
        typeof error?.message === 'string'
          ? error.message
          : 'The local Python worker rejected the request.',
      ),
    )
  }

  function onWorkerFailure() {
    const error = new PythonSecurityRuntimeError(
      'securityRuntime/worker-failed',
      'The local Python worker failed.',
    )
    terminateWorker(error)
  }

  function ensureWorker() {
    if (worker) {
      return worker
    }

    try {
      worker = workerFactory()
      worker.addEventListener('message', onWorkerMessage)
      worker.addEventListener('error', onWorkerFailure)
      worker.addEventListener('messageerror', onWorkerFailure)
      return worker
    } catch {
      setStatus('error', 'securityRuntime/worker-unavailable')
      throw new PythonSecurityRuntimeError(
        'securityRuntime/worker-unavailable',
        'A module worker could not be created in this browser.',
      )
    }
  }

  function send(type, payload, timeoutMs, signal = null) {
    if (signal?.aborted) {
      return Promise.reject(
        new PythonSecurityRuntimeError(
          'securityRuntime/cancelled',
          'Local security processing was cancelled.',
        ),
      )
    }
    const activeWorker = ensureWorker()
    const id = ++nextRequestId
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const error = new PythonSecurityRuntimeError(
          type === 'initialize'
            ? 'securityRuntime/initialization-timeout'
            : 'securityRuntime/request-timeout',
          type === 'initialize'
            ? 'The local Python runtime did not initialize before the timeout.'
            : 'Local Python processing exceeded the execution timeout.',
        )
        const entry = pending.get(id)
        if (!entry) {
          return
        }
        entry.reject(error)
        signal?.removeEventListener('abort', entry.abortListener)
        terminateWorker(error, id)
      }, timeoutMs)
      const abortListener = () => {
        const entry = pending.get(id)
        if (!entry) {
          return
        }
        pending.delete(id)
        clearTimeout(entry.timer)
        signal?.removeEventListener('abort', abortListener)
        const error = new PythonSecurityRuntimeError(
          'securityRuntime/cancelled',
          'Local security processing was cancelled.',
        )
        entry.reject(error)
        terminateWorker(error, id)
      }
      pending.set(id, { resolve, reject, timer, signal, abortListener })
      signal?.addEventListener('abort', abortListener, { once: true })

      try {
        activeWorker.postMessage({
          protocolVersion: PROTOCOL_VERSION,
          id,
          type,
          ...payload,
        })
      } catch {
        const entry = pending.get(id)
        if (entry) {
          clearTimeout(entry.timer)
          signal?.removeEventListener('abort', abortListener)
          pending.delete(id)
          const error = new PythonSecurityRuntimeError(
            'securityRuntime/worker-message-failed',
            'The local Python worker request could not be sent.',
          )
          entry.reject(error)
          terminateWorker(error, id)
        }
      }
    })
  }

  async function initialize() {
    if (readyResult) {
      return { ...readyResult }
    }
    if (initializationPromise) {
      return initializationPromise
    }

    setStatus('initializing')
    initializationPromise = send(
      'initialize',
      {},
      initializationTimeoutMs,
    )
      .then(({ result }) => {
        if (
          !result ||
          result.status !== 'ready' ||
          typeof result.pythonVersion !== 'string' ||
          typeof result.runtimeVersion !== 'string'
        ) {
          throw new PythonSecurityRuntimeError(
            'securityRuntime/invalid-initialization-response',
            'The local Python worker returned invalid initialization metadata.',
          )
        }
        readyResult = result
        setStatus('ready')
        return { ...readyResult }
      })
      .catch((error) => {
        if (worker) {
          terminateWorker(error)
        }
        throw error
      })
      .finally(() => {
        initializationPromise = null
      })

    return initializationPromise
  }

  function execute(operation, fields, options = {}) {
    const requestJson = serializeRequest({ operation, ...fields })
    const generation = lifecycleGeneration
    const signal = options.signal ?? null
    const run = async () => {
      if (generation !== lifecycleGeneration) {
        throw new PythonSecurityRuntimeError(
          'securityRuntime/worker-terminated',
          'The local Python runtime was restarted before processing began.',
        )
      }
      if (signal?.aborted) {
        throw new PythonSecurityRuntimeError(
          'securityRuntime/cancelled',
          'Local security processing was cancelled.',
        )
      }
      await initialize()
      if (generation !== lifecycleGeneration || signal?.aborted) {
        throw new PythonSecurityRuntimeError(
          signal?.aborted
            ? 'securityRuntime/cancelled'
            : 'securityRuntime/worker-terminated',
          signal?.aborted
            ? 'Local security processing was cancelled.'
            : 'The local Python runtime was restarted before processing began.',
        )
      }
      const { result, durationMs } = await send(
        'request',
        { requestJson },
        requestTimeoutMs,
        signal,
      )
      return { ...result, durationMs }
    }
    const result = queue.then(run, run)
    queue = result.then(
      () => undefined,
      () => undefined,
    )
    return result
  }

  function parseLogs(source, lines, options = {}) {
    if (
      !['OpenSSH', 'Linux', 'Apache'].includes(source) ||
      !Array.isArray(lines) ||
      lines.length > MAX_LOG_LINES ||
      lines.some(
        (line) =>
          typeof line !== 'string' || line.length > MAX_LOG_LINE_CHARS,
      )
    ) {
      throw new PythonSecurityRuntimeError(
        'securityRuntime/invalid-input',
        'Provide a supported source and a bounded array of log lines.',
      )
    }
    return execute('parse_logs', { source, lines }, options)
  }

  function detect(events, options = {}) {
    if (!Array.isArray(events) || events.length > MAX_EVENTS) {
      throw new PythonSecurityRuntimeError(
        'securityRuntime/invalid-input',
        'Provide a bounded array of normalized events.',
      )
    }
    return execute('detect', { events }, options)
  }

  function sanitizeEvent(event, sanitizeOptions = {}) {
    const fields = { event }
    if (sanitizeOptions.contextTag !== undefined) {
      fields.contextTag = sanitizeOptions.contextTag
    }
    return execute('sanitize_event', fields, sanitizeOptions)
  }

  function buildCloudPayloadLocally(alert, payloadOptions = {}) {
    return execute('build_cloud_payload_locally', {
      alert,
      relativeTime: payloadOptions.relativeTime ?? null,
      ...(payloadOptions.contextTag
        ? { contextTag: payloadOptions.contextTag }
        : {}),
    }, payloadOptions)
  }

  function prepareCloudPayloadLocally(alert, events, payloadOptions = {}) {
    return execute(
      'prepare_cloud_payload_locally',
      {
        alert,
        events,
        contextTag: payloadOptions.contextTag,
      },
      payloadOptions,
    )
  }

  function sanitizeRecords(events, alerts, contextTag, options = {}) {
    return execute(
      'sanitize_records',
      { events, alerts, contextTag },
      options,
    )
  }

  function screenReportText(texts, options = {}) {
    return execute('screen_report_text', { texts }, options)
  }

  function clearContext(contextTag, options = {}) {
    return execute('clear_context', { contextTag }, options)
  }

  function runSyntheticParity(fixture) {
    return execute('run_synthetic_parity', { fixture })
  }

  function subscribeStatus(listener) {
    if (typeof listener !== 'function') {
      throw new PythonSecurityRuntimeError(
        'securityRuntime/invalid-listener',
        'Status listener must be a function.',
      )
    }
    listeners.add(listener)
    return () => listeners.delete(listener)
  }

  function terminate() {
    lifecycleGeneration += 1
    const error = new PythonSecurityRuntimeError(
      'securityRuntime/worker-terminated',
      'Local Python processing was terminated.',
    )
    terminateWorker(error)
    initializationPromise = null
    readyResult = null
    setStatus('idle')
  }

  return {
    initialize,
    parseLogs,
    detect,
    sanitizeEvent,
    sanitizeRecords,
    screenReportText,
    buildCloudPayloadLocally,
    prepareCloudPayloadLocally,
    clearContext,
    runSyntheticParity,
    getStatus,
    getNetworkStats,
    subscribeStatus,
    terminate,
  }
}

export const PYODIDE_VERSION = '314.0.8'
