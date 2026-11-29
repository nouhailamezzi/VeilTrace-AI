import { useRef, useState } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  CheckCircle2,
  FileInput,
  FileText,
  LockKeyhole,
  ShieldAlert,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import {
  SECURITY_ENGINE_LIMITS,
  SECURITY_LOG_SOURCES,
} from '../security/securityEngine.js'
import syntheticOpenSshLog from '../security/fixtures/synthetic-openssh.log?raw'
import useInvestigation from '../context/useInvestigation'

const ACCEPTED_EXTENSIONS = /\.(log|txt)$/i

function formatBytes(bytes) {
  if (bytes < 1000) {
    return `${bytes} B`
  }
  return `${(bytes / 1000).toFixed(1)} KB`
}

function formatDuration(milliseconds) {
  if (!Number.isFinite(milliseconds)) {
    return 'Unavailable'
  }
  return milliseconds < 1000
    ? `${milliseconds} ms`
    : `${(milliseconds / 1000).toFixed(2)} s`
}

function readFileAsText(file, signal) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    const cleanUp = () => {
      signal?.removeEventListener('abort', abortRead)
      reader.onload = null
      reader.onerror = null
      reader.onabort = null
    }
    const abortRead = () => reader.abort()

    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : ''
      cleanUp()
      resolve(text)
    }
    reader.onerror = () => {
      cleanUp()
      reject(new Error('The selected file could not be read locally.'))
    }
    reader.onabort = () => {
      cleanUp()
      reject(new DOMException('File reading was cancelled.', 'AbortError'))
    }
    signal?.addEventListener('abort', abortRead, { once: true })
    if (signal?.aborted) {
      abortRead()
      return
    }
    reader.readAsText(file)
  })
}

function validateFile(file) {
  if (!(file instanceof File)) {
    return 'Choose a .log or .txt file.'
  }
  if (!ACCEPTED_EXTENSIONS.test(file.name)) {
    return 'Unsupported file type. Choose a .log or .txt file.'
  }
  if (file.size === 0) {
    return 'The selected file is empty.'
  }
  if (file.size > SECURITY_ENGINE_LIMITS.maxLogBytes) {
    return `File exceeds the ${formatBytes(SECURITY_ENGINE_LIMITS.maxLogBytes)} local size limit.`
  }
  return null
}

function validateTextLimits(text) {
  const lines = text.split(/\r\n|\n|\r/)
  if (lines.at(-1) === '' && /(?:\r\n|\n|\r)$/.test(text)) {
    lines.pop()
  }
  if (lines.length > SECURITY_ENGINE_LIMITS.maxLines) {
    return `File exceeds the ${SECURITY_ENGINE_LIMITS.maxLines.toLocaleString()} line limit.`
  }
  if (lines.some((line) => line.length > SECURITY_ENGINE_LIMITS.maxLineChars)) {
    return `A record exceeds the ${SECURITY_ENGINE_LIMITS.maxLineChars.toLocaleString()} character limit.`
  }
  return null
}

function RuntimeStatus({ status, onInitialize, busy }) {
  const isReady = status.status === 'ready'
  const isInitializing = status.status === 'initializing'
  const stateText = isReady
    ? 'Ready on this device'
    : isInitializing
      ? 'Starting local Python runtime'
      : status.status === 'unavailable'
        ? 'Unavailable'
        : status.status === 'error'
          ? 'Runtime error'
          : 'Not initialized'

  return (
    <section className="panel import-runtime" aria-labelledby="runtime-title">
      <div className="import-runtime-icon" aria-hidden="true">
        <LockKeyhole size={18} />
      </div>
      <div className="import-runtime-copy">
        <h2 id="runtime-title">Local analysis engine</h2>
        <p>
          {stateText}. Logs are parsed and analyzed in a browser Worker; no
          upload or generative AI request is used.
        </p>
      </div>
      {!isReady && !isInitializing && (
        <button
          className="button button-secondary"
          type="button"
          onClick={onInitialize}
          disabled={busy}
        >
          Prepare engine
        </button>
      )}
      <span className={`runtime-indicator${isReady ? ' is-ready' : ''}`}>
        <span className="state-dot" aria-hidden="true" />
        {stateText}
      </span>
    </section>
  )
}

function SeverityDistribution({ statistics }) {
  const counts = statistics?.alertsBySeverity
  return (
    <div className="import-severity" aria-label="Alert severity distribution">
      {['high', 'medium', 'low'].map((severity) => (
        <span className={`severity-chip severity-${severity}`} key={severity}>
          <strong>{counts?.[severity] ?? 0}</strong>
          {severity}
        </span>
      ))}
    </div>
  )
}

function AlertPreview({ alerts }) {
  if (alerts.length === 0) {
    return (
      <div className="import-empty-results">
        <CheckCircle2 size={18} aria-hidden="true" />
        <span>No deterministic alerts were produced for these records.</span>
      </div>
    )
  }

  return (
    <ul className="import-alert-list">
      {alerts.slice(0, 5).map((alert) => (
        <li className="import-alert" key={alert.alert_id}>
          <span
            className={`alert-severity-dot severity-${alert.severity}`}
            aria-hidden="true"
          />
          <div className="import-alert-copy">
            <div className="import-alert-heading">
              <strong>{alert.rule_name}</strong>
              <span className={`severity-label severity-${alert.severity}`}>
                {alert.severity}
              </span>
            </div>
            <p>{alert.description}</p>
            <span className="import-alert-meta">
              {alert.category} · {alert.source} · {alert.event_count} evidence event
              {alert.event_count === 1 ? '' : 's'} · {alert.rule_id}
            </span>
          </div>
        </li>
      ))}
      {alerts.length > 5 && (
        <li className="import-alert-more">
          {alerts.length - 5} more finding{alerts.length - 5 === 1 ? '' : 's'} in
          this investigation
        </li>
      )}
    </ul>
  )
}

function ImportLogsPage() {
  const {
    runtimeStatus,
    selectedSource,
    setSelectedSource,
    activeInvestigationId,
    sourceFileMetadata,
    alerts,
    statistics,
    processingDurationMs,
    importDiagnostics,
    analysisStatus,
    analysisError,
    analysisResult,
    initializeRuntime,
    analyzeLogText,
    cancelAnalysis,
    clearInvestigation,
  } = useInvestigation()
  const [selectedFile, setSelectedFile] = useState(null)
  const [fileInfo, setFileInfo] = useState(() => sourceFileMetadata)
  const [validationMessage, setValidationMessage] = useState('')
  const [operationMessage, setOperationMessage] = useState('')
  const [isReading, setIsReading] = useState(false)
  const [isDragging, setIsDragging] = useState(false)
  const fileInputRef = useRef(null)
  const operationController = useRef(null)
  const isBusy = isReading || analysisStatus === 'processing'
  const hasResults = Boolean(activeInvestigationId)

  function chooseFile(file) {
    setValidationMessage('')
    setOperationMessage('')
    const issue = validateFile(file)
    if (issue) {
      setSelectedFile(null)
      setFileInfo(null)
      setValidationMessage(issue)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
      return
    }
    setSelectedFile(file)
    setFileInfo({ name: file.name, size: file.size })
  }

  function handleFileChange(event) {
    chooseFile(event.currentTarget.files?.[0] ?? null)
    event.currentTarget.value = ''
  }

  function handleDrop(event) {
    event.preventDefault()
    setIsDragging(false)
    if (isBusy) {
      return
    }
    const files = [...(event.dataTransfer?.files ?? [])]
    if (files.length !== 1) {
      setValidationMessage('Choose one log file at a time.')
      return
    }
    chooseFile(files[0])
  }

  async function runAnalysis(source, text, name, size, signal) {
    setOperationMessage('')
    const result = await analyzeLogText({
      source,
      text,
      signal,
      fileMetadata: { name, size },
    })
    if (result.ok) {
      setFileInfo({ name, size })
      setOperationMessage('Analysis completed locally.')
    } else if (result.status === 'cancelled') {
      setOperationMessage('Local analysis was cancelled.')
    }
    return result
  }

  async function analyzeSelectedFile() {
    if (!selectedFile || isBusy) {
      return
    }
    const file = selectedFile
    const issue = validateFile(file)
    if (issue) {
      setValidationMessage(issue)
      return
    }

    const controller = new AbortController()
    operationController.current = controller
    setValidationMessage('')
    setOperationMessage('')
    setIsReading(true)

    try {
      const text = await readFileAsText(file, controller.signal)
      const textIssue = validateTextLimits(text)
      if (textIssue) {
        setValidationMessage(textIssue)
        return
      }
      if (text.trim().length === 0) {
        setValidationMessage('The selected file contains no log records.')
        return
      }
      setIsReading(false)
      await runAnalysis(
        selectedSource,
        text,
        file.name,
        file.size,
        controller.signal,
      )
    } catch (error) {
      if (error?.name === 'AbortError') {
        setOperationMessage('File reading was cancelled.')
      } else {
        setOperationMessage('The selected file could not be read locally.')
      }
    } finally {
      setIsReading(false)
      setSelectedFile(null)
      operationController.current = null
    }
  }

  async function loadSyntheticDemo() {
    if (isBusy) {
      return
    }
    const issue = validateTextLimits(syntheticOpenSshLog)
    if (issue) {
      setValidationMessage(issue)
      return
    }
    setSelectedSource('OpenSSH')
    setValidationMessage('')
    setSelectedFile(null)
    setIsReading(false)
    const controller = new AbortController()
    operationController.current = controller
    try {
      await runAnalysis(
        'OpenSSH',
        syntheticOpenSshLog,
        'synthetic-openssh.log',
        new TextEncoder().encode(syntheticOpenSshLog).byteLength,
        controller.signal,
      )
    } finally {
      operationController.current = null
    }
  }

  function cancelCurrentOperation() {
    operationController.current?.abort()
    cancelAnalysis()
  }

  async function clearResults() {
    cancelCurrentOperation()
    await clearInvestigation()
    setFileInfo(null)
    setSelectedFile(null)
    setValidationMessage('')
    setOperationMessage('Investigation data cleared from memory.')
  }

  const unmatchedCount = statistics?.unsupportedRecordCount ?? 0
  const matchedCount =
    statistics === null ? null : Math.max(0, statistics.eventCount - unmatchedCount)
  const activityMessage =
    runtimeStatus.status === 'initializing'
      ? 'Preparing the local Python runtime. First use may take longer.'
      : runtimeStatus.stage === 'parsing'
        ? 'Parsing selected log records locally…'
        : runtimeStatus.stage === 'detection'
          ? 'Applying deterministic security rules…'
          : 'No cloud or generative AI inference is performed by this analysis.'

  return (
    <div className="import-page">
      <section className="overview-intro import-intro">
        <div>
          <p className="section-eyebrow">LOCAL EVIDENCE WORKSPACE</p>
          <h2>Import and analyze logs</h2>
          <p className="overview-description">
            Choose a source explicitly, then run the existing Python parser and
            deterministic rules on this device.
          </p>
        </div>
        <Link className="button button-secondary" to="/incidents">
          View incidents
          <ArrowUpRight size={15} aria-hidden="true" />
        </Link>
      </section>

      <RuntimeStatus
        status={runtimeStatus}
        onInitialize={initializeRuntime}
        busy={isBusy}
      />

      <section className="panel import-form-panel" aria-labelledby="import-title">
        <div className="panel-heading">
          <div>
            <p className="section-eyebrow">SELECT INPUT</p>
            <h2 id="import-title">Choose a log file</h2>
          </div>
          <span className="import-private-badge">
            <LockKeyhole size={13} aria-hidden="true" />
            Processed locally
          </span>
        </div>

        <div
          className={`file-dropzone${isDragging ? ' is-dragging' : ''}${isBusy ? ' is-disabled' : ''}`}
          onDragEnter={(event) => {
            event.preventDefault()
            if (!isBusy) setIsDragging(true)
          }}
          onDragOver={(event) => event.preventDefault()}
          onDragLeave={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget)) {
              setIsDragging(false)
            }
          }}
          onDrop={handleDrop}
        >
          <span className="file-dropzone-icon" aria-hidden="true">
            <Upload size={20} />
          </span>
          <div className="file-dropzone-copy">
            <strong>Drop a log file here</strong>
            <span>or choose a .log or .txt file from this device</span>
            <span className="file-dropzone-limit">
            Maximum {formatBytes(SECURITY_ENGINE_LIMITS.maxLogBytes)} ·{' '}
            {SECURITY_ENGINE_LIMITS.maxLines.toLocaleString()} lines ·{' '}
            {SECURITY_ENGINE_LIMITS.maxLineChars.toLocaleString()} chars per
            line
            </span>
          </div>
          <label className="button button-secondary file-picker-button">
            Browse files
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,text/plain"
              aria-label="Choose a .log or .txt file"
              disabled={isBusy}
              onChange={handleFileChange}
            />
          </label>
        </div>

        {fileInfo && (
          <div className="selected-file-row" aria-label="Selected file">
            <FileText size={17} aria-hidden="true" />
            <span className="selected-file-name">{fileInfo.name}</span>
            <span className="selected-file-size">{formatBytes(fileInfo.size)}</span>
            {selectedFile && (
              <button
                className="icon-button"
                type="button"
                aria-label="Remove selected file"
                disabled={isBusy}
                onClick={() => {
                  setSelectedFile(null)
                  setFileInfo(null)
                  setValidationMessage('')
                }}
              >
                <X size={16} aria-hidden="true" />
              </button>
            )}
          </div>
        )}

        <div className="import-controls">
          <label className="source-select-label" htmlFor="log-source">
            Log source
          </label>
          <select
            id="log-source"
            className="source-select"
            value={selectedSource}
            disabled={isBusy}
            onChange={(event) => setSelectedSource(event.currentTarget.value)}
          >
            {SECURITY_LOG_SOURCES.map((source) => (
              <option value={source} key={source}>
                {source}
              </option>
            ))}
          </select>
          <button
            className="button button-primary"
            type="button"
            disabled={!selectedFile || isBusy}
            onClick={analyzeSelectedFile}
          >
            <FileInput size={16} aria-hidden="true" />
            {isReading
              ? 'Reading file…'
              : analysisStatus === 'processing'
                ? 'Analyzing locally…'
                : 'Analyze logs'}
          </button>
          {isBusy && (
            <button
              className="button button-secondary"
              type="button"
              onClick={cancelCurrentOperation}
            >
              Cancel
            </button>
          )}
          <button
            className="button button-secondary"
            type="button"
            disabled={isBusy}
            onClick={loadSyntheticDemo}
          >
            Load synthetic demo
          </button>
        </div>

        {validationMessage && (
          <p className="import-message import-message-error" role="alert">
            <AlertCircle size={16} aria-hidden="true" />
            {validationMessage}
          </p>
        )}
        {analysisError && (
          <p className="import-message import-message-error" role="alert">
            <AlertCircle size={16} aria-hidden="true" />
            {analysisError.message}
          </p>
        )}
        {operationMessage && (
          <p className="import-message import-message-neutral" role="status">
            {operationMessage}
          </p>
        )}
        <p className="import-processing-note" role="status" aria-live="polite">
          {isReading
            ? 'Reading file locally…'
            : analysisStatus === 'processing'
              ? activityMessage
              : 'Source detection is not automatic. Select the format that matches this file.'}
        </p>
      </section>

      {hasResults && statistics && (
        <section className="panel import-results" aria-labelledby="results-title">
          <div className="panel-heading import-results-heading">
            <div>
              <p className="section-eyebrow">DETERMINISTIC ANALYSIS</p>
              <h2 id="results-title">Analysis results</h2>
            </div>
            <div className="import-results-actions">
              <span className="result-source">
                {analysisResult?.source ?? selectedSource} · local rules
              </span>
              <button
                className="button button-secondary"
                type="button"
                onClick={clearResults}
              >
                <Trash2 size={15} aria-hidden="true" />
                Clear investigation
              </button>
            </div>
          </div>

          <div className="import-result-metrics">
            <div>
              <span>Parsed events</span>
              <strong>{statistics.eventCount}</strong>
            </div>
            <div>
              <span>Matched records</span>
              <strong>{matchedCount}</strong>
            </div>
            <div>
              <span>Unmatched records</span>
              <strong>{unmatchedCount}</strong>
            </div>
            <div>
              <span>Detected alerts</span>
              <strong>{statistics.alertCount}</strong>
            </div>
            <div>
              <span>Processing duration</span>
              <strong>{formatDuration(processingDurationMs)}</strong>
            </div>
            <div>
              <span>Malformed events</span>
              <strong>{statistics.malformedEventCount}</strong>
            </div>
          </div>

          <div className="import-result-secondary">
            <div>
              <h3>Severity distribution</h3>
              <SeverityDistribution statistics={statistics} />
            </div>
            <div>
              <h3>Sensitive-data scan</h3>
              <p>Not calculated during deterministic log analysis.</p>
            </div>
          </div>

          {importDiagnostics.length > 0 && (
            <div className="import-diagnostics" aria-labelledby="diagnostics-title">
              <h3 id="diagnostics-title">
                Unmatched records ({importDiagnostics.length})
              </h3>
              <ul>
                {importDiagnostics.slice(0, 5).map((diagnostic) => (
                  <li key={`${diagnostic.lineNumber}-${diagnostic.eventId}`}>
                    Line {diagnostic.lineNumber}: {diagnostic.reason}
                  </li>
                ))}
                {importDiagnostics.length > 5 && (
                  <li>Additional diagnostics are available in the investigation.</li>
                )}
              </ul>
            </div>
          )}

          <div className="import-alert-section">
            <div className="panel-heading">
              <div>
                <h3>Detected findings</h3>
                <p>Actual alerts from the local Python deterministic rules.</p>
              </div>
              <Link className="text-button" to="/incidents">
                Open Incidents
                <ArrowUpRight size={14} aria-hidden="true" />
              </Link>
            </div>
            <AlertPreview alerts={alerts} />
          </div>
        </section>
      )}

      {!hasResults && analysisStatus === 'idle' && (
        <section className="import-privacy-note">
          <ShieldAlert size={17} aria-hidden="true" />
          <span>
            Raw file content is not persisted. Normalized results are held in
            memory only while an investigation is active.
          </span>
        </section>
      )}
    </div>
  )
}

export default ImportLogsPage
