import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { securityEngine } from '../security/securityEngine.js'
import { createSessionReport } from '../reports/reportModel'
import InvestigationContext from './investigationContext'

const EMPTY_ARRAY = Object.freeze([])

function makeStaleResult() {
  return {
    ok: false,
    status: 'stale',
    investigationId: null,
    error: {
      code: 'investigation/stale-result',
      message: 'A newer investigation replaced this result.',
    },
  }
}

function InvestigationProvider({ children, engine = securityEngine }) {
  const [runtimeStatus, setRuntimeStatus] = useState(() => engine.getStatus())
  const [selectedSource, setSelectedSource] = useState('OpenSSH')
  const [analysisResult, setAnalysisResult] = useState(null)
  const [selectedIncidentId, setSelectedIncidentId] = useState(null)
  const [sourceFileMetadata, setSourceFileMetadata] = useState(null)
  const [analysisStatus, setAnalysisStatus] = useState('idle')
  const [analysisError, setAnalysisError] = useState(null)
  const [reports, setReports] = useState(EMPTY_ARRAY)
  const reportDataset = useRef(null)
  const requestSequence = useRef(0)
  const controllers = useRef(new Map())

  useEffect(() => {
    return engine.subscribeStatus(setRuntimeStatus)
  }, [engine])

  const initializeRuntime = useCallback(() => engine.initialize(), [engine])

  const analyzeLogText = useCallback(
    async ({ source, text, signal, fileMetadata }) => {
      const requestId = ++requestSequence.current
      const previousInvestigationId = analysisResult?.investigationId ?? null
      const controller = new AbortController()
      const abortFromCaller = () => controller.abort()

      if (signal?.aborted) {
        controller.abort()
      } else {
        signal?.addEventListener('abort', abortFromCaller, { once: true })
      }

      reportDataset.current = null
      setReports(EMPTY_ARRAY)
      controllers.current.set(requestId, controller)
      setSelectedSource(source)
      setAnalysisResult(null)
      setSelectedIncidentId(null)
      setSourceFileMetadata(null)
      setAnalysisError(null)
      setAnalysisStatus('processing')

      try {
        if (previousInvestigationId) {
          await engine.clearInvestigation(previousInvestigationId)
        }
        if (requestId !== requestSequence.current) {
          return makeStaleResult()
        }

        const result = await engine.analyzeLogText({
          source,
          text,
          signal: controller.signal,
        })
        if (requestId !== requestSequence.current) {
          if (result.ok && result.investigationId) {
            await engine.clearInvestigation(result.investigationId)
          }
          return makeStaleResult()
        }

        if (result.ok) {
          reportDataset.current = {
            id: result.investigationId,
            alerts: result.alerts,
            saved: new WeakSet(),
          }
          setAnalysisResult(result)
          setSourceFileMetadata(
            fileMetadata &&
              typeof fileMetadata.name === 'string' &&
              Number.isFinite(fileMetadata.size)
              ? {
                  name: fileMetadata.name.slice(0, 255),
                  size: fileMetadata.size,
                }
              : null,
          )
          setAnalysisStatus('success')
          return result
        }

        setAnalysisError(result.error)
        setAnalysisStatus(result.status)
        return result
      } catch {
        if (requestId !== requestSequence.current) {
          return makeStaleResult()
        }
        const error = {
          code: 'investigation/processing-failed',
          message: 'The local security analysis could not be completed.',
        }
        setAnalysisError(error)
        setAnalysisStatus('error')
        return { ok: false, status: 'error', investigationId: null, error }
      } finally {
        signal?.removeEventListener('abort', abortFromCaller)
        controllers.current.delete(requestId)
      }
    },
    [analysisResult?.investigationId, engine],
  )

  const cancelAnalysis = useCallback(() => {
    const activeController = [...controllers.current.values()].at(-1)
    if (!activeController || activeController.signal.aborted) {
      return false
    }
    activeController.abort()
    return true
  }, [])

  const clearInvestigation = useCallback(async () => {
    const requestId = ++requestSequence.current
    reportDataset.current = null
    setReports(EMPTY_ARRAY)
    for (const controller of controllers.current.values()) {
      controller.abort()
    }

    const investigationId = analysisResult?.investigationId
    if (investigationId) {
      await engine.clearInvestigation(investigationId)
    }
    if (requestId !== requestSequence.current) {
      return { ok: false, status: 'stale' }
    }

    setAnalysisResult(null)
    setSelectedIncidentId(null)
    setSourceFileMetadata(null)
    setAnalysisError(null)
    setAnalysisStatus('idle')
    return { ok: true, status: 'cleared' }
  }, [analysisResult?.investigationId, engine])

  const selectIncident = useCallback(
    (alertId) => {
      if (alertId === null) {
        setSelectedIncidentId(null)
        return true
      }
      if (
        typeof alertId !== 'string' ||
        !analysisResult?.alerts.some((alert) => alert.alert_id === alertId)
      ) {
        return false
      }
      setSelectedIncidentId(alertId)
      return true
    },
    [analysisResult?.alerts],
  )

  const sanitizeSelectedRecords = useCallback(
    (selection) => {
      const investigationId = analysisResult?.investigationId
      if (!investigationId) {
        throw new Error('An active investigation is required for sanitization.')
      }
      return engine.sanitizeSelectedRecords(investigationId, selection)
    },
    [analysisResult?.investigationId, engine],
  )

  const previewCloudPayloadLocally = useCallback(
    (alertId) => {
      const investigationId = analysisResult?.investigationId
      if (!investigationId) {
        throw new Error('An active investigation is required for a payload preview.')
      }
      return engine.previewCloudPayloadLocally(investigationId, alertId)
    },
    [analysisResult?.investigationId, engine],
  )

  const saveCompletedReport = useCallback(({ datasetId, incidentId, signal, result }) => {
    const dataset = reportDataset.current
    if (!dataset || dataset.id !== datasetId || !signal || signal.aborted || dataset.saved.has(signal)) return
    const incident = dataset.alerts.find((alert) => alert.alert_id === incidentId)
    if (!incident) return
    const report = createSessionReport(incident, result, `report-${crypto.randomUUID()}`, new Date().toISOString())
    if (!report) return
    dataset.saved.add(signal)
    setReports((previous) => [report, ...previous])
  }, [])

  const clearReports = useCallback(() => setReports(EMPTY_ARRAY), [])
  const screenReportText = useCallback((texts, signal) => engine.screenReportText(texts, signal), [engine])

  const value = useMemo(
    () => ({
      runtimeStatus,
      selectedSource,
      setSelectedSource,
      activeInvestigationId: analysisResult?.investigationId ?? null,
      events: analysisResult?.events ?? EMPTY_ARRAY,
      alerts: analysisResult?.alerts ?? EMPTY_ARRAY,
      selectedIncidentId,
      selectedIncident:
        analysisResult?.alerts.find(
          (alert) => alert.alert_id === selectedIncidentId,
        ) ?? null,
      selectIncident,
      sanitizeSelectedRecords,
      previewCloudPayloadLocally,
      statistics: analysisResult?.statistics ?? null,
      processingDurationMs: analysisResult?.timings?.totalMs ?? null,
      importDiagnostics: analysisResult?.malformedRecords ?? EMPTY_ARRAY,
      analysisStatus,
      analysisError,
      analysisResult,
      sourceFileMetadata,
      initializeRuntime,
      analyzeLogText,
      cancelAnalysis,
      clearInvestigation,
      reports,
      saveCompletedReport,
      clearReports,
      screenReportText,
    }),
    [
      runtimeStatus,
      selectedSource,
      analysisResult,
      selectedIncidentId,
      selectIncident,
      sanitizeSelectedRecords,
      previewCloudPayloadLocally,
      sourceFileMetadata,
      analysisStatus,
      analysisError,
      initializeRuntime,
      analyzeLogText,
      cancelAnalysis,
      clearInvestigation,
      reports,
      saveCompletedReport,
      clearReports,
      screenReportText,
    ],
  )

  return (
    <InvestigationContext.Provider value={value}>
      {children}
    </InvestigationContext.Provider>
  )
}

export default InvestigationProvider
