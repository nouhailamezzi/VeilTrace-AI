import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { FileText } from 'lucide-react'
import EmptyState from '../components/EmptyState'
import useInvestigation from '../context/useInvestigation'
import { reportSourceLabel } from '../reports/reportModel'
import { prepareReportExport } from '../reports/reportExport'

const formats = { json: 'JSON', markdown: 'Markdown', print: 'Print / Save as PDF' }
const available = (value) => value ?? 'Unavailable'

function ReportEntries({ entries }) {
  return entries.length ? (
    <ul>
      {entries.map((entry, index) => (
        <li key={index}>
          {entry.title && <strong>{entry.title} · </strong>}
          {available(entry.text)}
          {entry.evidenceReferences.length > 0 && <small>Evidence · {entry.evidenceReferences.join(', ')}</small>}
        </li>
      ))}
    </ul>
  ) : <p>None reported.</p>
}

function ReportDocument({ report, print = false }) {
  const { provenance, incident } = report
  const severity = /^(critical|high|medium|low)$/i.test(incident.severity ?? '') ? incident.severity.toLowerCase() : null
  const severityColor = severity === 'critical' ? 'high' : severity
  const metadata = [
    ['Report ID', report.id], ['Created', report.createdAt],
    ['Incident reference', incident.id], [provenance.sectionSources ? 'Deterministic severity' : 'Severity', incident.severity], ['Detection rule', incident.detectionRule],
    ['Mode', provenance.mode], ['Actual inference source', reportSourceLabel(provenance.source)],
    ['Model', provenance.model], ['Duration (ms)', provenance.durationMs], ['Status', provenance.status],
    ['Fallback reason', provenance.fallbackReason],
    ['Attempted inference source', reportSourceLabel(provenance.attemptedInferenceSource)],
    ['Attempted model', provenance.attemptedModel],
  ]
  return (
    <article className="report-document" aria-label={print ? 'Printable report' : 'Report preview'}>
      {print && <p className="report-print-brand">VeilTrace AI · Investigation report</p>}
      <div className="panel-heading">
        <h3>{available(incident.title)}</h3>
        {severity && <span className={`severity-label severity-${severityColor}`}>{severity}</span>}
      </div>
      <p className="investigator-result-badge">{provenance.sectionSources ? 'Python findings and Local AI Analysis' : provenance.aiGenerated ? 'Validated AI report' : 'Not AI-generated'}</p>
      <dl className="report-metadata">
        {metadata.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{available(value)}</dd></div>)}
      </dl>
      <section><h4>{provenance.sectionSources ? 'Local AI Analysis ? Summary' : 'Summary'}</h4><p>{available(report.summary)}</p></section>
      {report.assessment && (
        <section>
          <h4>AI risk assessment · {available(report.assessment.level)}</h4>
          <ReportEntries entries={[report.assessment]} />
        </section>
      )}
      <section>
        <h4>{provenance.sectionSources ? 'Python-detected facts' : provenance.aiGenerated ? 'AI-reported observations' : 'Rule findings'}</h4>
        <ReportEntries entries={report.findings} />
      </section>
      {report.interpretations.length > 0 && (
        <section><h4>AI interpretations</h4><ReportEntries entries={report.interpretations} /></section>
      )}
      <section><h4>Evidence references</h4><p>{report.evidenceReferences.join(', ') || 'None reported.'}</p></section>
      <section><h4>{provenance.sectionSources ? 'AI-generated recommendations' : 'Recommendations'}</h4><ReportEntries entries={report.recommendations} /></section>
      <section>
        <h4>Limitations</h4>
        {report.limitations.length ? <ul>{report.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul> : <p>None reported.</p>}
      </section>
      {report.referencedCves.length > 0 && (
        <section>
          <h4>Referenced CVEs</h4>
          <ReportEntries entries={report.referencedCves.map((item) => ({ ...item, title: item.cveId }))} />
        </section>
      )}
      {report.nvdIntelligence.length > 0 && (
        <section>
          <h4>Approved NVD intelligence</h4>
          <ul>{report.nvdIntelligence.map((item) => (
            <li key={item.cveId}>
              <strong>{item.cveId}</strong> · {item.source === 'cache' ? 'Local cache' : 'Live NVD'}
              <small>Retrieved · {available(item.retrievedAt)} · CVSS · {available(item.score)} · Version · {available(item.version)} · Severity · {available(item.severity)}</small>
            </li>
          ))}</ul>
        </section>
      )}
      {print && <section><h4>Privacy</h4><p>{report.privacy.review} Evidence references use report-local aliases.</p></section>}
    </article>
  )
}

function downloadReport(format, prepared) {
  const json = format === 'json'
  const blob = new Blob([prepared[format]], {
    type: json ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8',
  })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = json ? 'veiltrace-report.json' : 'veiltrace-report.md'
  document.body.append(link)
  try {
    link.click()
  } finally {
    link.remove()
    // Let the browser claim the URL before revoking it.
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}

function ReportExport({ report, datasetRecords, scanText }) {
  const [state, setState] = useState({ phase: 'idle' })
  const [format, setFormat] = useState('json')
  const [announcement, setAnnouncement] = useState('')
  const pending = useRef(null)
  const formatControl = useRef(null)
  useEffect(() => () => pending.current?.abort(), [])
  useEffect(() => {
    if (state.phase === 'ready') formatControl.current?.focus()
  }, [state.phase])

  async function prepare() {
    if (pending.current) return
    const controller = new AbortController()
    pending.current = controller
    setState({ phase: 'checking' })
    try {
      const prepared = await prepareReportExport(report, { datasetRecords, scanText, signal: controller.signal })
      if (!controller.signal.aborted) {
        setState({ phase: 'ready', prepared })
        setAnnouncement('Export preview ready.')
      }
    } catch (error) {
      if (!controller.signal.aborted) setState({ phase: 'blocked', message: error.message })
    } finally {
      if (pending.current === controller) pending.current = null
    }
  }

  function exportCurrent() {
    try {
      if (format === 'print') {
        window.print()
        return
      }
      downloadReport(format, state.prepared)
      setAnnouncement(`${formats[format]} local download started.`)
    } catch {
      setAnnouncement('The browser could not start the export.')
    }
  }

  return (
    <section className="panel report-panel report-export" aria-labelledby="report-export-title">
      <h2 id="report-export-title">Shareable export</h2>
      <p>Export creates a local file you can choose to share. Review the exact contents first. Local screening can miss sensitive information.</p>
      {state.phase === 'idle' && <button className="button button-primary" onClick={prepare}>Prepare export preview</button>}
      {state.phase === 'checking' && <p role="status">Checking report text locally…</p>}
      {state.phase === 'blocked' && <p className="report-error" role="alert">{state.message}</p>}
      {state.phase === 'ready' && (
        <>
          <div className="report-controls">
            <label htmlFor="report-format">Export format</label>
            <select ref={formatControl} id="report-format" value={format} onChange={(event) => {
              setFormat(event.currentTarget.value)
              setAnnouncement('')
            }}>
              {Object.entries(formats).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </div>
          {format === 'print' ? (
            <div className="report-preview">
              <ReportDocument report={state.prepared.snapshot} print />
              {createPortal(
                <div className="report-print"><ReportDocument report={state.prepared.snapshot} print /></div>,
                document.body,
              )}
            </div>
          ) : (
            <pre className="report-preview" aria-label={`Exact ${formats[format]} export preview`} tabIndex={0}>{state.prepared[format]}</pre>
          )}
          <button className="button button-primary" onClick={exportCurrent}>
            {format === 'print' ? formats.print : `Download ${formats[format]}`}
          </button>
          <p role="status">{announcement}</p>
        </>
      )}
    </section>
  )
}

function ClearHistoryDialog({ onCancel, onClear }) {
  const dialog = useRef(null)
  useEffect(() => {
    const element = dialog.current
    element.showModal()
    return () => element.close()
  }, [])
  return (
    <dialog className="consent-dialog" ref={dialog} aria-labelledby="report-clear-title" onCancel={(event) => {
      event.preventDefault()
      onCancel()
    }}>
      <div className="consent-dialog-heading">
        <h2 id="report-clear-title">Clear report history?</h2>
        <p>This removes the reports in this session. Your imported dataset and incidents remain available.</p>
      </div>
      <div className="consent-dialog-actions">
        <button className="button button-secondary" onClick={onCancel}>Cancel</button>
        <button className="button button-primary" onClick={onClear}>Clear reports</button>
      </div>
    </dialog>
  )
}

function ReportsPage() {
  const { reports, clearReports, events, alerts, importDiagnostics, screenReportText } = useInvestigation()
  const [selection, setSelection] = useState(null)
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('all')
  const [confirming, setConfirming] = useState(false)
  const clearButton = useRef(null)
  const heading = useRef(null)
  const focus = useRef(null)
  useEffect(() => {
    if (!confirming) {
      focus.current?.focus()
      focus.current = null
    }
  }, [confirming])

  const visible = reports.filter((report) => {
    const type = report.provenance.aiGenerated ? 'ai' : 'rules'
    return (filter === 'all' || filter === type) &&
      [report.incident.title, report.incident.id, report.incident.severity, report.incident.detectionRule]
        .some((value) => value?.toLowerCase().includes(query.trim().toLowerCase()))
  })
  const selected = visible.find((report) => report.id === selection) ?? visible[0]
  const aiCount = reports.filter((report) => report.provenance.aiGenerated).length

  return (
    <div className="intel-page reports-page">
      <header className="intel-heading">
        <div>
          <h2 ref={heading} tabIndex={-1}>Investigation reports</h2>
          <p>Review completed investigations and prepare local exports from the active dataset.</p>
        </div>
        {reports.length > 0 && (
          <button ref={clearButton} className="button button-secondary" onClick={() => setConfirming(true)}>Clear report history</button>
        )}
      </header>
      {reports.length === 0 ? (
        <section className="panel report-panel">
          <EmptyState icon={FileText} title="No completed reports" description="Complete an investigation in AI Investigator to see its report here." />
        </section>
      ) : (
        <div className="report-layout">
          <aside className="panel report-panel">
            <h2>Session reports</h2>
            <dl className="report-metadata report-counts">
              <div><dt>Total</dt><dd>{reports.length}</dd></div>
              <div><dt>AI</dt><dd>{aiCount}</dd></div>
              <div><dt>Rule-based</dt><dd>{reports.length - aiCount}</dd></div>
            </dl>
            <div className="report-controls">
              <label htmlFor="report-search">Search reports</label>
              <input id="report-search" type="search" value={query} onChange={(event) => setQuery(event.currentTarget.value)} />
              <label htmlFor="report-source-filter">Report source</label>
              <select id="report-source-filter" value={filter} onChange={(event) => setFilter(event.currentTarget.value)}>
                <option value="all">All sources</option>
                <option value="ai">AI</option>
                <option value="rules">Deterministic</option>
              </select>
            </div>
            {visible.length ? (
              <ul className="report-picker">
                {visible.map((report) => (
                  <li key={report.id}>
                    <button className="button button-secondary" aria-pressed={report.id === selected.id} onClick={() => setSelection(report.id)}>
                      <strong>{available(report.incident.title)}</strong>
                      <span>{reportSourceLabel(report.provenance.source)}</span>
                      <time dateTime={report.createdAt}>{report.createdAt}</time>
                    </button>
                  </li>
                ))}
              </ul>
            ) : <p role="status">No reports match these filters.</p>}
          </aside>
          {selected && (
            <div className="report-primary">
              <div className="panel report-panel"><ReportDocument report={selected} /></div>
              <ReportExport key={selected.id} report={selected}
                datasetRecords={[...events, ...alerts, ...importDiagnostics]} scanText={screenReportText} />
            </div>
          )}
        </div>
      )}
      {confirming && <ClearHistoryDialog
        onCancel={() => {
          focus.current = clearButton.current
          setConfirming(false)
        }}
        onClear={() => {
          focus.current = heading.current
          clearReports()
          setConfirming(false)
        }}
      />}
    </div>
  )
}

export default ReportsPage
