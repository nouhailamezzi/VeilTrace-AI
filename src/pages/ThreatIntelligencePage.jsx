import { useEffect, useRef, useState } from 'react'
import { Database, Search } from 'lucide-react'
import { useLocation } from 'react-router-dom'
import { lookupCve, normalizeCveId, readCachedCve } from '../ai/threatIntelligence'
import ConsentDialog from '../components/ConsentDialog'
import EmptyState from '../components/EmptyState'

const defaultService = { lookupCve, readCachedCve }
const unavailable = 'Unavailable'
const severityColors = { critical: 'high', high: 'high', medium: 'medium', low: 'low' }

function sourceLabel(result, history, simulated) {
  if (result.cached) return simulated ? 'Local cache (simulated NVD data)' : 'Local cache'
  if (simulated) return 'Simulated NVD response'
  return history ? 'Session history (originally retrieved from NVD)' : 'Live NVD'
}

function Timestamp({ value }) {
  return value && Number.isFinite(Date.parse(value))
    ? <time dateTime={value}>{value}</time>
    : unavailable
}

function LookupResult({ result, history, simulated }) {
  const severity = result.severity?.toLowerCase()
  const color = Object.hasOwn(severityColors, severity) ? severityColors[severity] : null

  return (
    <article className="panel intel-panel intel-result" aria-labelledby="intel-result-title">
      <header className="panel-heading">
        <div>
          <p className="section-eyebrow">{sourceLabel(result, history, simulated)}</p>
          <h2 id="intel-result-title">{result.cveId}</h2>
        </div>
        {color && <span className={`severity-label severity-${color}`}>{result.severity}</span>}
      </header>
      <dl className="intel-fields">
        <div><dt>CVSS score</dt><dd>{result.cvssScore ?? unavailable}</dd></div>
        <div><dt>CVSS version</dt><dd>{result.cvssVersion ?? unavailable}</dd></div>
        <div><dt>Severity</dt><dd>{result.severity || unavailable}</dd></div>
        <div><dt>Published</dt><dd><Timestamp value={result.published} /></dd></div>
        <div><dt>Last modified</dt><dd><Timestamp value={result.lastModified} /></dd></div>
        <div><dt>Retrieved</dt><dd><Timestamp value={result.retrievedAt} /></dd></div>
      </dl>
      <section>
        <h3>Description</h3>
        <p>{result.description || unavailable}</p>
      </section>
      <section>
        <h3>References</h3>
        {result.references.length ? (
          <ul>
            {result.references.map(({ url }, index) => (
              <li key={`${url}-${index}`}><a href={url} target="_blank" rel="noopener noreferrer">{url}</a></li>
            ))}
          </ul>
        ) : <p>{unavailable}</p>}
      </section>
    </article>
  )
}

function describeError(error) {
  const message = error?.message || 'The lookup could not be completed.'
  const status = Number.isInteger(error?.status) ? ` (HTTP ${error.status})` : ''
  const delay = Number.isFinite(error?.retryAfterSeconds)
    ? ` Try again in ${error.retryAfterSeconds} seconds.`
    : ''
  return `${message}${status}${delay}`
}

function ThreatIntelligencePage({ history, setHistory, service = defaultService }) {
  const { state } = useLocation()
  const [input, setInput] = useState(() => normalizeCveId(state?.cveId) ?? '')
  const [online, setOnline] = useState(() => navigator.onLine)
  const [lookup, setLookup] = useState({ phase: 'idle' })
  const active = useRef(null)
  const inputRef = useRef(null)
  const restoreFocus = useRef(null)
  const simulated = import.meta.env.DEV && service !== defaultService

  useEffect(() => {
    const update = () => setOnline(navigator.onLine)
    window.addEventListener('online', update)
    window.addEventListener('offline', update)
    update()
    return () => {
      window.removeEventListener('online', update)
      window.removeEventListener('offline', update)
      const request = active.current
      active.current = null
      request?.controller.abort()
      request?.resolveApproval?.(false)
    }
  }, [])

  useEffect(() => {
    if (lookup.phase === 'consent' || !restoreFocus.current) return
    restoreFocus.current.focus()
    restoreFocus.current = null
  }, [lookup.phase])

  function showResult(result) {
    setLookup({ phase: 'result', result })
    setHistory((previous) => [result, ...previous.filter((item) => item.cveId !== result.cveId)])
  }

  async function search(event) {
    event.preventDefault()
    if (active.current) return

    const cveId = normalizeCveId(input)
    if (!cveId) {
      setLookup({ phase: 'invalid', message: 'Enter a public CVE identifier in the format CVE-YYYY-NNNN.' })
      inputRef.current?.focus()
      return
    }
    setInput(cveId)

    const cached = service.readCachedCve(cveId)
    if (cached) {
      showResult(cached)
      return
    }
    if (!navigator.onLine) {
      setLookup({ phase: 'error', message: 'This device is offline. No fresh cached record is available for this CVE.' })
      return
    }

    const request = {
      controller: new AbortController(),
      trigger: document.activeElement,
    }
    active.current = request
    setLookup({ phase: 'loading' })
    try {
      const result = await service.lookupCve(cveId, {
        signal: request.controller.signal,
        approveQuery: (query) => new Promise((resolve) => {
          if (active.current !== request) {
            resolve(false)
            return
          }
          request.resolveApproval = resolve
          setLookup({ phase: 'consent', query })
        }),
      })
      if (active.current === request) showResult(result)
    } catch (error) {
      if (active.current !== request) return
      if (error?.code === 'threatIntel/approval-denied') {
        setLookup({ phase: 'notice', message: 'Lookup declined. No request was sent.' })
      } else {
        setLookup({ phase: 'error', message: describeError(error) })
      }
    } finally {
      if (active.current === request) active.current = null
    }
  }

  function decide(approved) {
    const request = active.current
    const resolve = request?.resolveApproval
    if (!resolve) return
    restoreFocus.current = request.trigger
    request.resolveApproval = null
    if (approved) setLookup({ phase: 'loading' })
    resolve(approved)
  }

  function cancelLookup() {
    const request = active.current
    active.current = null
    request?.controller.abort()
    setLookup({ phase: 'notice', message: 'Lookup cancelled.' })
    inputRef.current?.focus()
  }

  const busy = lookup.phase === 'loading'
  const scored = history.filter((record) => Number.isFinite(record.cvssScore)).length
  const severe = history.filter((record) => /^(high|critical)$/i.test(record.severity ?? '')).length

  return (
    <div className="intel-page">
      <header className="intel-heading">
        <div>
          <h2>Public vulnerability records</h2>
          <p>Look up public vulnerability records from NVD. A CVE record alone does not establish that an incident involved exploitation.</p>
        </div>
        <span className="panel-state intel-connectivity" role="status">
          <span className={online ? 'intel-online' : 'intel-offline'} aria-hidden="true" />
          {online ? 'Online' : 'Offline'}
        </span>
      </header>

      <div className="intel-layout">
        <div className="intel-primary">
          <section className="panel intel-panel" aria-labelledby="intel-lookup-title">
            <h2 id="intel-lookup-title">CVE lookup</h2>
            <form className="intel-search" onSubmit={search} noValidate>
              <label htmlFor="intel-cve">CVE identifier</label>
              <div className="intel-search-controls">
                <input
                  id="intel-cve"
                  ref={inputRef}
                  value={input}
                  placeholder="CVE-2024-1234"
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={lookup.phase === 'invalid' || undefined}
                  aria-describedby={lookup.phase === 'invalid' ? 'intel-feedback' : undefined}
                  onChange={(event) => {
                    setInput(event.currentTarget.value)
                    if (lookup.phase === 'invalid') setLookup({ phase: 'idle' })
                  }}
                />
                <button className="button button-primary" type="submit" aria-disabled={busy || undefined}>
                  <Search size={15} aria-hidden="true" /> Search
                </button>
                {busy && <button className="button button-secondary" type="button" onClick={cancelLookup}>Cancel lookup</button>}
              </div>
            </form>
            {busy && <p className="intel-feedback" role="status">Looking up the CVE in NVD?</p>}
            {lookup.message && (
              <p id="intel-feedback" className="intel-feedback" role={lookup.phase === 'notice' ? 'status' : 'alert'}>
                {lookup.message}
              </p>
            )}
            {lookup.phase === 'result' && (
              <p className="intel-feedback" role="status">{lookup.result.cveId} shown. {sourceLabel(lookup.result, lookup.history, simulated)}.</p>
            )}
          </section>

          {lookup.result ? (
            <LookupResult result={lookup.result} history={lookup.history} simulated={simulated} />
          ) : lookup.phase === 'idle' && (
            <section className="panel intel-panel">
              <EmptyState icon={Database} title="No vulnerability selected" description="Search by CVE identifier or open a result from this session." />
            </section>
          )}
        </div>

        <aside className="panel intel-panel intel-history" aria-labelledby="intel-history-title">
          <h2 id="intel-history-title">Session lookups</h2>
          <dl className="intel-stats">
            <div><dt>CVEs</dt><dd>{history.length}</dd></div>
            <div><dt>Scored</dt><dd>{scored}</dd></div>
            <div><dt>High or critical</dt><dd>{severe}</dd></div>
          </dl>
          {history.length ? (
            <ul>
              {history.map((record) => (
                <li key={record.cveId}>
                  <button
                    className="button button-secondary intel-history-item"
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setInput(record.cveId)
                      setLookup({ phase: 'result', result: record, history: true })
                    }}
                  >
                    <strong>{record.cveId}</strong>
                    <span><Timestamp value={record.retrievedAt} /></span>
                  </button>
                </li>
              ))}
            </ul>
          ) : <p>No CVE results in this session yet.</p>}
        </aside>
      </div>

      {lookup.phase === 'consent' && (
        <ConsentDialog
          nvdQuery={lookup.query}
          destination="NIST National Vulnerability Database"
          purpose="Retrieve the public vulnerability record for this CVE."
          onApprove={() => decide(true)}
          onCancel={() => decide(false)}
        />
      )}
    </div>
  )
}

export default ThreatIntelligencePage
