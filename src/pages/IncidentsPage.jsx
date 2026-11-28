import { useMemo, useState } from 'react'
import {
  ArrowUpRight,
  Search,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import EmptyState from '../components/EmptyState'
import useInvestigation from '../context/useInvestigation'
import {
  buildEvidenceTimeline,
  filterAndSortIncidents,
  getIncidentSeverityCounts,
  isValidIncidentTimestamp,
} from './incidentModel'

const SEVERITIES = ['all', 'high', 'medium', 'low']

function TimestampValue({ value, quality }) {
  if (typeof value !== 'string' || value.length === 0) {
    return <span>Timestamp unavailable</span>
  }
  return (
    <span>
      {value}
      {!isValidIncidentTimestamp(value) && (
        <span className="incident-invalid-note"> · invalid timestamp</span>
      )}
      {quality && <span className="incident-time-quality"> · {quality.replaceAll('_', ' ')}</span>}
    </span>
  )
}

function IncidentCard({ alert, selected, onSelect }) {
  return (
    <button
      className={`incident-card${selected ? ' incident-card-selected' : ''}`}
      type="button"
      aria-pressed={selected}
      onClick={onSelect}
    >
      <span className={`alert-severity-dot severity-${alert.severity}`} aria-hidden="true" />
      <span className="incident-card-content">
        <span className="incident-card-title">
          <strong>{alert.rule_name}</strong>
          <span className={`severity-label severity-${alert.severity}`}>
            {alert.severity}
          </span>
        </span>
        <span className="incident-card-meta">
          {alert.rule_id} · {alert.source} · {alert.event_count} evidence event
          {alert.event_count === 1 ? '' : 's'}
        </span>
        <span className="incident-card-time">
          <TimestampValue value={alert.timestamp} quality={alert.timestamp_quality} />
        </span>
      </span>
    </button>
  )
}

function DetailField({ label, children }) {
  return (
    <div className="incident-detail-field">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}

function IncidentDetails({ alert, events, selectIncident }) {
  const { timeline, missingEvidenceIds, invalidReferenceCount, invalidTimestampCount } =
    useMemo(() => buildEvidenceTimeline(alert, events), [alert, events])
  const [visibleTimelineCount, setVisibleTimelineCount] = useState(100)
  const evidenceIds = Array.isArray(alert.evidence_event_ids)
    ? alert.evidence_event_ids.filter(
        (id) => typeof id === 'string' && id.length > 0,
      )
    : []
  const affectedEntities = [
    alert.source_ip ? { label: 'Source IP', value: alert.source_ip } : null,
    alert.username ? { label: 'Username', value: alert.username } : null,
  ].filter(Boolean)

  return (
    <section className="panel incident-detail-panel" aria-labelledby="incident-detail-title">
      <div className="panel-heading incident-detail-heading">
        <div>
          <p className="section-eyebrow">SELECTED FINDING</p>
          <h2 id="incident-detail-title">{alert.rule_name}</h2>
        </div>
        <span className={`severity-label severity-${alert.severity}`}>
          {alert.severity}
        </span>
      </div>
      <p className="incident-caution">
        <TriangleAlert size={15} aria-hidden="true" />
        <span>
          Rule-based suspicious activity; this finding alone does not confirm a
          successful attack or compromise.
        </span>
      </p>

      <dl className="incident-detail-list">
        <DetailField label="Alert identifier">
          <code>{alert.alert_id}</code>
        </DetailField>
        <DetailField label="Detection rule">
          <code>{alert.rule_id}</code> · {alert.rule_name}
        </DetailField>
        <DetailField label="Explanation">{alert.description}</DetailField>
        <DetailField label="Category">
          <span className="incident-value-capitalize">{alert.category.replaceAll('_', ' ')}</span>
        </DetailField>
        <DetailField label="Source">{alert.source}</DetailField>
        <DetailField label="Alert timestamp">
          <TimestampValue value={alert.timestamp} quality={alert.timestamp_quality} />
        </DetailField>
        <DetailField label="Detection method">{alert.detection_method}</DetailField>
        <DetailField label="Affected entities">
          {affectedEntities.length > 0 ? (
            <ul className="incident-entity-list">
              {affectedEntities.map(({ label, value }) => (
                <li key={label}>
                  <span>{label}</span>
                  <code>{value}</code>
                </li>
              ))}
            </ul>
          ) : (
            <span>None reported by this alert.</span>
          )}
        </DetailField>
        <DetailField label="Recommended action">
          {alert.recommended_action}
        </DetailField>
        <DetailField label="Supporting evidence identifiers">
          {evidenceIds.length > 0 ? (
            <div className="incident-evidence-id-list">
              {evidenceIds.slice(0, 50).map((id, index) => (
                <code key={`${String(id)}-${index}`}>{String(id)}</code>
              ))}
              {evidenceIds.length > 50 && (
                <span>and {evidenceIds.length - 50} additional reference(s)</span>
              )}
            </div>
          ) : (
            <span>No supporting evidence references were supplied.</span>
          )}
        </DetailField>
      </dl>

      <section className="incident-timeline" aria-labelledby="evidence-timeline-title">
        <div className="incident-timeline-heading">
          <div>
            <p className="section-eyebrow">EVENT-V1 EVIDENCE</p>
            <h3 id="evidence-timeline-title">Evidence timeline</h3>
          </div>
          <span>{timeline.length} resolved</span>
        </div>
        {timeline.length > 0 ? (
          <ol className="incident-timeline-list">
            {timeline.slice(0, visibleTimelineCount).map(({ evidenceId, event, timestampMs }) => (
              <li className="incident-timeline-item" key={evidenceId}>
                <span className="incident-timeline-marker" aria-hidden="true" />
                <div className="incident-timeline-content">
                  <div className="incident-timeline-title">
                    <strong>{event.event_type}</strong>
                    <span>{event.status ?? 'Status unavailable'}</span>
                  </div>
                  <code>{evidenceId}</code>
                  <span className="incident-timeline-meta">
                    {event.source} ·{' '}
                    {timestampMs === null ? (
                      <TimestampValue value={event.timestamp} />
                    ) : (
                      <time dateTime={event.timestamp}>{event.timestamp}</time>
                    )}
                  </span>
                </div>
              </li>
            ))}
          </ol>
        ) : (
          <p className="incident-timeline-note">
            No evidence events could be resolved for this alert.
          </p>
        )}
        {timeline.length > visibleTimelineCount && (
          <button
            className="text-button incident-timeline-more"
            type="button"
            onClick={() =>
              setVisibleTimelineCount((count) => count + 100)
            }
          >
            Show next {Math.min(100, timeline.length - visibleTimelineCount)} evidence event(s)
          </button>
        )}
        {(missingEvidenceIds.length > 0 || invalidReferenceCount > 0) && (
          <div className="incident-evidence-warning" role="status">
            <strong>Evidence references not resolved</strong>
            {missingEvidenceIds.length > 0 && (
              <span>
                {missingEvidenceIds.length} referenced event(s) are missing:{' '}
                {missingEvidenceIds.slice(0, 20).join(', ')}
                {missingEvidenceIds.length > 20 &&
                  ` and ${missingEvidenceIds.length - 20} more`}
              </span>
            )}
            {invalidReferenceCount > 0 && (
              <span>{invalidReferenceCount} invalid reference(s) were omitted.</span>
            )}
          </div>
        )}
        {invalidTimestampCount > 0 && (
          <p className="incident-timeline-note">
            {invalidTimestampCount} resolved event(s) have unavailable or invalid
            timestamps and are listed after timestamped evidence in evidence-reference
            order.
          </p>
        )}
      </section>

      <div className="incident-investigate-action">
        <Link
          className="button button-secondary"
          to="/investigator"
          onClick={() => selectIncident(alert.alert_id)}
        >
          <Search size={15} aria-hidden="true" />
          Investigate Incident (AI not enabled)
          <ArrowUpRight size={14} aria-hidden="true" />
        </Link>
        <p>Opens the Investigator placeholder; no Gemini or NVD request is made.</p>
      </div>
    </section>
  )
}

function IncidentsPage() {
  const {
    activeInvestigationId,
    analysisStatus,
    analysisError,
    alerts,
    events,
    statistics,
    selectedIncident,
    selectedIncidentId,
    selectIncident,
  } = useInvestigation()
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('all')
  const [sortBy, setSortBy] = useState('newest')
  const visibleIncidents = useMemo(
    () => filterAndSortIncidents(alerts, { query, severity, sortBy }),
    [alerts, query, severity, sortBy],
  )
  const severityCounts = getIncidentSeverityCounts(alerts)
  const hasInvestigation = Boolean(activeInvestigationId)

  return (
    <div className="incidents-page">
      <section className="overview-intro incidents-intro">
        <div>
          <p className="section-eyebrow">LOCAL INVESTIGATION</p>
          <h2>Incidents</h2>
          <p className="overview-description">
            Review deterministic alert-v1 findings and their event-v1 evidence.
            Suspicious activity is not a confirmed attack.
          </p>
        </div>
        <Link className="button button-secondary" to="/import-logs">
          Import logs
          <ArrowUpRight size={15} aria-hidden="true" />
        </Link>
      </section>

      <section className="incident-summary" aria-label="Incident counts">
        <div className="incident-summary-total">
          <span>Actual alert count</span>
          <strong>{hasInvestigation ? statistics?.alertCount ?? alerts.length : '—'}</strong>
        </div>
        {SEVERITIES.slice(1).map((level) => (
          <div className={`incident-summary-severity severity-${level}`} key={level}>
            <span>{level}</span>
            <strong>{hasInvestigation ? severityCounts[level] : '—'}</strong>
          </div>
        ))}
      </section>

      {!hasInvestigation ? (
        <section className="panel incidents-empty-panel">
          {analysisStatus === 'processing' ? (
            <EmptyState
              icon={ShieldAlert}
              title="Analysis in progress"
              description="Local findings will appear here when the active analysis completes."
            />
          ) : (
            <EmptyState
              icon={ShieldAlert}
              title="No active investigation"
              description={
                analysisError?.message ??
                'Import a local log file or run the synthetic demo to create evidence-backed findings.'
              }
              action={
                <Link className="text-button" to="/import-logs">
                  Open Import Logs <ArrowUpRight size={14} aria-hidden="true" />
                </Link>
              }
            />
          )}
        </section>
      ) : alerts.length === 0 ? (
        <section className="panel incidents-empty-panel">
          <EmptyState
            icon={ShieldCheck}
            title="No deterministic alerts"
            description="The active investigation contains no alerts from the local rule engine. This does not imply that the input was error-free or that other risks are absent."
            action={
              <Link className="text-button" to="/import-logs">
                Review analysis results <ArrowUpRight size={14} aria-hidden="true" />
              </Link>
            }
          />
        </section>
      ) : (
        <>
          <section className="panel incident-controls" aria-label="Incident filters">
            <label className="incident-search">
              <Search size={16} aria-hidden="true" />
              <span className="sr-only">Search incidents</span>
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.currentTarget.value)}
                placeholder="Search alerts, rules, entities, or evidence IDs"
              />
            </label>
            <label className="incident-control">
              <span>Severity</span>
              <select
                aria-label="Filter incidents by severity"
                value={severity}
                onChange={(event) => setSeverity(event.currentTarget.value)}
              >
                {SEVERITIES.map((level) => (
                  <option value={level} key={level}>
                    {level === 'all' ? 'All severities' : level}
                  </option>
                ))}
              </select>
            </label>
            <label className="incident-control">
              <span>Sort by</span>
              <select
                aria-label="Sort incidents"
                value={sortBy}
                onChange={(event) => setSortBy(event.currentTarget.value)}
              >
                <option value="newest">Newest timestamp</option>
                <option value="oldest">Oldest timestamp</option>
                <option value="severity">Severity</option>
              </select>
            </label>
            <span className="incident-result-count" role="status">
              {visibleIncidents.length} of {alerts.length} finding(s)
            </span>
          </section>

          <div className="incident-review-grid">
            <section className="panel incident-list-panel" aria-labelledby="incident-list-title">
              <div className="panel-heading">
                <div>
                  <p className="section-eyebrow">DETERMINISTIC FINDINGS</p>
                  <h2 id="incident-list-title">Alert list</h2>
                </div>
              </div>
              {visibleIncidents.length === 0 ? (
                <EmptyState
                  icon={Search}
                  title="No matching findings"
                  description="Try a different search term or severity filter."
                  compact
                />
              ) : (
                <div className="incident-card-list">
                  {visibleIncidents.map((alert) => (
                    <IncidentCard
                      alert={alert}
                      key={alert.alert_id}
                      selected={selectedIncidentId === alert.alert_id}
                      onSelect={() => selectIncident(alert.alert_id)}
                    />
                  ))}
                </div>
              )}
            </section>

            {selectedIncident ? (
              <IncidentDetails
                key={selectedIncident.alert_id}
                alert={selectedIncident}
                events={events}
                selectIncident={selectIncident}
              />
            ) : (
              <section className="panel incident-detail-empty" aria-label="Incident details">
                <EmptyState
                  icon={ShieldAlert}
                  title="Select an incident"
                  description="Choose a finding to inspect its alert-v1 fields and resolve its supporting event identifiers."
                  compact
                />
              </section>
            )}
          </div>
        </>
      )}
    </div>
  )
}

export default IncidentsPage
