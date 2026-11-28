import { lazy, Suspense } from 'react'
import {
  Activity,
  ArrowUpRight,
  FileInput,
  LockKeyhole,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import AIStatusBadge from '../components/AIStatusBadge'
import EmptyState from '../components/EmptyState'
import StatCard from '../components/StatCard'
import useInvestigation from '../context/useInvestigation'

const ThreatActivityChart = lazy(
  () => import('../components/ThreatActivityChart')
)

function CapabilityRow({ icon: Icon, title, detail, status, statusLabel }) {
  return (
    <div className="capability-row">
      <span className="capability-icon" aria-hidden="true">
        <Icon size={17} strokeWidth={1.8} />
      </span>
      <span className="capability-copy">
        <strong>{title}</strong>
        <span>{detail}</span>
      </span>
      <AIStatusBadge status={status} label={statusLabel} />
    </div>
  )
}

function buildActivityData(events) {
  const counts = new Map()
  for (const event of events) {
    const time =
      typeof event.timestamp === 'string' && event.timestamp
        ? event.timestamp
        : typeof event.metadata?.timestamp_raw === 'string'
          ? event.metadata.timestamp_raw
          : null
    if (time) {
      counts.set(time, (counts.get(time) ?? 0) + 1)
    }
  }
  return [...counts].map(([time, activity]) => ({ time, activity }))
}

function formatDuration(milliseconds) {
  if (!Number.isFinite(milliseconds)) {
    return '—'
  }
  return milliseconds < 1000
    ? `${milliseconds} ms`
    : `${(milliseconds / 1000).toFixed(2)} s`
}

function OverviewPage() {
  const navigate = useNavigate()
  const {
    runtimeStatus,
    activeInvestigationId,
    events,
    alerts,
    statistics,
    processingDurationMs,
  } = useInvestigation()
  const activityData = buildActivityData(events)
  const hasResults = Boolean(activeInvestigationId && statistics)
  const runtimeIsReady = runtimeStatus.status === 'ready'
  const runtimeIsError =
    runtimeStatus.status === 'error' ||
    runtimeStatus.status === 'unavailable'

  return (
    <div className="overview-page">
      <section className="overview-intro">
        <div>
          <p className="section-eyebrow">THREAT MONITORING</p>
          <h2>Uncover threats. Keep secrets.</h2>
          <p className="overview-description">
            {hasResults
              ? `${statistics.eventCount} normalized event(s) analyzed locally from ${events[0]?.source ?? 'the selected source'}.`
              : 'A clear view of your security posture starts with trusted evidence. No investigation is active.'}
          </p>
        </div>
        <button
          className="button button-primary"
          type="button"
          onClick={() => navigate('/import-logs')}
        >
          <FileInput size={17} aria-hidden="true" />
          <span>Import logs</span>
          <ArrowUpRight size={16} aria-hidden="true" />
        </button>
      </section>

      <section className="stats-grid" aria-label="Security overview metrics">
        <StatCard
          icon={Activity}
          label="Parsed events"
          value={hasResults ? statistics.eventCount : '—'}
          detail={hasResults ? 'Normalized by the selected parser' : 'No analysis yet'}
          context={hasResults ? events[0]?.source ?? 'Local' : 'No source'}
          tone="emerald"
        />
        <StatCard
          icon={ShieldAlert}
          label="Detected alerts"
          value={hasResults ? statistics.alertCount : '—'}
          detail={hasResults ? 'Deterministic Python findings' : 'No findings available'}
          context={hasResults ? 'Local rules' : 'Not analyzed'}
          tone="amber"
        />
        <StatCard
          icon={Activity}
          label="Unmatched records"
          value={hasResults ? statistics.unsupportedRecordCount : '—'}
          detail={
            hasResults
              ? `${statistics.malformedEventCount} malformed event(s)`
              : 'No parser diagnostics'
          }
          context={hasResults ? 'Parser' : 'Not analyzed'}
          tone="cyan"
        />
        <StatCard
          icon={LockKeyhole}
          label="Processing duration"
          value={hasResults ? formatDuration(processingDurationMs) : '—'}
          detail={hasResults ? 'Local parse and detection' : 'No runtime execution'}
          context="This analysis"
          tone="emerald"
        />
      </section>

      <div className="overview-grid">
        <section className="panel threat-panel" aria-labelledby="threat-title">
          <div className="panel-heading">
            <div>
              <p className="section-eyebrow">ACTIVITY</p>
              <h2 id="threat-title">Threat activity</h2>
            </div>
            <span className="panel-state">
              <span
                className={`state-dot${hasResults ? ' state-dot-active' : ' state-dot-muted'}`}
              />
              {hasResults
                ? `${activityData.length} timestamp group(s)`
                : 'No telemetry'}
            </span>
          </div>
          <div
            className="chart-container"
            role="img"
            aria-label={
              activityData.length > 0
                ? 'Threat activity chart'
                : 'Threat activity chart. No data is available yet.'
            }
          >
            <div className="chart-grid-lines" aria-hidden="true" />
            {activityData.length > 0 && (
              <Suspense fallback={null}>
                <ThreatActivityChart data={activityData} />
              </Suspense>
            )}
            <div className="chart-empty-overlay">
              {activityData.length > 0 ? null : (
                <EmptyState
                  icon={Activity}
                  title="No activity to chart"
                  description="No usable source timestamps are available to chart."
                  compact
                />
              )}
            </div>
          </div>
          {hasResults && (
            <div className="overview-severity">
              <span>Alert severity</span>
              {['high', 'medium', 'low'].map((severity) => (
                <span
                  className={`severity-chip severity-${severity}`}
                  key={severity}
                >
                  <strong>{statistics.alertsBySeverity[severity] ?? 0}</strong>
                  {severity}
                </span>
              ))}
            </div>
          )}
        </section>

        <section
          className="panel capabilities-panel"
          aria-labelledby="capabilities-title"
        >
          <div className="panel-heading">
            <div>
              <p className="section-eyebrow">RUNTIME</p>
              <h2 id="capabilities-title">Analysis runtime</h2>
            </div>
            <span className="panel-heading-mark" aria-hidden="true">
              <LockKeyhole size={17} />
            </span>
          </div>
          <p className="panel-description">
            Imported logs use local deterministic rules. Generative AI is not
            invoked by this workflow.
          </p>
          <div className="capability-list">
            <CapabilityRow
              icon={ShieldCheck}
              title="Python security engine"
              detail="Browser-local Worker"
              status={
                runtimeIsReady
                  ? 'available'
                  : runtimeIsError
                    ? 'unavailable'
                    : 'not-checked'
              }
              statusLabel={runtimeStatus.status}
            />
            <CapabilityRow
              icon={Activity}
              title="Private AI"
              detail="Not used for log analysis"
              status="not-checked"
              statusLabel="Not invoked"
            />
            <CapabilityRow
              icon={LockKeyhole}
              title="Cloud AI"
              detail="External analysis remains blocked"
              status="not-checked"
              statusLabel="Blocked"
            />
          </div>
          <div className="capability-note">
            <ShieldCheck size={15} aria-hidden="true" />
            <span>
              Raw logs stay on this device. No AI inference has been requested.
            </span>
          </div>
        </section>
      </div>

      <section className="panel recent-panel" aria-labelledby="recent-title">
        <div className="panel-heading recent-heading">
          <div>
            <p className="section-eyebrow">INVESTIGATION QUEUE</p>
            <h2 id="recent-title">Recent incidents</h2>
          </div>
          <button
            className="button button-secondary"
            type="button"
            onClick={() => navigate('/incidents')}
          >
            View incidents
            <ArrowUpRight size={15} aria-hidden="true" />
          </button>
        </div>
        {alerts.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title={hasResults ? 'No alerts detected' : 'No findings yet'}
            description={
              hasResults
                ? 'The deterministic rules did not produce an alert for this investigation.'
                : 'Import synthetic or local log evidence to run the deterministic security engine.'
            }
            action={
              <button
                className="text-button"
                type="button"
                onClick={() => navigate('/import-logs')}
              >
                Import logs
                <ArrowUpRight size={14} aria-hidden="true" />
              </button>
            }
            compact
          />
        ) : (
          <ul className="overview-alert-list">
            {alerts.slice(0, 4).map((alert) => (
              <li className="overview-alert-row" key={alert.alert_id}>
                <span
                  className={`alert-severity-dot severity-${alert.severity}`}
                  aria-hidden="true"
                />
                <div>
                  <strong>{alert.rule_name}</strong>
                  <span>
                    {alert.category} · {alert.source} · {alert.event_count}{' '}
                    event(s) · {alert.rule_id}
                  </span>
                </div>
                <span className={`severity-label severity-${alert.severity}`}>
                  {alert.severity}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}

export default OverviewPage
