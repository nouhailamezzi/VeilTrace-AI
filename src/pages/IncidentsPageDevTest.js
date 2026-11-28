import {
  buildEvidenceTimeline,
  filterAndSortIncidents,
  getIncidentSeverityCounts,
} from './incidentModel.js'

function record(checks, name, passed) {
  checks.push({ name, passed })
}

export function runIncidentsPageDevTests() {
  const checks = []
  const alerts = [
    {
      alert_id: 'ALERT-OLD',
      severity: 'low',
      timestamp: '2025-01-01T00:00:00Z',
      rule_name: 'Older finding',
      rule_id: 'R01',
      source: 'OpenSSH',
      evidence_event_ids: ['EV-1'],
    },
    {
      alert_id: 'ALERT-NEW',
      severity: 'high',
      timestamp: '2025-01-03T00:00:00Z',
      rule_name: 'Newer finding',
      rule_id: 'R02',
      source: 'Linux',
      evidence_event_ids: ['EV-2'],
    },
    {
      alert_id: 'ALERT-INVALID-TIME',
      severity: 'medium',
      timestamp: '2025-02-30T00:00:00',
      rule_name: 'Untimed finding',
      rule_id: 'R03',
      source: 'Apache',
      evidence_event_ids: [],
    },
  ]

  record(
    checks,
    'Incident search and severity filtering use actual alert fields',
    filterAndSortIncidents(alerts, { query: 'r02', severity: 'high' }).map(
      (alert) => alert.alert_id,
    ).join() === 'ALERT-NEW' &&
      filterAndSortIncidents(alerts, { query: 'no match' }).length === 0,
  )

  record(
    checks,
    'Timestamp and severity sorting keep invalid timestamps last',
    filterAndSortIncidents(alerts, { sortBy: 'newest' })
      .map((alert) => alert.alert_id)
      .join() === 'ALERT-NEW,ALERT-OLD,ALERT-INVALID-TIME' &&
      filterAndSortIncidents(alerts, { sortBy: 'oldest' })
        .map((alert) => alert.alert_id)
        .join() === 'ALERT-OLD,ALERT-NEW,ALERT-INVALID-TIME' &&
      filterAndSortIncidents(alerts, { sortBy: 'newest' }).at(-1).alert_id ===
        'ALERT-INVALID-TIME' &&
      filterAndSortIncidents(alerts, { sortBy: 'severity' })[0].alert_id ===
        'ALERT-NEW',
  )

  record(
    checks,
    'Severity counts are derived from supplied alerts',
    JSON.stringify(getIncidentSeverityCounts(alerts)) ===
      JSON.stringify({ high: 1, medium: 1, low: 1 }),
  )

  const timeline = buildEvidenceTimeline(
    {
      evidence_event_ids: ['EV-LATE', 'EV-MISSING', 'EV-EARLY', 'EV-BAD-TIME'],
    },
    [
      { event_id: 'EV-LATE', timestamp: '2025-01-02T00:00:00Z' },
      { event_id: 'EV-EARLY', timestamp: '2025-01-01T00:00:00Z' },
      { event_id: 'EV-BAD-TIME', timestamp: 'invalid' },
    ],
  )
  record(
    checks,
    'Evidence timeline resolves actual events, sorts chronologically, and reports missing or invalid timestamps',
    timeline.timeline.map((item) => item.evidenceId).join() ===
      'EV-EARLY,EV-LATE,EV-BAD-TIME' &&
      timeline.missingEvidenceIds.join() === 'EV-MISSING' &&
      timeline.invalidTimestampCount === 1,
  )

  const noEvidence = buildEvidenceTimeline(
    { evidence_event_ids: null },
    [],
  )
  record(
    checks,
    'No evidence references and malformed reference arrays produce an empty timeline safely',
    noEvidence.timeline.length === 0 &&
      noEvidence.missingEvidenceIds.length === 0 &&
      noEvidence.invalidReferenceCount === 0,
  )

  const invalidReferences = buildEvidenceTimeline(
    { evidence_event_ids: ['EV-MISSING', null, ''] },
    [],
  )
  record(
    checks,
    'Missing evidence identifiers and invalid references are distinguished',
    invalidReferences.missingEvidenceIds.join() === 'EV-MISSING' &&
      invalidReferences.invalidReferenceCount === 2,
  )

  record(
    checks,
    'An empty alert set produces zero severity counts and no filtered incidents',
    Object.values(getIncidentSeverityCounts([])).every((count) => count === 0) &&
      filterAndSortIncidents([], { severity: 'high' }).length === 0,
  )

  const passed = checks.filter((check) => check.passed).length
  return {
    ok: passed === checks.length,
    total: checks.length,
    passed,
    failed: checks.length - passed,
    checks,
  }
}

if (import.meta.env.DEV && !import.meta.env.PROD) {
  window.__veiltraceIncidentsPageTest = runIncidentsPageDevTests
}
