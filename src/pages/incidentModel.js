const SEVERITY_RANK = Object.freeze({ high: 3, medium: 2, low: 1 })

export function getIncidentSeverityCounts(alerts) {
  const counts = { high: 0, medium: 0, low: 0 }
  for (const alert of alerts) {
    if (Object.hasOwn(counts, alert.severity)) {
      counts[alert.severity] += 1
    }
  }
  return counts
}

function timestampValue(value) {
  if (typeof value !== 'string' || value.trim() === '') {
    return null
  }
  const iso = value.match(
    /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:Z|([+-])(\d{2}):?(\d{2}))?)?$/i,
  )
  if (!iso) {
    return null
  }
  const [, yearText, monthText, dayText, hourText, minuteText, secondText, , , offsetHourText, offsetMinuteText] =
    iso
  const year = Number(yearText)
  const month = Number(monthText)
  const day = Number(dayText)
  const hour = Number(hourText ?? 0)
  const minute = Number(minuteText ?? 0)
  const second = Number(secondText ?? 0)
  const monthDays = [
    31,
    year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28,
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ]
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > monthDays[month - 1] ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null
  }
  if (offsetHourText !== undefined) {
    const offsetHour = Number(offsetHourText)
    const offsetMinute = Number(offsetMinuteText)
    if (
      offsetHour > 14 ||
      offsetMinute > 59 ||
      (offsetHour === 14 && offsetMinute !== 0)
    ) {
      return null
    }
  }
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? parsed : null
}

function searchableValues(alert) {
  return [
    alert.alert_id,
    alert.rule_id,
    alert.rule_name,
    alert.category,
    alert.source,
    alert.severity,
    alert.description,
    alert.recommended_action,
    alert.source_ip,
    alert.username,
    ...(Array.isArray(alert.evidence_event_ids)
      ? alert.evidence_event_ids
      : []),
  ]
    .filter((value) => typeof value === 'string')
    .join(' ')
    .toLowerCase()
}

export function filterAndSortIncidents(
  alerts,
  { query = '', severity = 'all', sortBy = 'newest' } = {},
) {
  const normalizedQuery = query.trim().toLowerCase()
  const filtered = alerts
    .map((alert, index) => ({ alert, index }))
    .filter(({ alert }) => severity === 'all' || alert.severity === severity)
    .filter(
      ({ alert }) =>
        !normalizedQuery || searchableValues(alert).includes(normalizedQuery),
    )

  filtered.sort((left, right) => {
    if (sortBy === 'severity') {
      const severityOrder =
        (SEVERITY_RANK[right.alert.severity] ?? 0) -
        (SEVERITY_RANK[left.alert.severity] ?? 0)
      if (severityOrder !== 0) {
        return severityOrder
      }
    }

    const leftTime = timestampValue(left.alert.timestamp)
    const rightTime = timestampValue(right.alert.timestamp)
    if (leftTime === null && rightTime !== null) {
      return 1
    }
    if (leftTime !== null && rightTime === null) {
      return -1
    }
    if (leftTime !== null && rightTime !== null && leftTime !== rightTime) {
      return sortBy === 'oldest' ? leftTime - rightTime : rightTime - leftTime
    }
    return left.index - right.index
  })

  return filtered.map(({ alert }) => alert)
}

export function buildEvidenceTimeline(alert, events) {
  const eventById = new Map(
    events
      .filter(
        (event) => event && typeof event.event_id === 'string',
      )
      .map((event) => [event.event_id, event]),
  )
  const rawIds = Array.isArray(alert?.evidence_event_ids)
    ? alert.evidence_event_ids
    : []
  const validIds = rawIds.filter((id) => typeof id === 'string' && id.length > 0)
  const evidenceIds = [...new Set(validIds)]
  const invalidReferenceCount = rawIds.length - validIds.length
  const timeline = []
  const missingEvidenceIds = []

  evidenceIds.forEach((evidenceId, referenceIndex) => {
    const event = eventById.get(evidenceId)
    if (!event) {
      missingEvidenceIds.push(evidenceId)
      return
    }
    timeline.push({
      evidenceId,
      event,
      timestampMs: timestampValue(event.timestamp),
      referenceIndex,
    })
  })

  timeline.sort((left, right) => {
    if (left.timestampMs === null && right.timestampMs !== null) {
      return 1
    }
    if (left.timestampMs !== null && right.timestampMs === null) {
      return -1
    }
    if (
      left.timestampMs !== null &&
      right.timestampMs !== null &&
      left.timestampMs !== right.timestampMs
    ) {
      return left.timestampMs - right.timestampMs
    }
    return left.referenceIndex - right.referenceIndex
  })

  return {
    timeline,
    missingEvidenceIds,
    invalidReferenceCount,
    invalidTimestampCount: timeline.filter((item) => item.timestampMs === null)
      .length,
  }
}

export function isValidIncidentTimestamp(value) {
  return timestampValue(value) !== null
}
