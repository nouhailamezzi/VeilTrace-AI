const PAYLOAD_KEYS = new Set([
  'schema_version',
  'rule_id',
  'severity',
  'category',
  'source',
  'entities',
  'event_count',
  'relative_time',
  'evidence_summary',
])

const RULE_IDS = new Set(['R01', 'R02', 'R03', 'R04', 'R05', 'R06', 'R07'])
const SEVERITIES = new Set(['low', 'medium', 'high', 'critical'])
const CATEGORIES = new Set(['security', 'operational_anomaly'])
const SOURCES = new Set(['OpenSSH', 'Linux', 'Apache'])
const TIME_BASES = new Set([
  'month_day_time_without_year_or_timezone',
  'timezone_naive_wall_clock',
  'source_relative_wall_clock',
])
const ALIAS_PATTERN = /^((?:IP|USER))_[A-F0-9]{8}_\d{3,}$/
const SENSITIVE_PATTERNS = [
  /(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_])/,
  /(?<![A-Za-z0-9_.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9_])/,
  /(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(?![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])/,
  /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{2}[:-]){5}[A-Fa-f0-9]{2}(?![A-Fa-f0-9])/,
  /(?<!\w)(?:\+\d{1,3}[ .()-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\w)/,
  /(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])/,
  /(?<![A-Za-z0-9])(?:[A-Z]:[\\/](?:Users|Documents and Settings)[\\/][^\s,;"']+|\/(?:home|Users|root)\/[^\s,;"']+|\/etc\/(?:shadow|sudoers)(?:\/[^\s,;"']*)?|\/var\/lib\/[^\s,;"']+)/i,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/i,
  /\b(?:proxy-)?authorization\s*[:=]\s*(?:bearer|basic|token)\s+\S+/i,
  /\b(?:password|passwd|passphrase|pwd|api[_-]?key|api[_-]?token|session[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|auth[_-]?token|token|client[_-]?secret|secret|session(?:[_-]?id)?|authorization|cookie|set-cookie)\b\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;#]+)/i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
]
const USER_CONTEXT_PATTERNS = [
  /(?<![A-Za-z0-9_-])(?:invalid\s+user|user)\s+([A-Za-z0-9_.@\\-]+)/i,
  /\bfor\s+([A-Za-z0-9_.@\\-]+)\s+from\b/i,
]

function reject(message) {
  throw new TypeError(`Invalid cloud payload v1: ${message}`)
}

function hasExactKeys(value, allowedKeys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false
  }
  return Object.keys(value).every((key) => allowedKeys.has(key))
}

function hasSensitiveText(value) {
  if (SENSITIVE_PATTERNS.some((pattern) => pattern.test(value))) {
    return true
  }
  return USER_CONTEXT_PATTERNS.some((pattern) => {
    const match = pattern.exec(value)
    return Boolean(match && !ALIAS_PATTERN.test(match[1]))
  })
}

export function validateCloudPayloadV1(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    reject('payload must be an object')
  }
  const keys = Object.keys(payload)
  if (keys.length !== PAYLOAD_KEYS.size || keys.some((key) => !PAYLOAD_KEYS.has(key))) {
    reject('payload has missing or unexpected fields')
  }
  if (payload.schema_version !== '1') {
    reject('unsupported schema version')
  }
  if (!RULE_IDS.has(payload.rule_id)) {
    reject('unsupported rule identifier')
  }
  if (!SEVERITIES.has(payload.severity)) {
    reject('unsupported severity')
  }
  if (!CATEGORIES.has(payload.category)) {
    reject('unsupported category')
  }
  if (!SOURCES.has(payload.source)) {
    reject('unsupported source')
  }
  if (
    typeof payload.event_count !== 'number' ||
    !Number.isInteger(payload.event_count) ||
    payload.event_count < 1
  ) {
    reject('event_count must be a positive integer')
  }
  if (
    !payload.entities ||
    typeof payload.entities !== 'object' ||
    Array.isArray(payload.entities) ||
    !hasExactKeys(payload.entities, new Set(['source_ip', 'username']))
  ) {
    reject('entities contains unexpected fields')
  }
  for (const [field, prefix] of [
    ['source_ip', 'IP'],
    ['username', 'USER'],
  ]) {
    if (!(field in payload.entities)) {
      continue
    }
    const alias = payload.entities[field]
    const match = typeof alias === 'string' ? ALIAS_PATTERN.exec(alias) : null
    if (!match || match[1] !== prefix) {
      reject(`entities.${field} is not pseudonymized`)
    }
  }
  const relativeTime = payload.relative_time
  if (relativeTime !== null) {
    if (
      !relativeTime ||
      typeof relativeTime !== 'object' ||
      Array.isArray(relativeTime) ||
      !hasExactKeys(relativeTime, new Set(['elapsed_seconds', 'delta_from_previous_seconds', 'basis']))
    ) {
      reject('relative_time contains unexpected fields')
    }
    if (!TIME_BASES.has(relativeTime.basis)) {
      reject('relative_time has no recognized basis')
    }
    let usable = false
    for (const key of ['elapsed_seconds', 'delta_from_previous_seconds']) {
      if (!(key in relativeTime)) {
        continue
      }
      const value = relativeTime[key]
      if (value === null) {
        continue
      }
      if (
        typeof value !== 'number' ||
        !Number.isFinite(value) ||
        value < 0
      ) {
        reject(`relative_time ${key} must be non-negative`)
      }
      usable = true
    }
    if (!usable) {
      reject('relative_time has no usable relative value')
    }
  }
  if (typeof payload.evidence_summary !== 'string') {
    reject('evidence_summary must be a string')
  }
  if (payload.evidence_summary.length > 2_000) {
    reject('evidence_summary is too long')
  }
  if (hasSensitiveText(payload.evidence_summary)) {
    reject('sensitive content remains in evidence_summary')
  }
  return payload
}
