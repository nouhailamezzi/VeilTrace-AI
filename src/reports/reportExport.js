import { LOCAL_TRIAGE_SECTION_SOURCES, reportSourceLabel } from './reportModel'
import { OPERATING_MODES, INFERENCE_SOURCES } from '../ai/investigationService'

const blocked = 'Shareable export is unavailable because the local privacy check could not establish that this report is safe to share.'
const rawLogPattern = /(?:^|\n)\s*(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d[^\n]*\s(?:sshd|sudo|systemd)\b)|\b(?:sshd|sudo|systemd)\[\d+\]:|\[(?:REDACTED_[A-Z_]+)\]|(?:\b(?:USER|HOST|IP|EMAIL|PATH)_[A-F0-9]{8}_\d+\b)/i
const secretPattern = /\b(?:bearer\s+\S+|(?:pass(?:word|wd)?|token|secret|api[-_ ]?key|credential|authorization|cookie|private[-_ ]?key)\s*[:=]\s*\S+)|-----BEGIN [A-Z ]*PRIVATE KEY-----/i
const fieldNames = /^(?:username|user|user_name|account|account_name|hostname|host|host_name|server_name|(?:source|target|destination|remote|client|server)_ip|ip_address|password|token|secret|api_key|authorization|cookie|credential)$/i

function containsDatasetContent(values, events) {
  const words = new Set(values.flatMap((value) => value.toLowerCase().match(/[\p{L}\p{N}_]+/gu) ?? []))
  const combined = values.map((value) => value.toLowerCase())
  function inspect(object) {
    return Object.entries(object ?? {}).some(([key, value]) => {
      if (typeof value === 'object' && value !== null) return inspect(value)
      if (typeof value !== 'string' || !value.trim()) return false
      const normalized = value.trim().toLowerCase()
      if (fieldNames.test(key)) {
        return words.has(normalized) || (/[^\p{L}\p{N}_]/u.test(normalized) &&
          combined.some((line) => line.includes(normalized)))
      }
      return /^(?:message|raw|raw_line|raw_log|line|rawLine)$/i.test(key) &&
        combined.some((line) => line.includes(normalized))
    })
  }
  return events.some(inspect)
}

function safeTimestamp(value) {
  return typeof value === 'string' &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?$/.test(value) &&
    Number.isFinite(Date.parse(value)) ? value : null
}

function project(record) {
  const freeText = []
  const aliases = new Map()
  const safeText = (value) => {
    if (value === null || value === undefined) return null
    if (typeof value !== 'string' || value.length > 16_384) throw new Error(blocked)
    freeText.push(value)
    return value
  }
  const refs = (values = []) => [...new Set(values)].map((id) => {
    if (!aliases.has(id)) aliases.set(id, `E-${aliases.size + 1}`)
    return aliases.get(id)
  })
  const entries = (values) => values.map((item) => ({
    title: safeText(item.title),
    text: safeText(item.text),
    evidenceReferences: refs(item.evidenceReferences),
  }))
  const p = record.provenance
  const knownSource = (value) => Object.values(INFERENCE_SOURCES).includes(value) ? value : null
  const severity = (value) => /^(low|medium|high|critical|none|unknown)$/i.test(value ?? '') ? value : null
  const cve = (value) => /^CVE-\d{4}-\d{4,}$/.test(value ?? '') ? value : null
  const evidenceReferences = refs(record.evidenceReferences)
  return {
    freeText,
    snapshot: {
      version: 'veiltrace-report-v1',
      privacy: {
        scope: 'shareable',
        evidenceIds: 'Report-local aliases',
        review: 'Locally screened for detectable sensitive content. Review before sharing.',
      },
      id: /^report-[0-9a-f-]{36}$/.test(record.id) ? record.id : null,
      createdAt: safeTimestamp(record.createdAt),
      incident: {
        id: 'incident-1',
        title: safeText(record.incident.title),
        severity: severity(record.incident.severity),
        detectionRule: /^R\d{2}$/.test(record.incident.detectionRule ?? '') ? record.incident.detectionRule : null,
      },
      provenance: {
        mode: Object.values(OPERATING_MODES).includes(p.mode) ? p.mode : null,
        source: knownSource(p.source),
        model: safeText(p.model),
        durationMs: Number.isFinite(p.durationMs) && p.durationMs >= 0 ? p.durationMs : null,
        fallbackReason: safeText(p.fallbackReason),
        attemptedInferenceSource: knownSource(p.attemptedInferenceSource),
        attemptedModel: safeText(p.attemptedModel),
        status: ['success', 'fallback'].includes(p.status) ? p.status : null,
        aiGenerated: p.aiGenerated === true,
        ...(p.sectionSources && p.mode === OPERATING_MODES.PRIVATE_AI && p.source === INFERENCE_SOURCES.ON_DEVICE
          ? { sectionSources: LOCAL_TRIAGE_SECTION_SOURCES } : {}),
      },
      summary: safeText(record.summary),
      assessment: record.assessment && {
        level: severity(record.assessment.level),
        text: safeText(record.assessment.text),
        evidenceReferences: refs(record.assessment.evidenceReferences),
      },
      findings: entries(record.findings),
      interpretations: entries(record.interpretations),
      evidenceReferences,
      recommendations: entries(record.recommendations),
      limitations: record.limitations.map(safeText),
      referencedCves: record.referencedCves.map((item) => ({
        cveId: cve(item.cveId),
        text: safeText(item.text),
        evidenceReferences: refs(item.evidenceReferences),
      })).filter((item) => item.cveId),
      nvdIntelligence: record.nvdIntelligence.map((item) => ({
        cveId: cve(item.cveId),
        source: ['live', 'cache'].includes(item.source) ? item.source : null,
        retrievedAt: safeTimestamp(item.retrievedAt),
        score: Number.isFinite(item.score) ? item.score : null,
        version: /^\d\.\d$/.test(item.version ?? '') ? item.version : null,
        severity: severity(item.severity),
      })).filter((item) => item.cveId && item.source),
    },
  }
}

const md = (value) => String(value ?? 'Unavailable')
  .replace(/\s+/g, ' ')
  .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  .replace(/[\\`*_{}[\]()#+\-.!|~]/g, '\\$&')
const mdRefs = (refs) => refs.length ? ` (Evidence ${refs.map(md).join(', ')})` : ''
const bullets = (entries) => entries.length ? entries.map(({ title, text, evidenceReferences }) =>
  `- ${title ? `**${md(title)}** — ` : ''}${md(text)}${mdRefs(evidenceReferences)}`).join('\n') : 'None reported.'

function toMarkdown(data) {
  const { incident, provenance, assessment } = data
  return [
    '# VeilTrace AI — Investigation report',
    `## ${md(incident.title)}`,
    `- Report ID · ${md(data.id)}\n- Created · ${md(data.createdAt)}\n- Incident reference · ${md(incident.id)}\n- ${provenance.sectionSources ? 'Deterministic severity' : 'Severity'} · ${md(incident.severity)}\n- Detection rule · ${md(incident.detectionRule)}`,
    `## Investigation provenance\n\n${provenance.sectionSources ? 'Python findings and Local AI Analysis' : provenance.aiGenerated ? 'Validated AI report' : '**Not AI-generated**'}\n\n- Mode · ${md(provenance.mode)}\n- Source · ${md(reportSourceLabel(provenance.source))}\n- Model · ${md(provenance.model)}\n- Duration (ms) · ${md(provenance.durationMs)}\n- Status · ${md(provenance.status)}\n- Fallback reason · ${md(provenance.fallbackReason)}\n- Attempted source · ${md(reportSourceLabel(provenance.attemptedInferenceSource))}\n- Attempted model · ${md(provenance.attemptedModel)}`,
    `## ${provenance.sectionSources ? 'Local AI Analysis - Summary' : 'Summary'}\n\n${md(data.summary)}`,
    ...(assessment ? [`## AI risk assessment\n\n${md(assessment.level)} · ${md(assessment.text)}${mdRefs(assessment.evidenceReferences)}`] : []),
    `## ${provenance.sectionSources ? 'Python-detected facts' : provenance.aiGenerated ? 'AI-reported observations' : 'Rule findings'}\n\n${bullets(data.findings)}`,
    ...(data.interpretations.length ? [`## AI interpretations\n\n${bullets(data.interpretations)}`] : []),
    `## Evidence references\n\n${data.evidenceReferences.map(md).join(', ') || 'None reported.'}`,
    `## ${provenance.sectionSources ? 'AI-generated recommendations' : 'Recommendations'}\n\n${bullets(data.recommendations)}`,
    `## Limitations\n\n${data.limitations.map((line) => `- ${md(line)}`).join('\n') || 'None reported.'}`,
    ...(data.referencedCves.length ? [`## Referenced CVEs\n\n${bullets(data.referencedCves.map((item) => ({ ...item, title: item.cveId })))}`] : []),
    ...(data.nvdIntelligence.length ? [`## Approved NVD intelligence\n\n${data.nvdIntelligence.map((item) => `- ${md(item.cveId)} · ${md(item.source === 'cache' ? 'Local cache' : 'Live NVD')} · Retrieved ${md(item.retrievedAt)} · CVSS ${md(item.score)} (version ${md(item.version)}, ${md(item.severity)})`).join('\n')}`] : []),
    `## Privacy\n\n${md(data.privacy.review)} Evidence references use report-local aliases.`,
  ].join('\n\n') + '\n'
}

function freezeSnapshot(value) {
  if (value && typeof value === 'object') {
    Object.values(value).forEach(freezeSnapshot)
    Object.freeze(value)
  }
  return value
}

export async function prepareReportExport(record, { scanText, datasetRecords, signal }) {
  try {
    const { freeText, snapshot } = project(record)
    if (signal?.aborted || !Array.isArray(datasetRecords) || !datasetRecords.length ||
        freeText.some((value) => rawLogPattern.test(value) || secretPattern.test(value)) ||
        containsDatasetContent(freeText, datasetRecords) ||
        await scanText(freeText, signal) !== true || signal?.aborted) throw new Error(blocked)
    return Object.freeze({
      snapshot: freezeSnapshot(snapshot),
      json: JSON.stringify(snapshot, null, 2) + '\n',
      markdown: toMarkdown(snapshot),
    })
  } catch {
    throw new Error(blocked)
  }
}
