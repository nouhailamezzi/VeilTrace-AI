import { INFERENCE_SOURCES } from '../ai/investigationService'
import { securityEngine } from '../security/securityEngine'
import { createSessionReport } from './reportModel'
import { prepareReportExport } from './reportExport'
import { simulatedAiResult } from './reportDevFixtures'

const time = '2026-11-29T09:00:00.000Z'
const reportId = 'report-16cb6db9-d060-46c0-8281-802191df372c'
const incident = {
  alert_id: 'private-incident', rule_name: 'Repeated failed logins from one source',
  severity: 'medium', rule_id: 'R01', username: 'local-analyst', source_ip: '192.0.2.60',
}
const records = [{
  username: 'local-analyst', source_ip: '192.0.2.60',
  message: 'Distinct local event body kept out of shares',
  metadata: { hostname: 'restricted-host' },
}]

async function runReportExportChecks() {
  const checks = []
  const record = (name, passed) => checks.push({ name, passed: Boolean(passed) })
  const scanText = (values, signal) => securityEngine.screenReportText(values, signal)
  const base = createSessionReport(incident, simulatedAiResult(), reportId, time)
  const prepare = (report, options = {}) => prepareReportExport(report, { datasetRecords: records, scanText, ...options })
  async function blocks(report, options) {
    try { await prepare(report, options); return false } catch (error) { return error.message.startsWith('Shareable export is unavailable') }
  }
  try {
    const polluted = {
      ...base,
      rawLogs: 'arbitrary-log-canary',
      pseudonymMap: { identifier: 'alias-mapping-canary' },
      token: 'arbitrary-token-canary',
      consentChallenge: 'private-challenge',
      firebaseConfig: { apiKey: 'fixture-secret' },
      incident: { ...base.incident, hostname: 'restricted-host', username: 'local-analyst', ip: '192.0.2.60' },
      nvdIntelligence: [{ cveId: 'CVE-2099-9898', source: 'cache', retrievedAt: time, score: 7.1, version: '3.1', severity: 'high' }],
    }
    const { json, markdown, snapshot } = await prepare(polluted)
    const data = JSON.parse(json)
    record('JSON is versioned and matches the frozen export snapshot', data.version === 'veiltrace-report-v1' &&
      JSON.stringify(data) === JSON.stringify(snapshot) && Object.isFrozen(snapshot.provenance))
    record('only report-local incident and evidence aliases are exported', data.incident.id === 'incident-1' &&
      data.evidenceReferences[0] === 'E-1' && data.findings[0].evidenceReferences[0] === 'E-1' &&
      !json.includes('private-incident') && !json.includes('fixture-evidence'))
    record('raw logs, identifiers, credentials and internal objects are excluded',
      !/(arbitrary-log-canary|alias-mapping-canary|arbitrary-token-canary|private-challenge|fixture-secret|restricted-host|local-analyst|192\.0\.2\.60|pseudonymMap|firebaseConfig)/.test(json + markdown))
    record('JSON preserves AI provenance and represents missing optional data as null',
      data.provenance.source === INFERENCE_SOURCES.ON_DEVICE && data.provenance.aiGenerated &&
      data.provenance.durationMs === null && data.provenance.fallbackReason === null)
    record('Markdown includes sections, references and limitations',
      markdown.includes('# VeilTrace AI') && markdown.includes('## AI interpretations') &&
      markdown.includes('## Evidence references') && markdown.includes('## Limitations'))
    record('approved NVD cache provenance and original timestamp are retained',
      data.nvdIntelligence[0].source === 'cache' && data.nvdIntelligence[0].retrievedAt === time &&
      markdown.includes('Approved NVD intelligence') && markdown.includes('Local cache'))
    for (const [label, summary] of [
      ['plain known username', 'Account local-analyst is mentioned.'],
      ['plain known hostname', 'Review restricted-host.'],
      ['raw dataset message', records[0].message],
      ['original IP address', 'Review 192.0.2.60.'],
      ['credential assignment', 'Found password=FixtureOnlyValue.'],
      ['standalone token', 'Authorization Bearer AAAAAABBBBBBBCCCCCCC'],
      ['unstructured personal email', 'Contact sample@example.test for help.'],
      ['privacy map alias in prose', 'Actor USER_A5D3C0DE_001 appears.'],
    ]) record(`export blocks ${label} in free text`, await blocks({ ...base, summary }))
    const hostile = await prepare({ ...base, summary: '<img onerror=evil> [click](javascript:evil)' })
    record('Markdown renders external markup as text and neutralizes link syntax',
      hostile.markdown.includes('&lt;img') && !hostile.markdown.includes('<img') && !hostile.markdown.includes('[click]('))
    record('failed or unavailable local privacy screening blocks export',
      await blocks(base, { scanText: async () => { throw new Error('worker unavailable') } }))
    const controller = new AbortController()
    controller.abort()
    record('aborted export preparation fails closed', await blocks(base, { signal: controller.signal }))
  } catch (error) {
    record(error.message, false)
  }
  return { ok: checks.every(({ passed }) => passed), checks }
}

if (import.meta.env.DEV && !import.meta.env.PROD) {
  window.__veiltraceReportExportTest = runReportExportChecks
}
