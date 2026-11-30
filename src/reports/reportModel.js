import { INFERENCE_SOURCES, OPERATING_MODES } from '../ai/investigationService'

const text = (value) => typeof value === 'string' && value.trim() ? value : null
const strings = (values) => Array.isArray(values) ? [...new Set(values.filter((value) => text(value)))] : []
const number = (value) => Number.isFinite(value) ? value : null
const cve = (value) => /^CVE-\d{4}-\d{4,}$/.test(value ?? '') ? value : null
const source = (value) => Object.values(INFERENCE_SOURCES).includes(value) ? value : null
const list = (value) => Array.isArray(value) ? value : []

export function reportSourceLabel(value) {
  if (value === INFERENCE_SOURCES.IN_CLOUD) return 'Cloud AI'
  if (value === INFERENCE_SOURCES.ON_DEVICE) return 'On-device AI'
  if (value === INFERENCE_SOURCES.RULE_ENGINE) return 'Deterministic Python rule engine'
  return 'Unavailable'
}

function entry(value, key, refs = value?.evidenceReferences) {
  return { text: text(value?.[key]), evidenceReferences: strings(refs) }
}

export const LOCAL_TRIAGE_SECTION_SOURCES = Object.freeze({
  incident: 'python_deterministic_rules',
  findings: 'python_deterministic_rules',
  summary: 'on_device_ai',
  assessment: 'on_device_ai',
  recommendations: 'on_device_ai',
});

export function createSessionReport(incident, result, id, createdAt) {
  if (!result?.ok || !Object.values(OPERATING_MODES).includes(result.selectedMode)) return null

  const deterministic = result.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE
  const aiSource = result.inferenceSource === INFERENCE_SOURCES.ON_DEVICE ||
    result.inferenceSource === INFERENCE_SOURCES.IN_CLOUD
  const rule = result.ruleAnalysis
  const ai = result.report
  const localTriage = result.inferenceSource === INFERENCE_SOURCES.ON_DEVICE && result.triage != null
  if (deterministic) {
    if (!['success', 'fallback'].includes(result.status) ||
        rule?.source !== 'python_deterministic_rules' || !text(rule.summary) ||
        !Array.isArray(rule.findings ?? rule.alerts)) return null
  } else if (!aiSource || !['success', 'fallback'].includes(result.status) || !text(ai?.incidentSummary) ||
      !text(ai.riskAssessment?.rationale) || !Array.isArray(ai.observedFacts) ||
      !Array.isArray(ai.possibleExplanations) || !Array.isArray(ai.recommendedDefensiveActions) ||
      !Array.isArray(ai.limitationsAndUncertainty) || !Array.isArray(ai.evidenceReferences)) return null

  const ruleFindings = deterministic ? rule.findings ?? rule.alerts : []
  return {
    id,
    createdAt,
    incident: {
      id: incident.alert_id,
      title: text(incident.rule_name),
      severity: text(incident.severity),
      detectionRule: text(incident.rule_id),
    },
    provenance: {
      mode: result.selectedMode,
      source: result.inferenceSource,
      model: text(result.model),
      durationMs: number(result.durationMs),
      fallbackReason: text(result.fallbackReason),
      attemptedInferenceSource: source(result.attemptedInferenceSource),
      attemptedModel: text(result.attemptedModel),
      status: result.status,
      aiGenerated: !deterministic,
      ...(localTriage ? { sectionSources: LOCAL_TRIAGE_SECTION_SOURCES } : {}),
    },
    summary: deterministic ? rule.summary : ai.incidentSummary,
    assessment: deterministic ? null : {
      level: text(ai.riskAssessment.level),
      ...entry(ai.riskAssessment, 'rationale'),
    },
    findings: deterministic
      ? ruleFindings.map((finding) => ({
          title: text(finding.rule_name),
          ...entry(finding, 'description', finding.evidence_event_ids),
        }))
      : localTriage
        ? [{ title: text(incident.rule_name), ...entry(incident, 'description') }]
        : ai.observedFacts.map((fact) => entry(fact, 'statement')),
    interpretations: deterministic ? [] : ai.possibleExplanations.map((item) => entry(item, 'hypothesis')),
    evidenceReferences: strings(deterministic
      ? [...list(incident.evidence_event_ids), ...list(rule.evidenceEventIds)]
      : ai.evidenceReferences),
    recommendations: deterministic
      ? ruleFindings.map((item) => entry(item, 'recommended_action', item.evidence_event_ids)).filter((item) => item.text)
      : ai.recommendedDefensiveActions.map((item) => entry(item, 'action')),
    limitations: deterministic
      ? ['Rule-based findings are limited to the supplied evidence and configured detection rules.']
      : strings(ai.limitationsAndUncertainty),
    referencedCves: deterministic ? [] : list(ai.relevantVulnerabilities)
      .filter((item) => cve(item?.cveId))
      .map((item) => ({ cveId: item.cveId, ...entry(item, 'relevance') })),
    nvdIntelligence: list(result.vulnerabilityIntelligence)
      .filter((item) => cve(item?.cveId) && ['live', 'cache'].includes(item.source))
      .map((item) => ({
        cveId: item.cveId,
        source: item.source,
        retrievedAt: text(item.retrievedAt),
        score: number(item.cvssScore),
        version: text(item.cvssVersion),
        severity: text(item.severity),
      })),
  }
}
