import { INFERENCE_SOURCES, OPERATING_MODES } from '../ai/investigationService'
import { parseInvestigationReport } from '../ai/prompts'

export function simulatedAiResult(evidenceId = 'fixture-evidence', inferenceSource = INFERENCE_SOURCES.ON_DEVICE,
  summary = 'Simulated AI fixture for completed investigation testing.') {
  const evidenceReferences = [evidenceId]
  const report = parseInvestigationReport(JSON.stringify({
    incidentSummary: summary,
    riskAssessment: { level: 'medium', rationale: 'The supplied evidence supports further review.', evidenceReferences },
    observedFacts: [{ statement: 'Repeated authentication failures were observed.', evidenceReferences }],
    possibleExplanations: [{ hypothesis: 'The pattern could reflect automated probing.', evidenceReferences }],
    evidenceReferences,
    relevantVulnerabilities: [],
    recommendedDefensiveActions: [{ action: 'Review access controls.', evidenceReferences }],
    limitationsAndUncertainty: ['Only the supplied evidence was evaluated.'],
  }), { evidenceIds: evidenceReferences })
  return {
    ok: true, status: 'success', selectedMode: inferenceSource === INFERENCE_SOURCES.IN_CLOUD
      ? OPERATING_MODES.CLOUD_ASSISTED_AI : OPERATING_MODES.PRIVATE_AI,
    inferenceSource, model: 'simulated-model', report,
  }
}
