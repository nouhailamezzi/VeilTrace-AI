import { createThreatIntelligenceService } from './threatIntelligence.js';
import {
  createInvestigationService,
  INFERENCE_SOURCES,
  OPERATING_MODES,
} from './investigationService.js';
import { createSyntheticCloudSnapshot } from '../security/securityDevTestHelpers.js';

const TEST_CVE_ID = 'CVE-2025-1234';
const TEST_NOW = Date.parse('2026-11-27T00:00:00.000Z');
const TEST_EVIDENCE = [
  { id: 'E-1', content: 'Repeated failed sign-in events were recorded.' },
];

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function makeReport({ evidenceId = 'E-1', cveId = null } = {}) {
  return JSON.stringify({
    incidentSummary: 'Repeated failed sign-in events were observed.',
    riskAssessment: {
      level: 'medium',
      rationale: 'The supplied evidence shows repeated failures.',
      evidenceReferences: [evidenceId],
    },
    observedFacts: [
      {
        statement: 'Repeated failed sign-in events were recorded.',
        evidenceReferences: [evidenceId],
      },
    ],
    possibleExplanations: [
      {
        hypothesis: 'The activity may reflect automated probing.',
        evidenceReferences: [evidenceId],
      },
    ],
    evidenceReferences: [evidenceId],
    relevantVulnerabilities: cveId
      ? [
          {
            cveId,
            relevance: 'Review exposure if the affected software is present.',
            evidenceReferences: [evidenceId],
          },
        ]
      : [],
    recommendedDefensiveActions: [
      {
        action: 'Review authentication controls and relevant system logs.',
        evidenceReferences: [evidenceId],
      },
    ],
    limitationsAndUncertainty: [
      'The assessment is limited to the supplied evidence.',
    ],
  });
}

function routeSuccess(
  text,
  inferenceSource = INFERENCE_SOURCES.ON_DEVICE,
  model = 'mock-on-device-model'
) {
  return {
    ok: true,
    status: 'success',
    selectedMode: OPERATING_MODES.PRIVATE_AI,
    inferenceSource,
    model,
    durationMs: 42,
    fallbackReason: null,
    text,
  };
}

function createNvdService(observed = {}) {
  return createThreatIntelligenceService({
    now: () => TEST_NOW,
    isOnline: () => true,
    fetchImpl: async (url) => {
      observed.fetchCalls = (observed.fetchCalls ?? 0) + 1;
      observed.fetchUrl = String(url);
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        async json() {
          return {
            vulnerabilities: [
              {
                cve: {
                  id: TEST_CVE_ID,
                  descriptions: [
                    {
                      lang: 'en',
                      value: 'Mock NVD description; treat as untrusted text.',
                    },
                  ],
                  metrics: {
                    cvssMetricV31: [
                      {
                        type: 'Primary',
                        cvssData: {
                          baseScore: 8.1,
                          baseSeverity: 'HIGH',
                        },
                      },
                    ],
                  },
                  published: '2025-01-02T03:04:05.000',
                  lastModified: '2025-02-03T04:05:06.000',
                  references: [
                    {
                      url: 'https://vendor.example/advisory',
                      source: 'vendor.example',
                      tags: ['Vendor Advisory'],
                    },
                  ],
                },
              },
            ],
          };
        },
      };
    },
  });
}

async function runAsyncCase(name, callback) {
  try {
    await callback();
    return { name, passed: true };
  } catch (error) {
    return {
      name,
      passed: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Development-only orchestration tests. All NVD responses, router results,
 * firewall results, and consent decisions are mocked.
 */
export async function runInvestigationServiceDevTest() {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      ok: false,
      status: 'disabled',
      code: 'investigation/dev-test-disabled-in-production',
    };
  }

  const cases = [];
  const snapshotContext = await createSyntheticCloudSnapshot();
  const cloudSnapshot = snapshotContext.snapshot;

  cases.push(
    await runAsyncCase('successful private investigation', async () => {
      const observed = {};
      const service = createInvestigationService({
        routeInference: async (payload, options) => {
          observed.payload = payload;
          observed.options = options;
          return routeSuccess(makeReport());
        },
      });
      const result = await service.investigateIncident(
        {
          mode: OPERATING_MODES.PRIVATE_AI,
          incident: {
            incidentSummary: 'Review this local incident.',
            evidence: TEST_EVIDENCE,
          },
        },
        { initializeIfDownloadable: false }
      );
      assert(result.ok && result.status === 'success', 'Private investigation did not succeed.');
      assert(
        result.inferenceSource === INFERENCE_SOURCES.ON_DEVICE,
        'Private source was not preserved.'
      );
      assert(
        result.model === 'mock-on-device-model' && result.durationMs === 42,
        'Mocked inference metadata was not preserved.'
      );
      assert(result.report?.observedFacts[0].evidenceReferences[0] === 'E-1', 'Report did not validate.');
      assert(observed.options.mode === OPERATING_MODES.PRIVATE_AI, 'Private mode was not routed.');
      assert(
        observed.options.initializeIfDownloadable === false,
        'Private inference was allowed to download without an explicit user action.'
      );
    })
  );

  cases.push(
    await runAsyncCase('verified snapshots route through fresh consent before the production gate', async () => {
      let routeCalls = 0;
      let consentCalls = 0;
      let receivedSnapshot;
      const service = createInvestigationService({
        routeInference: async (payload, options) => {
          routeCalls += 1;
          receivedSnapshot = payload;
          assert(
            typeof options.consentHandler === 'function' &&
              options.hybridExecutor === undefined &&
              options.allowMockCloudExecutorForTests === undefined,
            'Cloud service exposed a cloud executor or omitted explicit consent.'
          );
          const receipt = await options.consentHandler(payload, {
            contentFingerprint: 'synthetic-fingerprint',
          });
          assert(
            receipt.approved === true &&
              receipt.contentFingerprint === 'synthetic-fingerprint',
            'Fresh consent was not bound to the exact router fingerprint.'
          );
          return {
            ok: false,
            status: 'blocked',
            inferenceSource: INFERENCE_SOURCES.NONE,
            durationMs: 1,
            code: 'hybridRouter/cloud-analysis-disabled',
            message: 'Cloud inference remains disabled in this build.',
          };
        },
      });
      const result = await service.investigateIncident(
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          cloudSnapshot,
        },
        {
          consentHandler: async (_snapshot, { contentFingerprint }) => {
            consentCalls += 1;
            return Object.freeze({
              approved: true,
              contentFingerprint,
            });
          },
        }
      );
      assert(!result.ok && result.status === 'blocked', 'Cloud execution was not blocked.');
      assert(
        result.code === 'hybridRouter/cloud-analysis-disabled' &&
          routeCalls === 1 &&
          consentCalls === 1 &&
          receivedSnapshot === cloudSnapshot,
        'The exact verified snapshot did not pass through fresh consent and the cloud-disabled router.'
      );
    })
  );

  cases.push(
    await runAsyncCase('caller firewall cannot authorize incident-authored cloud data', async () => {
      const observed = {};
      let routeCalls = 0;
      const firewall = {
        async validateCloudPayload() {
          observed.firewallCalls = (observed.firewallCalls ?? 0) + 1;
          return { allowed: true, sanitizedPrompt: 'Sanitized synthetic incident.' };
        },
      };
      const service = createInvestigationService({
        routeInference: async () => {
          routeCalls += 1;
          return routeSuccess(makeReport(), INFERENCE_SOURCES.IN_CLOUD, 'mock-cloud-model');
        },
      });
      const result = await service.investigateIncident(
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          incident: {
            incidentSummary: 'Original incident summary.',
            evidence: TEST_EVIDENCE,
          },
        },
        {
          privacyFirewall: firewall,
          consentHandler: () => true,
        }
      );
      assert(
        !result.ok &&
          result.status === 'invalid_request' &&
          result.code === 'investigation/cloud-snapshot-only',
        'Caller-authored incident data was accepted for cloud analysis.'
      );
      assert(
        observed.firewallCalls === undefined && routeCalls === 0,
        'Caller firewall output reached a route or was treated as a verified snapshot.'
      );
    })
  );

  cases.push(
    await runAsyncCase('missing verified privacy snapshot blocks cloud before routing', async () => {
      let routeCalls = 0;
      const service = createInvestigationService({
        routeInference: async () => {
          routeCalls += 1;
          return routeSuccess(makeReport(), INFERENCE_SOURCES.IN_CLOUD, 'mock-cloud-model');
        },
      });
      const result = await service.investigateIncident(
        { mode: OPERATING_MODES.CLOUD_ASSISTED_AI },
        { consentHandler: () => true }
      );
      assert(!result.ok && result.status === 'blocked', 'Missing snapshot was not blocked.');
      assert(
        result.code === 'hybridRouter/privacy-firewall-unavailable' && routeCalls === 0,
        'Request reached routing without local privacy validation.'
      );
    })
  );

  cases.push(
    await runAsyncCase('denied cloud consent is surfaced as cancellation without executor access', async () => {
      let routeCalls = 0;
      let consentCalls = 0;
      const service = createInvestigationService({
        routeInference: async (payload, options) => {
          routeCalls += 1;
          const receipt = await options.consentHandler(payload, {
            contentFingerprint: 'synthetic-denied-fingerprint',
          });
          assert(receipt.approved === false, 'Denied consent was not preserved.');
          return {
            ok: false,
            status: 'blocked',
            inferenceSource: INFERENCE_SOURCES.NONE,
            durationMs: 1,
            code: 'hybridRouter/consent-denied',
            message: 'Cloud consent was denied.',
          };
        },
      });
      const result = await service.investigateIncident(
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          cloudSnapshot,
        },
        {
          consentHandler: () => {
            consentCalls += 1;
            return Object.freeze({
              approved: false,
              contentFingerprint: 'synthetic-denied-fingerprint',
            });
          },
        }
      );
      assert(!result.ok && result.status === 'cancelled', 'Denied consent was not surfaced as cancellation.');
      assert(
        result.code === 'hybridRouter/consent-denied' &&
          consentCalls === 1 &&
          routeCalls === 1,
        'Denied consent was not passed through the router without an executor.'
      );
    })
  );

  cases.push(
    await runAsyncCase('unavailable local AI remains unavailable', async () => {
      const service = createInvestigationService({
        routeInference: async () => ({
          ok: false,
          status: 'unavailable',
          inferenceSource: 'none',
          durationMs: 19,
          fallbackReason: 'localAI/unavailable',
          code: 'localAI/unavailable',
          message: 'Local model unavailable.',
        }),
      });
      const result = await service.investigateIncident({
        mode: OPERATING_MODES.PRIVATE_AI,
        incident: {
          incidentSummary: 'Private incident.',
          evidence: TEST_EVIDENCE,
        },
      });
      assert(!result.ok && result.status === 'unavailable', 'Unavailable private AI was fabricated as success.');
      assert(result.inferenceSource === 'none', 'Unavailable inference source was changed.');
      assert(result.fallbackReason === 'localAI/unavailable', 'Fallback reason was lost.');
    })
  );

  cases.push(
    await runAsyncCase('invalid AI response is rejected', async () => {
      const service = createInvestigationService({
        routeInference: async () => routeSuccess('not json'),
      });
      const result = await service.investigateIncident({
        mode: OPERATING_MODES.PRIVATE_AI,
        incident: {
          incidentSummary: 'Private incident.',
          evidence: TEST_EVIDENCE,
        },
      });
      assert(!result.ok && result.status === 'invalid_response', 'Malformed model output was accepted.');
      assert(
        result.inferenceSource === INFERENCE_SOURCES.ON_DEVICE,
        'Actual inference source was not preserved.'
      );
      assert(result.report === null, 'Invalid output returned a report.');
    })
  );

  cases.push(
    await runAsyncCase('unsupported evidence references are rejected', async () => {
      const service = createInvestigationService({
        routeInference: async () =>
          routeSuccess(makeReport({ evidenceId: 'E-UNKNOWN' })),
      });
      const result = await service.investigateIncident({
        mode: OPERATING_MODES.PRIVATE_AI,
        incident: {
          incidentSummary: 'Private incident.',
          evidence: TEST_EVIDENCE,
        },
      });
      assert(!result.ok && result.status === 'invalid_response', 'Unsupported evidence reference was accepted.');
      assert(result.code === 'prompts/unsupported-evidence-reference', 'Evidence validation code changed.');
    })
  );

  cases.push(
    await runAsyncCase('disabled NVD enrichment never reaches lookup or AI', async () => {
      const observed = {};
      const nvd = createNvdService(observed);
      let routeCalls = 0;
      let approvalCalls = 0;
      const service = createInvestigationService({
        lookupCve: nvd.lookupCve,
        routeInference: async () => {
          routeCalls += 1;
          return routeSuccess(makeReport(), INFERENCE_SOURCES.IN_CLOUD, 'mock-cloud-model');
        },
      });
      const result = await service.investigateIncident(
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          cloudSnapshot,
          vulnerabilityIds: [TEST_CVE_ID],
        },
        {
          approveNvdQuery: () => {
            approvalCalls += 1;
            return false;
          },
        }
      );
      assert(!result.ok && result.status === 'blocked', 'NVD enrichment was not blocked.');
      assert(
        result.code === 'investigation/nvd-enrichment-disabled' &&
          observed.fetchCalls === undefined &&
          approvalCalls === 0 &&
          routeCalls === 0,
        'Disabled NVD enrichment reached approval, fetch, or inference.'
      );
    })
  );

  cases.push(
    await runAsyncCase('Essential Security returns deterministic rule analysis only', async () => {
      let observedPayload;
      const service = createInvestigationService({
        routeInference: async (payload, options) => {
          observedPayload = payload;
          assert(options.mode === OPERATING_MODES.ESSENTIAL_SECURITY, 'Essential Security mode changed.');
          return {
            ok: true,
            status: 'success',
            selectedMode: options.mode,
            inferenceSource: INFERENCE_SOURCES.RULE_ENGINE,
            model: null,
            durationMs: 7,
            fallbackReason: 'essential-security-deterministic-mode',
            text: makeReport(),
            ruleAnalysis: { summary: 'Deterministic rules identified an anomaly.' },
          };
        },
      });
      const result = await service.investigateIncident({
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        incident: {
          incidentSummary: '',
          evidence: TEST_EVIDENCE,
          rawLogs: 'synthetic local rule-engine input',
        },
      });
      assert(
        result.ok &&
          result.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE,
        'Rule engine result was not preserved.'
      );
      assert(result.report === null, 'Essential Security fabricated an AI report.');
      assert(
        result.ruleAnalysis.summary === 'Deterministic rules identified an anomaly.' &&
          observedPayload.rawLogs === 'synthetic local rule-engine input',
        'Rule-engine output or local input was lost.'
      );
    })
  );

  cases.push(
    await runAsyncCase('confidential incident data is rejected before cloud routing', async () => {
      let routeCalls = 0;
      let firewallCalls = 0;
      const service = createInvestigationService({
        routeInference: async () => {
          routeCalls += 1;
          return routeSuccess(makeReport(), INFERENCE_SOURCES.IN_CLOUD, 'mock-cloud-model');
        },
      });
      const result = await service.investigateIncident(
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          incident: {
            incidentSummary: 'Review this authentication event.',
            evidence: [
              { id: 'E-1', content: 'password=synthetic-secret' },
            ],
            rawLogs: 'credential=synthetic-secret',
            containsRawConfidentialData: true,
          },
        },
        {
          privacyFirewall: {
            validateCloudPayload() {
              firewallCalls += 1;
              return {
                allowed: true,
                sanitizedPrompt: 'Sanitized synthetic incident.',
              };
            },
          },
          consentHandler: () => true,
        }
      );
      assert(
        !result.ok &&
          result.status === 'invalid_request' &&
          result.code === 'investigation/cloud-snapshot-only',
        'Raw incident data was accepted for cloud processing.'
      );
      assert(
        firewallCalls === 0 && routeCalls === 0,
        'Confidential canary data reached firewall or cloud route callbacks.'
      );
    })
  );

  await snapshotContext.dispose();
  const passed = cases.filter((test) => test.passed).length;
  const failed = cases.length - passed;
  return {
    ok: failed === 0,
    status: failed === 0 ? 'passed' : 'failed',
    passed,
    failed,
    total: cases.length,
    results: cases,
  };
}

if (import.meta.env.DEV && !import.meta.env.PROD && typeof window !== 'undefined') {
  window.__veiltraceInvestigationServiceTest = runInvestigationServiceDevTest;
}
