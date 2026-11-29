import { investigateIncident, OPERATING_MODES } from './investigationService.js';
import { INVESTIGATION_REPORT_RESPONSE_SCHEMA } from './prompts.js';
import {
  detectLocalAIAvailability,
  generateLocalResponse,
} from './localAI';

/**
 * Short synthetic cybersecurity prompt used strictly for development verification.
 * Never transmits real logs, IP addresses, credentials, or confidential data.
 */
const SYNTHETIC_LOCAL_SECURITY_PROMPT =
  'Synthetic training triage (not real): A user received an unexpected password-reset email from a lookalike domain. List 3 brief bullet points for verification, containment, and user guidance.';

function getNowMs() {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

/**
 * Development-only inspection of on-device Gemini Nano availability.
 *
 * @returns {Promise<Awaited<ReturnType<typeof detectLocalAIAvailability>>>}
 */
export async function runLocalAIStatusTest() {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      status: 'disabled',
      rawAvailability: null,
      supported: false,
      canInfer: false,
      requiresDownload: false,
      reason: 'Development-only test is disabled in production builds.',
      advisoryHints: null,
    };
  }

  const availability = await detectLocalAIAvailability();
  console.info('[LocalAI Status]', availability);
  return availability;
}

/**
 * Development-only test for genuine on-device Gemini Nano inference via the
 * Firebase AI Logic Hybrid SDK (`ONLY_ON_DEVICE`). Never simulates output.
 *
 * @param {{
 *   initializeIfDownloadable?: boolean,
 *   onDownloadProgress?: (progress: number) => void,
 *   signal?: AbortSignal
 * }} [options]
 * @returns {Promise<{
 *   ok: boolean,
 *   availability: Awaited<ReturnType<typeof detectLocalAIAvailability>> | null,
 *   status: string,
 *   durationMs: number,
 *   inferenceSource?: string,
 *   response: string | null,
 *   code?: string,
 *   originalCode?: string,
 *   message?: string
 * }>}
 */
export async function runLocalAIDevTest(options = {}) {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      ok: false,
      availability: null,
      status: 'disabled',
      durationMs: 0,
      response: null,
      code: 'localAI/dev-test-disabled-in-production',
    };
  }

  const startedAt = getNowMs();
  const availability = await detectLocalAIAvailability();

  try {
    const inference = await generateLocalResponse(
      SYNTHETIC_LOCAL_SECURITY_PROMPT,
      {
        initializeIfDownloadable: options.initializeIfDownloadable ?? true,
        onDownloadProgress:
          options.onDownloadProgress ??
          ((progress) => {
            console.info(
              `[LocalAI Test] Model download progress: ${Math.round(progress * 100)}%`
            );
          }),
        signal: options.signal,
      }
    );

    const output = {
      ok: true,
      availability: inference.availability,
      status: inference.status,
      inferenceSource: inference.inferenceSource,
      durationMs: inference.durationMs,
      response: inference.text,
    };

    console.info('[LocalAI Test] Success:', {
      status: output.status,
      inferenceSource: output.inferenceSource,
      durationMs: output.durationMs,
    });

    return output;
  } catch (error) {
    const output = {
      ok: false,
      availability,
      status: 'error',
      durationMs: Math.round(getNowMs() - startedAt),
      response: null,
      code:
        typeof error?.code === 'string' && error.code.length > 0
          ? error.code
          : 'localAI/unknown-error',
      ...(error?.causeCode ? { originalCode: error.causeCode } : {}),
      message:
        typeof error?.message === 'string'
          ? error.message
          : 'On-device Gemini Nano test failed.',
    };

    console.error('[LocalAI Test] Failed:', {
      status: output.status,
      code: output.code,
      originalCode: output.originalCode ?? null,
      availabilityStatus: availability.status,
      durationMs: output.durationMs,
    });

    return output;
  }
}

export async function runLocalAINetworkIsolationTest() {
  const checks = [];
  if (!import.meta.env.DEV || import.meta.env.PROD) return { ok: false, checks };

  const descriptor = Object.getOwnPropertyDescriptor(window, 'LanguageModel');
  const appCheckKey = Symbol.for('veiltrace.firebase.appCheck');
  const existingAppCheck = window[appCheckKey];
  let fixtureResponse = 'Simulated Prompt API response.';
  let observedConstraint;
  let availability = 'available';
  let promptCalls = 0;

  Object.defineProperty(window, 'LanguageModel', {
    configurable: true,
    value: {
      availability: async () => availability,
      create: async () => ({
        prompt: async (_messages, options) => {
          observedConstraint = options.responseConstraint;
          promptCalls += 1;
          return fixtureResponse;
        },
      }),
    },
  });

  try {
    const result = await generateLocalResponse(SYNTHETIC_LOCAL_SECURITY_PROMPT);
    checks.push({
      name: 'Firebase Hybrid SDK dispatches to the simulated Prompt API only',
      passed: result.inferenceSource === 'on_device' &&
        result.text === fixtureResponse && promptCalls === 1,
    });
    checks.push({
      name: 'Private AI leaves production App Check state untouched',
      passed: window[appCheckKey] === existingAppCheck,
    });

    const request = {
      mode: OPERATING_MODES.PRIVATE_AI,
      incident: {
        incidentSummary: 'Synthetic repeated failed logins.',
        evidence: [{ id: 'E-1', content: 'Synthetic failed login.' }],
      },
    };
    const validReport = {
      incidentSummary: 'A login failed.',
      riskAssessment: { level: 'low', rationale: 'One failure.', evidenceReferences: ['E-1'] },
      observedFacts: [{ statement: 'One login failed.', evidenceReferences: ['E-1'] }],
      possibleExplanations: [],
      evidenceReferences: ['E-1'],
      relevantVulnerabilities: [],
      recommendedDefensiveActions: [],
      limitationsAndUncertainty: ['No other evidence supplied.'],
    };
    fixtureResponse = JSON.stringify(validReport);
    const structured = await investigateIncident(request);
    checks.push({
      name: 'Private Investigator forwards the full response constraint through the installed Firebase SDK',
      passed: observedConstraint === INVESTIGATION_REPORT_RESPONSE_SCHEMA &&
        observedConstraint.required.length === 8 && structured.ok &&
        structured.inferenceSource === 'on_device' &&
        structured.report?.evidenceReferences[0] === 'E-1',
    });

    const missingField = { ...validReport };
    delete missingField.limitationsAndUncertainty;
    for (const [name, response] of [
      ['malformed JSON', '{invalid'],
      ['missing field', JSON.stringify(missingField)],
      ['invalid field type', JSON.stringify({ ...validReport, incidentSummary: 42 })],
      ['fabricated evidence ID', JSON.stringify({ ...validReport, evidenceReferences: ['E-999'] })],
      ['unsupported CVE', JSON.stringify({
        ...validReport,
        relevantVulnerabilities: [{
          cveId: 'CVE-2024-12345',
          relevance: 'Synthetic unapproved association.',
          evidenceReferences: ['E-1'],
        }],
      })],
    ]) {
      fixtureResponse = response;
      const rejected = await investigateIncident(request);
      checks.push({
        name: `Private response rejects ${name}`,
        passed: rejected.status === 'invalid_response' && !rejected.report &&
          rejected.inferenceSource === 'on_device' && window[appCheckKey] === existingAppCheck,
      });
    }
    const callsBeforeUnavailable = promptCalls;

    availability = 'unavailable';
    let code;
    try {
      await generateLocalResponse(SYNTHETIC_LOCAL_SECURITY_PROMPT);
    } catch (error) {
      code = error?.code;
    }
    checks.push({
      name: 'Unavailable on-device capability blocks inference and App Check',
      passed: code === 'localAI/unavailable' && promptCalls === callsBeforeUnavailable &&
        window[appCheckKey] === existingAppCheck,
    });
    return { ok: checks.every((check) => check.passed), checks };
  } finally {
    if (descriptor) {
      Object.defineProperty(window, 'LanguageModel', descriptor);
    } else {
      delete window.LanguageModel;
    }
  }
}

if (
  import.meta.env.DEV &&
  !import.meta.env.PROD &&
  typeof window !== 'undefined'
) {
  window.__veiltraceLocalAIStatus = runLocalAIStatusTest;
  window.__veiltraceLocalAITest = runLocalAIDevTest;
  window.__veiltraceLocalAINetworkIsolationTest = runLocalAINetworkIsolationTest;
}
