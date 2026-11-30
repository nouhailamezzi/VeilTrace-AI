import {
  INFERENCE_SOURCES,
  OPERATING_MODES,
  routeInference,
} from './hybridRouter.js';
import {
  buildPrivateInvestigationPrompt,
  CLOUD_SUMMARY_EVIDENCE_ID,
  PRIVATE_TRIAGE_SCHEMA,
  parsePrivateTriage,
  parseInvestigationReport,
  PromptValidationError,
} from './prompts.js';
import { isVerifiedCloudSnapshot } from '../security/securityEngine.js';

const PRIVATE_TIMEOUT_MS = 120_000;

const MAX_INCIDENT_JSON_CHARS = 80_000;
const MAX_VULNERABILITY_IDS = 10;
const CVE_ID_PATTERN = /^CVE-(\d{4})-(\d{4,})$/i;

const REQUEST_KEYS = ['mode', 'incident', 'vulnerabilityIds', 'cloudSnapshot'];
const INCIDENT_KEYS = [
  'incidentSummary',
  'evidence',
  'events',
  'rawLogs',
  'classification',
  'containsRawConfidentialData',
];
const OPTIONS_KEYS = [
  'privacyFirewall',
  'consentHandler',
  'ruleEngine',
  'approveNvdQuery',
  'signal',
  'model',
  'systemInstruction',
  'generationConfig',
  'onDeviceParams',
  'timeoutMs',
  'onDownloadProgress',
  'initializeIfDownloadable',
];

function getNowMs() {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

function fail(code, message) {
  const error = new Error(message);
  error.code = code;
  throw error;
}

function readRecord(value, label, allowedKeys) {
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype &&
      Object.getPrototypeOf(value) !== null)
  ) {
    fail('investigation/invalid-request', `${label} must be a plain object.`);
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    fail('investigation/invalid-request', `${label} must not contain symbol properties.`);
  }

  const descriptors = Object.getOwnPropertyDescriptors(value);
  const result = {};
  for (const key of Object.keys(descriptors)) {
    const descriptor = descriptors[key];
    if (
      !allowedKeys.includes(key) ||
      !descriptor.enumerable ||
      !Object.prototype.hasOwnProperty.call(descriptor, 'value')
    ) {
      fail('investigation/invalid-request', `${label} contains an unsupported property.`);
    }
    Object.defineProperty(result, key, {
      value: descriptor.value,
      enumerable: true,
    });
  }
  return result;
}

function cloneJson(value, state = { active: new WeakSet(), chars: 0 }, depth = 0) {
  if (depth > 12) {
    fail('investigation/invalid-request', 'Incident data exceeds the nesting limit.');
  }
  if (typeof value === 'string') {
    state.chars += value.length;
    if (state.chars > MAX_INCIDENT_JSON_CHARS) {
      fail('investigation/incident-too-large', 'Incident data exceeds the size limit.');
    }
    return value;
  }
  if (value === null || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value !== 'object' || state.active.has(value)) {
    fail(
      'investigation/invalid-request',
      'Incident data must contain finite, acyclic JSON-compatible values.'
    );
  }

  state.active.add(value);
  let cloned;
  if (Array.isArray(value)) {
    if (value.length > 1_000) {
      fail('investigation/incident-too-large', 'Incident arrays exceed the size limit.');
    }
    cloned = value.map((item) => cloneJson(item, state, depth + 1));
  } else {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      fail('investigation/invalid-request', 'Incident objects must be plain JSON data.');
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      fail('investigation/invalid-request', 'Incident data must not contain symbol properties.');
    }
    const descriptors = Object.getOwnPropertyDescriptors(value);
    const keys = Object.keys(descriptors);
    if (keys.length > 200) {
      fail('investigation/incident-too-large', 'Incident objects exceed the field limit.');
    }
    cloned = {};
    for (const key of keys) {
      const descriptor = descriptors[key];
      if (
        key === '__proto__' ||
        key === 'constructor' ||
        key === 'prototype' ||
        !descriptor.enumerable ||
        !Object.prototype.hasOwnProperty.call(descriptor, 'value')
      ) {
        fail('investigation/invalid-request', 'Incident data contains an unsafe property.');
      }
      Object.defineProperty(cloned, key, {
        value: cloneJson(descriptor.value, state, depth + 1),
        enumerable: true,
      });
    }
  }
  state.active.delete(value);
  return cloned;
}

function normalizeRequest(request) {
  const record = readRecord(request, 'Investigation request', REQUEST_KEYS);
  const mode = record.mode ?? OPERATING_MODES.PRIVATE_AI;
  if (!Object.values(OPERATING_MODES).includes(mode)) {
    fail('investigation/invalid-mode', 'Select a supported investigation mode.');
  }

  const incidentRecord =
    record.incident === undefined &&
    mode === OPERATING_MODES.CLOUD_ASSISTED_AI
      ? {}
      : readRecord(record.incident, 'Incident', INCIDENT_KEYS);
  const cloudSnapshot = record.cloudSnapshot;
  if (
    cloudSnapshot !== undefined &&
    mode !== OPERATING_MODES.CLOUD_ASSISTED_AI
  ) {
    fail(
      'investigation/invalid-request',
      'A local privacy snapshot is accepted only for cloud-assisted analysis.',
    );
  }
  const incidentSummary = incidentRecord.incidentSummary ?? '';
  if (typeof incidentSummary !== 'string') {
    fail('investigation/invalid-request', 'Incident summary must be text.');
  }
  const evidence = incidentRecord.evidence ?? [];
  const events =
    incidentRecord.events === undefined
      ? undefined
      : cloneJson(incidentRecord.events);
  if (
    events !== undefined &&
    (mode !== OPERATING_MODES.ESSENTIAL_SECURITY ||
      !Array.isArray(events) ||
      events.length > 1_000)
  ) {
    fail(
      'investigation/invalid-events',
      'Up to 1000 normalized events are accepted only in Essential Security mode.',
    );
  }
  const rawLogs =
    incidentRecord.rawLogs === undefined
      ? undefined
      : cloneJson(incidentRecord.rawLogs);
  const classification =
    incidentRecord.classification === undefined
      ? undefined
      : incidentRecord.classification;
  if (
    classification !== undefined &&
    (typeof classification !== 'string' || classification.length > 64)
  ) {
    fail('investigation/invalid-request', 'Incident classification is invalid.');
  }
  const containsRawConfidentialData =
    incidentRecord.containsRawConfidentialData ?? false;
  if (typeof containsRawConfidentialData !== 'boolean') {
    fail(
      'investigation/invalid-request',
      'containsRawConfidentialData must be a boolean.'
    );
  }

  const normalizedIncident = {
    incidentSummary,
    evidence: cloneJson(evidence),
    ...(events === undefined ? {} : { events }),
    ...(rawLogs === undefined ? {} : { rawLogs }),
    ...(classification === undefined ? {} : { classification }),
    containsRawConfidentialData,
  };
  if (
    mode === OPERATING_MODES.CLOUD_ASSISTED_AI &&
    (incidentSummary.trim().length > 0 ||
      evidence.length > 0 ||
      events !== undefined ||
      rawLogs !== undefined ||
      containsRawConfidentialData)
  ) {
    fail(
      'investigation/cloud-snapshot-only',
      'Cloud-assisted analysis accepts only a Python-generated privacy snapshot.',
    );
  }
  const serializedIncident = JSON.stringify(normalizedIncident);
  if (serializedIncident.length > MAX_INCIDENT_JSON_CHARS) {
    fail('investigation/incident-too-large', 'Incident data exceeds the size limit.');
  }

  const vulnerabilityIds = record.vulnerabilityIds ?? [];
  if (
    !Array.isArray(vulnerabilityIds) ||
    vulnerabilityIds.length > MAX_VULNERABILITY_IDS
  ) {
    fail(
      'investigation/invalid-vulnerability-list',
      `Provide at most ${MAX_VULNERABILITY_IDS} CVE identifiers.`
    );
  }
  const normalizedVulnerabilityIds = vulnerabilityIds.map((value) => {
    if (typeof value !== 'string' || !CVE_ID_PATTERN.test(value)) {
      fail(
        'investigation/invalid-vulnerability-list',
        'Vulnerability lookups require valid public CVE identifiers.'
      );
    }
    return value.toUpperCase();
  });
  if (new Set(normalizedVulnerabilityIds).size !== normalizedVulnerabilityIds.length) {
    fail(
      'investigation/invalid-vulnerability-list',
      'Vulnerability identifiers must not contain duplicates.'
    );
  }
  if (
    mode !== OPERATING_MODES.CLOUD_ASSISTED_AI &&
    normalizedVulnerabilityIds.length > 0
  ) {
    fail(
      'investigation/nvd-mode-prohibited',
      'External NVD lookups are available only in CLOUD_ASSISTED_AI mode.'
    );
  }

  return {
    mode,
    incident: normalizedIncident,
    vulnerabilityIds: normalizedVulnerabilityIds,
    ...(cloudSnapshot === undefined ? {} : { cloudSnapshot }),
  };
}

function makeRouteOptions(mode, options) {
  return {
    mode,
    ...(options.privacyFirewall ? { privacyFirewall: options.privacyFirewall } : {}),
    ...(options.consentHandler ? { consentHandler: options.consentHandler } : {}),
    ...(options.ruleEngine ? { ruleEngine: options.ruleEngine } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
    ...(options.model ? { model: options.model } : {}),
    ...(options.systemInstruction
      ? { systemInstruction: options.systemInstruction }
      : {}),
    ...(options.generationConfig
      ? { generationConfig: options.generationConfig }
      : {}),
    ...(options.onDeviceParams
      ? { onDeviceParams: options.onDeviceParams }
      : {}),
    ...(options.timeoutMs ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.onDownloadProgress
      ? { onDownloadProgress: options.onDownloadProgress }
      : {}),
    ...(options.initializeIfDownloadable !== undefined
      ? { initializeIfDownloadable: options.initializeIfDownloadable }
      : {}),
  };
}

function metadataFromRoute(routeResult, mode, totalDurationMs) {
  return {
    selectedMode: mode,
    inferenceSource: routeResult?.inferenceSource ?? INFERENCE_SOURCES.NONE,
    model: routeResult?.model ?? null,
    status: routeResult?.status ?? 'error',
    durationMs:
      Number.isFinite(routeResult?.durationMs) && routeResult.durationMs >= 0
        ? routeResult.durationMs
        : totalDurationMs,
    totalDurationMs,
    fallbackReason: routeResult?.fallbackReason ?? null,
    ...(routeResult?.attemptedInferenceSource
      ? { attemptedInferenceSource: routeResult.attemptedInferenceSource }
      : {}),
    ...(routeResult?.attemptedModel ? { attemptedModel: routeResult.attemptedModel } : {}),
  };
}

function failureResult({
  status,
  mode,
  code,
  message,
  durationMs,
  inferenceSource = INFERENCE_SOURCES.NONE,
  model = null,
  fallbackReason = code,
  vulnerabilityIntelligence = [],
}) {
  return {
    ok: false,
    status,
    selectedMode: mode ?? null,
    inferenceSource,
    model,
    durationMs,
    totalDurationMs: durationMs,
    fallbackReason,
    code,
    message,
    report: null,
    ruleAnalysis: null,
    vulnerabilityIntelligence,
  };
}


function attachVulnerabilityProvenance(report, intelligence) {
  const records = new Map(
    intelligence.map((record) => [record.cveId, record])
  );
  return {
    ...report,
    relevantVulnerabilities: report.relevantVulnerabilities.map((entry) => {
      const source = records.get(entry.cveId);
      return {
        ...entry,
        cached: source?.cached ?? entry.source === 'cache',
        retrievedAt: source?.retrievedAt ?? null,
        sourceUrl: source?.sourceUrl ?? null,
      };
    }),
  };
}

function normalizeOptions(options) {
  return readRecord(options, 'Investigation options', OPTIONS_KEYS);
}

/**
 * Creates an investigation orchestrator. External dependencies can be injected
 * for deterministic tests; production defaults use the existing router and NVD
 * service interfaces.
 *
 * Cloud-assisted mode accepts only a verified local Python snapshot and routes
 * it through the router's explicit-consent gate. It never accepts caller-made
 * cloud content or exposes an inference executor.
 *
 * @param {{
 *   routeInference?: typeof routeInference,
 *   lookupCve?: typeof lookupCve
 * }} dependencies
 */
export function createInvestigationService(dependencies = {}) {
  const route = dependencies.routeInference ?? routeInference;
  let privateOperation;

  /**
   * @param {{
   *   mode?: 'PRIVATE_AI' | 'CLOUD_ASSISTED_AI' | 'ESSENTIAL_SECURITY',
   *   incident?: object,
   *   cloudSnapshot?: object,
   *   vulnerabilityIds?: string[]
   * }} request
   * @param {{
   *   privacyFirewall?: object,
   *   consentHandler?: Function,
   *   ruleEngine?: object,
   *   approveNvdQuery?: Function,
   *   signal?: AbortSignal,
   *   initializeIfDownloadable?: boolean
   * }} options
   */
  async function investigateIncident(request, options = {}) {
    const startedAt = getNowMs();
    let normalized;
    let normalizedOptions;
    try {
      normalized = normalizeRequest(request);
      normalizedOptions = normalizeOptions(options);
    } catch (error) {
      const durationMs = Math.round(getNowMs() - startedAt);
      return failureResult({
        status: 'invalid_request',
        mode: request?.mode ?? null,
        code:
          typeof error?.code === 'string'
            ? error.code
            : 'investigation/invalid-request',
        message:
          typeof error?.message === 'string'
            ? error.message
            : 'Investigation request is invalid.',
        durationMs,
      });
    }

    const { mode, incident, vulnerabilityIds } = normalized;

    if (mode === OPERATING_MODES.ESSENTIAL_SECURITY) {
      const essentialPayload = {
        ...incident,
        prompt:
          incident.incidentSummary ||
          'Run deterministic Essential Security analysis on the supplied incident.',
      };
      return executeAndNormalize({
        route,
        mode,
        payload: essentialPayload,
        routeOptions: makeRouteOptions(mode, normalizedOptions),
        evidenceIds: [],
        approvedNvdIntelligence: [],
        vulnerabilityIntelligence: [],
        startedAt,
      });
    }

    if (mode === OPERATING_MODES.PRIVATE_AI) {
      let prompt;
      try {
        prompt = buildPrivateInvestigationPrompt({
          incidentSummary: incident.incidentSummary,
          evidence: incident.evidence,
        });
      } catch (error) {
        return failureResult({
          status: 'invalid_request',
          mode,
          code:
            typeof error?.code === 'string'
              ? error.code
              : 'prompts/invalid-input',
          message:
            typeof error?.message === 'string'
              ? error.message
              : 'Private investigation input is invalid.',
          durationMs: Math.round(getNowMs() - startedAt),
        });
      }

      if (privateOperation) {
        return failureResult({
          status: 'blocked', mode, code: 'localAI/busy',
          message: 'Wait for the previous Private AI operation to finish cancelling.',
        });
      }
      const evidenceIds = incident.evidence.slice(0, 5).map((entry) => entry.id);
      const deadline = new AbortController();
      const signal = normalizedOptions.signal
        ? AbortSignal.any([normalizedOptions.signal, deadline.signal])
        : deadline.signal;
      const abortResult = () => {
        const timedOut = deadline.signal.aborted;
        return failureResult({
          status: timedOut ? 'timeout' : 'cancelled', mode,
          code: timedOut ? 'localAI/timeout' : 'localAI/aborted',
          message: timedOut ? 'Private AI timed out. No report was saved.' : 'Private AI was cancelled.',
          durationMs: Math.round(getNowMs() - startedAt),
        });
      };
      if (signal.aborted) return abortResult();
      const requestedTimeout = normalizedOptions.timeoutMs;
      const timeout = Number.isFinite(requestedTimeout) && requestedTimeout > 0
        ? Math.min(requestedTimeout, PRIVATE_TIMEOUT_MS)
        : PRIVATE_TIMEOUT_MS;
      const timer = setTimeout(() => deadline.abort(), timeout);
      let onAbort;
      const cancellation = new Promise((resolve) => {
        onAbort = () => resolve(abortResult());
        signal.addEventListener('abort', onAbort, { once: true });
      });
      const operation = executeAndNormalize({
        route, mode, payload: { ...incident, prompt },
        routeOptions: makeRouteOptions(mode, {
          ...normalizedOptions,
          signal,
          ruleEngine: undefined,
          onDeviceParams: {
            ...normalizedOptions.onDeviceParams,
            promptOptions: {
              ...normalizedOptions.onDeviceParams?.promptOptions,
              responseConstraint: PRIVATE_TRIAGE_SCHEMA,
            },
          },
        }),
        evidenceIds, approvedNvdIntelligence: [], vulnerabilityIntelligence: [], startedAt,
      });
      privateOperation = operation;
      const release = () => { if (privateOperation === operation) privateOperation = null; };
      void operation.then(release, release);
      try {
        const result = await Promise.race([operation, cancellation]);
        return signal.aborted ? abortResult() : result;
      } finally {
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
      }
    }

    if (!isVerifiedCloudSnapshot(normalized.cloudSnapshot)) {
      return failureResult({
        status: 'blocked',
        mode,
        code: 'hybridRouter/privacy-firewall-unavailable',
        message:
          'Cloud-assisted analysis requires a validated snapshot from the local Python privacy engine.',
        durationMs: Math.round(getNowMs() - startedAt),
      });
    }
    if (vulnerabilityIds.length > 0) {
      return failureResult({
        status: 'blocked',
        mode,
        code: 'investigation/nvd-enrichment-disabled',
        message:
          'NVD enrichment is disabled until its approval and cloud-data policy is reconciled.',
        durationMs: Math.round(getNowMs() - startedAt),
      });
    }

    return executeAndNormalize({
      route,
      mode,
      payload: normalized.cloudSnapshot,
      routeOptions: makeRouteOptions(mode, normalizedOptions),
      evidenceIds: [CLOUD_SUMMARY_EVIDENCE_ID],
      approvedNvdIntelligence: [],
      vulnerabilityIntelligence: [],
      startedAt,
    });
  }

  return { investigateIncident };
}

async function executeAndNormalize({
  route,
  mode,
  payload,
  routeOptions,
  evidenceIds,
  approvedNvdIntelligence,
  vulnerabilityIntelligence,
  startedAt,
}) {
  let routeResult;
  try {
    routeResult = await route(payload, routeOptions);
  } catch (error) {
    const durationMs = Math.round(getNowMs() - startedAt);
    return failureResult({
      status:
        routeOptions.signal?.aborted ||
        error?.name === 'AbortError' ||
        error?.code === 'localAI/aborted' ||
        error?.code === 'securityRuntime/cancelled'
          ? 'cancelled'
          : 'error',
      mode,
      code:
        typeof error?.code === 'string'
          ? error.code
          : 'hybridRouter/inference-failed',
      message:
        typeof error?.message === 'string'
          ? error.message
          : 'Hybrid router execution failed.',
      durationMs,
      vulnerabilityIntelligence,
    });
  }

  const totalDurationMs = Math.round(getNowMs() - startedAt);
  if (routeOptions.signal?.aborted) {
    return failureResult({
      status: 'cancelled',
      mode,
      code: 'hybridRouter/aborted',
      message: 'Investigation was cancelled.',
      durationMs: totalDurationMs,
      vulnerabilityIntelligence,
    });
  }
  const metadata = metadataFromRoute(routeResult, mode, totalDurationMs);
  if (!routeResult?.ok) {
    if (mode === OPERATING_MODES.PRIVATE_AI && routeResult?.code === 'localAI/inference-failed' &&
        routeResult.message === 'The response exceeded output limits and was truncated.') {
      return failureResult({
        status: 'output_limit', mode, code: 'localAI/output-limit',
        message: 'Chrome reached the local output limit. No report was saved.',
        durationMs: metadata.durationMs,
      });
    }
    return {
      ...failureResult({
        status:
          routeResult?.status === 'cancelled' ||
          routeResult?.code === 'hybridRouter/consent-denied' ||
          routeOptions.signal?.aborted ||
          routeResult?.code === 'localAI/aborted' ||
          routeResult?.code === 'securityRuntime/cancelled'
            ? 'cancelled'
            : routeResult?.status === 'blocked' ||
                routeResult?.status === 'unavailable' ||
                routeResult?.status === 'rejected'
              ? routeResult.status
              : 'error',
        mode,
        code: routeResult?.code ?? 'hybridRouter/inference-failed',
        message: routeResult?.message ?? 'Hybrid router did not complete inference.',
        durationMs: metadata.durationMs,
        inferenceSource: metadata.inferenceSource,
        model: metadata.model,
        fallbackReason: metadata.fallbackReason,
        vulnerabilityIntelligence,
      }),
      totalDurationMs,
      ...(metadata.attemptedInferenceSource
        ? { attemptedInferenceSource: metadata.attemptedInferenceSource }
        : {}),
      ...(metadata.attemptedModel ? { attemptedModel: metadata.attemptedModel } : {}),
    };
  }

  if (mode === OPERATING_MODES.ESSENTIAL_SECURITY) {
    if (metadata.inferenceSource !== INFERENCE_SOURCES.RULE_ENGINE) {
      return failureResult({
        status: 'blocked',
        mode,
        code: 'investigation/essential-security-ai-source-blocked',
        message: 'Essential Security mode accepts deterministic rule-engine results only.',
        durationMs: metadata.durationMs,
        inferenceSource: metadata.inferenceSource,
        model: metadata.model,
        fallbackReason: metadata.fallbackReason,
      });
    }
    return {
      ok: true,
      ...metadata,
      report: null,
      ruleAnalysis: routeResult.ruleAnalysis ?? null,
      vulnerabilityIntelligence: [],
    };
  }

  if (metadata.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE) {
    return {
      ok: true,
      ...metadata,
      report: null,
      ruleAnalysis: routeResult.ruleAnalysis ?? null,
      vulnerabilityIntelligence,
    };
  }

  if (
    mode === OPERATING_MODES.PRIVATE_AI &&
    metadata.inferenceSource === INFERENCE_SOURCES.IN_CLOUD
  ) {
    return failureResult({
      status: 'blocked',
      mode,
      code: 'investigation/private-cloud-source-blocked',
      message: 'Private AI mode cannot accept cloud inference results.',
      durationMs: metadata.durationMs,
      inferenceSource: metadata.inferenceSource,
      model: metadata.model,
      fallbackReason: metadata.fallbackReason,
    });
  }

  if (
    metadata.inferenceSource !== INFERENCE_SOURCES.ON_DEVICE &&
    metadata.inferenceSource !== INFERENCE_SOURCES.IN_CLOUD
  ) {
    return failureResult({
      status: 'unavailable',
      mode,
      code: 'investigation/inference-source-unavailable',
      message: 'The router returned no recognized AI inference source.',
      durationMs: metadata.durationMs,
      inferenceSource: metadata.inferenceSource,
      model: metadata.model,
      fallbackReason: metadata.fallbackReason,
      vulnerabilityIntelligence,
    });
  }

  if (mode === OPERATING_MODES.PRIVATE_AI) {
    try {
      const triage = parsePrivateTriage(routeResult.text, evidenceIds);
      const references = triage.evidenceIds;
      return {
        ok: true, ...metadata, triage, ruleAnalysis: null, vulnerabilityIntelligence: [],
        report: {
          incidentSummary: triage.summary,
          riskAssessment: { level: triage.riskLevel, rationale: triage.explanation, evidenceReferences: references },
          observedFacts: [],
          possibleExplanations: [],
          evidenceReferences: references,
          relevantVulnerabilities: [],
          recommendedDefensiveActions: [{ action: triage.recommendation, evidenceReferences: references }],
          limitationsAndUncertainty: ['The AI assessment is limited to the selected evidence.'],
        },
      };
    } catch (error) {
      return failureResult({
        status: 'invalid_response', mode,
        code: error instanceof PromptValidationError ? error.code : 'prompts/malformed-report',
        message: 'Private AI did not return a valid triage. No report was saved.',
        inferenceSource: metadata.inferenceSource, durationMs: metadata.durationMs,
      });
    }
  }

  let report;
  try {
    report = parseInvestigationReport(routeResult.text, {
      evidenceIds,
      approvedNvdIntelligence,
    });
  } catch (error) {
    const validationCode =
      error instanceof PromptValidationError
        ? error.code
        : 'prompts/malformed-report';
    const validationMessage =
      typeof error?.message === 'string'
        ? error.message
        : 'AI response failed investigation report validation.';

    if (
      !routeOptions.signal?.aborted &&
      routeOptions.ruleEngine &&
      typeof routeOptions.ruleEngine.analyze === 'function'
    ) {
      try {
        const analysis = await routeOptions.ruleEngine.analyze(payload, {
          selectedMode: mode,
          fallbackReason: validationCode,
          ...(routeOptions.signal ? { signal: routeOptions.signal } : {}),
        });
        if (routeOptions.signal?.aborted) {
          return failureResult({
            status: 'cancelled',
            mode,
            code: 'hybridRouter/aborted',
            message: 'Investigation was cancelled.',
            durationMs: Math.round(getNowMs() - startedAt),
            vulnerabilityIntelligence,
          });
        }
        return {
          ok: true,
          ...metadata,
          status: 'fallback',
          inferenceSource: INFERENCE_SOURCES.RULE_ENGINE,
          model: null,
          fallbackReason: validationCode,
          attemptedInferenceSource: metadata.inferenceSource,
          attemptedModel: metadata.model,
          report: null,
          ruleAnalysis: analysis ?? null,
          vulnerabilityIntelligence,
        };
      } catch (fallbackError) {
        if (
          routeOptions.signal?.aborted ||
          fallbackError?.name === 'AbortError' ||
          fallbackError?.code === 'securityRuntime/cancelled' ||
          fallbackError?.code === 'hybridRouter/aborted'
        ) {
          return failureResult({
            status: 'cancelled',
            mode,
            code: 'hybridRouter/aborted',
            message: 'Investigation was cancelled.',
            durationMs: Math.round(getNowMs() - startedAt),
            vulnerabilityIntelligence,
          });
        }
      }
    }

    return failureResult({
      status: 'invalid_response',
      mode,
      code: validationCode,
      message: validationMessage,
      durationMs: metadata.durationMs,
      inferenceSource: metadata.inferenceSource,
      model: metadata.model,
      fallbackReason: metadata.fallbackReason,
      vulnerabilityIntelligence,
    });
  }

  return {
    ok: true,
    ...metadata,
    report: attachVulnerabilityProvenance(report, vulnerabilityIntelligence),
    ruleAnalysis: null,
    vulnerabilityIntelligence,
  };
}

const defaultService = createInvestigationService();

export const investigateIncident = (request, options) =>
  defaultService.investigateIncident(request, options);

export { INFERENCE_SOURCES, OPERATING_MODES };
