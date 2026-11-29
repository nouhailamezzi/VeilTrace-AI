import {
  getAI,
  getGenerativeModel,
  GoogleAIBackend,
  InferenceMode,
  InferenceSource,
  ThinkingLevel,
} from 'firebase/ai';
import { app } from './firebase';
import { initAppCheck } from './appCheck';
import { DEFAULT_CLOUD_MODEL, DEFAULT_TIMEOUT_MS } from './cloudAI';
import {
  buildCloudPayloadInvestigationPrompt,
  INVESTIGATION_REPORT_RESPONSE_SCHEMA,
} from './prompts.js';
import { isVerifiedCloudSnapshot } from '../security/securityEngine.js';
import {
  DEFAULT_ON_DEVICE_CREATE_OPTIONS,
  detectLocalAIAvailability,
  generateLocalResponse,
} from './localAI';

export const OPERATING_MODES = Object.freeze({
  PRIVATE_AI: 'PRIVATE_AI',
  CLOUD_ASSISTED_AI: 'CLOUD_ASSISTED_AI',
  ESSENTIAL_SECURITY: 'ESSENTIAL_SECURITY',
});

export const INFERENCE_SOURCES = Object.freeze({
  ON_DEVICE: InferenceSource.ON_DEVICE,
  IN_CLOUD: InferenceSource.IN_CLOUD,
  RULE_ENGINE: 'rule_engine',
  NONE: 'none',
});

const HYBRID_AI_GLOBAL_KEY = Symbol.for('veiltrace.firebase.hybridAI');
export const CLOUD_EXECUTION_ENABLED = true;
const RAW_OR_CONFIDENTIAL_CLASSIFICATIONS = new Set([
  'raw',
  'confidential',
  'restricted',
  'pii',
  'secret',
]);

let registeredPrivacyFirewall = null;
let registeredRuleEngine = null;
let registeredConsentHandler = null;
const consumedConsentReceipts = new WeakSet();
const consumedConsentChallenges = new Set();
let consentChallengeCounter = 0;

function createConsentChallenge() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  consentChallengeCounter += 1;
  return `consent-${Date.now()}-${consentChallengeCounter}-${Math.random().toString(36).slice(2)}`;
}

function getNowMs() {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

/**
 * Registers the security engine's privacy firewall validator.
 * Must expose `validateCloudPayload(payload)` (or `validate(payload)`) returning
 * `{ allowed: true, sanitizedPrompt: string }` for approved sanitized data.
 *
 * @param {{ validateCloudPayload?: Function, validate?: Function } | null} firewall
 */
export function registerPrivacyFirewall(firewall) {
  const previous = registeredPrivacyFirewall;
  registeredPrivacyFirewall = firewall ?? null;
  return createRegistrationRestore(
    () => registeredPrivacyFirewall,
    (value) => {
      registeredPrivacyFirewall = value;
    },
    registeredPrivacyFirewall,
    previous
  );
}

/**
 * Registers the security engine's deterministic rule-based fallback analyzer.
 * Must expose `analyze(payload, context)`.
 *
 * @param {{ analyze: Function } | null} engine
 */
export function registerRuleEngine(engine) {
  const previous = registeredRuleEngine;
  registeredRuleEngine = engine ?? null;
  return createRegistrationRestore(
    () => registeredRuleEngine,
    (value) => {
      registeredRuleEngine = value;
    },
    registeredRuleEngine,
    previous
  );
}

/**
 * Registers the per-request consent handler for cloud-capable inference.
 *
 * @param {Function | null} handler
 * @returns {() => void}
 */
export function registerConsentHandler(handler) {
  const previous = registeredConsentHandler;
  registeredConsentHandler = typeof handler === 'function' ? handler : null;
  return createRegistrationRestore(
    () => registeredConsentHandler,
    (value) => {
      registeredConsentHandler = value;
    },
    registeredConsentHandler,
    previous
  );
}

function createRegistrationRestore(getCurrent, setCurrent, registered, previous) {
  let restored = false;
  return () => {
    if (!restored && getCurrent() === registered) {
      setCurrent(previous);
    }
    restored = true;
  };
}

function getActivePrivacyFirewall(overrideFirewall) {
  const candidate = overrideFirewall ?? registeredPrivacyFirewall;
  if (
    candidate &&
    (typeof candidate.validateCloudPayload === 'function' ||
      typeof candidate.validate === 'function')
  ) {
    return candidate;
  }
  return null;
}

function getActiveRuleEngine(overrideEngine) {
  const candidate = overrideEngine ?? registeredRuleEngine;
  if (candidate && typeof candidate.analyze === 'function') {
    return candidate;
  }
  return null;
}

function detectNetworkAvailability() {
  if (typeof navigator === 'undefined') {
    return { online: false, source: 'non-browser' };
  }
  return {
    online: navigator.onLine !== false,
    source: 'navigator.onLine',
  };
}

/**
 * Reports real local AI, network, privacy firewall, and rule-engine capabilities.
 *
 * @param {{ privacyFirewall?: object, ruleEngine?: object }} [options]
 */
export async function detectHybridCapabilities(options = {}) {
  const localAI = await detectLocalAIAvailability();
  const network = detectNetworkAvailability();
  const privacyFirewallAvailable = Boolean(
    getActivePrivacyFirewall(options.privacyFirewall)
  );
  const ruleEngineAvailable = Boolean(getActiveRuleEngine(options.ruleEngine));

  return {
    localAI,
    network,
    privacyFirewallAvailable,
    ruleEngineAvailable,
  };
}

function getHybridFirebaseAI() {
  const appCheckInstance = initAppCheck();
  if (!appCheckInstance) {
    const err = new Error(
      'Firebase App Check must be initialized before hybrid cloud inference.'
    );
    err.code = 'hybridRouter/app-check-not-initialized';
    throw err;
  }

  const existing = globalThis[HYBRID_AI_GLOBAL_KEY];
  if (existing && existing.app === app) {
    return existing;
  }

  const ai = getAI(app, {
    backend: new GoogleAIBackend(),
    useLimitedUseAppCheckTokens: true,
  });

  globalThis[HYBRID_AI_GLOBAL_KEY] = ai;
  return ai;
}

function validateBasePayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return {
      valid: false,
      code: 'hybridRouter/invalid-payload',
      reason: 'Payload must be a non-null object.',
    };
  }

  if (typeof payload.prompt !== 'string' || payload.prompt.trim().length === 0) {
    return {
      valid: false,
      code: 'hybridRouter/invalid-payload',
      reason: 'Payload prompt must be a non-empty string.',
    };
  }

  return { valid: true };
}

function clonePlainData(value, active = new WeakSet()) {
  if (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'boolean'
  ) {
    return value;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value !== 'object' || active.has(value)) {
    throw new TypeError('Payload must contain finite JSON-compatible data.');
  }

  active.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        throw new TypeError('Payload must not contain array subclasses.');
      }

      const descriptors = Object.getOwnPropertyDescriptors(value);
      if (Object.getOwnPropertySymbols(value).length > 0) {
        throw new TypeError('Payload must not contain symbol properties.');
      }

      const clone = [];
      for (let index = 0; index < value.length; index += 1) {
        const descriptor = descriptors[index];
        if (
          !descriptor ||
          !descriptor.enumerable ||
          !Object.prototype.hasOwnProperty.call(descriptor, 'value')
        ) {
          throw new TypeError('Payload arrays must contain plain data values.');
        }
        clone.push(clonePlainData(descriptor.value, active));
      }
      if (
        Object.keys(descriptors).some(
          (key) =>
            key !== 'length' &&
            (!/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length)
        )
      ) {
        throw new TypeError('Payload arrays must not contain extra properties.');
      }
      return clone;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError('Payload must contain only plain objects.');
    }

    const descriptors = Object.getOwnPropertyDescriptors(value);
    if (Object.getOwnPropertySymbols(value).length > 0) {
      throw new TypeError('Payload must not contain symbol properties.');
    }

    const clone = {};
    for (const key of Object.keys(descriptors).sort()) {
      const descriptor = descriptors[key];
      if (
        !descriptor.enumerable ||
        !Object.prototype.hasOwnProperty.call(descriptor, 'value')
      ) {
        throw new TypeError('Payload must not contain accessors or hidden properties.');
      }
      if (['__proto__', 'prototype', 'constructor'].includes(key)) {
        throw new TypeError('Payload contains a disallowed property name.');
      }
      Object.defineProperty(clone, key, {
        value: clonePlainData(descriptor.value, active),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return clone;
  } finally {
    active.delete(value);
  }
}

function freezeDeep(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      freezeDeep(child);
    }
  }
  return value;
}

function capturePayload(payload) {
  try {
    const value = clonePlainData(payload);
    return {
      value,
      fingerprint: JSON.stringify(value),
    };
  } catch {
    return null;
  }
}

function containsSensitiveFieldsOrText(value) {
  if (typeof value === 'string') {
    return (
      /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i.test(value) ||
      /\bBearer\s+[A-Za-z0-9._~+/-]+=*/i.test(value) ||
      /\b(?:password|passwd|secret|api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret)\s*[:=]\s*\S+/i.test(
        value
      ) ||
      /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/.test(
        value
      ) ||
      /\bAKIA[0-9A-Z]{16}\b/.test(value) ||
      /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(value) ||
      /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(value) ||
      /\b\d{3}-\d{2}-\d{4}\b/.test(value)
    );
  }
  if (Array.isArray(value)) {
    return value.some(containsSensitiveFieldsOrText);
  }
  if (value && typeof value === 'object') {
    return Object.entries(value).some(([key, child]) => {
      const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      return (
        /^(?:raw)?logs?$/.test(normalizedKey) ||
        /^(?:passwords?|passwds?|secrets?|credentials?|authorization|apikeys?|accesskeys?|accesstokens?|refreshtokens?|clientsecrets?|privatekeys?)$/.test(
          normalizedKey
        ) ||
        containsSensitiveFieldsOrText(child)
      );
    });
  }
  return false;
}

function buildEffectiveCloudGenerationConfig(callerConfig) {
  const base =
    callerConfig && typeof callerConfig === 'object' && !Array.isArray(callerConfig)
      ? { ...callerConfig }
      : {};

  if (base.responseMimeType === undefined) {
    base.responseMimeType = 'application/json';
  }
  if (base.responseSchema === undefined && base.responseJsonSchema === undefined) {
    base.responseSchema = INVESTIGATION_REPORT_RESPONSE_SCHEMA;
  }
  if (
    base.thinkingConfig?.thinkingLevel === undefined &&
    base.thinkingConfig?.thinkingBudget === undefined
  ) {
    base.thinkingConfig = {
      ...(base.thinkingConfig && typeof base.thinkingConfig === 'object'
        ? base.thinkingConfig
        : {}),
      thinkingLevel: ThinkingLevel.LOW,
    };
  }

  return base;
}

/** Build validated outbound content without creating consent or dispatching. */
function prepareCloudOutbound(
  snapshot,
  options,
  originalFingerprint,
) {
  const captured = capturePayload(snapshot);
  const isTrustedSnapshot = isVerifiedCloudSnapshot(snapshot);
  if (!captured || (originalFingerprint !== undefined && captured.fingerprint !== originalFingerprint)) {
    return {
      authorized: false,
      code: 'hybridRouter/payload-changed',
      reason: 'The locally validated privacy snapshot was modified.',
    };
  }

  const dataToInspect = isTrustedSnapshot
    ? captured.value.payload
    : captured.value
  const classification =
    typeof captured.value?.classification === 'string'
      ? captured.value.classification.trim().toLowerCase()
      : ''
  if (
    captured.value?.containsRawConfidentialData === true ||
    RAW_OR_CONFIDENTIAL_CLASSIFICATIONS.has(classification) ||
    captured.value?.rawLogs != null ||
    containsSensitiveFieldsOrText(dataToInspect)
  ) {
    return {
      authorized: false,
      code: 'hybridRouter/raw-data-prohibited',
      reason:
        'Raw logs, credentials, and confidential data are prohibited from cloud-capable paths.',
    }
  }

  if (!isTrustedSnapshot) {
    return {
      authorized: false,
      code: 'hybridRouter/privacy-firewall-unavailable',
      reason:
        'A cloud snapshot produced by the local Python privacy engine is required.',
    }
  }

  if (
    snapshot.contract !== 'cloud-payload-v1' ||
    !Object.isFrozen(snapshot) ||
    !Object.isFrozen(snapshot.payload) ||
    !Object.isFrozen(snapshot.localEvidenceReferences) ||
    !Object.isFrozen(snapshot.privacyStatistics)
  ) {
    return {
      authorized: false,
      code: 'hybridRouter/invalid-snapshot',
      reason: 'The local privacy snapshot is not immutable or correctly scoped.',
    };
  }

  const cloudConfig = capturePayload({
    model: options.model ?? null,
    generationConfig: options.generationConfig ?? null,
  });

  if (!cloudConfig) {
    return {
      authorized: false,
      code: 'hybridRouter/invalid-cloud-options',
      reason: 'Cloud inference options must be plain JSON-compatible data.',
    };
  }

  if (
    containsSensitiveFieldsOrText(snapshot.payload) ||
    containsSensitiveFieldsOrText(cloudConfig.value)
  ) {
    return {
      authorized: false,
      code: 'hybridRouter/raw-data-prohibited',
      reason: 'Raw or confidential data is strictly prohibited from cloud-capable paths.',
    };
  }
  if (
    options.systemInstruction !== undefined &&
    options.systemInstruction !== null &&
    (typeof options.systemInstruction !== 'string' ||
      options.systemInstruction.trim().length > 0)
  ) {
    return {
      authorized: false,
      code: 'hybridRouter/untrusted-system-instruction',
      reason: 'Cloud instructions must be fixed by the router, not supplied by callers.',
    };
  }

  let sanitizedPrompt;
  try {
    sanitizedPrompt = buildCloudPayloadInvestigationPrompt(snapshot.payload);
  } catch {
    return {
      authorized: false,
      code: 'hybridRouter/privacy-validation-failed',
      reason: 'The locally generated cloud payload failed strict validation.',
    };
  }

  if (containsSensitiveFieldsOrText(sanitizedPrompt)) {
    return {
      authorized: false,
      code: 'hybridRouter/sensitive-output-blocked',
      reason: 'The generated cloud prompt contains recognizable sensitive data.',
    };
  }

  const effectiveGenerationConfig = buildEffectiveCloudGenerationConfig(
    cloudConfig.value.generationConfig
  );
  const outboundSnapshot = freezeDeep({
    prompt: sanitizedPrompt,
    model:
      typeof cloudConfig.value.model === 'string' &&
      cloudConfig.value.model.trim()
        ? cloudConfig.value.model.trim()
        : DEFAULT_CLOUD_MODEL,
    generationConfig: effectiveGenerationConfig,
  });
  const outbound = capturePayload(outboundSnapshot);
  if (!outbound) {
    return {
      authorized: false,
      code: 'hybridRouter/invalid-outbound-content',
      reason: 'Final cloud content could not be captured safely.',
    };
  }

  return { outboundSnapshot, outbound, sanitizedPrompt };
}

/** Prepare the exact default cloud content for local review, without consent. */
export function previewCloudOutbound(snapshot) {
  const prepared = prepareCloudOutbound(snapshot, {});
  return prepared.outboundSnapshot
    ? { outboundSnapshot: prepared.outboundSnapshot }
    : { message: prepared.reason };
}

async function authorizeCloudCapableSnapshot(snapshot, options, originalFingerprint) {
  const prepared = prepareCloudOutbound(snapshot, options, originalFingerprint);
  if (!prepared.outbound) return prepared;
  const { outboundSnapshot, outbound, sanitizedPrompt } = prepared;

  const consentHandler =
    typeof options.consentHandler === 'function'
      ? options.consentHandler
      : registeredConsentHandler;
  if (!consentHandler) {
    return {
      authorized: false,
      code: 'hybridRouter/consent-handler-unavailable',
      reason: 'A fresh explicit consent handler is required for cloud inference.',
    };
  }

  const consentChallenge = createConsentChallenge();
  let receipt;
  try {
    receipt = await consentHandler(outboundSnapshot, {
      contentFingerprint: outbound.fingerprint,
      consentChallenge,
    });
  } catch (error) {
    return {
      authorized: false,
      code: 'hybridRouter/consent-failed',
      reason:
        typeof error?.message === 'string'
          ? error.message
          : 'Explicit consent could not be confirmed.',
    };
  }

  const receiptSnapshot = capturePayload(receipt);
  if (
    !receiptSnapshot ||
    Object.keys(receiptSnapshot.value).sort().join(',') !==
      'approved,consentChallenge,contentFingerprint' ||
    !Object.isFrozen(receipt) ||
    consumedConsentReceipts.has(receipt) ||
    consumedConsentChallenges.has(consentChallenge) ||
    receiptSnapshot.value.consentChallenge !== consentChallenge
  ) {
    return {
      authorized: false,
      code: 'hybridRouter/invalid-consent-receipt',
      reason: 'Consent must be a fresh, immutable, single-use approval receipt.',
    };
  }
  consumedConsentReceipts.add(receipt);
  consumedConsentChallenges.add(consentChallenge);
  if (
    receiptSnapshot.value.approved !== true ||
    receiptSnapshot.value.contentFingerprint !== outbound.fingerprint
  ) {
    return {
      authorized: false,
      code:
        receiptSnapshot.value.approved === false
          ? 'hybridRouter/consent-denied'
          : 'hybridRouter/consent-content-mismatch',
      reason: 'Consent was not granted for this exact final outbound content.',
    };
  }

  const finalSnapshot = capturePayload(snapshot);
  const finalPrompt = buildCloudPayloadInvestigationPrompt(snapshot.payload);
  const finalOutbound = capturePayload({
    prompt: finalPrompt,
    model: outboundSnapshot.model,
    generationConfig: outboundSnapshot.generationConfig,
  });
  if (
    !finalSnapshot ||
    finalSnapshot.fingerprint !== originalFingerprint ||
    !finalOutbound ||
    finalOutbound.fingerprint !== outbound.fingerprint
  ) {
    return {
      authorized: false,
      code: 'hybridRouter/payload-changed',
      reason: 'Final outbound content changed after consent.',
    };
  }

  return {
    authorized: true,
    sanitizedPrompt,
    cloudOptions: freezeDeep({
      model: outboundSnapshot.model,
      generationConfig: outboundSnapshot.generationConfig,
    }),
    outboundSnapshot,
  };
}

/**
 * Default executor using the official Firebase AI Logic Hybrid SDK
 * (`InferenceMode.PREFER_ON_DEVICE`). Only invoked after cloud authorization succeeds.
 */
async function executePreferOnDeviceHybrid(sanitizedPrompt, options = {}) {
  const ai = getHybridFirebaseAI();
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  const selectedModel =
    typeof options.model === 'string' && options.model.trim().length > 0
      ? options.model.trim()
      : DEFAULT_CLOUD_MODEL;

  const userGenConfig = options.generationConfig ?? {};

  const generativeModel = getGenerativeModel(
    ai,
    {
      mode: InferenceMode.PREFER_ON_DEVICE,
      inCloudParams: {
        model: selectedModel,
        generationConfig: userGenConfig,
        ...(options.systemInstruction
          ? { systemInstruction: options.systemInstruction }
          : {}),
      },
      onDeviceParams: {
        ...(options.onDeviceParams ?? {}),
        createOptions: {
          ...DEFAULT_ON_DEVICE_CREATE_OPTIONS,
          ...(options.onDeviceParams?.createOptions ?? {}),
          ...(options.signal ? { signal: options.signal } : {}),
        },
      },
    },
    { timeout: timeoutMs }
  );

  const result = await generativeModel.generateContent(sanitizedPrompt, {
    timeout: timeoutMs,
    ...(options.signal ? { signal: options.signal } : {}),
  });

  const text = result?.response?.text?.()?.trim() ?? '';
  if (!text) {
    const err = new Error('Hybrid inference returned an empty response.');
    err.code = 'hybridRouter/empty-response';
    throw err;
  }

  const rawSource = result?.response?.inferenceSource;
  const actualSource =
    rawSource === InferenceSource.ON_DEVICE ||
    rawSource === InferenceSource.IN_CLOUD
      ? rawSource
      : INFERENCE_SOURCES.NONE;

  return {
    text,
    inferenceSource: actualSource,
    model:
      actualSource === InferenceSource.ON_DEVICE
        ? 'gemini-nano'
        : actualSource === InferenceSource.IN_CLOUD
          ? selectedModel
          : null,
  };
}

function getHybridExecutionOptions(options, cloudOptions) {
  return {
    ...(cloudOptions.model ? { model: cloudOptions.model } : {}),
    ...(cloudOptions.systemInstruction
      ? { systemInstruction: cloudOptions.systemInstruction }
      : {}),
    ...(cloudOptions.generationConfig
      ? { generationConfig: cloudOptions.generationConfig }
      : {}),
    ...(options.onDeviceParams
      ? { onDeviceParams: options.onDeviceParams }
      : {}),
    ...(options.timeoutMs ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  };
}

function isCancellationError(error, signal) {
  return Boolean(
    signal?.aborted ||
      error?.name === 'AbortError' ||
      error?.code === 'localAI/aborted' ||
      error?.code === 'securityRuntime/cancelled' ||
      error?.code === 'hybridRouter/aborted'
  );
}

function buildCancelledResult(
  selectedMode,
  startedAt,
  message,
  includeRuleAnalysis = false
) {
  return {
    ok: false,
    status: 'cancelled',
    selectedMode,
    inferenceSource: INFERENCE_SOURCES.NONE,
    durationMs: Math.round(getNowMs() - startedAt),
    fallbackReason: 'hybridRouter/aborted',
    code: 'hybridRouter/aborted',
    message,
    text: null,
    ...(includeRuleAnalysis ? { ruleAnalysis: null } : {}),
  };
}

async function runRuleBasedFallback(
  payload,
  selectedMode,
  fallbackReason,
  startedAt,
  options
) {
  const cancelledResult = () =>
    buildCancelledResult(
      selectedMode,
      startedAt,
      'Rule-based analysis was cancelled.',
      true
    );

  // Prevent execution after cancellation.
  if (options.signal?.aborted) {
    return cancelledResult();
  }

  const ruleEngine = getActiveRuleEngine(options.ruleEngine);

  if (!ruleEngine) {
    return {
      ok: false,
      status: 'unavailable',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason,
      code:
        selectedMode === OPERATING_MODES.ESSENTIAL_SECURITY
          ? 'hybridRouter/rule-engine-unavailable'
          : fallbackReason,
      text: null,
      ruleAnalysis: null,
    };
  }

  try {
    const analysis = await ruleEngine.analyze(payload, {
      selectedMode,
      fallbackReason,
      ...(options.signal ? { signal: options.signal } : {}),
    });

    // Discard late results after cancellation.
    if (options.signal?.aborted) {
      return cancelledResult();
    }

    return {
      ok: true,
      status:
        selectedMode === OPERATING_MODES.ESSENTIAL_SECURITY
          ? 'success'
          : 'fallback',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.RULE_ENGINE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason,
      text: typeof analysis?.summary === 'string'
        ? analysis.summary
        : null,
      ruleAnalysis: analysis ?? null,
    };
  } catch (error) {
    // Distinguish cancellation from execution failure.
    if (isCancellationError(error, options.signal)) {
      return cancelledResult();
    }

    return {
      ok: false,
      status: 'error',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason,
      code:
        typeof error?.code === 'string'
          ? error.code
          : 'hybridRouter/rule-engine-failed',
      message:
        typeof error?.message === 'string'
          ? error.message
          : 'Rule-based fallback execution failed.',
      text: null,
      ruleAnalysis: null,
    };
  }
}

/**
 * Routes VeilTrace AI analysis requests according to operating mode and strict
 * fail-closed privacy guarantees.
 *
 * @param {{
 *   prompt: string,
 *   sanitized?: boolean,
 *   classification?: string,
 *   containsRawConfidentialData?: boolean,
 *   rawLogs?: unknown,
 *   userConsent?: boolean
 * }} payload
 * @param {{
 *   mode?: 'PRIVATE_AI' | 'CLOUD_ASSISTED_AI' | 'ESSENTIAL_SECURITY',
 *   userConsent?: boolean,
 *   consentHandler?: (payload: object, context: { sanitizedPrompt: string, payloadFingerprint: string }) => Promise<boolean> | boolean,
 *   privacyFirewall?: object,
 *   ruleEngine?: object,
 *   model?: string,
 *   systemInstruction?: string,
 *   generationConfig?: import('firebase/ai').GenerationConfig,
 *   onDeviceParams?: import('firebase/ai').OnDeviceParams,
 *   timeoutMs?: number,
 *   signal?: AbortSignal,
 *   onDownloadProgress?: (progress: number) => void,
 *   initializeIfDownloadable?: boolean,
 *   hybridExecutor?: Function
 * }} [options]
 */
export async function routeInference(payload, options = {}) {
  const startedAt = getNowMs();
  const selectedMode = options.mode ?? OPERATING_MODES.PRIVATE_AI;

  if (!Object.values(OPERATING_MODES).includes(selectedMode)) {
    return {
      ok: false,
      status: 'error',
      selectedMode: String(selectedMode),
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason: 'invalid-operating-mode',
      code: 'hybridRouter/invalid-mode',
      message: `Unsupported operating mode "${String(selectedMode)}".`,
      text: null,
    };
  }

  const initialPayload = capturePayload(payload);
  if (!initialPayload) {
    return {
      ok: false,
      status: 'rejected',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason: 'hybridRouter/invalid-payload',
      code: 'hybridRouter/invalid-payload',
      message: 'Payload must be plain, immutable-compatible JSON data.',
      text: null,
    };
  }
  const requestPayload = initialPayload.value;
  if (selectedMode !== OPERATING_MODES.CLOUD_ASSISTED_AI) {
    const baseCheck = validateBasePayload(requestPayload);
    if (!baseCheck.valid) {
      return {
        ok: false,
        status: 'rejected',
        selectedMode,
        inferenceSource: INFERENCE_SOURCES.NONE,
        durationMs: Math.round(getNowMs() - startedAt),
        fallbackReason: baseCheck.code,
        code: baseCheck.code,
        message: baseCheck.reason,
        text: null,
      };
    }
  }

  if (selectedMode === OPERATING_MODES.ESSENTIAL_SECURITY) {
    return runRuleBasedFallback(
      requestPayload,
      selectedMode,
      'essential-security-deterministic-mode',
      startedAt,
      options
    );
  }

  if (selectedMode === OPERATING_MODES.PRIVATE_AI) {
    if (options.signal?.aborted) {
      return buildCancelledResult(
        selectedMode,
        startedAt,
        'Private AI inference was cancelled before dispatch.'
      );
    }

    try {
      const localResult = await generateLocalResponse(requestPayload.prompt, {
        onDownloadProgress: options.onDownloadProgress,
        onDeviceParams: options.onDeviceParams,
        initializeIfDownloadable: options.initializeIfDownloadable,
        signal: options.signal,
      });

      if (options.signal?.aborted) {
        return buildCancelledResult(
          selectedMode,
          startedAt,
          'Private AI inference was cancelled. Late response discarded.'
        );
      }

      return {
        ok: true,
        status: 'success',
        selectedMode,
        inferenceSource: localResult.inferenceSource,
        model: localResult.model ?? null,
        durationMs: Math.round(getNowMs() - startedAt),
        fallbackReason: null,
        text: localResult.text,
      };
    } catch (error) {
      if (isCancellationError(error, options.signal)) {
        return buildCancelledResult(
          selectedMode,
          startedAt,
          'Private AI inference was cancelled.'
        );
      }

      const reason =
        typeof error?.code === 'string'
          ? error.code
          : 'localAI/unavailable';

      if (getActiveRuleEngine(options.ruleEngine)) {
        return runRuleBasedFallback(
          requestPayload,
          selectedMode,
          reason,
          startedAt,
          options
        );
      }

      return {
        ok: false,
        status: 'unavailable',
        selectedMode,
        inferenceSource: INFERENCE_SOURCES.NONE,
        durationMs: Math.round(getNowMs() - startedAt),
        fallbackReason: reason,
        code: reason,
        message:
          typeof error?.message === 'string'
            ? error.message
            : 'Private on-device AI is unavailable.',
        text: null,
      };
    }
  }

  // CLOUD_ASSISTED_AI: Enforce strict privacy gates BEFORE touching any
  // cloud-capable SDK path (accounting for @firebase/ai chromeAdapter fallback).
  if (options.signal?.aborted) {
    return buildCancelledResult(
      selectedMode,
      startedAt,
      'Cloud-assisted inference was cancelled before authorization.'
    );
  }

  const authResult = await authorizeCloudCapableSnapshot(
    payload,
    options,
    initialPayload.fingerprint
  );
  if (options.signal?.aborted) {
    return buildCancelledResult(
      selectedMode,
      startedAt,
      'Cloud-assisted inference was cancelled.'
    );
  }
  if (!authResult.authorized) {
    return {
      ok: false,
      status: 'blocked',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason: authResult.code,
      code: authResult.code,
      message: authResult.reason,
      text: null,
    };
  }

  const developmentMockExecutorEnabled =
    import.meta.env.DEV &&
    !import.meta.env.PROD &&
    options.allowMockCloudExecutorForTests === true &&
    typeof options.hybridExecutor === 'function';
  if (!CLOUD_EXECUTION_ENABLED && !developmentMockExecutorEnabled) {
    return {
      ok: false,
      status: 'blocked',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason: 'hybridRouter/cloud-analysis-disabled',
      code: 'hybridRouter/cloud-analysis-disabled',
      message:
        'Cloud inference remains disabled in this build; consent never enables transport.',
      text: null,
    };
  }

  const network = detectNetworkAvailability();
  if (!network.online) {
    const localAvailability = await detectLocalAIAvailability();
    if (options.signal?.aborted) {
      return buildCancelledResult(
        selectedMode,
        startedAt,
        'Offline hybrid inference was cancelled.'
      );
    }

    if (localAvailability.canInfer) {
      try {
        const offlineLocal = await generateLocalResponse(
          authResult.sanitizedPrompt,
          {
            onDownloadProgress: options.onDownloadProgress,
            onDeviceParams: options.onDeviceParams,
            signal: options.signal,
          }
        );

        if (options.signal?.aborted) {
          return buildCancelledResult(
            selectedMode,
            startedAt,
            'Offline hybrid inference was cancelled. Late response discarded.'
          );
        }

        return {
          ok: true,
          status: 'fallback',
          selectedMode,
          inferenceSource: offlineLocal.inferenceSource,
          model: offlineLocal.model ?? null,
          durationMs: Math.round(getNowMs() - startedAt),
          fallbackReason: 'offline-local-only',
          text: offlineLocal.text,
        };
      } catch (error) {
        if (isCancellationError(error, options.signal)) {
          return buildCancelledResult(
            selectedMode,
            startedAt,
            'Offline hybrid inference was cancelled.'
          );
        }
        const offlineReason =
          typeof error?.code === 'string' ? error.code : 'hybridRouter/offline';
        return runRuleBasedFallback(
          requestPayload,
          selectedMode,
          offlineReason,
          startedAt,
          options
        );
      }
    }

    return runRuleBasedFallback(
      requestPayload,
      selectedMode,
      'network-offline-local-unavailable',
      startedAt,
      options
    );
  }

  // All privacy gates passed and online: execute Firebase Hybrid SDK PREFER_ON_DEVICE.
  if (options.signal?.aborted) {
    return buildCancelledResult(
      selectedMode,
      startedAt,
      'Hybrid inference was cancelled before dispatch.'
    );
  }

  const executor =
    developmentMockExecutorEnabled
      ? options.hybridExecutor
      : executePreferOnDeviceHybrid;
  const hybridExecutionOptions = getHybridExecutionOptions(
    options,
    authResult.cloudOptions
  );

  try {
    const hybridResult = await executor(
      authResult.sanitizedPrompt,
      hybridExecutionOptions
    );

    // Discard late responses after cancellation.
    if (options.signal?.aborted) {
      return buildCancelledResult(
        selectedMode,
        startedAt,
        'Hybrid inference was cancelled. Late response discarded.'
      );
    }

    const actualSource = hybridResult?.inferenceSource;
    if (
      actualSource !== InferenceSource.ON_DEVICE &&
      actualSource !== InferenceSource.IN_CLOUD
    ) {
      return {
        ok: false,
        status: 'unavailable',
        selectedMode,
        inferenceSource: INFERENCE_SOURCES.NONE,
        model: null,
        durationMs: Math.round(getNowMs() - startedAt),
        fallbackReason: 'hybridRouter/inference-source-unavailable',
        code: 'hybridRouter/inference-source-unavailable',
        message: 'Hybrid SDK did not report a recognized inference source.',
        text: null,
      };
    }
    const fallbackReason =
      actualSource === InferenceSource.IN_CLOUD
        ? 'on-device-unavailable-cloud-fallback'
        : null;

    return {
      ok: true,
      status: 'success',
      selectedMode,
      inferenceSource: actualSource,
      model: hybridResult.model,
      durationMs: Math.round(getNowMs() - startedAt),
      fallbackReason,
      text: hybridResult.text,
    };
  } catch (error) {
    // Firebase uses AbortError for its own fetch deadline as well as cancellation.
    const timedOut =
      error?.name === 'TimeoutError' ||
      (error?.name === 'AbortError' && error.message === 'Timeout has expired.');
    if (options.signal?.aborted || (!timedOut && isCancellationError(error, options.signal))) {
      return buildCancelledResult(
        selectedMode,
        startedAt,
        'Hybrid inference was cancelled.'
      );
    }

    const httpStatus = error?.customErrorData?.status;
    const isCloudHttpFailure =
      error?.code === 'fetch-error' &&
      Number.isInteger(httpStatus) && httpStatus >= 400 && httpStatus <= 599;
    const failureCode = isCloudHttpFailure
      ? `fetch-error (HTTP ${httpStatus})`
      : timedOut
        ? 'hybridRouter/timeout'
        : typeof error?.code === 'string'
          ? error.code
          : 'hybridRouter/inference-failed';
    const attempt = isCloudHttpFailure
      ? {
          attemptedInferenceSource: INFERENCE_SOURCES.IN_CLOUD,
          attemptedModel: authResult.outboundSnapshot.model,
        }
      : {};

    if (getActiveRuleEngine(options.ruleEngine)) {
      const fallback = await runRuleBasedFallback(
        requestPayload,
        selectedMode,
        failureCode,
        startedAt,
        options
      );
      return fallback.status === 'cancelled' ? fallback : { ...fallback, ...attempt };
    }

    return {
      ok: false,
      status: 'error',
      selectedMode,
      inferenceSource: INFERENCE_SOURCES.NONE,
      durationMs: Math.round(getNowMs() - startedAt),
      ...attempt,
      code: failureCode,
      message:
        typeof error?.message === 'string'
          ? error.message
          : 'Hybrid cloud-assisted inference failed.',
      text: null,
    };
  }
}
