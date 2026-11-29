import { InferenceMode } from 'firebase/ai';
import {
  createOnDeviceOnlyAI,
} from './localAI';
import { createSyntheticCloudSnapshot } from '../security/securityDevTestHelpers.js';
import {
  CLOUD_EXECUTION_ENABLED,
  detectHybridCapabilities,
  INFERENCE_SOURCES,
  OPERATING_MODES,
  registerConsentHandler,
  registerPrivacyFirewall,
  registerRuleEngine,
  routeInference,
} from './hybridRouter';

const SYNTHETIC_SANITIZED_PROMPT =
  'Synthetic training triage (not real): A user received an unexpected password-reset email from a lookalike domain. List 3 brief bullet points for verification, containment, and user guidance.';

const DEV_SYNTHETIC_ONLY_FIREWALL = {
  validateCloudPayload(payload) {
    return payload?.sanitized === true &&
      payload?.prompt === SYNTHETIC_SANITIZED_PROMPT
      ? {
          allowed: true,
          sanitizedPrompt: SYNTHETIC_SANITIZED_PROMPT,
        }
      : {
          allowed: false,
          code: 'devFirewall/non-synthetic-rejected',
          reason: 'Dev test firewall only allows the fixed synthetic prompt.',
        };
  },
};

function assertTest(condition, name) {
  if (!condition) {
    throw new Error(`Hybrid router security test failed: ${name}`);
  }
  return { name, passed: true };
}

/**
 * Development-only capability check for the hybrid router.
 */
export async function runHybridRouterStatusTest() {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      status: 'disabled',
      reason: 'Development-only test is disabled in production builds.',
    };
  }

  const capabilities = await detectHybridCapabilities();
  console.info('[HybridRouter Status]', capabilities);
  return capabilities;
}

/**
 * Deterministic, network-free security tests by default.
 * A live cloud request runs only when `runLiveCloudTest === true`.
 *
 * @param {{ runLiveCloudTest?: boolean }} [options]
 */
export async function runHybridRouterDevTest(options = {}) {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      ok: false,
      status: 'disabled',
      code: 'hybridRouter/dev-test-disabled-in-production',
    };
  }

  let restoreFirewall = () => {};
  let restoreRuleEngine = () => {};
  let restoreConsent = () => {};
  let consentCalls = 0;
  let verifiedSnapshot;
  let disposeSnapshot = async () => {};

  const onlineDescriptor =
    typeof navigator === 'undefined'
      ? undefined
      : Object.getOwnPropertyDescriptor(navigator, 'onLine');
  let networkMockInstalled = false;

  try {
    const snapshotContext = await createSyntheticCloudSnapshot();
    verifiedSnapshot = snapshotContext.snapshot;
    disposeSnapshot = snapshotContext.dispose;
    restoreFirewall = registerPrivacyFirewall(DEV_SYNTHETIC_ONLY_FIREWALL);
    restoreRuleEngine = registerRuleEngine({
      analyze: async () => ({ summary: 'Synthetic deterministic rule result.' }),
    });
    restoreConsent = registerConsentHandler((payload, context) => {
      consentCalls += 1;
      const validConsentInput =
        Object.isFrozen(payload) &&
        typeof payload.prompt === 'string' &&
        payload.prompt.length > 0 &&
        typeof context.contentFingerprint === 'string' &&
        typeof context.consentChallenge === 'string';
      if (!validConsentInput) {
        return false;
      }
      return Object.freeze({
        approved: true,
        contentFingerprint: context.contentFingerprint,
        consentChallenge: context.consentChallenge,
      });
    });

    if (typeof navigator !== 'undefined') {
      Object.defineProperty(navigator, 'onLine', {
        configurable: true,
        value: true,
      });
      networkMockInstalled = true;
    }

    let blockedCloudInvocationCount = 0;
    let mockedCloudInvocationCount = 0;
    const blockedCloudExecutor = async () => {
      blockedCloudInvocationCount += 1;
      throw new Error('Blocked test unexpectedly reached its cloud executor.');
    };
    const mockedCloudExecutor = async (prompt) => {
      mockedCloudInvocationCount += 1;
      return {
        text: `Mock response for: ${prompt}`,
        model: 'mock-model',
        inferenceSource: 'in_cloud',
      };
    };

    const missingFirewallRestore = registerPrivacyFirewall(null);
    let missingFirewallResult;
    try {
      missingFirewallResult = await routeInference(
        { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          hybridExecutor: blockedCloudExecutor,
        }
      );
    } finally {
      missingFirewallRestore();
    }

    const missingConsentRestore = registerConsentHandler(null);
    let missingConsentResult;
    try {
      missingConsentResult = await routeInference(
        verifiedSnapshot,
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          allowMockCloudExecutorForTests: true,
          hybridExecutor: blockedCloudExecutor,
        }
      );
    } finally {
      missingConsentRestore();
    }

    const booleanConsentResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: () => true,
      hybridExecutor: blockedCloudExecutor,
    });

    const deniedConsentResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: false,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        }),
      hybridExecutor: blockedCloudExecutor,
    });

    const productionCloudGateResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        }),
      hybridExecutor: mockedCloudExecutor,
    });

    const preDispatchAbortController = new AbortController();
    preDispatchAbortController.abort();
    const abortedBeforeDispatchResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      signal: preDispatchAbortController.signal,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        }),
      hybridExecutor: blockedCloudExecutor,
    });

    const appCheckFallbackResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        }),
      hybridExecutor: async () => {
        const err = new Error('Simulated App Check failure.');
        err.code = 'ai/app-check-failed';
        throw err;
      },
    });

    const missingRuleEngineRestore = registerRuleEngine(null);
    let appCheckErrorResult;
    try {
      appCheckErrorResult = await routeInference(verifiedSnapshot, {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        allowMockCloudExecutorForTests: true,
        consentHandler: async (_payload, context) =>
          Object.freeze({
            approved: true,
            contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
          }),
        hybridExecutor: async () => {
          const err = new Error('Simulated App Check failure.');
          err.code = 'ai/app-check-failed';
          throw err;
        },
      });
    } finally {
      missingRuleEngineRestore();
    }

    const rawPayloadResult = await routeInference(
      {
        prompt: 'Synthetic placeholder',
        classification: 'raw',
        containsRawConfidentialData: true,
        sanitized: true,
      },
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        hybridExecutor: blockedCloudExecutor,
      }
    );

    const credentialPayloadResult = await routeInference(
      {
        prompt: 'Synthetic access review',
        sanitized: true,
        credentials: { password: 'synthetic-not-a-secret' },
      },
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        hybridExecutor: blockedCloudExecutor,
      }
    );

    const rawLogsResult = await routeInference(
      {
        prompt: SYNTHETIC_SANITIZED_PROMPT,
        sanitized: true,
        rawLogs: [],
      },
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        hybridExecutor: blockedCloudExecutor,
      }
    );

    let accessorReadCount = 0;
    const accessorPayload = { sanitized: true };
    Object.defineProperty(accessorPayload, 'prompt', {
      enumerable: true,
      get() {
        accessorReadCount += 1;
        return SYNTHETIC_SANITIZED_PROMPT;
      },
    });
    const accessorPayloadResult = await routeInference(accessorPayload, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      hybridExecutor: blockedCloudExecutor,
    });

    const sensitiveSystemInstructionResult = await routeInference(
      verifiedSnapshot,
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        allowMockCloudExecutorForTests: true,
        systemInstruction: 'password=synthetic-not-a-secret',
        hybridExecutor: blockedCloudExecutor,
      }
    );

    const secretOutputFirewall = {
      validateCloudPayload: async () => ({
        allowed: true,
        sanitizedPrompt: 'password=synthetic-not-a-secret',
      }),
    };
    const sensitiveFirewallOutputResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        privacyFirewall: secretOutputFirewall,
        allowMockCloudExecutorForTests: true,
        hybridExecutor: blockedCloudExecutor,
      }
    );

    const modifiedSnapshot = structuredClone(verifiedSnapshot);
    modifiedSnapshot.payload.evidence_summary = 'Modified synthetic evidence.';
    const changedPayloadResult = await routeInference(modifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        }),
      hybridExecutor: blockedCloudExecutor,
    });

    let consentSnapshotMutationSucceeded;
    const changedDuringConsentResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (outboundSnapshot, context) => {
        consentSnapshotMutationSucceeded = Reflect.set(
          outboundSnapshot,
          'prompt',
          'Modified during consent',
        );
        return Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        });
      },
      hybridExecutor: mockedCloudExecutor,
    });

    let observedSystemInstruction;
    let observedGenerationTemperature;
    const mutableCloudOptions = {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      generationConfig: { temperature: 0.1 },
      consentHandler: async (_outboundSnapshot, context) => {
        mutableCloudOptions.generationConfig.temperature = 0.9;
        return Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        });
      },
      hybridExecutor: async (_prompt, executionOptions) => {
        observedSystemInstruction = executionOptions.systemInstruction;
        observedGenerationTemperature =
          executionOptions.generationConfig.temperature;
        return {
          text: 'Mock response.',
          model: 'mock-model',
          inferenceSource: 'in_cloud',
        };
      },
    };
    const mutableCloudOptionsResult = await routeInference(
      verifiedSnapshot,
      mutableCloudOptions
    );

    const noReuseConsentResult = await routeInference(
      verifiedSnapshot,
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        allowMockCloudExecutorForTests: true,
        hybridExecutor: mockedCloudExecutor,
      }
    );
    const secondFreshConsentResult = await routeInference(
      verifiedSnapshot,
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        allowMockCloudExecutorForTests: true,
        hybridExecutor: mockedCloudExecutor,
      }
    );

    let consumedReceipt;
    const reusedReceiptConsent = async (_outboundSnapshot, context) => {
      consumedReceipt ??= Object.freeze({
        approved: true,
        contentFingerprint: context.contentFingerprint,
        consentChallenge: context.consentChallenge,
      });
      return consumedReceipt;
    };
    const staleReceiptFirstResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: reusedReceiptConsent,
      hybridExecutor: mockedCloudExecutor,
    });
    const mockInvocationsBeforeReceiptReplay = mockedCloudInvocationCount;
    const staleReceiptReplayResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: reusedReceiptConsent,
      hybridExecutor: mockedCloudExecutor,
    });

    const essentialSecurityResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      { mode: OPERATING_MODES.ESSENTIAL_SECURITY }
    );
    const essentialSignal = new AbortController().signal;
    let observedEssentialSignal;
    const essentialSignalResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      {
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        signal: essentialSignal,
        ruleEngine: {
          async analyze(_payload, context) {
            observedEssentialSignal = context.signal;
            return { summary: 'Synthetic deterministic result.' };
          },
        },
      }
    );

    const missingAdapterError = (() => {
      try {
        createOnDeviceOnlyAI(
          { chromeAdapterFactory: () => undefined },
          {},
          {}
        );
        return null;
      } catch (error) {
        return error;
      }
    })();

    const pinnedAdapter = {
      mode: InferenceMode.ONLY_ON_DEVICE,
      isAvailable: async () => true,
      generateContent: async () => ({ text: 'not executed' }),
      downloadIfAvailable: async () => 'available',
    };
    let adapterFactoryCalls = 0;
    const pinnedAI = createOnDeviceOnlyAI(
      {
        chromeAdapterFactory: (mode) => {
          adapterFactoryCalls += 1;
          return mode === InferenceMode.ONLY_ON_DEVICE
            ? pinnedAdapter
            : undefined;
        },
      },
      {},
      {}
    );
    const pinnedAdapterIsReused =
      pinnedAI.chromeAdapterFactory() === pinnedAdapter &&
      adapterFactoryCalls === 1;
    const checks = [
      assertTest(
        missingFirewallResult.code ===
          'hybridRouter/privacy-firewall-unavailable',
        'caller-authored payload requires a verified privacy snapshot'
      ),
      assertTest(
        missingConsentResult.code ===
          'hybridRouter/consent-handler-unavailable',
        'cloud blocks without a fresh consent handler'
      ),
      assertTest(
        booleanConsentResult.code === 'hybridRouter/invalid-consent-receipt',
        'boolean consent cannot authorize cloud inference'
      ),
      assertTest(
        deniedConsentResult.code === 'hybridRouter/consent-denied',
        'explicit denial blocks cloud inference'
      ),
      assertTest(
        productionCloudGateResult.ok === true &&
          productionCloudGateResult.inferenceSource ===
            INFERENCE_SOURCES.IN_CLOUD &&
          productionCloudGateResult.fallbackReason ===
            'on-device-unavailable-cloud-fallback',
        'approved cloud-assisted inference executes through the hybrid pathway'
      ),
      assertTest(
        abortedBeforeDispatchResult.status === 'cancelled' &&
          abortedBeforeDispatchResult.code === 'hybridRouter/aborted' &&
          blockedCloudInvocationCount === 0,
        'cancellation before dispatch prevents hybrid executor invocation'
      ),
      assertTest(
        appCheckFallbackResult.ok === true &&
          appCheckFallbackResult.status === 'fallback' &&
          appCheckFallbackResult.inferenceSource === 'rule_engine' &&
          appCheckFallbackResult.fallbackReason === 'ai/app-check-failed',
        'App Check failure triggers only the local deterministic fallback'
      ),
      assertTest(
        appCheckErrorResult.ok === false &&
          appCheckErrorResult.status === 'error' &&
          appCheckErrorResult.code === 'ai/app-check-failed',
        'App Check failure is surfaced without falling back when rule engine is absent'
      ),
      assertTest(
        rawPayloadResult.code === 'hybridRouter/raw-data-prohibited',
        'raw/confidential payload is rejected'
      ),
      assertTest(
        credentialPayloadResult.code ===
          'hybridRouter/raw-data-prohibited',
        'credential fields are rejected'
      ),
      assertTest(
        rawLogsResult.code === 'hybridRouter/raw-data-prohibited',
        'raw logs are rejected'
      ),
      assertTest(
        accessorPayloadResult.code === 'hybridRouter/invalid-payload' &&
          accessorReadCount === 0,
        'accessor payloads are rejected without invoking getters'
      ),
      assertTest(
        sensitiveSystemInstructionResult.code ===
          'hybridRouter/untrusted-system-instruction',
        'caller-authored system instructions are rejected'
      ),
      assertTest(
        sensitiveFirewallOutputResult.code ===
          'hybridRouter/privacy-firewall-unavailable',
        'a custom firewall cannot replace the verified privacy snapshot'
      ),
      assertTest(
        changedPayloadResult.code ===
          'hybridRouter/privacy-firewall-unavailable',
        'a modified caller-authored snapshot is rejected'
      ),
      assertTest(
        changedDuringConsentResult.ok &&
          consentSnapshotMutationSucceeded === false,
        'the outbound snapshot cannot be mutated during consent'
      ),
      assertTest(
        noReuseConsentResult.ok &&
          secondFreshConsentResult.ok &&
          consentCalls === 2,
        'a fresh receipt authorizes each exact payload'
      ),
      assertTest(
        mutableCloudOptionsResult.ok &&
          observedSystemInstruction === undefined &&
          observedGenerationTemperature === 0.1 &&
          mutableCloudOptions.generationConfig.temperature === 0.9,
        'cloud options remain the validated snapshot after caller mutation'
      ),
      assertTest(
        staleReceiptFirstResult.ok &&
          staleReceiptReplayResult.code ===
            'hybridRouter/invalid-consent-receipt' &&
          mockedCloudInvocationCount ===
            mockInvocationsBeforeReceiptReplay,
        'a consumed consent receipt cannot authorize another inference'
      ),
      assertTest(
        essentialSecurityResult.ok &&
          essentialSecurityResult.inferenceSource === 'rule_engine',
        'essential-security mode uses the rule engine'
      ),
      assertTest(
        essentialSignalResult.ok &&
          observedEssentialSignal === essentialSignal,
        'essential-security mode forwards cancellation to the deterministic engine'
      ),
      assertTest(
        missingAdapterError?.code === 'localAI/local-only-unavailable',
        'missing ONLY_ON_DEVICE adapter is rejected before inference'
      ),
      assertTest(
        pinnedAdapterIsReused,
        'verified ONLY_ON_DEVICE adapter is pinned into the model factory'
      ),
      assertTest(
        blockedCloudInvocationCount === 0,
        'blocked requests never reach cloud-capable executors'
      ),
      assertTest(
        mockedCloudInvocationCount === 5,
        'approved test requests reach only the mock executor'
      ),
    ];

    if (!CLOUD_EXECUTION_ENABLED) {
      // -----------------------------------------------------------------------
      // Production-cloud-blocking regression test.
      // Does NOT use allowMockCloudExecutorForTests. Proves CLOUD_EXECUTION_ENABLED=false
      // blocks execution even when consent is fully granted and the payload is valid.
      // -----------------------------------------------------------------------
      let productionBlockedExecutorInvoked = false;
      const productionBlockedResult = await routeInference(verifiedSnapshot, {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        // No allowMockCloudExecutorForTests flag — simulates production gate.
        consentHandler: async (_payload, context) =>
          Object.freeze({
            approved: true,
            contentFingerprint: context.contentFingerprint,
            consentChallenge: context.consentChallenge,
          }),
        hybridExecutor: async () => {
          productionBlockedExecutorInvoked = true;
          throw new Error(
            'Production gate regression: executor must never be reached when CLOUD_EXECUTION_ENABLED=false.',
          );
        },
      });
      checks.push(
    assertTest(
      productionBlockedResult.ok === false &&
        productionBlockedResult.code ===
          'hybridRouter/cloud-analysis-disabled' &&
        productionBlockedResult.status === 'blocked' &&
        !productionBlockedExecutorInvoked,
      'CLOUD_EXECUTION_ENABLED=false blocks production execution even after valid consent',
    )
  );
    }

    let cloudAssistedRuntimeResult = null;
    const lateResponseController = new AbortController();
let lateExecutorInvoked = false;

const lateResponseResult = await routeInference(
  verifiedSnapshot,
  {
    mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
    allowMockCloudExecutorForTests: true,
    signal: lateResponseController.signal,

    consentHandler: async (_payload, context) =>
      Object.freeze({
        approved: true,
        contentFingerprint: context.contentFingerprint,
        consentChallenge: context.consentChallenge,
      }),

    hybridExecutor: async () => {
      lateExecutorInvoked = true;

      lateResponseController.abort();

      return {
        inferenceSource: INFERENCE_SOURCES.IN_CLOUD,
        model: 'mock-model',
        text: 'Synthetic late response',
      };
    },
  }
);

checks.push(
  assertTest(
    lateExecutorInvoked &&
      lateResponseResult.ok === false &&
      lateResponseResult.status === 'cancelled' &&
      lateResponseResult.code === 'hybridRouter/aborted' &&
      lateResponseResult.text === null &&
      lateResponseResult.inferenceSource ===
        INFERENCE_SOURCES.NONE,
    'Late hybrid response is discarded after cancellation'
  )
);

    // Pre-cancelled rule-engine execution
    const preCancelledRuleController = new AbortController();
    preCancelledRuleController.abort();
    let preCancelledRuleInvoked = false;
    const preCancelledRuleResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      {
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        signal: preCancelledRuleController.signal,
        ruleEngine: {
          async analyze() {
            preCancelledRuleInvoked = true;
            return { summary: 'Should not run.' };
          },
        },
      }
    );
    checks.push(
      assertTest(
        !preCancelledRuleInvoked &&
          preCancelledRuleResult.ok === false &&
          preCancelledRuleResult.status === 'cancelled' &&
          preCancelledRuleResult.code === 'hybridRouter/aborted' &&
          preCancelledRuleResult.text === null &&
          preCancelledRuleResult.ruleAnalysis === null,
        'Pre-cancelled rule-engine execution does not invoke analyzer'
      )
    );

    // Cancellation during rule-engine execution (AbortError / securityRuntime/cancelled)
    const duringRuleAbortController = new AbortController();
    const duringRuleAbortResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      {
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        signal: duringRuleAbortController.signal,
        ruleEngine: {
          async analyze() {
            duringRuleAbortController.abort();
            const err = new Error('Python worker cancelled.');
            err.code = 'securityRuntime/cancelled';
            throw err;
          },
        },
      }
    );
    checks.push(
      assertTest(
        duringRuleAbortResult.ok === false &&
          duringRuleAbortResult.status === 'cancelled' &&
          duringRuleAbortResult.code === 'hybridRouter/aborted' &&
          duringRuleAbortResult.text === null &&
          duringRuleAbortResult.ruleAnalysis === null,
        'Rule-engine cancellation exception returns consistent cancelled result'
      )
    );

    // Late rule-engine response rejection
    const lateRuleController = new AbortController();
    const lateRuleResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      {
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        signal: lateRuleController.signal,
        ruleEngine: {
          async analyze() {
            lateRuleController.abort();
            return { summary: 'Late rule-engine result should be discarded.' };
          },
        },
      }
    );
    checks.push(
      assertTest(
        lateRuleResult.ok === false &&
          lateRuleResult.status === 'cancelled' &&
          lateRuleResult.code === 'hybridRouter/aborted' &&
          lateRuleResult.text === null &&
          lateRuleResult.ruleAnalysis === null,
        'Late rule-engine response is discarded after cancellation'
      )
    );

    // Private AI cancellation without unauthorized fallback
    const privateCancelController = new AbortController();
    privateCancelController.abort();
    let privateFallbackRuleInvoked = false;
    const privateCancelResult = await routeInference(
      { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
      {
        mode: OPERATING_MODES.PRIVATE_AI,
        signal: privateCancelController.signal,
        ruleEngine: {
          async analyze() {
            privateFallbackRuleInvoked = true;
            return { summary: 'Fallback should not run on cancellation.' };
          },
        },
      }
    );
    checks.push(
      assertTest(
        !privateFallbackRuleInvoked &&
          privateCancelResult.ok === false &&
          privateCancelResult.status === 'cancelled' &&
          privateCancelResult.code === 'hybridRouter/aborted' &&
          privateCancelResult.text === null &&
          privateCancelResult.inferenceSource === INFERENCE_SOURCES.NONE,
        'Private AI cancellation returns cancelled without triggering fallback'
      )
    );

    // Offline local AI cancellation
    if (typeof navigator !== 'undefined') {
      Object.defineProperty(navigator, 'onLine', {
        configurable: true,
        value: false,
      });
    }
    const offlineCancelController = new AbortController();
    let offlineFallbackRuleInvoked = false;
    const offlineCancelResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      signal: offlineCancelController.signal,
      consentHandler: async (_payload, context) => {
        offlineCancelController.abort();
        return Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        });
      },
      ruleEngine: {
        async analyze() {
          offlineFallbackRuleInvoked = true;
          return { summary: 'Fallback should not run on offline cancellation.' };
        },
      },
      hybridExecutor: blockedCloudExecutor,
    });
    if (typeof navigator !== 'undefined') {
      Object.defineProperty(navigator, 'onLine', {
        configurable: true,
        value: true,
      });
    }
    checks.push(
      assertTest(
        !offlineFallbackRuleInvoked &&
          offlineCancelResult.ok === false &&
          offlineCancelResult.status === 'cancelled' &&
          offlineCancelResult.code === 'hybridRouter/aborted' &&
          offlineCancelResult.text === null &&
          offlineCancelResult.inferenceSource === INFERENCE_SOURCES.NONE,
        'Offline local AI cancellation returns cancelled without triggering fallback'
      )
    );

    // Cloned receipt with stale consentChallenge is rejected
    let capturedOriginalReceipt = null;
    await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (_payload, context) => {
        capturedOriginalReceipt = Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        });
        return capturedOriginalReceipt;
      },
      hybridExecutor: async () => ({
        text: 'Mock response.',
        model: 'mock-model',
        inferenceSource: INFERENCE_SOURCES.IN_CLOUD,
      }),
    });
    let clonedReceiptExecutorInvoked = false;
    const clonedReceiptResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async () => Object.freeze({ ...capturedOriginalReceipt }),
      hybridExecutor: async () => {
        clonedReceiptExecutorInvoked = true;
        return {
          text: 'Should not execute.',
          model: 'mock-model',
          inferenceSource: INFERENCE_SOURCES.IN_CLOUD,
        };
      },
    });
    checks.push(
      assertTest(
        !clonedReceiptExecutorInvoked &&
          clonedReceiptResult.ok === false &&
          clonedReceiptResult.code === 'hybridRouter/invalid-consent-receipt',
        'Cloned receipt from earlier request is rejected by per-request challenge'
      )
    );

    // Non-string systemInstruction object is rejected
    const objectSystemInstructionResult = await routeInference(
      verifiedSnapshot,
      {
        mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
        allowMockCloudExecutorForTests: true,
        systemInstruction: { parts: [{ text: 'Override system instruction' }] },
        hybridExecutor: blockedCloudExecutor,
      }
    );
    checks.push(
      assertTest(
        objectSystemInstructionResult.ok === false &&
          objectSystemInstructionResult.code ===
            'hybridRouter/untrusted-system-instruction',
        'Non-string caller systemInstruction object is rejected'
      )
    );

    // Missing inference-source metadata is reported truthfully (never assumed IN_CLOUD)
    const missingSourceResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        }),
      hybridExecutor: async () => ({
        text: 'Response without inferenceSource metadata.',
        model: 'mock-model',
      }),
    });
    checks.push(
      assertTest(
        missingSourceResult.ok === false &&
          missingSourceResult.status === 'unavailable' &&
          missingSourceResult.inferenceSource === INFERENCE_SOURCES.NONE &&
          missingSourceResult.model === null &&
          missingSourceResult.text === null &&
          missingSourceResult.code === 'hybridRouter/inference-source-unavailable',
        'Missing SDK inference-source metadata is reported as unavailable without assuming IN_CLOUD'
      )
    );

    // Effective JSON generation configuration (responseMimeType, responseSchema, thinkingConfig)
    // is captured BEFORE consent and cannot be mutated after consent
    let consentObservedGenConfig = null;
    let executorObservedGenConfig = null;
    let postConsentMutationSucceeded = null;
    const structuredGenConfigResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      allowMockCloudExecutorForTests: true,
      consentHandler: async (outboundSnapshot, context) => {
        consentObservedGenConfig = outboundSnapshot.generationConfig;
        postConsentMutationSucceeded = Reflect.set(
          outboundSnapshot.generationConfig,
          'responseMimeType',
          'text/plain'
        );
        return Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
          consentChallenge: context.consentChallenge,
        });
      },
      hybridExecutor: async (_prompt, execOptions) => {
        executorObservedGenConfig = execOptions.generationConfig;
        return {
          text: 'Mock structured response.',
          model: 'mock-model',
          inferenceSource: INFERENCE_SOURCES.IN_CLOUD,
        };
      },
    });
    checks.push(
      assertTest(
        structuredGenConfigResult.ok === true &&
          postConsentMutationSucceeded === false &&
          consentObservedGenConfig?.responseMimeType === 'application/json' &&
          consentObservedGenConfig?.responseSchema?.type === 'object' &&
          consentObservedGenConfig?.thinkingConfig?.thinkingLevel !== undefined &&
          executorObservedGenConfig?.responseMimeType === 'application/json' &&
          executorObservedGenConfig?.responseSchema?.type === 'object',
        'Effective JSON generationConfig and schema are captured in consent and immutable'
      )
    );
    if (options.runLiveCloudTest === true) {
      cloudAssistedRuntimeResult = await routeInference(
        { prompt: SYNTHETIC_SANITIZED_PROMPT, sanitized: true },
        {
          mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
          privacyFirewall: DEV_SYNTHETIC_ONLY_FIREWALL,
          consentHandler: () => true,
          generationConfig: { maxOutputTokens: 200 },
        }
      );
    }

    const summary = {
      ok: checks.every((check) => check.passed),
      blockedCloudInvocationCount,
      mockedCloudInvocationCount,
      consentCalls,
      unitPolicyTests: checks,
      runtimeTests: {
        cloudAssistedAI: cloudAssistedRuntimeResult,
      },
    };

    console.info('[HybridRouter DevTest]', {
      ok: summary.ok,
      unitPolicyTestCount: checks.length,
      blockedCloudInvocationCount,
      mockedCloudInvocationCount,
      liveCloudTest: options.runLiveCloudTest === true ? 'requested' : 'skipped',
    });
    return summary;
  } finally {
    if (networkMockInstalled) {
      if (onlineDescriptor) {
        Object.defineProperty(navigator, 'onLine', onlineDescriptor);
      } else {
        delete navigator.onLine;
      }
    }
    restoreConsent();
    restoreRuleEngine();
    restoreFirewall();
    await disposeSnapshot();
  }
}

if (
  import.meta.env.DEV &&
  !import.meta.env.PROD &&
  typeof window !== 'undefined'
) {
  window.__veiltraceHybridRouterStatus = runHybridRouterStatusTest;
  window.__veiltraceHybridRouterTest = runHybridRouterDevTest;
}
