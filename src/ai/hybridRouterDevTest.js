import { InferenceMode } from 'firebase/ai';
import {
  createOnDeviceOnlyAI,
} from './localAI';
import { createSyntheticCloudSnapshot } from '../security/securityDevTestHelpers.js';
import {
  detectHybridCapabilities,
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
        typeof context.contentFingerprint === 'string';
      if (!validConsentInput) {
        return false;
      }
      return Object.freeze({
        approved: true,
        contentFingerprint: context.contentFingerprint,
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
        }),
      hybridExecutor: blockedCloudExecutor,
    });

    const productionCloudGateResult = await routeInference(verifiedSnapshot, {
      mode: OPERATING_MODES.CLOUD_ASSISTED_AI,
      consentHandler: async (_payload, context) =>
        Object.freeze({
          approved: true,
          contentFingerprint: context.contentFingerprint,
        }),
      hybridExecutor: blockedCloudExecutor,
    });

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
        productionCloudGateResult.code ===
          'hybridRouter/cloud-analysis-disabled',
        'production cloud execution stays blocked without the test-only mock gate'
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
        mockedCloudInvocationCount === 4,
        'approved test requests reach only the mock executor'
      ),
    ];

    let cloudAssistedRuntimeResult = null;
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
