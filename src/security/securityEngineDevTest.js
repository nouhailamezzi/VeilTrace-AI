import fixtureText from '../../tests/fixtures/integration-v1.json?raw'
import {
  INFERENCE_SOURCES,
  OPERATING_MODES,
  routeInference,
} from '../ai/hybridRouter.js'
import { createInvestigationService } from '../ai/investigationService.js'
import { createSecurityEngine } from './securityEngine.js'
import { PythonSecurityRuntimeError } from './pythonRuntime.js'

function canonicalize(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalize)
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonicalize(value[key])]),
    )
  }
  return value
}

function equalJson(left, right) {
  return (
    JSON.stringify(canonicalize(left)) ===
    JSON.stringify(canonicalize(right))
  )
}

function deferred() {
  let resolve
  let reject
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise
    reject = rejectPromise
  })
  return { promise, resolve, reject }
}

function makeMockEvent(source = 'OpenSSH') {
  return {
    event_id: `${source.toLowerCase()}-000001`,
    source,
    timestamp: null,
    event_type: 'log_event',
    username: null,
    source_ip: null,
    status: null,
    message: 'synthetic local event',
    metadata: {
      raw_parse_matched: true,
      relative_time: null,
    },
  }
}

function createMockRuntime(overrides = {}) {
  const listeners = new Set()
  const state = { status: 'idle', errorCode: null, initializeCount: 0 }
  return {
    state,
    getStatus: () => ({ ...state }),
    getNetworkStats: () => ({
      runtimeAssetRequests: [],
      processingFetchCount: 0,
      externalRuntimeFetchCount: 0,
      externalProcessingFetchCount: 0,
    }),
    subscribeStatus(listener) {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    async initialize() {
      state.initializeCount += 1
      state.status = 'ready'
      for (const listener of listeners) {
        listener({ ...state })
      }
      return {
        status: 'ready',
        runtimeVersion: 'mock',
        pythonVersion: '3.14.2',
      }
    },
    async parseLogs(source, lines, { signal } = {}) {
      if (signal?.aborted) {
        throw new PythonSecurityRuntimeError(
          'securityRuntime/cancelled',
          'Local security processing was cancelled.',
        )
      }
      return overrides.parseLogs
        ? overrides.parseLogs(source, lines, { signal })
        : {
            events: lines.map((line, index) => ({
              ...makeMockEvent(source),
              event_id: `${source.toLowerCase()}-${String(index + 1).padStart(6, '0')}`,
              message: line || 'unsupported synthetic line',
            })),
          }
    },
    async detect(events, context = {}) {
      if (context.signal?.aborted) {
        throw new PythonSecurityRuntimeError(
          'securityRuntime/cancelled',
          'Local security processing was cancelled.',
        )
      }
      return overrides.detect
        ? overrides.detect(events, context)
        : { alerts: [], malformedEventCount: 0 }
    },
    async sanitizeRecords() {
      return { events: [], alerts: [] }
    },
    async buildCloudPayloadLocally() {
      return { payload: {}, validated: true, localOnly: true }
    },
    async clearContext() {
      return { cleared: true }
    },
    terminate() {
      state.status = 'idle'
    },
  }
}

async function runMockedLifecycleTests(record) {
  const initializeGate = deferred()
  const concurrentRuntime = createMockRuntime()
  concurrentRuntime.initialize = async () => {
    concurrentRuntime.state.initializeCount += 1
    await initializeGate.promise
    concurrentRuntime.state.status = 'ready'
    return { status: 'ready', runtimeVersion: 'mock', pythonVersion: '3.14.2' }
  }
  const concurrentEngine = createSecurityEngine({
    runtime: concurrentRuntime,
    createInvestigationId: () => 'concurrent-test',
    createContextTag: () => 'AABBCCDD',
  })
  const concurrentA = concurrentEngine.initialize()
  const concurrentB = concurrentEngine.initialize()
  initializeGate.resolve()
  const concurrentResults = await Promise.all([concurrentA, concurrentB])
  record(
    'Concurrent initialization shares one runtime initialization',
    concurrentRuntime.state.initializeCount === 1 &&
      concurrentResults.every((result) => result.ok),
  )

  const cancelledStarted = deferred()
  const cancellationRuntime = createMockRuntime({
    parseLogs: (_source, _lines, { signal }) =>
      new Promise((_resolve, reject) => {
        cancelledStarted.resolve()
        signal.addEventListener(
          'abort',
          () =>
            reject(
              new PythonSecurityRuntimeError(
                'securityRuntime/cancelled',
                'Local security processing was cancelled.',
              ),
            ),
          { once: true },
        )
      }),
  })
  const cancellationEngine = createSecurityEngine({
    runtime: cancellationRuntime,
    createContextTag: () => '11223344',
  })
  const cancelledRequest = cancellationEngine.analyzeLogText({
    source: 'OpenSSH',
    text: 'synthetic cancellation test',
    investigationId: 'cancel-test',
  })
  await cancelledStarted.promise
  const cancellation = cancellationEngine.cancelInvestigation('cancel-test')
  const cancelledResult = await cancelledRequest
  record(
    'Active investigation cancellation returns an explicit cancelled result',
    cancellation.ok &&
      cancelledResult.status === 'cancelled' &&
      cancellationEngine.getInvestigation('cancel-test') === null,
  )

  const firstDetection = deferred()
  const firstParsed = deferred()
  let detectionCall = 0
  const staleRuntime = createMockRuntime({
    parseLogs: async (source) => {
      if (source === 'OpenSSH') {
        firstParsed.resolve()
      }
      return { events: [makeMockEvent(source)] }
    },
    detect: async () => {
      detectionCall += 1
      if (detectionCall === 1) {
        return firstDetection.promise
      }
      return { alerts: [], malformedEventCount: 0 }
    },
  })
  const staleEngine = createSecurityEngine({
    runtime: staleRuntime,
    createContextTag: () => '22334455',
  })
  const oldRequest = staleEngine.analyzeLogText({
    source: 'OpenSSH',
    text: 'old synthetic request',
    investigationId: 'old-request',
  })
  await firstParsed.promise
  const newRequest = staleEngine.analyzeLogText({
    source: 'Linux',
    text: 'new synthetic request',
    investigationId: 'new-request',
  })
  const newResult = await newRequest
  firstDetection.resolve({ alerts: [], malformedEventCount: 0 })
  const oldResult = await oldRequest
  record(
    'Stale analysis cannot replace a newer completed investigation',
    oldResult.status === 'stale' &&
      newResult.ok &&
      staleEngine.getInvestigation('old-request') === null &&
      staleEngine.getInvestigation('new-request') !== null,
  )

  let failOnce = true
  const recoveringRuntime = createMockRuntime({
    parseLogs: async () => {
      if (failOnce) {
        failOnce = false
        recoveringRuntime.state.status = 'error'
        throw new PythonSecurityRuntimeError(
          'securityRuntime/worker-failed',
          'Synthetic worker failure.',
        )
      }
      return { events: [makeMockEvent()] }
    },
  })
  const recoveringEngine = createSecurityEngine({
    runtime: recoveringRuntime,
    createContextTag: () => '33445566',
  })
  const failedResult = await recoveringEngine.analyzeLogText({
    source: 'OpenSSH',
    text: 'first synthetic run',
    investigationId: 'recovery-first',
  })
  const recoveredResult = await recoveringEngine.analyzeLogText({
    source: 'OpenSSH',
    text: 'second synthetic run',
    investigationId: 'recovery-second',
  })
  record(
    'Worker failure is explicit and runtime initialization can recover',
    failedResult.status === 'error' &&
      recoveredResult.ok &&
    recoveringRuntime.state.initializeCount === 2,
  )

  await Promise.all([
    concurrentEngine.dispose(),
    cancellationEngine.dispose(),
    staleEngine.dispose(),
    recoveringEngine.dispose(),
  ])
}

export async function runSecurityEngineDevTest() {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      ok: false,
      status: 'disabled',
      code: 'securityEngine/dev-test-disabled-in-production',
    }
  }

  const fixture = JSON.parse(fixtureText)
  const checks = []
  const record = (name, passed) => checks.push({ name, passed: passed === true })
  const engine = createSecurityEngine()

  try {
    const coldStartedAt = performance.now()
    const [initializationA, initializationB] = await Promise.all([
      engine.initialize(),
      engine.initialize(),
    ])
    const coldInitializationMs = Math.round(performance.now() - coldStartedAt)
    record(
      'Pyodide initialization is shared and reports cold startup',
      initializationA.ok &&
        initializationB.ok &&
        initializationA.coldStart &&
        initializationA.runtimeVersion === '314.0.8' &&
        initializationA.pythonVersion.startsWith('3.14.'),
    )
    const warmInitialization = await engine.initialize()
    record(
      'Initialized runtime is reused without a second cold start',
      warmInitialization.ok &&
        warmInitialization.coldStart === false &&
        warmInitialization.durationMs === 0,
    )

    const parsedCases = []
    for (const parserCase of fixture.parser_cases) {
      const result = await engine.analyzeLogText({
        source: parserCase.source,
        text: parserCase.raw_line,
      })
      const expected = structuredClone(parserCase.expected_event)
      expected.event_id = `${parserCase.source.toLowerCase()}-000001`
      const actual = result.events?.[0]
      if (actual) {
        delete actual.metadata.relative_time
      }
      delete expected.metadata.relative_time
      parsedCases.push(
        result.ok &&
          result.events.length === 1 &&
          equalJson(actual, expected) &&
          result.statistics.eventCount === 1,
      )
      if (result.investigationId) {
        await engine.clearInvestigation(result.investigationId)
      }
    }
    record(
      'OpenSSH, Linux, and Apache imported text matches normalized fixtures',
      parsedCases.length === 3 && parsedCases.every(Boolean),
    )

    const repeatedFailures = Array.from(
      { length: 5 },
      (_, index) =>
        `Feb  1 00:00:${String(index * 10).padStart(2, '0')} ` +
        'host.test sshd[100]: Failed password for operator-demo ' +
        'from 192.0.2.21 port 22 ssh2',
    ).join('\n')
    const processingStartedAt = performance.now()
    const analyzed = await engine.analyzeLogText({
      source: 'OpenSSH',
      text: repeatedFailures,
      investigationId: 'synthetic-failure-burst',
    })
    const warmSamples = [Math.round(performance.now() - processingStartedAt)]
    for (let index = 0; index < 2; index += 1) {
      const repeated = await engine.analyzeLogText({
        source: 'OpenSSH',
        text: repeatedFailures,
        investigationId: `warm-repeat-${index}`,
      })
      if (!repeated.ok || repeated.statistics.alertCount !== 1) {
        throw new Error('Repeated deterministic processing returned an invalid result.')
      }
      warmSamples.push(repeated.timings.totalMs)
      await engine.clearInvestigation(repeated.investigationId)
    }
    const warmProcessingMs = Math.round(
      warmSamples.reduce((sum, duration) => sum + duration, 0) /
        warmSamples.length,
    )
    record(
      'Rule detection and statistics reflect actual parsed synthetic logs',
      analyzed.ok &&
        analyzed.analysisSource === 'python_deterministic_rules' &&
        analyzed.statistics.eventCount === 5 &&
        analyzed.statistics.alertCount === 1 &&
        analyzed.statistics.malformedRecordCount === 0 &&
        analyzed.statistics.alertsBySeverity.medium === 1 &&
        analyzed.alerts[0].rule_id === 'R01' &&
        analyzed.alerts[0].evidence_event_ids.length === 5 &&
        equalJson(engine.getAlerts(analyzed.investigationId), analyzed.alerts) &&
        equalJson(
          engine.getStatistics(analyzed.investigationId),
          analyzed.statistics,
        ),
    )
    record(
      'Repeated warm processing remains stable across three runs',
      warmSamples.length === 3 && warmSamples.every((duration) => duration >= 0),
    )

    const selected = await engine.sanitizeSelectedRecords(
      analyzed.investigationId,
      {
        eventIds: [analyzed.alerts[0].evidence_event_ids[0]],
        alertIds: [analyzed.alerts[0].alert_id],
      },
    )
    record(
      'Selected event and alert sanitization shares local pseudonym mappings',
      selected.ok &&
        selected.events[0].source_ip === selected.alerts[0].source_ip &&
        selected.events[0].source_ip.startsWith('IP_') &&
        !selected.events[0].message.includes('192.0.2.21') &&
        selected.events[0].message.includes('IP_'),
    )

    const preview = await engine.previewCloudPayloadLocally(
      analyzed.investigationId,
      analyzed.alerts[0].alert_id,
    )
    record(
      'Cloud payload preview remains local and cloud analysis is blocked',
      preview.ok &&
        preview.validated &&
        preview.localOnly &&
        preview.cloudAnalysisStatus === 'blocked' &&
        preview.payload.schema_version === '1',
    )

    const secondInvestigation = await engine.analyzeLogText({
      source: 'OpenSSH',
      text: repeatedFailures,
    })
    const secondSelected = await engine.sanitizeSelectedRecords(
      secondInvestigation.investigationId,
      {
        eventIds: [secondInvestigation.alerts[0].evidence_event_ids[0]],
        alertIds: [secondInvestigation.alerts[0].alert_id],
      },
    )
    record(
      'Pseudonym mappings are isolated across investigations',
      secondSelected.ok &&
        secondSelected.events[0].source_ip !== selected.events[0].source_ip,
    )

    const unsupported = await engine.analyzeLogText({
      source: 'Apache',
      text: `${fixture.parser_cases[2].raw_line.trim()}\nnot an Apache record`,
    })
    const unsupportedLine = unsupported.unsupportedRecords?.[0]
    record(
      'Unsupported records are counted without returning raw lines in diagnostics',
      unsupported.ok &&
        unsupported.statistics.unsupportedRecordCount === 1 &&
        unsupportedLine.lineNumber === 2 &&
        !Object.prototype.hasOwnProperty.call(unsupportedLine, 'rawLine'),
    )

    const emptyResult = await engine.analyzeLogText({
      source: 'OpenSSH',
      text: '',
    })
    const unsupportedSource = await engine.analyzeLogText({
      source: 'Other',
      text: 'synthetic line',
    })
    const oversized = await engine.analyzeLogText({
      source: 'OpenSSH',
      text: 'x'.repeat(SECURITY_TEST_OVERSIZE),
    })
    let accessorCalled = false
    const accessorInput = Object.defineProperty({}, 'source', {
      enumerable: true,
      get() {
        accessorCalled = true
        return 'OpenSSH'
      },
    })
    const accessorResult = await engine.analyzeLogText(accessorInput)
    record(
      'Empty, unsupported, oversized, and accessor inputs fail safely',
      emptyResult.status === 'invalid_input' &&
        unsupportedSource.error.code === 'securityRuntime/invalid-source' &&
        oversized.status === 'invalid_input' &&
        accessorResult.status === 'invalid_input' &&
        !accessorCalled,
    )

    const ruleEngine = engine.createRuleEngine()
    const routed = await routeInference(
      {
        prompt: 'Run local deterministic rules on these normalized events.',
        events: fixture.detection.input_events,
      },
      {
        mode: OPERATING_MODES.ESSENTIAL_SECURITY,
        ruleEngine,
      },
    )
    record(
      'Hybrid Router Essential Security uses Python rules and never generative AI',
      routed.ok &&
        routed.selectedMode === OPERATING_MODES.ESSENTIAL_SECURITY &&
        routed.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE &&
        routed.ruleAnalysis.alerts.length ===
          fixture.detection.expected_alerts.length &&
        equalJson(
          routed.ruleAnalysis.alerts,
          fixture.detection.expected_alerts,
        ),
    )

    let serviceReceivedEvents = false
    const service = createInvestigationService({
      routeInference: async (payload, options) => {
        serviceReceivedEvents =
          options.mode === OPERATING_MODES.ESSENTIAL_SECURITY &&
          payload.events.length === fixture.detection.input_events.length
        return {
          ok: true,
          status: 'success',
          selectedMode: options.mode,
          inferenceSource: INFERENCE_SOURCES.RULE_ENGINE,
          durationMs: 1,
          ruleAnalysis: routed.ruleAnalysis,
        }
      },
    })
    const serviceResult = await service.investigateIncident({
      mode: OPERATING_MODES.ESSENTIAL_SECURITY,
      incident: {
        incidentSummary: 'Deterministic local analysis',
        evidence: [],
        events: fixture.detection.input_events,
      },
    })
    record(
      'Investigation Service forwards normalized events only for Essential Security',
      serviceReceivedEvents &&
        serviceResult.ok &&
        serviceResult.report === null &&
        serviceResult.inferenceSource === INFERENCE_SOURCES.RULE_ENGINE,
    )

    const networkStats = engine.getNetworkStats()
    record(
      'Security data processing performs no worker fetches',
      networkStats.processingFetchCount === 0 &&
        networkStats.externalProcessingFetchCount === 0,
    )

    const stored = engine.getInvestigation(analyzed.investigationId)
    const cleared = await engine.clearInvestigation(analyzed.investigationId)
    record(
      'Investigation clearing removes retained raw evidence and privacy context',
      stored.events.length === 5 &&
        cleared.status === 'cleared' &&
        engine.getInvestigation(analyzed.investigationId) === null,
    )
    await engine.clearAllInvestigations()
    record(
      'Clear-all removes remaining investigations and resets lifecycle status',
      engine.getInvestigation(secondInvestigation.investigationId) === null &&
        engine.getStatus().status === 'idle',
    )

    const retainedRuntimeResult = await engine.analyzeLogText({
      source: 'OpenSSH',
      text: 'Feb  1 00:00:00 host sshd[1]: event',
    })
    if (retainedRuntimeResult.ok) {
      await engine.clearInvestigation(retainedRuntimeResult.investigationId)
    }
    record(
      'Clearing the last investigation retains an initialized runtime status',
      retainedRuntimeResult.ok && engine.getStatus().status === 'ready',
    )
    await engine.clearAllInvestigations()

    await runMockedLifecycleTests(record)

    const passed = checks.filter((check) => check.passed).length
    const failed = checks.length - passed
    return {
      ok: failed === 0,
      status: failed === 0 ? 'passed' : 'failed',
      total: checks.length,
      passed,
      failed,
      checks,
      coldInitializationMs,
      warmProcessingMs,
      runtimeVersion: initializationA.runtimeVersion,
      pythonVersion: initializationA.pythonVersion,
      networkStats: {
        runtimeAssetRequestCount:
          networkStats.runtimeAssetRequests.length,
        processingFetchCount: networkStats.processingFetchCount,
        externalRuntimeFetchCount: networkStats.externalRuntimeFetchCount,
      },
    }
  } catch (error) {
    return {
      ok: false,
      status: 'failed',
      total: checks.length + 1,
      passed: checks.filter((check) => check.passed).length,
      failed: checks.filter((check) => !check.passed).length + 1,
      checks: [...checks, { name: 'Security engine test execution', passed: false }],
      code:
        typeof error?.code === 'string'
          ? error.code
          : 'securityEngine/dev-test-failed',
    }
  } finally {
    await engine.dispose()
  }
}

const SECURITY_TEST_OVERSIZE = 600_001

if (import.meta.env.DEV && !import.meta.env.PROD && typeof window !== 'undefined') {
  window.__veiltraceSecurityEngineTest = runSecurityEngineDevTest
}
