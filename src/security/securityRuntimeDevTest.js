import { createPythonSecurityRuntime } from './pythonRuntime.js'
import fixtureJson from '../../tests/fixtures/integration-v1.json?raw'
import alertContractJson from '../../contracts/alert-v1.json?raw'
import cloudPayloadContractJson from '../../contracts/cloud-payload-v1.json?raw'
import eventContractJson from '../../contracts/event-v1.json?raw'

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

function assert(condition, message) {
  if (!condition) {
    throw new Error(message)
  }
}

async function expectError(promise, expectedCode) {
  try {
    await promise
  } catch (error) {
    assert(error.code === expectedCode, 'Unexpected local runtime error code.')
    return true
  }
  throw new Error('Expected local runtime request to fail.')
}

function expectSynchronousError(callback, expectedCode) {
  try {
    callback()
  } catch (error) {
    assert(error.code === expectedCode, 'Unexpected local runtime error code.')
    return true
  }
  throw new Error('Expected local runtime request to fail.')
}

function getRelativeTimeForAlert(alert, events) {
  const eventsById = new Map(events.map((event) => [event.event_id, event]))
  const evidence = alert.evidence_event_ids
    .map((eventId) => eventsById.get(eventId))
    .filter(Boolean)
  const relative = evidence.at(-1)?.metadata?.relative_time
  if (!relative) {
    return null
  }
  const result = {
    elapsed_seconds: relative.elapsed_seconds ?? null,
    delta_from_previous_seconds:
      relative.delta_from_previous_seconds ?? null,
    basis: relative.basis,
  }
  return result.elapsed_seconds === null &&
    result.delta_from_previous_seconds === null
    ? null
    : result
}

class LifecycleTestWorker {
  constructor(generation, state) {
    this.generation = generation
    this.state = state
    this.listeners = new Map()
  }

  addEventListener(type, listener) {
    const existing = this.listeners.get(type) ?? new Set()
    existing.add(listener)
    this.listeners.set(type, existing)
  }

  postMessage(message) {
    if (message.type === 'request' && this.generation === 1) {
      return
    }
    const result =
      message.type === 'initialize'
        ? {
            status: 'ready',
            pythonVersion: '3.14.0',
            runtimeVersion: 'test',
          }
        : { recovered: true }
    setTimeout(() => {
      if (this.state.terminated) {
        return
      }
      const event = {
        data: {
          protocolVersion: 1,
          id: message.id,
          ok: true,
          result,
          durationMs: 0,
        },
      }
      for (const listener of this.listeners.get('message') ?? []) {
        listener(event)
      }
    }, 0)
  }

  terminate() {
    this.state.terminated = true
    this.state.terminatedCount += 1
  }
}

async function runLifecycleTest(fixture) {
  const state = { generation: 0, terminated: false, terminatedCount: 0 }
  const runtime = createPythonSecurityRuntime({
    initializationTimeoutMs: 1_000,
    requestTimeoutMs: 25,
    workerFactory: () => {
      state.generation += 1
      state.terminated = false
      return new LifecycleTestWorker(state.generation, state)
    },
  })
  try {
    await runtime.initialize()
    await expectError(
      runtime.runSyntheticParity(fixture),
      'securityRuntime/request-timeout',
    )
    assert(state.terminatedCount === 1, 'Timed-out worker was not terminated.')
    const recovered = await runtime.runSyntheticParity(fixture)
    assert(
      recovered.recovered === true && state.generation === 2,
      'A new worker did not recover after a timeout.',
    )
    return true
  } finally {
    runtime.terminate()
  }
}

export async function runSecurityRuntimeDevTest() {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      ok: false,
      status: 'disabled',
      code: 'securityRuntime/dev-test-disabled-in-production',
    }
  }

  const fixture = JSON.parse(fixtureJson)
  const eventContract = JSON.parse(eventContractJson)
  const alertContract = JSON.parse(alertContractJson)
  const cloudPayloadContract = JSON.parse(cloudPayloadContractJson)
  const runtime = createPythonSecurityRuntime()
  const checks = []
  let initialized

  function record(name, passed) {
    checks.push({ name, passed: passed === true })
  }

  try {
    initialized = await runtime.initialize()
    record(
      'Pyodide and Python runtime initialize in a module worker',
      initialized.status === 'ready' &&
        initialized.runtimeVersion === '314.0.8' &&
        initialized.pythonVersion.startsWith('3.14.'),
    )
    const initializationNetworkStats = runtime.getNetworkStats()
    record(
      'Pyodide runtime assets load from the same origin',
      initializationNetworkStats.runtimeAssetRequests.length > 0 &&
        initializationNetworkStats.runtimeAssetRequests.every(
          (request) => request.sameOrigin,
        ) &&
        initializationNetworkStats.externalRuntimeFetchCount === 0,
    )

    const parserResults = []
    for (const parserCase of fixture.parser_cases) {
      const parsed = await runtime.parseLogs(parserCase.source, [
        parserCase.raw_line,
      ])
      const actualEvent = parsed.events[0]
      const expectedEvent = structuredClone(parserCase.expected_event)
      expectedEvent.event_id =
        `${expectedEvent.event_id.split('-')[0]}-000001`
      delete actualEvent.metadata.relative_time
      delete expectedEvent.metadata.relative_time
      parserResults.push(
        parsed.eventCount === 1 &&
          equalJson(actualEvent, expectedEvent) &&
          Object.keys(actualEvent).sort().join('|') ===
            [...eventContract.required].sort().join('|'),
      )
    }
    record(
      'OpenSSH, Linux, and Apache parsing matches native Python fixtures',
      parserResults.length === 3 && parserResults.every(Boolean),
    )

    const processingStartedAt = performance.now()
    const detection = await runtime.detect(fixture.detection.input_events)
    record(
      'Deterministic alerts match native Python output',
      detection.malformedEventCount === 0 &&
        equalJson(detection.alerts, fixture.detection.expected_alerts) &&
        detection.alerts.every(
          (alert) =>
            Object.keys(alert).sort().join('|') ===
            [...alertContract.required].sort().join('|'),
        ),
    )

    const sanitized = await runtime.sanitizeEvent(fixture.privacy.input_event, {
      contextTag: 'A5D3C0DE',
    })
    record(
      'Privacy sanitization and pseudonymization match native Python',
      equalJson(
        sanitized.event,
        fixture.privacy.expected_sanitized_event,
      ),
    )
    await runtime.clearContext('A5D3C0DE')

    const firstAlert = fixture.detection.expected_alerts.find(
      (alert) => alert.category === 'security',
    )
    const relativeTime = getRelativeTimeForAlert(
      firstAlert,
      fixture.detection.input_events,
    )
    const cloudPreview = await runtime.buildCloudPayloadLocally(firstAlert, {
      relativeTime,
      contextTag: 'A5D3C0DE',
    })
    record(
      'Cloud payload is built and locally validated against v1',
      cloudPreview.localOnly === true &&
        cloudPreview.validated === true &&
        equalJson(
          cloudPreview.payload,
          fixture.cloud_payload.accepted_payloads[0],
        ) &&
        Object.keys(cloudPreview.payload).sort().join('|') ===
          [...cloudPayloadContract.required].sort().join('|'),
    )

    const parity = await runtime.runSyntheticParity(fixture)
    record(
      'Full parser, detector, privacy, and cloud-payload parity suite passes',
      parity.ok === true &&
        parity.checks.length === 4 &&
        parity.checks.every((check) => check.passed),
    )

    const repeatParity = await runtime.runSyntheticParity(fixture)
    record(
      'Repeated fixture execution remains deterministic',
      parity.ok === repeatParity.ok &&
        equalJson(parity.checks, repeatParity.checks) &&
        equalJson(parity.summary, repeatParity.summary),
    )

    const invalidSourceRejected = expectSynchronousError(
      () => runtime.parseLogs('Unsupported', ['synthetic']),
      'securityRuntime/invalid-input',
    )
    const malformedDetection = await runtime.detect([{}])
    const overlongInputRejected = expectSynchronousError(
      () => runtime.parseLogs('OpenSSH', ['x'.repeat(16_385)]),
      'securityRuntime/invalid-input',
    )
    record(
      'Malformed and oversized inputs are rejected or counted safely',
      invalidSourceRejected &&
        overlongInputRejected &&
        malformedDetection.malformedEventCount === 1,
    )
    const processingNetworkStats = runtime.getNetworkStats()
    record(
      'Synthetic processing makes no network requests',
      processingNetworkStats.processingFetchCount === 0 &&
        processingNetworkStats.externalProcessingFetchCount === 0,
    )

    record(
      'Worker timeout terminates and a subsequent request recovers',
      await runLifecycleTest(fixture),
    )

    const passed = checks.filter((check) => check.passed).length
    const failed = checks.length - passed
    const summary = {
      ok: failed === 0,
      status: failed === 0 ? 'passed' : 'failed',
      total: checks.length,
      passed,
      failed,
      checks,
      runtimeVersion: initialized.runtimeVersion,
      pythonVersion: initialized.pythonVersion,
      initializationDurationMs: initialized.durationMs,
      processingDurationMs: Math.round(
        performance.now() - processingStartedAt,
      ),
      runtimeAssetRequestCount:
        initializationNetworkStats.runtimeAssetRequests.length,
      processingFetchCount: processingNetworkStats.processingFetchCount,
      syntheticEventsProcessed: fixture.detection.input_events.length,
    }
    console.info('[SecurityRuntime DevTest]', {
      status: summary.status,
      passed,
      failed,
      runtimeVersion: summary.runtimeVersion,
      pythonVersion: summary.pythonVersion,
      initializationDurationMs: summary.initializationDurationMs,
      processingDurationMs: summary.processingDurationMs,
    })
    return summary
  } catch (error) {
    const result = {
      ok: false,
      status: 'failed',
      total: checks.length + 1,
      passed: checks.filter((check) => check.passed).length,
      failed: checks.filter((check) => !check.passed).length + 1,
      checks: [...checks, { name: 'Runtime test execution', passed: false }],
      code:
        typeof error?.code === 'string'
          ? error.code
          : 'securityRuntime/dev-test-failed',
    }
    console.error('[SecurityRuntime DevTest]', {
      status: result.status,
      code: result.code,
    })
    return result
  } finally {
    runtime.terminate()
  }
}

if (import.meta.env.DEV && !import.meta.env.PROD && typeof window !== 'undefined') {
  window.__veiltraceSecurityRuntimeTest = runSecurityRuntimeDevTest
}
