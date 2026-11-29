import { loadPyodide, version as installedPyodideVersion } from 'pyodide'
import apacheParserSource from '../../data_engineering/apache_parser.py?raw'
import commonSource from '../../data_engineering/common.py?raw'
import dataEngineeringInitSource from '../../data_engineering/__init__.py?raw'
import cybersecurityInitSource from '../../cybersecurity/__init__.py?raw'
import detectionEngineSource from '../../cybersecurity/detection_engine.py?raw'
import cloudPayloadBuilderSource from '../../privacy/cloud_payload_builder.py?raw'
import anonymizerSource from '../../privacy/anonymizer.py?raw'
import piiDetectorSource from '../../privacy/pii_detector.py?raw'
import privacyInitSource from '../../privacy/__init__.py?raw'
import privacyFilterSource from '../../privacy/privacy_filter.py?raw'
import linuxParserSource from '../../data_engineering/linux_parser.py?raw'
import opensshParserSource from '../../data_engineering/openssh_parser.py?raw'
import alertContract from '../../contracts/alert-v1.json?raw'
import cloudPayloadContract from '../../contracts/cloud-payload-v1.json?raw'
import eventContract from '../../contracts/event-v1.json?raw'
import workerApiSource from './worker_api.py?raw'

const PROTOCOL_VERSION = 1
const EXPECTED_PYODIDE_VERSION = '314.0.8'
const PYTHON_ROOT = '/home/pyodide/veiltrace'
const PYTHON_FILES = {
  'data_engineering/__init__.py': dataEngineeringInitSource,
  'data_engineering/common.py': commonSource,
  'data_engineering/openssh_parser.py': opensshParserSource,
  'data_engineering/linux_parser.py': linuxParserSource,
  'data_engineering/apache_parser.py': apacheParserSource,
  'cybersecurity/__init__.py': cybersecurityInitSource,
  'cybersecurity/detection_engine.py': detectionEngineSource,
  'privacy/__init__.py': privacyInitSource,
  'privacy/pii_detector.py': piiDetectorSource,
  'privacy/anonymizer.py': anonymizerSource,
  'privacy/privacy_filter.py': privacyFilterSource,
  'privacy/cloud_payload_builder.py': cloudPayloadBuilderSource,
  'contracts/event-v1.json': eventContract,
  'contracts/alert-v1.json': alertContract,
  'contracts/cloud-payload-v1.json': cloudPayloadContract,
  'worker_api.py': workerApiSource,
}

const DEV_NETWORK_METRICS = import.meta.env.DEV && !import.meta.env.PROD
let pyodide = null
let initializationPromise = null
let networkPhase = 'runtime'
let runtimeAssetRequests = []
let processingFetchCount = 0
let externalRuntimeFetchCount = 0
let externalProcessingFetchCount = 0

if (DEV_NETWORK_METRICS) {
  const nativeFetch = self.fetch.bind(self)
  self.fetch = (input, init) => {
    let requestOrigin = null
    let requestPath
    try {
      const requestUrl =
        typeof input === 'string' || input instanceof URL ? input : input.url
      const parsedUrl = new URL(requestUrl, self.location.href)
      requestOrigin = parsedUrl.origin
      requestPath = parsedUrl.pathname
    } catch {
      requestPath = '/<unrecognized-request>'
    }

    if (networkPhase === 'runtime') {
      if (runtimeAssetRequests.length < 32) {
        runtimeAssetRequests.push({
          origin: requestOrigin,
          path: requestPath,
          sameOrigin: requestOrigin === self.location.origin,
        })
      }
      if (requestOrigin !== self.location.origin) {
        externalRuntimeFetchCount += 1
      }
    } else {
      processingFetchCount += 1
      if (requestOrigin !== self.location.origin) {
        externalProcessingFetchCount += 1
      }
    }
    return nativeFetch(input, init)
  }
}

function getNetworkStats() {
  if (!DEV_NETWORK_METRICS) {
    return null
  }
  return {
    runtimeAssetRequests: runtimeAssetRequests.map((request) => ({
      ...request,
    })),
    processingFetchCount,
    externalRuntimeFetchCount,
    externalProcessingFetchCount,
  }
}

function postStatus(status, errorCode = null) {
  self.postMessage({
    protocolVersion: PROTOCOL_VERSION,
    type: 'status',
    status,
    errorCode,
  })
}

async function initializePython() {
  if (pyodide) {
    return {
      status: 'ready',
      runtimeVersion: installedPyodideVersion,
      pythonVersion: pyodide.runPython('import sys; sys.version.split()[0]'),
      durationMs: 0,
    }
  }
  if (installedPyodideVersion !== EXPECTED_PYODIDE_VERSION) {
    throw {
      code: 'securityRuntime/pyodide-version-mismatch',
      message: 'The locally pinned Pyodide runtime version does not match.',
    }
  }

  const startedAt = performance.now()
  postStatus('loading-runtime')
  const baseUrl = new URL(import.meta.env.BASE_URL, self.location.origin)
  const indexURL = new URL('pyodide/', baseUrl).href
  pyodide = await loadPyodide({
    indexURL,
    stdout: () => {},
    stderr: () => {},
  })
  networkPhase = 'security-processing'

  postStatus('loading-security-modules')
  for (const [relativePath, source] of Object.entries(PYTHON_FILES)) {
    const absolutePath = `${PYTHON_ROOT}/${relativePath}`
    const directory = absolutePath.slice(0, absolutePath.lastIndexOf('/'))
    pyodide.FS.mkdirTree(directory)
    pyodide.FS.writeFile(absolutePath, source)
  }
  pyodide.runPython(
    `import sys\nsys.path.insert(0, ${JSON.stringify(PYTHON_ROOT)})`,
  )

  const pythonVersion = pyodide.runPython(
    'import sys; sys.version.split()[0]',
  )
  if (typeof pythonVersion !== 'string' || !pythonVersion.startsWith('3.14.')) {
    throw {
      code: 'securityRuntime/python-version-mismatch',
      message: 'The Pyodide runtime returned an unsupported Python version.',
    }
  }

  return {
    status: 'ready',
    runtimeVersion: installedPyodideVersion,
    pythonVersion,
    durationMs: Math.round(performance.now() - startedAt),
    networkStats: getNetworkStats(),
  }
}

async function handleMessage(message) {
  if (
    !message ||
    message.protocolVersion !== PROTOCOL_VERSION ||
    !Number.isInteger(message.id)
  ) {
    return
  }

  try {
    if (message.type === 'initialize') {
      initializationPromise ??= initializePython()
      const result = await initializationPromise
      self.postMessage({
        protocolVersion: PROTOCOL_VERSION,
        id: message.id,
        ok: true,
        result,
        durationMs: result.durationMs,
        networkStats: result.networkStats,
      })
      return
    }

    if (message.type !== 'request' || typeof message.requestJson !== 'string') {
      self.postMessage({
        protocolVersion: PROTOCOL_VERSION,
        id: message.id,
        ok: false,
        error: {
          code: 'securityRuntime/invalid-message',
          message: 'The local worker received an unsupported request.',
        },
      })
      return
    }

    if (!pyodide) {
      throw {
        code: 'securityRuntime/not-initialized',
        message: 'The local Python runtime is not initialized.',
      }
    }

    const startedAt = performance.now()
    pyodide.globals.set('veiltrace_request_json', message.requestJson)
    let responseJson
    try {
      responseJson = await pyodide.runPythonAsync(
        'from worker_api import handle_request_json\n' +
          'handle_request_json(veiltrace_request_json)',
      )
    } finally {
      pyodide.globals.delete('veiltrace_request_json')
    }

    const response = JSON.parse(responseJson)
    self.postMessage({
      protocolVersion: PROTOCOL_VERSION,
      id: message.id,
      ok: response.ok === true,
      ...(response.ok === true
        ? { result: response.result }
        : { error: response.error }),
      durationMs: Math.round(performance.now() - startedAt),
      networkStats: getNetworkStats(),
    })
  } catch (error) {
    self.postMessage({
      protocolVersion: PROTOCOL_VERSION,
      id: message.id,
      ok: false,
      error: {
        code:
          typeof error?.code === 'string'
            ? error.code
            : 'securityRuntime/worker-operation-failed',
        message:
          typeof error?.message === 'string'
            ? error.message
            : 'The local Python worker operation failed.',
      },
      networkStats: getNetworkStats(),
    })
  }
}

self.addEventListener('message', (event) => {
  void handleMessage(event.data)
})
