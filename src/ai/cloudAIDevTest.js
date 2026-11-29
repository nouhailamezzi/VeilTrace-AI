import {
  CloudAIError,
  DEFAULT_CLOUD_MODEL,
  generateCloudResponse,
  getCloudAI,
} from './cloudAI.js'

/**
 * Development check confirming that direct cloud inference stays disabled.
 * This test never initializes Firebase AI Logic or performs network requests.
 */
export async function runCloudAIDevTest() {
  if (!import.meta.env.DEV || import.meta.env.PROD) {
    return {
      ok: false,
      status: 'disabled',
      model: DEFAULT_CLOUD_MODEL,
      code: 'cloudAI/dev-test-disabled-in-production',
    }
  }

  const fetchDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'fetch')
  let networkRequests = 0
  let directError
  let generationError

  try {
    Object.defineProperty(globalThis, 'fetch', {
      configurable: true,
      writable: true,
      value: async () => {
        networkRequests += 1
        throw new Error('Direct cloud helper reached the fetch mock.')
      },
    })
    try {
      getCloudAI()
    } catch (error) {
      directError = error
    }
    try {
      await generateCloudResponse('Synthetic direct-helper bypass test.')
    } catch (error) {
      generationError = error
    }
  } finally {
    if (fetchDescriptor) {
      Object.defineProperty(globalThis, 'fetch', fetchDescriptor)
    } else {
      delete globalThis.fetch
    }
  }

  const blocked =
    directError instanceof CloudAIError &&
    generationError instanceof CloudAIError &&
    directError.code === 'cloudAI/cloud-analysis-disabled' &&
    generationError.code === 'cloudAI/cloud-analysis-disabled'
  return {
    ok: blocked && networkRequests === 0,
    status: blocked ? 'blocked' : 'failed',
    model: DEFAULT_CLOUD_MODEL,
    code: blocked ? 'cloudAI/cloud-analysis-disabled' : 'cloudAI/dev-test-failed',
    networkRequests,
  }
}

if (
  import.meta.env.DEV &&
  !import.meta.env.PROD &&
  typeof window !== 'undefined'
) {
  window.__veiltraceCloudAITest = runCloudAIDevTest
}
