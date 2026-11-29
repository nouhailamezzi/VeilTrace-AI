/**
 * Currently supported Gemini 3+ general-use model available under the
 * Gemini Developer API free tier (no billing required / Spark-compatible).
 */
export const DEFAULT_CLOUD_MODEL = 'gemini-3.5-flash-lite'

export const DEFAULT_TIMEOUT_MS = 180_000

export class CloudAIError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'CloudAIError'
    this.code = code
  }
}

function cloudInferenceDisabled() {
  return new CloudAIError(
    'cloudAI/cloud-analysis-disabled',
    'Direct cloud inference is disabled until the consent interface and privacy pipeline are enabled.',
  )
}

/**
 * The application must use the Hybrid Router for cloud-capable requests.
 * The router itself keeps cloud execution disabled in this release.
 */
export function getCloudAI() {
  throw cloudInferenceDisabled()
}

/**
 * Direct Firebase model calls are intentionally unavailable. This prevents
 * callers from bypassing the Hybrid Router's privacy and consent controls.
 */
export async function generateCloudResponse() {
  throw cloudInferenceDisabled()
}
