import syntheticLog from './fixtures/synthetic-openssh.log?raw'
import { createSecurityEngine } from './securityEngine.js'

export async function createSyntheticCloudSnapshot() {
  const engine = createSecurityEngine()

  try {
    const initialized = await engine.initialize()
    if (!initialized.ok) {
      throw new Error(
        initialized.error?.message ?? 'Synthetic security engine initialization failed.',
      )
    }

    const analysis = await engine.analyzeLogText({
      source: 'OpenSSH',
      text: syntheticLog,
      investigationId: 'security-dev-test-cloud-snapshot',
    })
    if (!analysis.ok || analysis.alerts.length === 0) {
      throw new Error(
        analysis.error?.message ?? 'Synthetic log fixture produced no security alert.',
      )
    }

    const preview = await engine.previewCloudPayloadLocally(
      analysis.investigationId,
      analysis.alerts[0].alert_id,
    )
    if (!preview.ok || !preview.snapshot) {
      throw new Error(
        preview.error?.message ?? 'Synthetic cloud snapshot validation failed.',
      )
    }

    let disposed = false
    return {
      snapshot: preview.snapshot,
      async dispose() {
        if (!disposed) {
          disposed = true
          await engine.dispose()
        }
      },
    }
  } catch (error) {
    await engine.dispose()
    throw error
  }
}
