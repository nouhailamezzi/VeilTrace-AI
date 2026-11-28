import { copyFile, mkdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { version } from 'pyodide'

const expectedVersion = '314.0.8'
if (version !== expectedVersion) {
  throw new Error(
    `Pyodide version mismatch: expected ${expectedVersion}, received ${version}.`,
  )
}

const files = [
  'pyodide.asm.mjs',
  'pyodide.asm.wasm',
  'python_stdlib.zip',
  'pyodide-lock.json',
]
const sourceDirectory = resolve('node_modules/pyodide')
const destinationDirectory = resolve('public/pyodide')

await mkdir(destinationDirectory, { recursive: true })
await Promise.all(
  files.map((file) =>
    copyFile(
      resolve(sourceDirectory, file),
      resolve(destinationDirectory, file),
    ),
  ),
)

console.info(`Prepared ${files.length} local Pyodide ${version} runtime assets.`)
