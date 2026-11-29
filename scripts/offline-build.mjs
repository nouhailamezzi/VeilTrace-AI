/* global process */
import { createHash } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'

const STATIC = [
  'index.html',
  'favicon.svg',
  'pyodide/pyodide.asm.mjs',
  'pyodide/pyodide.asm.wasm',
  'pyodide/python_stdlib.zip',
  'pyodide/pyodide-lock.json',
]
const ROUTES = ['/', '/import-logs', '/incidents', '/investigator', '/privacy-firewall', '/threat-intelligence', '/reports']
const TYPES = {
  html: ['text/html'],
  svg: ['image/svg+xml'],
  js: ['text/javascript', 'application/javascript'],
  mjs: ['text/javascript', 'application/javascript'],
  css: ['text/css'],
  wasm: ['application/wasm'],
  zip: ['application/zip', 'application/octet-stream'],
  json: ['application/json'],
  woff: ['font/woff', 'application/font-woff'],
  woff2: ['font/woff2', 'application/font-woff2'],
}

export function offlineBuild() {
  return {
    name: 'veiltrace-offline-build',
    apply: 'build',
    async writeBundle(output, bundle) {
      const directory = resolve(process.cwd(), output.dir)
      const generated = Object.keys(bundle).filter((path) =>
        /^assets\/.+\.(?:js|mjs|css|woff2?|svg|wasm)$/.test(path),
      )
      const files = [...STATIC, ...generated].sort()
      const assets = await Promise.all(files.map(async (path) => {
        const data = await readFile(resolve(directory, path))
        return {
          path: '/' + path,
          bytes: data.length,
          integrity: 'sha256-' + createHash('sha256').update(data).digest('base64'),
          types: TYPES[path.split('.').at(-1)],
        }
      }))
      const source = await readFile(new URL('../src/offline/serviceWorker.js', import.meta.url), 'utf8')
      const manifest = { assets, routes: ROUTES }
      const version = createHash('sha256').update(JSON.stringify(manifest)).update(source).digest('hex').slice(0, 24)
      await writeFile(resolve(directory, 'service-worker.js'),
        `const OFFLINE_BUILD = ${JSON.stringify({ version, ...manifest })};\n${source}`)
    },
  }
}
