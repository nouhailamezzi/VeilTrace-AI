import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { runInNewContext } from 'node:vm'

const source = await readFile(new URL('../src/offline/serviceWorker.js', import.meta.url), 'utf8')
const version = 'fixture-version'
const cacheName = 'veiltrace-static-' + version
const assets = [
  { path: '/index.html', bytes: 10, integrity: 'fixture-html', types: ['text/html'] },
  { path: '/assets/app.js', bytes: 20, integrity: 'fixture-js', types: ['text/javascript'] },
  { path: '/pyodide/runtime.wasm', bytes: 30, integrity: 'fixture-wasm', types: ['application/wasm'] },
]
const origin = 'https://veiltrace.example'

function createWorker({ failPath, wrongType, quotaPath } = {}) {
  const handlers = new Map()
  const stores = new Map()
  const network = []
  let claims = 0
  const cacheStorage = {
    async open(name) {
      if (!stores.has(name)) stores.set(name, new Map())
      const store = stores.get(name)
      return {
        match: (path) => store.get(path)?.clone(),
        put(path, response) {
          if (quotaPath === path) throw new DOMException('Storage unavailable', 'QuotaExceededError')
          store.set(path, response.clone())
        },
        delete: (path) => store.delete(path),
      }
    },
    keys: async () => [...stores.keys()],
    delete: async (name) => stores.delete(name),
  }
  runInNewContext(source, {
    OFFLINE_BUILD: { version, assets, routes: ['/', '/reports'] },
    self: {
      addEventListener: (type, handler) => handlers.set(type, handler),
      location: { origin },
      clients: { claim: async () => { claims++ } },
      skipWaiting() { throw new Error('Worker tried to interrupt an open session') },
    },
    URL,
    Response,
    caches: cacheStorage,
    async fetch(path, options) {
      network.push({ path, options })
      if (path === failPath) throw new TypeError('Network unavailable')
      const asset = assets.find((asset) => asset.path === path)
      return new Response(path, {
        headers: { 'content-type': path === wrongType ? 'text/plain' : asset.types[0] },
      })
    },
  })

  function event(type, values = {}) {
    let result
    const capture = (promise) => { result = promise }
    handlers.get(type)({ waitUntil: capture, respondWith: capture, ...values })
    return result
  }

  async function status(type = 'VEILTRACE_OFFLINE_STATUS') {
    let value
    await event('message', { data: type, ports: [{ postMessage: (data) => { value = data } }] })
    return value
  }

  function request(path, { mode = 'cors', method = 'GET', headers = {} } = {}) {
    const url = new URL(path, origin).href
    return event('fetch', { request: { url, method, mode, headers: new Headers(headers) } })
  }

  return { stores, network, event, status, request, claims: () => claims }
}

test('installs exactly the approved static assets with integrity and no credentials', async () => {
  const worker = createWorker()
  await worker.event('install')
  assert.deepEqual([...worker.stores.get(cacheName).keys()], assets.map(({ path }) => path))
  assert(worker.network.every(({ options }, index) => options.integrity === assets[index].integrity &&
    options.credentials === 'omit' && options.redirect === 'error'))
  assert.equal(worker.claims(), 0)
  const status = await worker.status()
  assert.equal(status.ready, true)
  assert.equal(status.bytes, 60)
})

for (const [failure, options] of [
  ['network failure', { failPath: '/assets/app.js' }],
  ['incorrect MIME', { wrongType: '/assets/app.js' }],
  ['quota error', { quotaPath: '/assets/app.js' }],
]) {
  test(`incomplete installation rolls back on ${failure}`, async () => {
    const worker = createWorker(options)
    await assert.rejects(worker.event('install'))
    assert.equal(worker.stores.has(cacheName), false)
  })
}

test('activation removes only obsolete VeilTrace static caches', async () => {
  const worker = createWorker()
  worker.stores.set('unrelated-cache', new Map())
  worker.stores.set('veiltrace-static-old', new Map())
  await worker.event('install')
  await worker.event('activate')
  assert.deepEqual([...worker.stores.keys()], ['unrelated-cache', cacheName])
  assert.equal(worker.claims(), 1)
})

test('serves the pinned shell for approved navigation without caching the route or query', async () => {
  const worker = createWorker()
  await worker.event('install')
  const navigation = await worker.request('/reports/?test=private-fixture', { mode: 'navigate' })
  assert.equal(await navigation.text(), '/index.html')
  assert.equal(worker.stores.get(cacheName).size, assets.length)
  assert.equal(worker.network.length, assets.length)
})

test('bypasses non-static, external, query-variant, authenticated, range and POST requests', async () => {
  const worker = createWorker()
  await worker.event('install')
  for (const [url, options] of [
    ['/api/events'], ['/unknown', { mode: 'navigate' }], ['/assets/app.js?user=fixture'],
    ['https://services.nvd.nist.gov/rest/json/cves/2.0'],
    ['/index.html', { method: 'POST' }],
    ['/index.html', { headers: { authorization: 'fixture' } }],
    ['/pyodide/runtime.wasm', { headers: { range: 'bytes=0-9' } }],
  ]) assert.equal(worker.request(url, options), undefined)
  assert.equal(worker.network.length, assets.length)
})

test('missing static asset is detected and repair adds only the missing allowlisted asset', async () => {
  const worker = createWorker()
  await worker.event('install')
  worker.stores.get(cacheName).delete('/assets/app.js')
  const status = await worker.status()
  assert.equal(status.ready, false)
  assert.equal(status.bytes, 40)
  assert.equal(await (await worker.request('/assets/app.js')).text(), '/assets/app.js')
  assert.equal(worker.stores.get(cacheName).has('/assets/app.js'), false)
  const repair = await worker.status('VEILTRACE_OFFLINE_PREPARE')
  assert.equal(repair.ready, true)
  assert.equal(worker.network.length, assets.length + 2)
})
