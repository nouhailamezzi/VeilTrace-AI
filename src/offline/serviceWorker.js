/* global OFFLINE_BUILD */
const CACHE_PREFIX = 'veiltrace-static-'
const CACHE_NAME = CACHE_PREFIX + OFFLINE_BUILD.version
const assets = new Map(OFFLINE_BUILD.assets.map((entry) => [entry.path, entry]))
let preparation

async function inspectCache() {
  const cache = await caches.open(CACHE_NAME)
  const available = await Promise.all(OFFLINE_BUILD.assets.map(async (asset) => ({
    asset,
    present: Boolean(await cache.match(asset.path)),
  })))
  return {
    ready: available.every(({ present }) => present),
    count: available.filter(({ present }) => present).length,
    total: available.length,
    bytes: available.reduce((total, { asset, present }) => total + (present ? asset.bytes : 0), 0),
  }
}

async function fetchVerified(asset) {
  const response = await fetch(asset.path, {
    cache: 'reload',
    credentials: 'omit',
    redirect: 'error',
    integrity: asset.integrity,
  })
  const actualType = response.headers.get('content-type')?.split(';')[0].trim()
  if (!response.ok || !asset.types.includes(actualType)) {
    throw new Error('Static asset unavailable or served with an incompatible content type.')
  }
  return response
}

async function cacheAssets() {
  const cache = await caches.open(CACHE_NAME)
  const added = []
  try {
    for (const asset of OFFLINE_BUILD.assets) {
      if (await cache.match(asset.path)) continue
      await cache.put(asset.path, await fetchVerified(asset))
      added.push(asset.path)
    }
    return inspectCache()
  } catch (error) {
    await Promise.all(added.map((path) => cache.delete(path)))
    throw error
  }
}

function prepareAssets() {
  if (!preparation) {
    preparation = cacheAssets().finally(() => { preparation = null })
  }
  return preparation
}

self.addEventListener('install', (event) => {
  // The default waiting phase keeps an update from interrupting open sessions.
  event.waitUntil(prepareAssets().catch(async (error) => {
    await caches.delete(CACHE_NAME)
    throw error
  }))
})

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith(CACHE_PREFIX) && name !== CACHE_NAME) await caches.delete(name)
    }
    await self.clients.claim()
  })())
})

self.addEventListener('message', (event) => {
  const port = event.ports[0]
  if (!port || !['VEILTRACE_OFFLINE_STATUS', 'VEILTRACE_OFFLINE_PREPARE'].includes(event.data)) return
  event.waitUntil((async () => {
    try {
      const status = await (event.data === 'VEILTRACE_OFFLINE_PREPARE' ? prepareAssets() : inspectCache())
      port.postMessage(status)
    } catch {
      port.postMessage({ failed: true })
    }
  })())
})

self.addEventListener('fetch', (event) => {
  const { request } = event
  if (request.method !== 'GET' || request.headers.has('authorization') || request.headers.has('range')) return
  const url = new URL(request.url)
  if (url.origin !== self.location.origin) return
  const route = url.pathname.replace(/\/$/, '') || '/'
  const path = request.mode === 'navigate' && OFFLINE_BUILD.routes.includes(route)
    ? '/index.html'
    : !url.search && assets.has(url.pathname) ? url.pathname : null
  if (!path) return
  event.respondWith((async () => {
    const cached = await (await caches.open(CACHE_NAME)).match(path)
    if (cached) return cached
    try {
      // A verified network read can recover the UI for explicit repair.
      // Integrity pins the response to this worker's build.
      return await fetchVerified(assets.get(path))
    } catch {
      return new Response('An offline resource is missing. Reconnect to repair offline preparation.', {
        status: 503,
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      })
    }
  })())
})
