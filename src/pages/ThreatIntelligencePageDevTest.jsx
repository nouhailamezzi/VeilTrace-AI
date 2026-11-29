import { act, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { createThreatIntelligenceService, NVD_CVE_ENDPOINT } from '../ai/threatIntelligence'
import ThreatIntelligencePage from './ThreatIntelligencePage'

const CVE = 'CVE-2099-9999'
const MISSING = 'CVE-2099-9998'
const NOW = '2026-11-29T09:00:00.000Z'
const hostileText = '<img src=x onerror="window.__veiltraceXss = true"> synthetic description'
const reference = 'https://example.com/advisory'
const exactUrl = `${NVD_CVE_ENDPOINT}?cveId=${CVE}`

export function Harness({ service }) {
  const [history, setHistory] = useState([])
  return <ThreatIntelligencePage service={service} history={history} setHistory={setHistory} />
}

async function runThreatIntelligencePageChecks() {
  const checks = []
  const host = document.createElement('div')
  document.body.append(host)
  let root
  let status = 200
  const calls = []
  let timeoutMode = false
  let timeoutMs = 30
  let missing = false
  let networkFailure = false
  let deferredResponse
  const previousAct = globalThis.IS_REACT_ACT_ENVIRONMENT
  const onlineProperty = Object.getOwnPropertyDescriptor(navigator, 'onLine')
  globalThis.IS_REACT_ACT_ENVIRONMENT = true
  Object.defineProperty(navigator, 'onLine', { configurable: true, value: true })

  const service = createThreatIntelligenceService({
    now: () => Date.parse(NOW),
    maxRequestsPerWindow: 25,
    fetchImpl: async (url, options) => {
      calls.push({ url, options })
      if (networkFailure) throw new TypeError('Fixture network failure')
      if (timeoutMode) return new Promise((resolve) => { deferredResponse = resolve })
      const id = new URL(url).searchParams.get('cveId')
      const record = id === MISSING ? { id } : {
        id,
        descriptions: [{ lang: 'en', value: hostileText }],
        metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 8.1, baseSeverity: 'HIGH' } }] },
        published: '2025-01-05T09:00:00.000Z',
        lastModified: '2026-01-05T09:00:00.000Z',
        references: [{ url: reference }, { url: 'javascript:alert(1)' }, { url: 'data:text/html,test' }],
      }
      return {
        ok: status === 200,
        status,
        headers: new Headers(status === 429 ? { 'Retry-After': '42' } : {}),
        async json() {
          return { vulnerabilities: missing ? [] : [{ cve: record }] }
        },
      }
    },
  })
  const viewService = {
    ...service,
    lookupCve: (input, options) => service.lookupCve(input, { ...options, timeoutMs: timeoutMode ? timeoutMs : 1000 }),
  }

  const record = (name, passed) => checks.push({ name, passed: Boolean(passed) })
  const text = () => host.textContent
  const input = () => host.querySelector('#intel-cve')
  const dialog = () => host.querySelector('dialog[open]')
  const dataValue = (name) => [...host.querySelectorAll('dt')].find((term) => term.textContent === name)?.nextElementSibling?.textContent
  const button = (name, container = host) => [...container.querySelectorAll('button')].find((node) => node.textContent.trim() === name)
  const click = (node) => act(async () => node.click())

  async function mount(state) {
    if (root) await act(async () => root.unmount())
    root = createRoot(host)
    await act(async () => root.render(
      <MemoryRouter initialEntries={[{ pathname: '/threat-intelligence', state }]}>
        <Harness service={viewService} />
      </MemoryRouter>,
    ))
  }

  async function search(value) {
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input(), value)
      input().dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => host.querySelector('form').requestSubmit())
  }

  async function approve() {
    await click(dialog().querySelector('input'))
    await click(button('Approve NVD lookup', dialog()))
  }

  async function connectivity(online) {
    await act(async () => {
      Object.defineProperty(navigator, 'onLine', { configurable: true, value: online })
      window.dispatchEvent(new Event(online ? 'online' : 'offline'))
    })
  }

  try {
    await mount({ incidentDescription: `Unstructured mention of ${CVE}` })
    record('initial empty state and real zero statistics', text().includes('No vulnerability selected') && dataValue('CVEs') === '0')
    record('incident prose is not interpreted as a CVE association', input().value === '' && calls.length === 0)
    await search('CVE-bad')
    record('invalid input is announced without approval or network access',
      input().getAttribute('aria-invalid') === 'true' && host.querySelector('[role="alert"]') && !dialog() && calls.length === 0)

    await mount({ cveId: CVE })
    record('explicit report reference only prefills on navigation', input().value === CVE && !dialog() && calls.length === 0)
    await search(' cve-2099-9999 ')
    record('valid input normalizes and opens approval', input().value === CVE && dialog() && calls.length === 0)
    record('exact NVD URL, destination, purpose and CVE are previewed',
      dialog().querySelector('code').textContent === `GET ${exactUrl}` &&
      dataValue('Public CVE identifier') === CVE &&
      dataValue('Destination') === 'NIST National Vulnerability Database' &&
      dataValue('Purpose').includes('public vulnerability record') &&
      dialog().textContent.includes('No raw logs or incident details'))
    record('consent begins unchecked and approval is disabled', !dialog().querySelector('input').checked && button('Approve NVD lookup', dialog()).disabled)
    await click(button('Cancel', dialog()))
    record('denied consent makes no request', !dialog() && calls.length === 0 && text().includes('Lookup declined'))
    await search(CVE)
    await approve()
    record('approved lookup makes one exact public GET', calls.length === 1 && calls[0].url === exactUrl &&
      calls[0].options.method === 'GET' && calls[0].options.credentials === 'omit' &&
      calls[0].options.redirect === 'error' && calls[0].options.referrerPolicy === 'no-referrer')
    record('mocked response is displayed with explicit simulated provenance',
      host.querySelector('article h2')?.textContent === CVE && text().includes('Simulated NVD response') && !text().includes('Live NVD'))
    record('CVSS score, version, severity and statistics reflect the result',
      dataValue('CVSS score') === '8.1' && dataValue('CVSS version') === '3.1' &&
      dataValue('Severity') === 'HIGH' && host.querySelector('.severity-high') &&
      dataValue('CVEs') === '1' && dataValue('Scored') === '1' && dataValue('High or critical') === '1')
    record('external description is plain text and unsafe references are omitted',
      text().includes(hostileText) && !host.querySelector('article img') &&
      host.querySelectorAll('article a').length === 1 && host.querySelector('article a').href === reference)

    await search(CVE)
    record('fresh cache result retains retrieval time and does not ask for approval or refetch',
      dataValue('Retrieved') === NOW && text().includes('Local cache') && !dialog() && calls.length === 1)
    await connectivity(false)
    await search(CVE)
    record('offline cache hit preserves source and timestamp without network access',
      text().includes('Offline') && text().includes('Local cache') && dataValue('Retrieved') === NOW && calls.length === 1)
    await search(MISSING)
    record('offline cache miss states what is unavailable without approval or fetch',
      text().includes('No fresh cached record') && !dialog() && calls.length === 1)

    await connectivity(true)
    await search(MISSING)
    await approve()
    record('missing optional fields explicitly indicate unavailable',
      ['CVSS score', 'CVSS version', 'Severity', 'Published', 'Last modified'].every((field) => dataValue(field) === 'Unavailable') &&
      host.querySelector('article').textContent.match(/Unavailable/g)?.length === 7)

    status = 429
    await search('CVE-2099-1234')
    await approve()
    record('HTTP 429 displays retry delay without retrying', /HTTP 429.*42 seconds/.test(text()) && calls.length === 3)

    for (const failure of [500, 503]) {
      const before = calls.length
      status = failure
      await search('CVE-2099-1234')
      await approve()
      record(`HTTP ${failure} announces service unavailable without retrying`,
        /service is currently unavailable/i.test(text()) && text().includes(`HTTP ${failure}`) && calls.length === before + 1)
    }

    status = 200
    missing = true
    await search('CVE-2099-1234')
    await approve()
    record('unmatched CVE is announced as not found', text().includes('no matching vulnerability'))
    missing = false
    networkFailure = true
    await search('CVE-2099-1234')
    await approve()
    record('network failure is announced', text().includes('NVD could not be reached'))
    networkFailure = false

    timeoutMode = true
    await search('CVE-2099-1234')
    await approve()
    record('pending approved lookup announces loading', text().includes('Looking up the CVE'))
    await act(async () => new Promise((resolve) => setTimeout(resolve, 45)))
    record('request timeout is announced and loading clears', text().includes('timed out') && !button('Cancel lookup'))
    deferredResponse?.(new Response('{}'))
    timeoutMs = 1000
    await search('CVE-2099-1234')
    await approve()
    await click(button('Cancel lookup'))
    record('pending cancellation aborts transport and clears loading', calls.at(-1).options.signal.aborted && text().includes('Lookup cancelled'))
    deferredResponse?.(new Response('{}'))
  } catch (error) {
    record(error.message, false)
  } finally {
    if (root) await act(async () => root.unmount())
    host.remove()
    if (onlineProperty) Object.defineProperty(navigator, 'onLine', onlineProperty)
    else delete navigator.onLine
    globalThis.IS_REACT_ACT_ENVIRONMENT = previousAct
  }
  return { ok: checks.every(({ passed }) => passed), checks }
}

if (import.meta.env.DEV && !import.meta.env.PROD) {
  window.__veiltraceThreatIntelligencePageTest = runThreatIntelligencePageChecks
}
