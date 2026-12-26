import { useEffect, useMemo, useState } from 'react'
import { chainState, controlStatus, loadOverview, pageCount } from './overview.js'
import './App.css'

const defaultEndpoint = import.meta.env.VITE_PV_API_URL ?? ''

function StatusPill({ state }) {
  return <span className={`status status--${state.replaceAll(' ', '-')}`}>{state}</span>
}

function Metric({ label, value, hint }) {
  return (
    <article className="metric">
      <p>{label}</p>
      <strong>{value}</strong>
      <span>{hint}</span>
    </article>
  )
}

function App() {
  const [endpoint, setEndpoint] = useState(defaultEndpoint)
  const [apiKey, setApiKey] = useState('')
  const [snapshot, setSnapshot] = useState(null)
  const [state, setState] = useState('checking')
  const [error, setError] = useState('')
  const [connection, setConnection] = useState({ endpoint, apiKey })

  function editConnection() {
    setConnection(null)
    setSnapshot(null)
    setState('edited')
    setError('')
  }

  function refresh() {
    setSnapshot(null)
    setState('checking')
    setError('')
    setConnection({ endpoint, apiKey })
  }

  useEffect(() => {
    if (!connection) return
    const { endpoint, apiKey } = connection
    const controller = new AbortController()
    const { signal } = controller
    const get = async (path, optional = false) => {
      const response = await fetch(`${endpoint.replace(/\/$/, '')}${path}`, {
        headers: apiKey ? { 'X-API-Key': apiKey } : {},
        signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
      })
      if (path === '/ready' && response.status === 503) return { status: 'not_ready' }
      if (!response.ok) {
        if (optional && [401, 403].includes(response.status)) return null
        throw new Error(`${path} returned HTTP ${response.status}`)
      }
      const body = await response.json()
      if (body === null) throw new Error(`${path} returned no data`)
      return body
    }

    async function load() {
      try {
        const result = await loadOverview(get)
        if (signal.aborted) return
        setSnapshot(result.snapshot)
        setState(result.state)
        setError(result.error)
      } catch (cause) {
        if (signal.aborted) return
        setState('unavailable')
        setError(cause instanceof Error ? cause.message : 'Connection failed')
      }
    }
    void load()
    return () => controller.abort()
  }, [connection])

  const composition = useMemo(
    () => Object.entries(snapshot?.runtime?.composition ?? {}).map(([name, item]) => ({
      name,
      status: controlStatus(item),
      detail: item.detail ?? item.note,
    })),
    [snapshot],
  )
  const active = composition.filter(({ status }) => status === 'attached' || status === 'enabled').length
  const blocked = pageCount(snapshot?.blocked, 'blocked')
  const divergent = pageCount(snapshot?.divergent, 'divergent')
  const integrity = chainState(snapshot?.verification)

  return (
    <main>
      <header className="topbar">
        <a className="brand" href="#overview" aria-label="PrivateVault home">
          <span className="brand__mark">PV</span>
          <span>
            <b>PrivateVault</b>
            <small>Agent Security Console</small>
          </span>
        </a>
        <div className="topbar__status">
          <StatusPill state={state} />
          <button type="button" onClick={refresh}>Refresh</button>
        </div>
      </header>

      <section className="hero" id="overview">
        <div>
          <p className="eyebrow">Decision security platform · v0.6.2</p>
          <h1>Control the action.<br />Prove the decision.</h1>
          <p className="lede">
            Multi-agent dual-control on every decide with a shared execution id,
            loop discovery at authorize, readiness and Prometheus metrics, and
            independently verifiable audit export. Single-tenant self-hosted.
          </p>
        </div>
        <div className="connection" aria-label="Runtime connection">
          <label>
            Runtime URL
            <input
              value={endpoint}
              onChange={(event) => {
                setEndpoint(event.target.value)
                setApiKey('')
                editConnection()
              }}
              placeholder="Same origin"
            />
          </label>
          <label>
            API key <span>kept in memory only</span>
            <input
              type="password"
              value={apiKey}
              onChange={(event) => {
                setApiKey(event.target.value)
                editConnection()
              }}
              placeholder="Required for operator data"
              autoComplete="off"
            />
          </label>
          {!connection && <p role="status">Select Refresh to use these settings.</p>}
          {error && <p role="status" className="connection__error">{error}</p>}
        </div>
      </section>

      <section className="metrics" aria-label="Runtime summary">
        <Metric label="Runtime" value={state} hint={snapshot?.ready?.auth_enabled ? 'Auth on' : 'Readiness boundary'} />
        <Metric label="Active controls" value={composition.length ? `${active}/${composition.length}` : '—'} hint="Attached or enabled" />
        <Metric
          label="Decisions"
          value={snapshot?.ops?.metrics?.total_decisions ?? '—'}
          hint="Ops summary"
        />
        <Metric label="Blocked actions" value={blocked} hint="In scope, + means more" />
        <Metric label="Divergence" value={divergent} hint="In scope, + means more" />
        <Metric label="Audit chain" value={integrity} hint="Chain integrity only" />
      </section>

      <section className="panel-grid">
        <article className="panel panel--wide">
          <div className="panel__heading">
            <div>
              <p className="eyebrow">Enforcement plane</p>
              <h2>Runtime composition</h2>
            </div>
            <span>{apiKey ? 'operator scope requested' : 'add a key to inspect'}</span>
          </div>
          {composition.length ? (
            <div className="control-list">
              {composition.map(({ name, status, detail }) => (
                <div className="control" key={name}>
                  <span className={`control__dot control__dot--${status}`} />
                  <b>{name.replaceAll('_', ' ')}</b>
                  <span className={`control__state control__state--${status}`}>{status}</span>
                  <p>{detail}</p>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty">
              Runtime health is public; composition requires a full-scope API key.
            </div>
          )}
        </article>

        <article className="panel panel--loop">
          <p className="eyebrow">Offline experimentation</p>
          <h2>Discovery Loop</h2>
          <p>
            Sealed decisions become replayed, evidence-linked policy proposals.
            The enforcement plane stays unchanged.
          </p>
          <ol>
            <li><span>01</span>Mine sealed evidence <b>PROPOSE</b></li>
            <li><span>02</span>Replay history + attacks <b>RUN</b></li>
            <li><span>03</span>Gate + structural probes <b>EVALUATE</b></li>
            <li><span>04</span>Human-reviewed policy PR <b>ITERATE</b></li>
          </ol>
          <code>pv discover run --history-db decisions.db</code>
        </article>

        <article className="panel panel--principles">
          <p className="eyebrow">Boundary guarantees</p>
          <h2>What cannot authorize execution</h2>
          <ul>
            <li>Model output or framework callbacks</li>
            <li>Missing or unverifiable evidence</li>
            <li>Reused or expired authorization</li>
            <li>A REVIEW or BLOCK verdict</li>
          </ul>
          <p className="fineprint">
            Complete mediation still depends on routing every external effect
            through the runtime. Read the repository non-claims before deployment.
          </p>
        </article>
      </section>

      <footer>
        <span>PrivateVault Agent DNA</span>
        <span>Fail closed · Verify independently · Minimize authority</span>
      </footer>
    </main>
  )
}

export default App
