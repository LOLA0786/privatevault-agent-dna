// These are page sizes in the caller's scope. A cursor means there is more.
export function pageCount(page, key) {
  if (!Array.isArray(page?.[key])) return '—'
  const size = page[key].length
  if (page.next_cursor === null) return String(size)
  if (typeof page.next_cursor === 'string' && page.next_cursor.length > 0) {
    return String(size) + '+'
  }
  return '—'
}

// Only the integrity result belongs here. Signatures and completeness are separate.
export function chainState(verification) {
  if (verification === null) return 'locked'
  if (verification?.chain_integrity_verified === true) return 'verified'
  if (verification?.chain_integrity_verified === false) return 'attention'
  return 'unknown'
}

// Some manifests report attachment, others carry an enabled flag and a note.
export function controlStatus(item) {
  if (typeof item?.status === 'string' && item.status.trim()) return item.status
  if (typeof item?.enabled === 'boolean') return item.enabled ? 'enabled' : 'disabled'
  return undefined
}

function validPanel(key, value) {
  if (value === null) return true // A restricted response, normalized by get().
  if (key === 'verification') return typeof value?.chain_integrity_verified === 'boolean'
  if (key === 'blocked' || key === 'divergent') return pageCount(value, key) !== '—'
  if (key === 'ops') {
    const count = value?.metrics?.total_decisions
    return Number.isSafeInteger(count) && count >= 0
  }
  const controls = value?.composition
  return controls !== null && typeof controls === 'object' && !Array.isArray(controls)
    && Object.values(controls).every(item =>
      controlStatus(item) !== undefined
      && (item.detail == null || typeof item.detail === 'string')
      && (item.note == null || typeof item.note === 'string')
    )
}

export async function loadOverview(get) {
  const health = await get('/health')
  if (health?.status !== 'healthy') throw new Error('Unexpected health response')
  const ready = await get('/ready')
  if (ready?.status !== 'ready') {
    return { state: 'not ready', snapshot: { health, ready }, error: 'Runtime is not ready' }
  }

  const panels = {
    runtime: '/v1/runtime',
    blocked: '/v1/blocked',
    divergent: '/v1/divergent',
    verification: '/v1/verify',
    ops: '/v1/ops/summary',
  }
  const keys = Object.keys(panels)
  const results = await Promise.allSettled(keys.map(key => get(panels[key], true)))
  const snapshot = { health, ready }
  const missing = []
  results.forEach((result, index) => {
    const key = keys[index]
    if (result.status === 'fulfilled' && validPanel(key, result.value)) snapshot[key] = result.value
    else missing.push(key)
  })
  return {
    state: missing.length ? 'partial' : 'ready',
    snapshot,
    error: missing.length ? 'Unavailable panels: ' + missing.join(', ') : '',
  }
}
