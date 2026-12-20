const { test } = require('node:test')
const assert = require('node:assert/strict')
const overview = import('../src/overview.js')

test('chain status requires an explicit positive result', async () => {
  const { chainState } = await overview
  assert.equal(chainState({ chain_integrity_verified: true }), 'verified')
  assert.equal(chainState({ chain_integrity_verified: false }), 'attention')
  assert.equal(chainState(null), 'locked')
  for (const value of [undefined, {}, { valid: true }, { chain_integrity_verified: 'true' }]) {
    assert.equal(chainState(value), 'unknown')
  }
})

for (const key of ['blocked', 'divergent']) {
  test(key + ' uses the named array and indicates more pages', async () => {
    const { pageCount } = await overview
    assert.equal(pageCount({ [key]: [], next_cursor: null }, key), '0')
    assert.equal(pageCount({ [key]: [{}, {}], next_cursor: null }, key), '2')
    assert.equal(pageCount({ [key]: [{}, {}], next_cursor: '42' }, key), '2+')
    assert.equal(pageCount({ records: [], next_cursor: null }, key), '—')
    assert.equal(pageCount({ [key]: [] }, key), '—')
    assert.equal(pageCount(null, key), '—')
  })
}

test('readiness is separate from liveness', async () => {
  const { loadOverview } = await overview
  const paths = []
  const output = await loadOverview(async path => {
    paths.push(path)
    return { status: path === '/health' ? 'healthy' : 'not_ready' }
  })
  assert.equal(output.state, 'not ready')
  assert.deepEqual(paths, ['/health', '/ready'])
})

test('one unavailable panel preserves other results', async () => {
  const { loadOverview, pageCount, chainState } = await overview
  const output = await loadOverview(async path => {
    if (path === '/health') return { status: 'healthy' }
    if (path === '/ready') return { status: 'ready' }
    if (path === '/v1/verify') throw new Error('Unavailable')
    if (path === '/v1/blocked') return { blocked: [{}], next_cursor: null }
    return null
  })
  assert.equal(output.state, 'partial')
  assert.equal(pageCount(output.snapshot.blocked, 'blocked'), '1')
  assert.equal(chainState(output.snapshot.verification), 'unknown')
  assert.match(output.error, /verification/)
})

test('a healthy connection can have restricted panels', async () => {
  const { loadOverview, chainState } = await overview
  const output = await loadOverview(async (path, optional) => {
    if (optional) return null
    return { status: path === '/health' ? 'healthy' : 'ready' }
  })
  assert.equal(output.state, 'ready')
  assert.equal(chainState(output.snapshot.verification), 'locked')
})

test('malformed panels remain unknown while valid responses are usable', async () => {
  const { loadOverview, chainState, pageCount } = await overview
  const data = {
    '/health': { status: 'healthy' },
    '/ready': { status: 'ready' },
    '/v1/runtime': { composition: { policy: null } },
    '/v1/blocked': { blocked: [], next_cursor: null },
    '/v1/divergent': { divergent: [] },
    '/v1/verify': { valid: true },
    '/v1/ops/summary': { metrics: { total_decisions: {} } },
  }
  const result = await loadOverview(async path => data[path])
  assert.equal(result.state, 'partial')
  assert.equal(chainState(result.snapshot.verification), 'unknown')
  assert.equal(pageCount(result.snapshot.blocked, 'blocked'), '0')
  assert.equal(result.snapshot.runtime, undefined)
  assert.equal(result.snapshot.ops, undefined)
  assert.equal(result.snapshot.divergent, undefined)
})

test('a negative integrity result is a completed check that needs attention', async () => {
  const { loadOverview, chainState } = await overview
  const data = {
    '/health': { status: 'healthy' },
    '/ready': { status: 'ready' },
    '/v1/runtime': { composition: {} },
    '/v1/blocked': { blocked: [{}], next_cursor: '2' },
    '/v1/divergent': { divergent: [], next_cursor: null },
    '/v1/verify': { chain_integrity_verified: false },
    '/v1/ops/summary': { metrics: { total_decisions: 0 } },
  }
  const result = await loadOverview(async path => data[path])
  assert.equal(result.state, 'ready')
  assert.equal(chainState(result.snapshot.verification), 'attention')
})

test('runtime supports status manifests and explicit enabled flags', async () => {
  const { controlStatus, loadOverview } = await overview
  const composition = {
    policy: { status: 'attached', detail: 'available' },
    transaction_reservation: { enabled: true, operations: [], note: 'configured' },
    fact_sources: { enabled: false, operations: {} },
    decide_limits: { enabled: false, operations: {} },
  }
  const { state, snapshot } = await loadOverview(async (path, optional) => {
    if (path === '/v1/runtime') return { composition }
    if (optional) return null
    return { status: path === '/health' ? 'healthy' : 'ready' }
  })
  assert.equal(state, 'ready')
  assert.deepEqual(Object.values(snapshot.runtime.composition).map(controlStatus),
    ['attached', 'enabled', 'disabled', 'disabled'])
  assert.equal(controlStatus({ enabled: 'false' }), undefined)
  assert.equal(controlStatus({}), undefined)
})
