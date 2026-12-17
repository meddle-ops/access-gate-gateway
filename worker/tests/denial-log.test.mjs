// The denial log (FU-0034, FU-0258, D166): a refused proof leaves one line with its status and reason; with LOG_HMAC_KEY set the line also carries a keyed, truncated tag of the
// address the proof claimed, so repeated refusals of one wallet correlate, and neither the address nor the key ever reaches a log line.
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { fixture, nextIp } from './lib/fixture.mjs'
import { newWallet, proofToken } from './lib/proof.mjs'
import { rawRequest } from './lib/http.mjs'
import { sleep } from './lib/worker.mjs'

// Rate limits off (they have their own tests); ownership mode, so a wallet that holds no pass is simply refused.
const base = { RATE_LIMIT_PER_MIN: '0', GATED_PREAUTH_RATE_LIMIT_PER_MIN: '0', CHALLENGE_RATE_LIMIT_PER_MIN: '0', SINGLE_USE: 'false' }
// The key is a secret of the operator; the test uses a recognisable one so a leak is easy to see.
const KEY = 'denial-log-test-key-0123456789'

/** The tag the Worker must produce: HMAC-SHA-256 over the domain label and the normalised address, first four bytes as hex. */
const expectedTag = (address) => createHmac('sha256', KEY).update(Buffer.concat([Buffer.from('access-gate-denial-v1\0'), Buffer.from(address.toLowerCase())])).digest('hex').slice(0, 8)

/** One ownership request with a fresh proof for `w`. */
async function own(f, w) {
  const token = await proofToken({ base: f.base, wallet: w })
  return await rawRequest(f.base, { method: 'GET', path: '/v1/x', headers: { authorization: `Bearer ${token}`, 'CF-Connecting-IP': nextIp() } })
}

/** What the Worker logged since it was ready: wrangler's own start-up table lists the plain variables of a test run (a deployed key is a secret and is shown as hidden), so it is left out. */
const workerLog = (f) => f.w.logs().split('Ready on').slice(1).join('')

/** The denial lines in the Worker's log so far. */
const denials = (f) => workerLog(f).split('\n').filter((l) => l.includes('denied status='))

describe('the denial log with a key', () => {
  let f
  before(async () => { f = await fixture({ name: 'denial-keyed', logLevel: 'log', vars: { ...base, LOG_HMAC_KEY: KEY } }) })
  after(async () => { await f.close() })

  it('tags a refused wallet, the same way each time, and differently for another wallet', async () => {
    const a = newWallet()
    const b = newWallet()
    assert.equal((await own(f, a)).status, 403)
    assert.equal((await own(f, a)).status, 403)
    assert.equal((await own(f, b)).status, 403)
    await sleep(500)
    const lines = denials(f)
    assert.equal(lines.length, 3, lines.join('\n'))
    const tagOf = (l) => /claim=([0-9a-f]{8})$/.exec(l.trim())?.[1]
    assert.equal(tagOf(lines[0]), expectedTag(a.address))
    assert.equal(tagOf(lines[1]), tagOf(lines[0]))
    assert.equal(tagOf(lines[2]), expectedTag(b.address))
    assert.notEqual(tagOf(lines[2]), tagOf(lines[0]))
  })

  it('never writes an address, a proof or the key to any log line', async () => {
    const w = newWallet()
    await own(f, w)
    await sleep(500)
    const log = workerLog(f)
    const hex = w.address.replace(/^0x/, '')
    assert.ok(!log.includes(hex), 'the address is in the log')
    assert.ok(!log.includes(KEY), 'the key is in the log')
    assert.ok(!/authorization|bearer/i.test(denials(f).join('\n')))
  })

  it('a request with no proof is refused without a tag (nothing was claimed)', async () => {
    const before = denials(f).length
    const r = await rawRequest(f.base, { method: 'GET', path: '/v1/x', headers: { 'CF-Connecting-IP': nextIp() } })
    assert.equal(r.status, 401)
    await sleep(500)
    const added = denials(f).slice(before)
    assert.equal(added.length, 1)
    assert.ok(!added[0].includes('claim='), added[0])
  })
})

describe('the denial log without a key', () => {
  let f
  before(async () => { f = await fixture({ name: 'denial-plain', logLevel: 'log', vars: base }) })
  after(async () => { await f.close() })

  it('still logs the status and reason, and no tag', async () => {
    await own(f, newWallet())
    await sleep(500)
    const lines = denials(f)
    assert.equal(lines.length, 1)
    assert.match(lines[0], /denied status=403 reason="address does not hold the required access NFT"/)
    assert.ok(!lines[0].includes('claim='))
  })
})

describe('a key that is too short', () => {
  it('fails closed with a misconfiguration answer that does not repeat the key', async () => {
    const short = 'too-short'
    const f = await fixture({ name: 'denial-short', logLevel: 'log', vars: { ...base, LOG_HMAC_KEY: short } })
    try {
      const r = await f.call('GET', '/v1/x')
      assert.equal(r.status, 500)
      await sleep(300)
      assert.ok(!workerLog(f).includes(short))
    } finally { await f.close() }
  })
})
