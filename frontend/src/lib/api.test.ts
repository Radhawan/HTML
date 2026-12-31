import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, get, onSessionLost, query, send, setCsrf } from './api'

const reply = (status: number, body: unknown) => vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }))
afterEach(() => vi.unstubAllGlobals())

describe('api client', () => {
  it('sends the CSRF token with every change but not with reads', async () => {
    const f = reply(200, { ok: 1 }); vi.stubGlobal('fetch', f); setCsrf('tok')
    await get('/x'); await send('POST', '/x', { a: 1 })
    const calls = f.mock.calls as unknown as [string, RequestInit][]
    expect((calls[0][1].headers as Record<string, string>)['x-csrf-token']).toBeUndefined()
    expect((calls[1][1].headers as Record<string, string>)['x-csrf-token']).toBe('tok')
    expect(calls[1][1].credentials).toBe('same-origin')
  })
  it('turns error replies into codes', async () => {
    vi.stubGlobal('fetch', reply(422, { detail: { code: 'invalid_rule', detail: 'when.log' } }))
    await expect(get('/x')).rejects.toMatchObject({ status: 422, code: 'invalid_rule', detail: 'when.log' })
  })
  it('reports a lost connection', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('failed') }))
    await expect(get('/x')).rejects.toBeInstanceOf(ApiError)
    await expect(get('/x')).rejects.toMatchObject({ code: 'network_error' })
  })
  it('announces an expired session', async () => {
    const lost = vi.fn(); onSessionLost(lost); vi.stubGlobal('fetch', reply(401, { detail: { code: 'not_authenticated' } }))
    await expect(get('/x')).rejects.toMatchObject({ status: 401 })
    expect(lost).toHaveBeenCalledWith('not_authenticated')
  })
  it('builds repeated and encoded query parameters', () => {
    expect(query({ severity: ['critical', 'high'], q: 'a&b', zone: '', x: undefined })).toBe('?severity=critical&severity=high&q=a%26b')
    expect(query({ a: '' })).toBe('')
  })
})
