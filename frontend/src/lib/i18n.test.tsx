import { act, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { beforeEach, describe, expect, it } from 'vitest'
import { ApiError } from './api'
import { I18nProvider, fill, parseDate, useI18n } from './i18n'
import { S } from './strings'

const holes = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()
const SAME = new Set(['language', 'nat', 't_nat', 't_vpn', 'd_nat'])

describe('strings', () => {
  it.each(Object.entries(S))('%s is complete in both languages', (key, [en, ar]) => {
    expect(en.trim()).not.toBe('')
    expect(ar.trim()).not.toBe('')
    expect(holes(ar)).toEqual(holes(en))
    if (!SAME.has(key)) { expect(ar).toMatch(/[\u0600-\u06FF]/); expect(en).not.toMatch(/[\u0600-\u06FF]/) }
  })
})

describe('I18nProvider', () => {
  beforeEach(() => localStorage.clear())
  function Probe() {
    const { t, setLang, err, setTerms, term, num } = useI18n()
    const [v, setV] = useState('')
    return <div><p data-testid="t">{t('findings')}</p><p data-testid="e">{err(new ApiError(404, 'not_found'))}</p><p data-testid="u">{err(new ApiError(500, 'something_new'))}</p><p data-testid="n">{num(12345)}</p><p data-testid="term">{term('zz')}</p>
      <input aria-label="v" value={v} onChange={(e) => setV(e.target.value)} /><button onClick={() => setLang('en')}>en</button><button onClick={() => setTerms({ zz: ['Zed', 'زد'] })}>terms</button></div>
  }
  it('starts in Arabic, right to left', () => {
    render(<I18nProvider><Probe /></I18nProvider>)
    expect(document.documentElement.dir).toBe('rtl')
    expect(screen.getByTestId('t').textContent).toBe('النتائج')
  })
  it('switches direction and texts without losing what was typed', () => {
    render(<I18nProvider><Probe /></I18nProvider>)
    fireEvent.change(screen.getByLabelText('v'), { target: { value: 'tcp/443' } })
    fireEvent.click(screen.getByText('en'))
    expect(document.documentElement.dir).toBe('ltr')
    expect(document.documentElement.lang).toBe('en')
    expect(screen.getByTestId('t').textContent).toBe('Findings')
    expect((screen.getByLabelText('v') as HTMLInputElement).value).toBe('tcp/443')
    expect(localStorage.getItem('lang')).toBe('en')
  })
  it('explains known errors and falls back for unknown ones', () => {
    render(<I18nProvider><Probe /></I18nProvider>)
    expect(screen.getByTestId('e').textContent).toBe(S.e_not_found[1])
    expect(screen.getByTestId('u').textContent).toBe(S.e_internal_error[1])
  })
  it('uses server terms and shows the code when a term is missing', () => {
    render(<I18nProvider><Probe /></I18nProvider>)
    expect(screen.getByTestId('term').textContent).toBe('zz')
    act(() => fireEvent.click(screen.getByText('terms')))
    expect(screen.getByTestId('term').textContent).toBe('زد')
    expect(screen.getByTestId('n').textContent).toBe('12,345')
  })
})

it('isolates inserted values and leaves unknown placeholders alone', () => {
  expect(fill('a {x} b {y}', { x: 'wan1' })).toBe('a \u2068wan1\u2069 b {y}')
})
it('reads server times as UTC', () => {
  expect(parseDate('2026-01-02T03:04:05').toISOString()).toBe('2026-01-02T03:04:05.000Z')
  expect(parseDate('2026-01-02T03:04:05+00:00').toISOString()).toBe('2026-01-02T03:04:05.000Z')
})
