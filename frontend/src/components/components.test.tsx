import { fireEvent, render, screen, within } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Brick, SevRow } from '../lib/api'
import { I18nProvider } from '../lib/i18n'
import { SevBars, Wall } from './charts'
import { Setting, Tech, entry } from './Tech'
import { CodeList, Severity, Snippet } from './ui'

const show = (n: ReactNode) => render(<I18nProvider>{n}</I18nProvider>)
beforeEach(() => localStorage.setItem('lang', 'en'))
const brick = (o: Partial<Brick>): Brick => ({ from: '1', to: '1', name: '', key: 'k1', count: 1, severity: null, disabled: false, allow: true, ...o })

describe('wall', () => {
  it('draws one labelled brick per entry in order and reports the choice', () => {
    const pick = vi.fn()
    show(<Wall bricks={[brick({ from: '7', key: 'a', name: 'Allow-Any', severity: 'critical' }), brick({ from: '8', to: '12', key: 'b', count: 5 }), brick({ from: '13', key: 'c', disabled: true })]} onPick={pick} />)
    const b = screen.getAllByRole('button')
    expect(b).toHaveLength(3)
    expect(b[0].getAttribute('aria-label')).toContain('Allow-Any')
    expect(b[1].getAttribute('aria-label')).toMatch(/Rules .*8.* to .*12.*No open finding/)
    expect(b[2].getAttribute('aria-label')).toContain('Disabled')
    fireEvent.click(b[1])
    expect(pick).toHaveBeenCalledWith(expect.objectContaining({ key: 'b' }))
  })
})
describe('severity bars', () => {
  const rows: (SevRow & { zone: string })[] = [{ zone: 'wan1', critical: 1, high: 2, medium: 0, low: 0, info: 0, total: 3 }]
  it('offers the same numbers as a table', () => {
    show(<SevBars rows={rows} head="Zone" name={(r) => r.zone} />)
    expect(screen.getByRole('img').getAttribute('aria-label')).toBe('wan1: critical 1, high 2')
    fireEvent.click(screen.getByText('Show as table'))
    const cells = within(screen.getAllByRole('row')[1]).getAllByRole('cell').map((c) => c.textContent)
    expect(cells).toEqual(['wan1', '1', '2', '', '', '', '3'])
  })
})
describe('untrusted text', () => {
  const evil = '<img src=x onerror=alert(1)>'
  it('is shown as text, never as markup', () => {
    const { container } = show(<><Snippet text={evil} first={3} /><CodeList items={[evil]} /><Tech v={{ comment: evil }} /></>)
    expect(container.querySelector('img')).toBeNull()
    expect(container.textContent).toContain(evil)
  })
  it('stays left to right in Arabic', () => {
    localStorage.setItem('lang', 'ar')
    const { container } = show(<CodeList items={['10.0.0.0/8']} />)
    expect(container.querySelector('bdi')?.getAttribute('dir')).toBe('ltr')
  })
})
describe('technical values', () => {
  it('formats services', () => {
    expect(entry({ proto: 6, dst: [443, 443] })).toBe('tcp/443')
    expect(entry({ proto: 17, dst: [500, 600] })).toBe('udp/500-600')
    expect(entry({ proto: null })).toBe('any')
    expect(entry({ proto: 1, icmp_type: 8 })).toBe('icmp type 8')
    expect(entry({ proto: 99 })).toBe('proto 99')
  })
  it('distinguishes empty, yes and no', () => {
    show(<><p data-testid="a"><Tech v={[]} /></p><p data-testid="b"><Tech v={true} /></p><p data-testid="c"><Tech v={0} /></p></>)
    expect(screen.getByTestId('a').textContent).toBe('empty')
    expect(screen.getByTestId('b').textContent).toBe('Yes')
    expect(screen.getByTestId('c').textContent).toBe('0')
  })
  it('shows an untranslated setting by its key', () => {
    show(<p data-testid="s"><Setting k="sys.unknown.x" /></p>)
    expect(screen.getByTestId('s').textContent).toBe('sys.unknown.x')
  })
})
it('names a severity in words', () => {
  show(<Severity s="critical" compact />)
  expect(screen.getByText('critical')).toBeTruthy()
})
