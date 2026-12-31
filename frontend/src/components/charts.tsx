import { useMemo, useState, type FocusEvent, type PointerEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { SEVS, type Brick, type Sev, type SevRow } from '../lib/api'
import { parseDate, useI18n } from '../lib/i18n'
import { Code, SEV_COLOR } from './ui'

// ---------------------------------------------------------------- tooltip
interface Tip { x: number; y: number; body: ReactNode }
export function useTip() {
  const [tip, setTip] = useState<Tip | null>(null)
  const bind = (body: ReactNode) => ({
    onPointerMove: (e: PointerEvent) => setTip({ x: e.clientX, y: e.clientY, body }), onPointerLeave: () => setTip(null),
    onFocus: (e: FocusEvent) => { const r = e.currentTarget.getBoundingClientRect(); setTip({ x: r.left + r.width / 2, y: r.bottom, body }) }, onBlur: () => setTip(null),
  })
  const w = typeof window === 'undefined' ? 1000 : window.innerWidth
  const node = tip && createPortal(<div role="tooltip" className="panel pointer-events-none fixed z-50 max-w-72 px-3 py-2 shadow-lg" style={{ top: tip.y + 14, ...(tip.x > w / 2 ? { right: w - tip.x + 6 } : { left: tip.x + 6 }) }}>{tip.body}</div>, document.body)
  return { bind, node, setTip }
}
export function SevLegend({ extra }: { extra?: boolean }) {
  const { t, term } = useI18n()
  const item = (c: string, l: string) => <li key={l} className="flex items-center gap-1.5"><span aria-hidden className="swatch inline-block size-3 rounded-[2px]" style={{ background: c }} />{l}</li>
  return <ul className="flex flex-wrap gap-x-4 gap-y-1 text-soft">{SEVS.map((s) => item(SEV_COLOR[s], term(s)))}{extra && item('var(--stone)', t('noFinding'))}</ul>
}

// ---------------------------------------------------------------- the wall
/** The rulebase as a wall: one brick per rule (or run of rules) in evaluation order, laid in courses. */
export function Wall({ bricks, courses, onPick, height = 16 }: { bricks: Brick[]; courses?: number; onPick?: (b: Brick) => void; height?: number }) {
  const { t, term } = useI18n()
  const { bind, node } = useTip()
  const rows = courses ?? (bricks.length > 80 ? 4 : bricks.length > 36 ? 3 : bricks.length > 10 ? 2 : 1)
  const per = Math.max(1, Math.ceil(bricks.length / rows))
  const name = (b: Brick) => (b.count > 1 ? t('rulesFromTo', { a: b.from, b: b.to }) : t('ruleN', { a: b.from }))
  const lines = Array.from({ length: Math.ceil(bricks.length / per) }, (_, r) => bricks.slice(r * per, (r + 1) * per))
  return <div role="list" aria-label={t('wallTitle')} className="flex flex-col gap-0.5">{lines.map((line, r) => <div key={r} className="flex gap-0.5" style={{ paddingInlineStart: rows > 1 && r % 2 ? `${50 / (per + 0.5)}%` : 0, paddingInlineEnd: rows === 1 || r % 2 ? 0 : `${50 / (per + 0.5)}%` }}>
    {Array.from({ length: per }, (_, i) => {
      const b = line[i]
      if (!b) return <span key={i} className="min-w-0 flex-1" />
      const label = `${name(b)}${b.name ? ` ${b.name}` : ''}: ${b.severity ? term(b.severity) : t('noFinding')}${b.disabled ? `, ${t('disabledRule')}` : ''}`
      return <span role="listitem" key={i} className="flex min-w-0 max-w-28 flex-1"><button type="button" aria-label={label} onClick={() => onPick?.(b)} className="swatch brick-in block w-full rounded-[2px] hover:brightness-110" style={{ height, background: b.severity ? SEV_COLOR[b.severity] : b.disabled ? 'var(--hollow)' : 'var(--stone)', animationDelay: `${Math.min(500, r * 90 + (i / per) * 160)}ms` }}
        {...bind(<><p className="font-semibold">{b.severity ? term(b.severity) : t('noFinding')}</p><p>{name(b)}</p>{b.name && <Code>{b.name}</Code>}{b.disabled && <p className="text-soft">{t('disabledRule')}</p>}</>)} /></span>
    })}</div>)}{node}</div>
}

// ---------------------------------------------------------------- stacked severity bars
export function SevStack({ row, max, label, thin }: { row: SevRow; max: number; label: string; thin?: boolean }) {
  const { term } = useI18n()
  const { bind, node } = useTip()
  const parts = SEVS.filter((s) => row[s] > 0)
  return <div tabIndex={0} role="img" aria-label={`${label}: ${parts.map((s) => `${term(s)} ${row[s]}`).join(', ')}`} className="flex w-full items-center py-1.5" {...bind(<><p className="mb-1 font-semibold">{label}</p>{parts.map((s) => <p key={s} className="flex items-center gap-2"><span aria-hidden className="h-0.5 w-3.5" style={{ background: SEV_COLOR[s] }} /><b>{row[s]}</b><span className="text-soft">{term(s)}</span></p>)}</>)}>
    <div className={`flex gap-0.5 ${thin ? 'h-2' : 'h-3.5'}`} style={{ width: `${(row.total / max) * 100}%`, minWidth: parts.length * 4 }}>{parts.map((s, i) => <span key={s} className={`swatch min-w-[3px] ${i === parts.length - 1 ? 'rounded-e-[4px]' : ''}`} style={{ flex: row[s], background: SEV_COLOR[s] }} />)}</div>{node}</div>
}
export function SevBars<T extends SevRow>({ rows, name, head, onPick }: { rows: T[]; name: (r: T) => ReactNode; head: string; onPick?: (r: T) => void }) {
  const { t, term, num } = useI18n()
  const [table, setTable] = useState(false)
  const max = Math.max(1, ...rows.map((r) => r.total))
  const plain = (r: T) => { const n = name(r); return typeof n === 'string' ? n : String((r as unknown as Record<string, unknown>).zone ?? '') }
  if (!rows.length) return <p className="text-soft">{t('noOpen')}</p>
  return <div><div className="scroll-x"><table className="w-full"><thead className={table ? '' : 'sr-only'}><tr className="text-soft"><th className="py-1 pe-3 text-start font-medium">{head}</th>{table ? SEVS.map((s) => <th key={s} className="px-2 text-end font-medium">{term(s)}</th>) : <th>{t('openFindings')}</th>}<th className="ps-2 text-end font-medium">{t('total')}</th></tr></thead>
    <tbody>{rows.map((r, i) => <tr key={i} className={table ? 'border-t border-line' : ''}><td className="max-w-44 py-0.5 pe-3 break-words">{onPick ? <button className="text-start hover:text-patina hover:underline" onClick={() => onPick(r)}>{name(r)}</button> : name(r)}</td>
      {table ? SEVS.map((s) => <td key={s} className="px-2 text-end tabular-nums">{r[s] || ''}</td>) : <td className="w-3/5"><SevStack row={r} max={max} label={plain(r)} /></td>}<td className="ps-2 text-end font-semibold tabular-nums">{num(r.total)}</td></tr>)}</tbody></table></div>
    <div className="mt-3 flex flex-wrap items-center justify-between gap-2"><SevLegend /><button className="btn btn-quiet min-h-8" onClick={() => setTable(!table)}>{table ? t('showChart') : t('showTable')}</button></div></div>
}

// ---------------------------------------------------------------- meter
export function Meter({ value, max = 100, label }: { value: number; max?: number; label: string }) {
  return <div role="meter" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={max} className="h-2 w-full overflow-hidden rounded-full bg-wash"><div className="swatch h-full rounded-full bg-patina" style={{ width: `${max ? Math.min(100, (value / max) * 100) : 0}%` }} /></div>
}

// ---------------------------------------------------------------- posture over time
export function Trend({ points }: { points: { at: string; posture: number; label: string }[] }) {
  const { date, t, lang } = useI18n()
  const { bind, node, setTip } = useTip()
  const [at, setAt] = useState<number | null>(null)
  const W = 640, H = 190, L = 34, R = 34, T = 12, B = 26
  const xs = useMemo(() => {
    const ms = points.map((p) => parseDate(p.at).getTime()), lo = Math.min(...ms), span = Math.max(...ms) - lo
    return points.map((_, i) => { const f = span > 0 ? (ms[i] - lo) / span : i / Math.max(1, points.length - 1); return L + (lang === 'ar' ? 1 - f : f) * (W - L - R) })
  }, [points, lang])
  const y = (v: number) => T + (1 - v / 100) * (H - T - B)
  const show = (i: number, px: number, py: number) => { setAt(i); setTip({ x: px, y: py, body: <><p className="font-semibold">{points[i].posture} / 100</p><p>{points[i].label}</p><p className="text-soft">{date(points[i].at, true)}</p></> }) }
  const move = (e: PointerEvent<SVGSVGElement>) => { const r = e.currentTarget.getBoundingClientRect(), px = ((e.clientX - r.left) / r.width) * W; show(xs.reduce((b, x, i) => (Math.abs(x - px) < Math.abs(xs[b] - px) ? i : b), 0), e.clientX, e.clientY) }
  const last = points.length - 1
  return <div className="scroll-x"><svg viewBox={`0 0 ${W} ${H}`} className="w-full min-w-96" role="img" aria-label={`${t('trend')}: ${points.map((p) => `${date(p.at)} ${p.posture}`).join(', ')}`} onPointerMove={move} onPointerLeave={() => { setAt(null); setTip(null) }}>
    {[0, 50, 100].map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke="var(--line)" /><text x={lang === 'ar' ? W - R + 8 : L - 8} y={y(v) + 4} textAnchor={lang === 'ar' ? 'start' : 'end'} direction="ltr" fontSize="12" fill="var(--soft)">{v}</text></g>)}
    {at !== null && <line x1={xs[at]} x2={xs[at]} y1={T} y2={H - B} stroke="var(--soft)" />}
    <polyline points={points.map((p, i) => `${xs[i]},${y(p.posture)}`).join(' ')} fill="none" stroke="var(--patina)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
    {points.map((p, i) => <circle key={i} tabIndex={0} aria-label={`${date(p.at)}: ${p.posture}`} cx={xs[i]} cy={y(p.posture)} r={at === i ? 6 : 4.5} fill="var(--patina)" stroke="var(--surface)" strokeWidth="2" {...bind(<><p className="font-semibold">{p.posture} / 100</p><p className="text-soft">{date(p.at, true)}</p></>)} />)}
    {[0, last].filter((v, i, a) => a.indexOf(v) === i).map((i) => <text key={i} x={xs[i]} y={H - 6} fontSize="12" textAnchor="middle" fill="var(--soft)">{date(points[i].at).replace(/ \d{4}$/, '')}</text>)}
    <text x={xs[last]} y={y(points[last].posture) - 11} fontSize="13" fontWeight="600" textAnchor="middle" fill="var(--ink)">{points[last].posture}</text>
  </svg>{node}</div>
}
export const sevTotal = (c: Partial<Record<Sev, number>>): SevRow => ({ critical: c.critical ?? 0, high: c.high ?? 0, medium: c.medium ?? 0, low: c.low ?? 0, info: c.info ?? 0, total: SEVS.reduce((n, s) => n + (c[s] ?? 0), 0) })
