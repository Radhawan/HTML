import { useQuery } from '@tanstack/react-query'
import { Fragment } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Await, Choice, Code, Empty, Field, Note, PageHead, Panel, Severity } from '../components/ui'
import { Setting, Tech } from '../components/Tech'
import { get, type AuditInfo, type Finding } from '../lib/api'
import { useI18n } from '../lib/i18n'
import type { Key } from '../lib/strings'

interface Change { field: string; before: unknown; after: unknown }
interface Item { name?: string; id?: string; scope?: string; key?: string; action?: string; src?: string[]; dst?: string[]; services?: string[]; value?: unknown; line?: number | null; changes?: Change[]; before?: Item; after?: Item }
type Part = { added: Item[]; removed: Item[]; modified: Item[] }
interface Result { base: AuditInfo; target: AuditInfo; same_vendor: boolean; config: Record<string, Part> & { summary: Record<string, Record<keyof Part, number>> }; findings: { new: Finding[]; resolved: Finding[]; changed: { before: Finding; after: Finding }[]; unchanged: number }; score: { before: number | null; after: number | null } }

function Changes({ part, name }: { part: Part; name: string }) {
  const { t, term } = useI18n()
  const label = (i: Item) => (i.id !== undefined && i.key ? `${i.id} ${i.name ?? ''}`.trim() : i.name ?? '')
  return <Panel title={t(`d_${name}` as Key)}><div className="space-y-5">{(['added', 'removed', 'modified'] as const).filter((k) => part[k].length).map((k) => <section key={k}><h3 className="mb-1">{t(k)} ({part[k].length})</h3><div className="scroll-x"><table className="tbl">{k === 'modified' && <thead><tr><th>{t('name')}</th><th>{t('field')}</th><th>{t('before')}</th><th>{t('after')}</th></tr></thead>}<tbody>{part[k].slice(0, 300).map((i, n) => k === 'modified'
    ? <Fragment key={n}>{i.changes!.map((c, j) => <tr key={j}>{j === 0 && <td rowSpan={i.changes!.length}><Code className="font-semibold">{label(i.after ?? i)}</Code></td>}<td>{name === 'settings' || name === 'profiles' ? <Setting k={c.field} /> : term('fld_' + c.field)}</td><td><Tech v={c.before} /></td><td><b className="font-semibold"><Tech v={c.after} /></b></td></tr>)}</Fragment>
    : <tr key={n}><td><Code className="font-semibold">{label(i)}</Code></td><td>{i.src ? <Tech v={{ action_raw: i.action, src: i.src, dst: i.dst, services: i.services }} /> : <Tech v={i.value} />}</td><td className="num">{i.line && `${t('line')} ${i.line}`}</td></tr>)}</tbody></table></div></section>)}</div></Panel>
}
export function Compare() {
  const { t, lang, date, iso, sep } = useI18n()
  const [sp, setSp] = useSearchParams()
  const list = useQuery({ queryKey: ['audits'], queryFn: () => get<{ items: AuditInfo[] }>('/audits?limit=200') })
  const base = sp.get('base') ?? '', target = sp.get('target') ?? ''
  const q = useQuery({ queryKey: ['compare', base, target], queryFn: () => get<Result>(`/compare?base=${base}&target=${target}`), enabled: !!base && !!target && base !== target })
  const rowsOf = (l: Finding[]) => <ul>{l.map((f) => <li key={f.id} className="flex items-start gap-3 border-b border-line py-2 last:border-0"><Severity s={f.severity} compact /><Link to={`/findings/${f.id}`} className="min-w-0 flex-1">{f.title[lang]}</Link><span className="font-semibold tabular-nums">{f.score}</span></li>)}</ul>
  return <><PageHead title={t('compare')} /><Await q={list}>{(l) => { const done = l.items.filter((a) => a.status === 'completed')
    if (done.length < 2) return <div className="panel"><Empty>{t('needTwo')}</Empty></div>
    const pick = (k: 'base' | 'target', v: string) => { const n = new URLSearchParams(sp); n.set(k, v); const o = k === 'base' ? 'target' : 'base'; if (!n.get(o)) { const me = done.find((a) => a.id === v), other = done.find((a) => a.id !== v && a.firewall_id === me?.firewall_id); if (other) n.set(o, other.id) } setSp(n, { replace: true }) }
    const opts = [{ value: '', label: t('chooseAudit') }, ...done.map((a) => ({ value: a.id, label: `${iso(a.name)}${sep}${iso(date(a.created_at, true))}` }))]
    return <div className="space-y-5"><div className="panel grid gap-4 p-5 sm:grid-cols-2"><Field label={t('before')}>{(id) => <Choice id={id} className="w-full" value={base} onChange={(v) => pick('base', v)} options={opts} />}</Field><Field label={t('after')}>{(id) => <Choice id={id} className="w-full" value={target} onChange={(v) => pick('target', v)} options={opts} />}</Field></div>
      {!base || !target || base === target ? <p className="text-soft">{t('chooseTwo')}</p> : <Await q={q}>{(d) => { const parts = Object.entries(d.config.summary).filter(([, s]) => s.added + s.removed + s.modified > 0); return <>
        {!d.same_vendor && <Note>{t('compareVendors')}</Note>}
        <Panel><div className="grid grid-cols-2 gap-6 sm:grid-cols-4"><div><p className="text-soft">{t('posture')}</p><p className="text-3xl font-bold"><bdi>{d.score.before ?? '-'}</bdi> <span className="text-base font-normal text-soft">{t('toWord')}</span> <bdi>{d.score.after ?? '-'}</bdi></p></div>{([['newRisks', d.findings.new.length], ['resolvedRisks', d.findings.resolved.length], ['changedRisks', d.findings.changed.length]] as [Key, number][]).map(([k, n]) => <div key={k}><p className="text-soft">{t(k)}</p><p className="text-3xl font-bold">{n}</p></div>)}</div><p className="mt-3 text-soft">{t('unchangedN', { n: d.findings.unchanged })}</p></Panel>
        <div className="grid items-start gap-5 xl:grid-cols-2"><Panel title={t('newRisks')}>{d.findings.new.length ? rowsOf(d.findings.new) : <p className="text-soft">{t('none')}</p>}</Panel><Panel title={t('resolvedRisks')}>{d.findings.resolved.length ? rowsOf(d.findings.resolved) : <p className="text-soft">{t('none')}</p>}</Panel></div>
        {d.findings.changed.length > 0 && <Panel title={t('changedRisks')}><ul>{d.findings.changed.map(({ before: x, after: y }) => <li key={y.id} className="flex items-start gap-3 border-b border-line py-2 last:border-0"><Severity s={y.severity} compact /><Link to={`/findings/${y.id}`} className="min-w-0 flex-1">{y.title[lang]}</Link><span className="tabular-nums"><bdi>{x.score}</bdi> {t('toWord')} <b><bdi>{y.score}</bdi></b></span></li>)}</ul></Panel>}
        <h2 className="pt-2 text-xl">{t('configChanges')}</h2>{parts.length ? parts.map(([k]) => <Changes key={k} name={k} part={d.config[k]} />) : <p className="text-soft">{t('noChange')}</p>}</> }}</Await>}</div> }}</Await></>
}
