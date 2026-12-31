import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Search } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { SEVS, STATUSES, download, get, query, send, type FindingList, type Sev, type Status } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useMeta, useSession } from '../lib/session'
import type { Key } from '../lib/strings'
import { Await, Choice, Code, Dialog, Empty, Failure, Field, Severity, StatusText, useToast } from './ui'

const PAGE = 50
export const useTeam = () => useQuery({ queryKey: ['team'], queryFn: () => get<{ id: string; name: string; role: string }[]>('/team'), staleTime: 60_000 })

/** Status, assignment and comment for one or many findings. */
export function HandleDialog({ ids, onClose, status = '' }: { ids: string[]; onClose: () => void; status?: Status | '' }) {
  const { t, term } = useI18n()
  const { can } = useSession()
  const qc = useQueryClient()
  const toast = useToast()
  const team = useTeam()
  const [f, setF] = useState({ status: status as Status | '', assignee: '-', comment: '', due: '', until: '' })
  const needs = f.status === 'accepted_risk' || f.status === 'false_positive' || f.status === 'remediated'
  const m = useMutation({ mutationFn: () => send('POST', '/findings/update', { ids, status: f.status || null, assignee_id: f.assignee === '-' ? null : f.assignee, comment: f.comment, due_date: f.due ? f.due + 'T00:00:00' : null, accepted_until: f.until && f.status === 'accepted_risk' ? f.until + 'T00:00:00' : null }),
    onSuccess: () => { toast(t('saved')); void qc.invalidateQueries({ predicate: (q) => ['findings', 'finding', 'dashboard', 'audit', 'model', 'compliance'].includes(String(q.queryKey[0])) }); onClose() } })
  return <Dialog title={ids.length > 1 ? t('selected', { n: ids.length }) : t('handling')} onClose={onClose}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate() }}>
    <div className="grid gap-4 sm:grid-cols-2"><Field label={t('status')}>{(id) => <Choice id={id} className="w-full" value={f.status} onChange={(v) => setF({ ...f, status: v })} options={[{ value: '', label: '…' }, ...STATUSES.filter((s) => s !== 'accepted_risk' || can('auditor')).map((s) => ({ value: s, label: term(s) }))]} />}</Field>
      <Field label={t('assignee')}>{(id) => <Choice id={id} className="w-full" value={f.assignee} onChange={(v) => setF({ ...f, assignee: v })} options={[{ value: '-', label: '…' }, { value: '', label: t('nobody') }, ...(team.data ?? []).map((u) => ({ value: u.id, label: u.name }))]} />}</Field></div>
    {f.status === 'accepted_risk' ? <Field label={t('acceptedUntil')} hint={t('acceptHint')}>{(id, h) => <input id={id} aria-describedby={h} type="date" required className="field" value={f.until} onChange={(e) => setF({ ...f, until: e.target.value })} />}</Field> : <Field label={`${t('dueDate')} (${t('optional')})`}>{(id) => <input id={id} type="date" className="field" value={f.due} onChange={(e) => setF({ ...f, due: e.target.value })} />}</Field>}
    <Field label={needs ? t('noteReason') : `${t('note')} (${t('optional')})`} hint={needs ? t('noteNeeded') : undefined}>{(id, h) => <textarea id={id} aria-describedby={h} className="field" required={needs} maxLength={4000} value={f.comment} onChange={(e) => setF({ ...f, comment: e.target.value })} />}</Field>
    {m.error && <Failure error={m.error} />}<div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>{t('cancel')}</button><button className="btn btn-main" disabled={m.isPending || (!f.status && f.assignee === '-' && !f.comment.trim() && !f.due)}>{t('save')}</button></div></form></Dialog>
}

export function FindingsTable({ auditId }: { auditId?: string }) {
  const { t, term, lang, num, sep } = useI18n()
  const { can } = useSession()
  const meta = useMeta().data!
  const nav = useNavigate()
  const [sp, setSp] = useSearchParams()
  const [sel, setSel] = useState<Set<string>>(new Set())
  const [handle, setHandle] = useState(false)
  const [text, setText] = useState(sp.get('q') ?? '')
  const page = Math.max(0, Number(sp.get('page') ?? 0) || 0)
  const p = { severity: sp.getAll('severity'), category: sp.getAll('category'), status: sp.getAll('status'), zone: sp.get('zone') ?? '', vendor: sp.get('vendor') ?? '', assignee: sp.get('assignee') ?? '', control: sp.get('control') ?? '', check_id: sp.get('check_id') ?? '', firewall_id: sp.get('firewall_id') ?? '', q: sp.get('q') ?? '', sort: sp.get('sort') ?? 'severity' }
  const set = (k: string, v: string | string[]) => { const n = new URLSearchParams(sp); n.delete(k); n.delete('page'); for (const x of Array.isArray(v) ? v : [v]) if (x) n.append(k, x); setSp(n, { replace: true }); setSel(new Set()) }
  useEffect(() => { const h = setTimeout(() => { if (text !== (sp.get('q') ?? '')) set('q', text) }, 300); return () => clearTimeout(h) })
  const url = '/findings' + query({ audit_id: auditId, ...p, limit: PAGE, offset: page * PAGE })
  const q = useQuery({ queryKey: ['findings', url], queryFn: () => get<FindingList>(url), placeholderData: (o) => o })
  const exp = useMutation({ mutationFn: (format: string) => download('/findings/export', { ids: [...sel], format, language: lang }) })
  const filtered = Object.entries(p).some(([k, v]) => k !== 'sort' && v.length)
  const opt = (v: string, l: string) => ({ value: v, label: l })
  const goPage = (n: number) => { const x = new URLSearchParams(sp); x.set('page', String(n)); setSp(x) }
  return <div>
    <div className="mb-3 flex flex-wrap items-center gap-2">
      <div className="relative min-w-60 flex-1"><Search size={16} aria-hidden className="absolute start-3 top-1/2 -translate-y-1/2 text-soft" /><input type="search" className="field ps-9" aria-label={t('searchFindings')} placeholder={t('searchFindings')} value={text} onChange={(e) => setText(e.target.value)} /></div>
      <Choice label={t('category')} value={p.category[0] ?? ''} onChange={(v) => set('category', v)} options={[opt('', `${t('category')}: ${t('all')}`), ...meta.categories.map((c) => opt(c, term('cat_' + c)))]} />
      <Choice label={t('zone')} value={p.zone} onChange={(v) => set('zone', v)} options={[opt('', `${t('zone')}: ${t('all')}`), ...[...new Set([...(q.data?.zones ?? []), ...(p.zone ? [p.zone] : [])])].map((z) => opt(z, z))]} />
      {!auditId && <Choice label={t('vendor')} value={p.vendor} onChange={(v) => set('vendor', v)} options={[opt('', `${t('vendor')}: ${t('all')}`), ...meta.vendors.filter((v) => v.supported).map((v) => opt(v.id, v.product))]} />}
      <Choice label={t('assignee')} value={p.assignee} onChange={(v) => set('assignee', v)} options={[opt('', `${t('assignee')}: ${t('all')}`), opt('me', t('me')), opt('none', t('nobody'))]} />
      <Choice label={t('sort')} value={p.sort} onChange={(v) => set('sort', v)} options={(['severity', 'score', 'business', 'subject', 'category', 'status', 'updated'] as const).map((s) => opt(s, `${t('sort')}: ${t(`sort_${s}` as Key)}`))} />
    </div>
    <div className="mb-4 flex flex-wrap items-center gap-x-6 gap-y-2">{([['severity', SEVS, (s: string) => <Severity s={s as Sev} />], ['status', STATUSES, (s: string) => <StatusText s={s as Status} />]] as const).map(([k, all, show]) => <div key={k} role="group" aria-label={t(k)} className="flex flex-wrap gap-1.5">{all.map((s) => { const on = p[k].includes(s); return <button key={s} aria-pressed={on} onClick={() => set(k, on ? p[k].filter((x) => x !== s) : [...p[k], s])} className={`flex min-h-9 items-center gap-1.5 rounded border px-2.5 ${on ? 'border-patina bg-wash' : 'border-line bg-surface hover:border-patina'}`}>{show(s)}{q.data && (on || !p[k].length) && <span className="text-soft tabular-nums">{(q.data.facets[k] as Record<string, number>)[s] ?? 0}</span>}</button> })}</div>)}
      {(p.control || p.check_id) && <span className="rounded bg-wash px-2.5 py-1"><Code>{p.control || p.check_id}</Code></span>}{filtered && <button className="btn btn-quiet min-h-9" onClick={() => { setText(''); setSp({}, { replace: true }) }}>{t('reset')}</button>}</div>
    {sel.size > 0 && <div className="sticky top-2 z-10 mb-3 flex flex-wrap items-center gap-2 rounded bg-nav px-4 py-2 text-nav-ink"><span className="me-auto font-semibold">{t('selected', { n: sel.size })}</span>{can('analyst') && <button className="btn min-h-9" onClick={() => setHandle(true)}>{t('changeStatus')}</button>}<button className="btn min-h-9" onClick={() => exp.mutate('csv')}><Download size={15} aria-hidden />{t('exportCsv')}</button><button className="btn min-h-9" onClick={() => exp.mutate('json')}>{t('exportJson')}</button></div>}
    {exp.error && <div className="mb-3"><Failure error={exp.error} /></div>}
    <Await q={q}>{(d) => <div className={`panel scroll-x ${q.isPlaceholderData ? 'opacity-60' : ''}`}>{d.items.length ? <><table className="tbl"><thead><tr><th className="w-8"><input type="checkbox" className="size-4 accent-patina" aria-label={t('selectAll')} checked={d.items.every((x) => sel.has(x.id))} onChange={(e) => setSel(e.target.checked ? new Set([...sel, ...d.items.map((x) => x.id)]) : new Set())} /></th><th>{t('severity')}</th><th className="num">{t('score')}</th><th>{t('finding')}</th><th>{t('affected')}</th><th className="num">{t('line')}</th><th>{t('status')}</th></tr></thead>
      <tbody>{d.items.map((x) => <tr key={x.id} className="link" onClick={() => nav(`/findings/${x.id}`)}><td onClick={(e) => e.stopPropagation()}><input type="checkbox" className="size-4 accent-patina" aria-label={t('select', { n: x.number })} checked={sel.has(x.id)} onChange={(e) => { const n = new Set(sel); if (e.target.checked) n.add(x.id); else n.delete(x.id); setSel(n) }} /></td>
        <td><Severity s={x.severity} /></td><td className="num font-semibold">{x.score}</td><td className="min-w-64"><Link to={`/findings/${x.id}`} onClick={(e) => e.stopPropagation()} className="font-medium text-ink no-underline hover:text-patina hover:underline">{x.title[lang]}</Link><span className="block text-soft"><Code>{x.number}</Code>{sep}{term('cat_' + x.category)}{x.assurance === 'potential' && `${sep}${term('potential')}`}</span></td>
        <td>{term('st_' + x.subject.type)} <Code>{x.subject.id}</Code>{x.subject.name && x.subject.name !== x.subject.id && x.subject.id && <Code className="block text-soft">{x.subject.name}</Code>}{!auditId && <bdi className="block text-soft">{x.firewall}</bdi>}</td><td className="num">{x.line}</td><td><StatusText s={x.status} /></td></tr>)}</tbody></table>
      {d.total > PAGE && <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-2.5"><span className="text-soft">{t('page', { a: num(page * PAGE + 1), b: num(Math.min(d.total, (page + 1) * PAGE)), n: num(d.total) })}</span><span className="flex gap-2"><button className="btn min-h-9" disabled={!page} onClick={() => goPage(page - 1)}>{t('previous')}</button><button className="btn min-h-9" disabled={(page + 1) * PAGE >= d.total} onClick={() => goPage(page + 1)}>{t('next')}</button></span></div>}</>
      : <Empty>{filtered ? t('noFindings') : t('noFindingsAtAll')}</Empty>}</div>}</Await>
    {handle && <HandleDialog ids={[...sel]} onClose={() => { setHandle(false); setSel(new Set()) }} />}</div>
}
