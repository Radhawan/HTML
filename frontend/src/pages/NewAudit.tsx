import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileUp } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Await, Choice, Code, Failure, Field, Loading, Note, PageHead, Panel } from '../components/ui'
import { Meter } from '../components/charts'
import { ApiError, get, send, type AuditInfo, type Device, type FirewallInfo, type ParseReport } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useMeta } from '../lib/session'
import type { Key } from '../lib/strings'

interface Preview { device: Device; parse: ParseReport; counts: Record<string, number>; filename: string; size: number }
export const CRIT = ['low', 'medium', 'high', 'critical'] as const

export function ParseIssues({ parse, max = 200 }: { parse: ParseReport; max?: number }) {
  const { t, term } = useI18n()
  if (!parse.issues.length) return <p className="text-soft">{t('noMessages')}</p>
  return <div className="scroll-x"><table className="tbl"><thead><tr><th>{t('line')}</th><th>{t('message')}</th></tr></thead><tbody>{parse.issues.slice(0, max).map((i, n) => <tr key={n}><td className="tabular-nums">{i.line}</td><td>{term(i.code)} {i.detail && <Code className="text-soft">{i.detail}</Code>}</td></tr>)}</tbody></table></div>
}
function Steps({ at }: { at: number }) {
  const { t } = useI18n()
  return <ol className="mb-6 flex flex-wrap gap-x-8 gap-y-2">{(['step1', 'step2', 'step3'] as Key[]).map((k, i) => <li key={k} aria-current={i === at ? 'step' : undefined} className={`flex items-center gap-2.5 ${i === at ? 'font-semibold' : 'text-soft'}`}><span aria-hidden className={`grid size-7 place-items-center rounded-[3px] ${i <= at ? 'bg-patina text-patina-ink' : 'bg-stone text-ink'}`}>{i + 1}</span>{t(k)}</li>)}</ol>
}

export function Progress({ id, onDone }: { id: string; onDone?: () => void }) {
  const { t, term } = useI18n()
  const nav = useNavigate()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['progress', id], queryFn: () => get<Pick<AuditInfo, 'status' | 'stage' | 'progress' | 'error_code' | 'error_detail'>>(`/audits/${id}/progress`), refetchInterval: (x) => (x.state.data && ['completed', 'failed'].includes(x.state.data.status) ? false : 700), gcTime: 0 })
  const st = q.data?.status
  useEffect(() => { if (st === 'completed') { void qc.invalidateQueries({ predicate: (x) => x.queryKey[0] !== 'progress' && x.queryKey[0] !== 'meta' }); onDone?.(); nav(`/audits/${id}`, { replace: true }) } }, [st, id, nav, qc, onDone])
  return <Panel><Await q={q}>{(d) => { const [s, mod] = d.stage.split(':'); return d.status === 'failed' ? <div role="alert"><h2>{t('auditFailed')}</h2><p className="mt-2">{term(d.error_code)}</p>{d.error_detail && <p className="mt-1"><Code className="text-soft">{d.error_detail}</Code></p>}</div>
    : <div aria-live="polite"><p className="text-lg font-semibold">{t(`stage_${s}` as Key)}{mod ? ` ${term('cat_' + mod)}` : ''}</p><div className="my-3"><Meter value={d.progress} label={t('step3')} /></div><p className="text-soft">{d.progress}%. {t('leaveOk')}</p></div> }}</Await></Panel>
}

export function NewAudit() {
  const { t, term, num } = useI18n()
  const meta = useMeta().data!
  const [sp] = useSearchParams()
  const [file, setFile] = useState<File | null>(null)
  const [over, setOver] = useState(false)
  const [f, setF] = useState({ firewall_id: sp.get('firewall') ?? '', firewall_name: '', criticality: 'medium', environment: '', name: '', vendor: '' })
  const input = useRef<HTMLInputElement>(null)
  const fws = useQuery({ queryKey: ['firewalls'], queryFn: () => get<FirewallInfo[]>('/firewalls') })
  const form = (x: File, more: Record<string, string>) => { const d = new FormData(); d.set('file', x); for (const [k, v] of Object.entries(more)) if (v) d.set(k, v); return d }
  const read = useMutation({ mutationFn: (v: { x: File; vendor: string }) => (v.x.size > meta.max_upload_mb << 20 ? Promise.reject(new ApiError(413, 'file_too_large')) : send<Preview>('POST', '/audits/inspect', form(v.x, { vendor: v.vendor }))),
    onSuccess: (p) => { const h = p.device.hostname, same = h ? (fws.data ?? []).filter((x) => x.hostname === h || x.name === h) : [], known = same.length === 1 ? same[0] : undefined; setF((o) => ({ ...o, firewall_id: o.firewall_id || known?.id || '', firewall_name: o.firewall_name || p.device.hostname })) } })
  const go = useMutation({ mutationFn: () => send<{ id: string }>('POST', '/audits', form(file!, f.firewall_id ? { firewall_id: f.firewall_id, name: f.name, vendor: f.vendor } : f)) })
  const pick = (x?: File | null) => { if (x) { setFile(x); go.reset(); read.mutate({ x, vendor: f.vendor }) } }
  const p = read.data
  if (go.data) return <><PageHead title={t('newAudit')} /><Steps at={2} /><Progress id={go.data.id} /></>
  return <><PageHead title={t('newAudit')} /><Steps at={p ? 1 : 0} />
    {!p ? <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_22rem]"><div className="space-y-4">
      <div onDragOver={(e) => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files[0]) }} className={`panel grid min-h-72 place-items-center border-2 border-dashed p-8 text-center ${over ? 'border-patina bg-wash' : 'border-stone'}`}>
        {read.isPending ? <div><Loading /><p>{t('reading')} <Code>{file?.name}</Code></p></div> : <div><FileUp size={40} strokeWidth={1.5} aria-hidden className="mx-auto mb-3 text-patina" /><p className="text-lg font-semibold">{t('dropFile')}</p><p className="mx-auto mt-1 mb-4 max-w-md text-soft">{t('fileHint', { n: meta.max_upload_mb })}</p><button className="btn btn-main" onClick={() => input.current?.click()}>{t('chooseFile')}</button></div>}
        <input ref={input} type="file" className="sr-only" tabIndex={-1} aria-label={t('chooseFile')} onChange={(e) => { pick(e.target.files?.[0]); e.target.value = '' }} /></div>
      {read.error && <Failure error={read.error} />}</div>
      <Panel title={t('vendor')}><Field label={t('vendorManual')}>{(id) => <Choice id={id} className="w-full" value={f.vendor} onChange={(v) => { setF({ ...f, vendor: v }); read.reset() }} options={[{ value: '', label: t('vendorAuto') }, ...meta.vendors.filter((v) => v.supported).map((v) => ({ value: v.id, label: v.product }))]} />}</Field>
        {[true, false].map((ok) => { const l = meta.vendors.filter((v) => v.supported === ok); return l.length > 0 && <div key={String(ok)} className="mt-4"><h3>{t(ok ? 'supported' : 'recognised')}</h3><ul className={ok ? '' : 'text-soft'}>{l.map((v) => <li key={v.id}><bdi dir="ltr">{v.product}</bdi></li>)}</ul></div> })}</Panel></div>
    : <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_24rem]"><div className="space-y-5">
      <Panel title={<>{t('detected')} <bdi dir="ltr">{`${p.device.product} ${p.device.model}`.trim()}</bdi></>}><dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">{([['version', <Code key="v">{p.device.version || t('unknown')}</Code>], ['hostname', <Code key="h">{p.device.hostname || t('unknown')}</Code>], ['confidence', `${p.device.detection_confidence}%`], ['lines', num(p.parse.total_lines)], ['rules', num(p.counts.rules)], ['natRules', num(p.counts.nat_rules)], ['objects', num(p.counts.addresses + p.counts.address_groups + p.counts.services + p.counts.service_groups)], ['interfaces', num(p.counts.interfaces)]] as [Key, React.ReactNode][]).map(([k, v]) => <div key={k}><dt className="text-soft">{t(k)}</dt><dd className="font-semibold">{v}</dd></div>)}</dl>
        <div className="mt-5"><p className="mb-1.5"><b>{p.parse.coverage_pct}%</b> {t('linesAnalysed')}</p><Meter value={p.parse.coverage_pct} label={t('coverage')} /></div></Panel>
      <Panel title={t('parserMessages')}><ParseIssues parse={p.parse} max={40} /></Panel><Note>{t('covNote')}</Note></div>
      <Panel title={t('forFirewall')}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); go.mutate() }}>
        <Field label={t('firewall')}>{(id) => <Choice id={id} className="w-full" value={f.firewall_id} onChange={(v) => setF({ ...f, firewall_id: v })} options={[{ value: '', label: t('newFirewall') }, ...(fws.data ?? []).map((x) => ({ value: x.id, label: x.name }))]} />}</Field>
        {!f.firewall_id && <><Field label={t('firewallName')}>{(id) => <input id={id} className="field" required maxLength={120} value={f.firewall_name} onChange={(e) => setF({ ...f, firewall_name: e.target.value })} />}</Field>
          <Field label={t('criticality')} hint={t('criticalityHint')}>{(id, h) => <select id={id} aria-describedby={h} className="field w-full" value={f.criticality} onChange={(e) => setF({ ...f, criticality: e.target.value })}>{CRIT.map((c) => <option key={c} value={c}>{term(c)}</option>)}</select>}</Field>
          <Field label={`${t('environment')} (${t('optional')})`}>{(id) => <input id={id} className="field" maxLength={60} value={f.environment} onChange={(e) => setF({ ...f, environment: e.target.value })} />}</Field></>}
        <Field label={`${t('auditName')} (${t('optional')})`}>{(id) => <input id={id} className="field" maxLength={160} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field>
        {go.error && <Failure error={go.error} />}<button className="btn btn-main w-full" disabled={go.isPending}>{t('startAudit')}</button><button type="button" className="btn w-full" onClick={() => { read.reset(); setFile(null) }}>{t('otherFile')}</button></form></Panel></div>}</>
}
