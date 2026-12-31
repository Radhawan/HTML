import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Await, Checks, Choice, Code, Empty, Failure, Field, PageHead, Panel, Severity } from '../components/ui'
import { SEVS, STATUSES, download, get, send, type AuditInfo, type Lang, type ReportInfo, type Sev, type Status } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'

interface Options { kinds: Record<string, string[]>; sections: Record<string, [string, string]>; kind_names: Record<string, [string, string]> }
export function Reports() {
  const { t, term, lang, date, iso, sep } = useI18n()
  const { can } = useSession()
  const qc = useQueryClient()
  const [sp] = useSearchParams()
  const li = lang === 'ar' ? 1 : 0
  const [f, setF] = useState({ audit_id: sp.get('audit') ?? '', kind: 'full', format: 'pdf', language: lang as Lang, classification: 'confidential', severities: [...SEVS] as Sev[], statuses: STATUSES.filter((s) => s !== 'false_positive') as Status[], sections: [] as string[] })
  const opts = useQuery({ queryKey: ['report-options'], queryFn: () => get<Options>('/report-options'), staleTime: Infinity })
  const audits = useQuery({ queryKey: ['audits'], queryFn: () => get<{ items: AuditInfo[] }>('/audits?limit=200') })
  const q = useQuery({ queryKey: ['reports'], queryFn: () => get<ReportInfo[]>('/reports'), refetchInterval: (x) => (x.state.data?.some((r) => r.status === 'queued' || r.status === 'running') ? 1500 : false) })
  const mk = useMutation({ mutationFn: () => send<ReportInfo>('POST', '/reports', f), onSuccess: () => qc.invalidateQueries({ queryKey: ['reports'] }) })
  const rm = useMutation({ mutationFn: (id: string) => send('DELETE', `/reports/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ['reports'] }) })
  const dl = useMutation({ mutationFn: (id: string) => download(`/reports/${id}/download`) })
  const secs = f.kind === 'custom' ? f.sections : opts.data?.kinds[f.kind] ?? []
  return <><PageHead title={t('reports')} /><div className="grid items-start gap-5 xl:grid-cols-[27rem_minmax(0,1fr)]">
    {can('auditor') && <Panel title={t('newReport')}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); mk.mutate() }}>
      <Field label={t('audit')}>{(id) => <select id={id} required className="field w-full" value={f.audit_id} onChange={(e) => setF({ ...f, audit_id: e.target.value })}><option value="">{t('chooseAudit')}</option>{audits.data?.items.filter((a) => a.status === 'completed').map((a) => <option key={a.id} value={a.id}>{`${iso(a.name)}${sep}${iso(date(a.created_at))}`}</option>)}</select>}</Field>
      <Field label={t('kind')}>{(id) => <Choice id={id} className="w-full" value={f.kind} onChange={(v) => setF({ ...f, kind: v, sections: v === 'custom' && !f.sections.length ? secs : f.sections })} options={Object.entries(opts.data?.kind_names ?? {}).map(([k, v]) => ({ value: k, label: v[li] }))} />}</Field>
      <div className="grid grid-cols-2 gap-4"><Field label={t('format')}>{(id) => <Choice id={id} className="w-full" value={f.format} onChange={(v) => setF({ ...f, format: v })} options={['pdf', 'html', 'json', 'csv'].map((x) => ({ value: x, label: x.toUpperCase() }))} />}</Field><Field label={t('reportLang')}>{(id) => <Choice id={id} className="w-full" value={f.language} onChange={(v) => setF({ ...f, language: v })} options={[{ value: 'ar', label: t('arabic') }, { value: 'en', label: t('english') }]} />}</Field></div>
      {f.format === 'csv' ? <p className="text-soft">{t('csvNote')}</p> : <details open={f.kind === 'custom' || undefined}><summary className="cursor-pointer font-medium">{t('sectionsPick')} ({secs.length})</summary><div className="mt-2">{f.kind === 'custom' ? <Checks values={[...new Set(['coverage', ...f.sections])]} all={Object.keys(opts.data?.sections ?? {})} onChange={(v) => setF({ ...f, sections: v })} render={(s) => opts.data!.sections[s][li]} /> : <ol className="list-decimal ps-6 text-soft">{secs.map((s) => <li key={s}>{opts.data!.sections[s][li]}</li>)}</ol>}</div></details>}
      <fieldset><legend className="mb-1 font-medium">{t('includeSev')}</legend><Checks values={f.severities} all={SEVS} onChange={(v) => setF({ ...f, severities: v })} render={(s) => <Severity s={s} />} /></fieldset>
      <fieldset><legend className="mb-1 font-medium">{t('includeStatus')}</legend><Checks values={f.statuses} all={STATUSES} onChange={(v) => setF({ ...f, statuses: v })} render={term} /></fieldset>
      <Field label={t('secrecy')}>{(id) => <Choice id={id} value={f.classification} onChange={(v) => setF({ ...f, classification: v })} options={(['internal', 'confidential', 'restricted'] as const).map((k) => ({ value: k as string, label: t(k) }))} />}</Field>
      {mk.error && <Failure error={mk.error} />}<button className="btn btn-main w-full" disabled={mk.isPending || !f.severities.length || !f.statuses.length || (f.kind === 'custom' && !f.sections.length)}>{t('createReport')}</button></form></Panel>}
    <div className="panel scroll-x min-w-0"><Await q={q}>{(l) => l.length ? <table className="tbl"><thead><tr><th>{t('kind')}</th><th>{t('audit')}</th><th>{t('format')}</th><th>{t('date')}</th><th><span className="sr-only">{t('download')}</span></th></tr></thead><tbody>{l.map((r) => <tr key={r.id}><td className="font-medium">{opts.data?.kind_names[r.kind]?.[li]}<span className="block text-soft">{t(r.language === 'ar' ? 'arabic' : 'english')}</span></td><td className="break-words">{r.audit_name}<bdi className="block text-soft">{r.firewall_name}</bdi></td><td><Code>{r.format.toUpperCase()}</Code></td><td className="whitespace-nowrap">{date(r.created_at, true)}</td>
      <td className="text-end whitespace-nowrap">{r.status === 'completed' ? <button className="btn min-h-9" onClick={() => dl.mutate(r.id)}><Download size={16} aria-hidden />{t('download')}</button> : r.status === 'failed' ? t('failed') : <span role="status" className="text-soft">{t('creating')}</span>}{can('auditor') && <button className="btn btn-quiet min-h-9 px-2 text-soft" aria-label={`${t('delete')} ${r.filename}`} onClick={() => rm.mutate(r.id)}><Trash2 size={16} aria-hidden /></button>}</td></tr>)}</tbody></table> : <Empty>{t('reportsEmpty')}</Empty>}</Await>{(dl.error || rm.error) && <div className="p-4"><Failure error={dl.error ?? rm.error} /></div>}</div></div></>
}
