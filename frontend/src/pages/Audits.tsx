import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Trash2, Upload } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Await, Code, Confirm, Empty, PageHead, Severity } from '../components/ui'
import { SEVS, get, send, type AuditInfo } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'

export function Audits() {
  const { t, term, date } = useI18n()
  const { can } = useSession()
  const nav = useNavigate()
  const qc = useQueryClient()
  const [del, setDel] = useState<AuditInfo | null>(null)
  const q = useQuery({ queryKey: ['audits'], queryFn: () => get<{ total: number; items: AuditInfo[] }>('/audits?limit=200'), refetchInterval: (x) => (x.state.data?.items.some((a) => a.status === 'queued' || a.status === 'running') ? 2000 : false) })
  const rm = useMutation({ mutationFn: (id: string) => send('DELETE', `/audits/${id}`), onSuccess: () => { setDel(null); void qc.invalidateQueries() } })
  const btn = can('auditor') && <Link to="/audits/new" className="btn btn-main"><Upload size={17} aria-hidden />{t('newAudit')}</Link>
  return <><PageHead title={t('audits')}>{btn}</PageHead><div className="panel scroll-x"><Await q={q}>{(d) => d.items.length ? <table className="tbl"><thead><tr><th>{t('audit')}</th><th>{t('version')}</th><th>{t('date')}</th><th>{t('status')}</th><th>{t('findings')}</th><th className="num">{t('posture')}</th><th className="num">{t('coverage')}</th>{can('auditor') && <th><span className="sr-only">{t('delete')}</span></th>}</tr></thead>
    <tbody>{d.items.map((a) => <tr key={a.id} className="link" onClick={() => nav(`/audits/${a.id}`)}><td><Link to={`/audits/${a.id}`} onClick={(e) => e.stopPropagation()} className="font-semibold break-words">{a.name}</Link><bdi className="block text-soft">{a.firewall_name}</bdi></td><td><Code>{a.version}</Code></td><td className="whitespace-nowrap">{date(a.created_at, true)}</td>
      <td>{t(a.status)}{a.status === 'failed' && <span className="block max-w-64 text-soft">{term(a.error_code)}</span>}{a.status === 'running' && ` ${a.progress}%`}</td>
      <td>{a.status === 'completed' && <span className="flex gap-3">{SEVS.slice(0, 4).map((s) => <span key={s} className="flex items-center gap-1"><Severity s={s} compact /><span className="tabular-nums">{a.counts[s]}</span></span>)}</span>}</td><td className="num font-semibold">{a.posture ?? ''}</td><td className="num">{a.coverage !== null ? `${a.coverage}%` : ''}</td>
      {can('auditor') && <td><button className="btn btn-quiet min-h-8 px-2 text-soft" aria-label={`${t('deleteAudit')} ${a.name}`} onClick={(e) => { e.stopPropagation(); setDel(a) }}><Trash2 size={16} aria-hidden /></button></td>}</tr>)}</tbody></table> : <Empty action={btn}>{t('auditsEmpty')}</Empty>}</Await></div>
    {del && <Confirm title={t('deleteAudit')} text={t('deleteAuditText', { n: del.name })} action={t('deleteAudit')} busy={rm.isPending} error={rm.error} onYes={() => rm.mutate(del.id)} onClose={() => setDel(null)} />}</>
}
