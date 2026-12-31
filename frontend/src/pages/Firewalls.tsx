import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Pencil, Trash2, Upload } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Await, Choice, Code, Confirm, Dialog, Empty, Failure, Field, PageHead, useToast } from '../components/ui'
import { get, send, type AuditFull, type FirewallInfo } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { CRIT } from './NewAudit'

const KINDS = ['external', 'internal', 'dmz', 'mgmt', 'vpn', 'guest', 'unknown']
function Edit({ f, onClose }: { f: FirewallInfo; onClose: () => void }) {
  const { t, term } = useI18n()
  const qc = useQueryClient()
  const toast = useToast()
  const [v, setV] = useState({ name: f.name, environment: f.environment, criticality: f.criticality, zone_overrides: f.zone_overrides, nets: f.sensitive_networks.join('\n') })
  const a = useQuery({ queryKey: ['audit', f.last_audit?.id], queryFn: () => get<AuditFull>(`/audits/${f.last_audit!.id}`), enabled: !!f.last_audit })
  const m = useMutation({ mutationFn: () => send('PUT', `/firewalls/${f.id}`, { name: v.name, environment: v.environment, criticality: v.criticality, zone_overrides: v.zone_overrides, sensitive_networks: v.nets.split('\n').map((x) => x.trim()).filter(Boolean) }), onSuccess: () => { toast(t('saved')); void qc.invalidateQueries({ queryKey: ['firewalls'] }); onClose() } })
  const zones = [...new Set([...(a.data?.summary?.stats.zones ?? []).map((z) => z.name), ...Object.keys(f.zone_overrides)])]
  const auto = (z: string) => a.data?.summary?.stats.zones.find((x) => x.name === z)
  return <Dialog title={f.name} onClose={onClose} wide><form className="space-y-5" onSubmit={(e) => { e.preventDefault(); m.mutate() }}><div className="grid gap-4 sm:grid-cols-3"><Field label={t('name')}>{(id) => <input id={id} className="field" required maxLength={120} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} />}</Field><Field label={t('environment')}>{(id) => <input id={id} className="field" maxLength={60} value={v.environment} onChange={(e) => setV({ ...v, environment: e.target.value })} />}</Field><Field label={t('criticality')}>{(id) => <Choice id={id} className="w-full" value={v.criticality} onChange={(x) => setV({ ...v, criticality: x })} options={CRIT.map((c) => ({ value: c as string, label: term(c) }))} />}</Field></div>
    {zones.length > 0 && <fieldset><legend className="font-semibold">{t('zoneOverrides')}</legend><p className="mb-2 text-soft">{t('zoneOverridesHint')}</p><div className="grid gap-x-6 gap-y-2 sm:grid-cols-2">{zones.map((z) => <label key={z} className="flex items-center justify-between gap-3"><Code>{z}</Code><Choice value={v.zone_overrides[z] ?? ''} onChange={(x) => { const o = { ...v.zone_overrides }; if (x) o[z] = x; else delete o[z]; setV({ ...v, zone_overrides: o }) }} options={[{ value: '', label: auto(z) && !f.zone_overrides[z] ? `${term(auto(z)!.kind)} (${t('automatic')})` : t('automatic') }, ...KINDS.map((k) => ({ value: k, label: term(k) }))]} /></label>)}</div></fieldset>}
    <Field label={t('sensitiveNets')} hint={t('sensitiveHint')}>{(id, h) => <textarea id={id} aria-describedby={h} dir="ltr" className="field code" value={v.nets} onChange={(e) => setV({ ...v, nets: e.target.value })} />}</Field>
    {m.error && <Failure error={m.error} />}<div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>{t('cancel')}</button><button className="btn btn-main" disabled={m.isPending}>{t('save')}</button></div></form></Dialog>
}
export function Firewalls() {
  const { t, term, date } = useI18n()
  const { can } = useSession()
  const qc = useQueryClient()
  const [edit, setEdit] = useState<FirewallInfo | null>(null)
  const [del, setDel] = useState<FirewallInfo | null>(null)
  const q = useQuery({ queryKey: ['firewalls'], queryFn: () => get<FirewallInfo[]>('/firewalls') })
  const rm = useMutation({ mutationFn: (id: string) => send('DELETE', `/firewalls/${id}`), onSuccess: () => { setDel(null); void qc.invalidateQueries() } })
  const btn = can('auditor') && <Link to="/audits/new" className="btn btn-main"><Upload size={17} aria-hidden />{t('newAudit')}</Link>
  return <><PageHead title={t('firewalls')}>{btn}</PageHead><div className="panel scroll-x"><Await q={q}>{(l) => l.length ? <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('version')}</th><th>{t('environment')}</th><th>{t('criticality')}</th><th>{t('lastAudit')}</th><th className="num">{t('posture')}</th><th className="num">{t('auditsN')}</th>{can('auditor') && <th><span className="sr-only">{t('edit')}</span></th>}</tr></thead><tbody>{l.map((f) => <tr key={f.id}><td className="font-semibold break-words">{f.name}</td><td><Code>{[f.model, f.version].filter(Boolean).join(' ')}</Code></td><td>{f.environment}</td><td>{term(f.criticality)}</td><td>{f.last_audit && <Link to={`/audits/${f.last_audit.id}`}>{date(f.last_audit.created_at)}</Link>}</td><td className="num font-semibold">{f.last_audit?.posture}</td><td className="num">{f.audits}</td>
    {can('auditor') && <td className="whitespace-nowrap"><Link to={`/audits/new?firewall=${f.id}`} className="btn btn-quiet min-h-8 px-2" aria-label={`${t('newAudit')} ${f.name}`}><Upload size={16} aria-hidden /></Link><button className="btn btn-quiet min-h-8 px-2" aria-label={`${t('edit')} ${f.name}`} onClick={() => setEdit(f)}><Pencil size={16} aria-hidden /></button><button className="btn btn-quiet min-h-8 px-2 text-soft" aria-label={`${t('deleteFirewall')} ${f.name}`} onClick={() => setDel(f)}><Trash2 size={16} aria-hidden /></button></td>}</tr>)}</tbody></table> : <Empty action={btn}>{t('firewallsEmpty')}</Empty>}</Await></div>
    {edit && <Edit f={edit} onClose={() => setEdit(null)} />}{del && <Confirm title={t('deleteFirewall')} text={t('deleteFirewallText', { n: del.name })} action={t('deleteFirewall')} busy={rm.isPending} error={rm.error} onYes={() => rm.mutate(del.id)} onClose={() => setDel(null)} />}</>
}
