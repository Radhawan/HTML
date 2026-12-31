import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, useParams } from 'react-router-dom'
import { Await, Checks, Choice, Code, Dialog, Empty, Failure, Field, Note, PageHead, Panel, Severity, useToast } from '../components/ui'
import { ROLES, SEVS, get, query, send, type Role, type Sev } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useMeta, useSession } from '../lib/session'
import type { Key } from '../lib/strings'
import { CRIT } from './NewAudit'

const TABS = [['policy', 'viewer'], ['custom', 'viewer'], ['users', 'admin'], ['activity', 'admin'], ['sessions', 'admin'], ['ai', 'viewer']] as const
export function Settings() {
  const { tab = 'policy' } = useParams()
  const { t } = useI18n()
  const { can } = useSession()
  return <><PageHead title={t('settings')} /><nav aria-label={t('settings')} className="scroll-x mb-5 border-b border-stone"><div className="flex w-max gap-1">{TABS.filter(([, r]) => can(r)).map(([k]) => <NavLink key={k} to={`/settings/${k}`} className={({ isActive }) => `-mb-px border-b-[3px] px-3 py-2 no-underline ${isActive ? 'border-patina font-semibold text-ink' : 'border-transparent text-soft hover:text-ink'}`}>{t(`s_${k}`)}</NavLink>)}</div></nav>
    {tab === 'policy' && <Policy />}{tab === 'custom' && <Custom />}{tab === 'users' && can('admin') && <Users />}{tab === 'activity' && can('admin') && <Activity />}{tab === 'sessions' && can('admin') && <Sessions />}{tab === 'ai' && <Ai />}</>
}

type Num = 'w_impact' | 'w_exploitability' | 'w_exposure' | 'critical_at' | 'high_at' | 'medium_at' | 'low_at' | 'broad_addresses' | 'broad_ports' | 'max_group_depth' | 'max_superusers' | 'idle_timeout_max' | 'phase1_lifetime_max' | 'phase2_lifetime_max' | 'log_retention_min_days'
type P = Record<Num, number> & { criticality_factor: Record<string, number>; disabled_checks: string[]; severity_overrides: Record<string, Sev> }
function Policy() {
  const { t, term, lang } = useI18n()
  const { can } = useSession()
  const meta = useMeta().data!
  const toast = useToast()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['policy'], queryFn: () => get<{ policy: P; defaults: P }>('/risk-policy') })
  const [p, setP] = useState<P | null>(null)
  const [text, setText] = useState('')
  useEffect(() => { if (q.data && !p) setP(q.data.policy) }, [q.data, p])
  const m = useMutation({ mutationFn: () => send('PUT', '/risk-policy', p), onSuccess: () => { toast(t('saved')); void qc.invalidateQueries({ queryKey: ['policy'] }) } })
  const ro = !can('auditor')
  if (!p) return <Await q={q}>{() => null}</Await>
  const num = (k: Num, step = 1, max?: number) => <input type="number" dir="ltr" step={step} min={0} max={max} disabled={ro} className="field w-32" aria-label={t(k as Key)} value={p[k]} onChange={(e) => setP({ ...p, [k]: Number(e.target.value) })} />
  const Row = ({ label, children }: { label: ReactNode; children: ReactNode }) => <div className="flex items-center justify-between gap-4 border-t border-line py-2 first:border-0">{label}{children}</div>
  const sum = Math.round((p.w_impact + p.w_exploitability + p.w_exposure) * 1000) / 1000
  const n = text.toLowerCase()
  const checks = Object.entries(meta.checks).filter(([k, c]) => k !== 'CUSTOM' && (!n || k.toLowerCase().includes(n) || c.title[lang].toLowerCase().includes(n)))
  return <form className="space-y-5" onSubmit={(e) => { e.preventDefault(); m.mutate() }}><p className="max-w-prose text-soft">{ro ? t('readOnly') : t('policyText')}</p><div className="grid items-start gap-5 xl:grid-cols-2">
    <Panel title={t('weights')} note={t('weightsHint')}>{(['w_impact', 'w_exploitability', 'w_exposure'] as const).map((k) => <Row key={k} label={t(k as Key)}>{num(k, 0.05, 1)}</Row>)}<Row label={t('total')}><b className={sum === 1 ? '' : 'text-high'}>{sum}</b></Row></Panel>
    <Panel title={t('thresholds')}>{(['critical', 'high', 'medium', 'low'] as const).map((s) => <Row key={s} label={<Severity s={s} />}><input type="number" dir="ltr" min={1} max={100} disabled={ro} className="field w-32" aria-label={term(s)} value={p[`${s}_at`]} onChange={(e) => setP({ ...p, [`${s}_at`]: Number(e.target.value) })} /></Row>)}</Panel>
    <Panel title={t('limits')}>{(['broad_addresses', 'broad_ports', 'max_group_depth', 'max_superusers', 'idle_timeout_max', 'phase1_lifetime_max', 'phase2_lifetime_max', 'log_retention_min_days'] as const).map((k) => <Row key={k} label={t(k as Key)}>{num(k)}</Row>)}</Panel>
    <Panel title={t('factorCrit')} note={t('criticalityHint')}>{CRIT.map((c) => <Row key={c} label={term(c)}><input type="number" dir="ltr" step={0.05} min={0} max={3} disabled={ro} className="field w-32" aria-label={term(c)} value={p.criticality_factor[c]} onChange={(e) => setP({ ...p, criticality_factor: { ...p.criticality_factor, [c]: Number(e.target.value) } })} /></Row>)}</Panel></div>
    <Panel title={t('checksOff')} note={t('checksOffHint')} action={<input type="search" className="field w-64" placeholder={t('search')} aria-label={t('search')} value={text} onChange={(e) => setText(e.target.value)} />} flush><div className="max-h-[32rem] overflow-y-auto"><table className="tbl"><thead><tr><th>{t('active')}</th><th>{t('checks')}</th><th>{t('severity')}</th></tr></thead><tbody>{checks.map(([k, c]) => <tr key={k}><td><input type="checkbox" disabled={ro} className="size-4 accent-patina" aria-label={k} checked={!p.disabled_checks.includes(k)} onChange={(e) => setP({ ...p, disabled_checks: e.target.checked ? p.disabled_checks.filter((x) => x !== k) : [...p.disabled_checks, k] })} /></td><td>{c.title[lang].replace(/\{[^}]*\}/g, '…')}<Code className="block text-soft">{k}</Code></td><td><select disabled={ro} className="field" aria-label={`${t('severity')} ${k}`} value={p.severity_overrides[k] ?? ''} onChange={(e) => { const o = { ...p.severity_overrides }; if (e.target.value) o[k] = e.target.value as Sev; else delete o[k]; setP({ ...p, severity_overrides: o }) }}><option value="">{t('calculated')}</option>{SEVS.map((s) => <option key={s} value={s}>{term(s)}</option>)}</select></td></tr>)}</tbody></table></div></Panel>
    {m.error && <Failure error={m.error} />}{!ro && <div className="flex gap-2"><button className="btn btn-main" disabled={m.isPending || sum !== 1}>{t('save')}</button><button type="button" className="btn" onClick={() => setP(q.data!.defaults)}>{t('restoreDefaults')}</button></div>}</form>
}

interface Rule { id: string; enabled: boolean; definition: Record<string, unknown> & { id: string; severity: Sev; title_en: string; title_ar?: string; when: Record<string, unknown> } }
const ZK = ['external', 'internal', 'dmz', 'mgmt', 'vpn', 'guest', 'unknown'] as const, LOGS = ['all', 'security', 'none', 'vendor', 'unknown'] as const
const split = (s: string) => s.split(/[,،\n]/).map((x) => x.trim()).filter(Boolean)
function RuleForm({ r, onClose }: { r: Rule | null; onClose: () => void }) {
  const { t, term } = useI18n()
  const meta = useMeta().data!
  const qc = useQueryClient()
  const d = r?.definition, w = (d?.when ?? {}) as Record<string, unknown>
  const s = (k: string) => String(d?.[k] ?? ''), l = (k: string) => ((w[k] as string[]) ?? [])
  const [f, setF] = useState({ id: s('id'), severity: (d?.severity ?? 'medium') as Sev, enabled: r?.enabled ?? true, title_en: s('title_en'), title_ar: s('title_ar'), what_en: s('what_en'), what_ar: s('what_ar'), recommendation_en: s('recommendation_en'), recommendation_ar: s('recommendation_ar'), controls: (d?.controls as string[] ?? []).join(', '),
    action: String(w.action ?? 'allow'), src_zone_kind: l('src_zone_kind') as (typeof ZK)[number][], dst_zone_kind: l('dst_zone_kind') as (typeof ZK)[number][], log: l('log') as (typeof LOGS)[number][], src_zone: l('src_zone').join(', '), dst_zone: l('dst_zone').join(', '), src_overlaps: l('src_overlaps').join(', '), dst_overlaps: l('dst_overlaps').join(', '), service_overlaps: l('service_overlaps').join(', '), name_matches: String(w.name_matches ?? ''), src_any: !!w.src_any, dst_any: !!w.dst_any, service_any: !!w.service_any, comment_missing: !!w.comment_missing, no_profile: w.has_profiles === false })
  const m = useMutation({ mutationFn: () => send('PUT', '/custom-rules', { id: f.id, severity: f.severity, enabled: f.enabled, title_en: f.title_en, title_ar: f.title_ar, what_en: f.what_en, what_ar: f.what_ar, why_en: s('why_en'), why_ar: s('why_ar'), recommendation_en: f.recommendation_en, recommendation_ar: f.recommendation_ar, controls: split(f.controls),
    when: { ...(f.action && { action: f.action }), src_zone_kind: f.src_zone_kind, dst_zone_kind: f.dst_zone_kind, log: f.log, src_zone: split(f.src_zone), dst_zone: split(f.dst_zone), src_overlaps: split(f.src_overlaps), dst_overlaps: split(f.dst_overlaps), service_overlaps: split(f.service_overlaps), name_matches: f.name_matches, missing_profile: l('missing_profile'), ...(f.src_any && { src_any: true }), ...(f.dst_any && { dst_any: true }), ...(f.service_any && { service_any: true }), ...(f.comment_missing && { comment_missing: true }), ...(f.no_profile && { has_profiles: false }) } }), onSuccess: () => { void qc.invalidateQueries({ queryKey: ['custom'] }); onClose() } })
  const txt = (k: 'title_en' | 'title_ar' | 'what_en' | 'what_ar' | 'recommendation_en' | 'recommendation_ar', label: Key, area?: boolean, req?: boolean) => <Field label={t(label)} hint={k === 'what_en' ? t('whatHint') : undefined}>{(id, h) => area ? <textarea id={id} aria-describedby={h} dir={k.endsWith('ar') ? 'rtl' : 'ltr'} className="field" maxLength={1000} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} /> : <input id={id} dir={k.endsWith('ar') ? 'rtl' : 'ltr'} className="field" required={req} maxLength={200} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />}</Field>
  const list = (k: 'src_zone' | 'dst_zone' | 'src_overlaps' | 'dst_overlaps' | 'service_overlaps' | 'name_matches', label: Key, ph: string) => <Field label={t(label)}>{(id) => <input id={id} dir="ltr" placeholder={ph} className="field code" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />}</Field>
  return <Dialog title={r ? r.definition.id : t('newRule')} onClose={onClose} wide><form className="space-y-5" onSubmit={(e) => { e.preventDefault(); m.mutate() }}>
    <div className="grid gap-4 sm:grid-cols-3"><Field label={t('ruleId')} hint={t('ruleIdHint')}>{(id, h) => <input id={id} aria-describedby={h} dir="ltr" className="field code" required readOnly={!!r} pattern="[A-Z0-9][A-Z0-9_\-]{1,31}" value={f.id} onChange={(e) => setF({ ...f, id: e.target.value.toUpperCase() })} />}</Field><Field label={t('severity')}>{(id) => <Choice id={id} className="w-full" value={f.severity} onChange={(v) => setF({ ...f, severity: v })} options={SEVS.map((x) => ({ value: x, label: term(x) }))} />}</Field><label className="flex items-center gap-2 self-center"><input type="checkbox" className="size-4 accent-patina" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} />{t('enabled')}</label></div>
    <div className="grid gap-4 sm:grid-cols-2">{txt('title_en', 'titleEn', false, true)}{txt('title_ar', 'titleAr')}{txt('what_en', 'whatEn', true)}{txt('what_ar', 'whatAr', true)}{txt('recommendation_en', 'recEn', true)}{txt('recommendation_ar', 'recAr', true)}</div>
    <fieldset className="space-y-4 rounded border border-line p-4"><legend className="px-2 font-semibold">{t('conditions')}</legend><p className="text-soft">{t('listHint')}</p>
      <Field label={t('cAction')}>{(id) => <Choice id={id} value={f.action} onChange={(v) => setF({ ...f, action: v })} options={[{ value: 'allow', label: t('allow') }, { value: 'deny', label: t('deny') }, { value: '', label: t('any') }]} />}</Field>
      <div><p className="mb-1 font-medium">{t('cSrcKind')}</p><Checks values={f.src_zone_kind} all={ZK} onChange={(v) => setF({ ...f, src_zone_kind: v })} render={term} /></div><div><p className="mb-1 font-medium">{t('cDstKind')}</p><Checks values={f.dst_zone_kind} all={ZK} onChange={(v) => setF({ ...f, dst_zone_kind: v })} render={term} /></div>
      <div className="grid gap-4 sm:grid-cols-2">{list('src_zone', 'cSrcZone', 'guest*')}{list('dst_zone', 'cDstZone', 'server-*')}{list('src_overlaps', 'cSrc', '10.0.0.0/8')}{list('dst_overlaps', 'cDst', '10.20.0.0/16')}{list('service_overlaps', 'cService', 'tcp/22, tcp/3389')}{list('name_matches', 'cName', '*temp*')}</div>
      <div><p className="mb-1 font-medium">{t('cLog')}</p><Checks values={f.log} all={LOGS} onChange={(v) => setF({ ...f, log: v })} render={(x) => t(`log_${x}`)} /></div>
      <div className="flex flex-wrap gap-x-6 gap-y-2">{([['src_any', 'srcAny'], ['dst_any', 'dstAny'], ['service_any', 'svcAny'], ['no_profile', 'cProfile'], ['comment_missing', 'cComment']] as const).map(([k, lab]) => <label key={k} className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-patina" checked={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.checked })} />{t(lab)}</label>)}</div></fieldset>
    <Field label={`${t('control')} (${t('optional')})`}>{(id) => <><input id={id} dir="ltr" className="field code" list="controls" placeholder="CIS:13.4" value={f.controls} onChange={(e) => setF({ ...f, controls: e.target.value })} /><datalist id="controls">{Object.entries(meta.controls).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</datalist></>}</Field>
    {m.error && <Failure error={m.error} />}<div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>{t('cancel')}</button><button className="btn btn-main" disabled={m.isPending}>{t('save')}</button></div></form></Dialog>
}
function Custom() {
  const { t, lang } = useI18n()
  const { can } = useSession()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['custom'], queryFn: () => get<Rule[]>('/custom-rules') })
  const [edit, setEdit] = useState<Rule | null | undefined>(undefined)
  const rm = useMutation({ mutationFn: (id: string) => send('DELETE', `/custom-rules/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ['custom'] }) })
  return <div className="space-y-4"><div className="flex flex-wrap items-start justify-between gap-3"><p className="max-w-prose text-soft">{t('customText')}</p>{can('auditor') && <button className="btn btn-main" onClick={() => setEdit(null)}><Plus size={17} aria-hidden />{t('newRule')}</button>}</div>{rm.error && <Failure error={rm.error} />}
    <div className="panel scroll-x"><Await q={q}>{(l) => l.length ? <table className="tbl"><thead><tr><th>{t('ruleId')}</th><th>{t('rule')}</th><th>{t('severity')}</th><th>{t('status')}</th><th /></tr></thead><tbody>{l.map((r) => <tr key={r.id}><td><Code className="font-semibold">{r.definition.id}</Code></td><td>{(lang === 'ar' && r.definition.title_ar) || r.definition.title_en}</td><td><Severity s={r.definition.severity} /></td><td>{r.enabled ? t('enabled') : t('disabled')}</td><td className="text-end whitespace-nowrap">{can('auditor') && <><button className="btn btn-quiet min-h-8 px-2" aria-label={`${t('edit')} ${r.definition.id}`} onClick={() => setEdit(r)}><Pencil size={16} aria-hidden /></button><button className="btn btn-quiet min-h-8 px-2 text-soft" aria-label={`${t('delete')} ${r.definition.id}`} onClick={() => rm.mutate(r.id)}><Trash2 size={16} aria-hidden /></button></>}</td></tr>)}</tbody></table> : <Empty>{t('customEmpty')}</Empty>}</Await></div>{edit !== undefined && <RuleForm r={edit} onClose={() => setEdit(undefined)} />}</div>
}

interface UserRow { id: string; email: string; name: string; role: Role; is_active: boolean; totp_enabled: boolean; last_login_at: string | null; temporary_password?: string }
function Users() {
  const { t, date } = useI18n()
  const { me } = useSession()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['users'], queryFn: () => get<UserRow[]>('/users') })
  const [f, setF] = useState<{ email: string; name: string; role: Role } | null>(null)
  const [secret, setSecret] = useState<UserRow | null>(null)
  const done = (u: UserRow) => { void qc.invalidateQueries({ queryKey: ['users'] }); void qc.invalidateQueries({ queryKey: ['team'] }); if (u.temporary_password) setSecret(u) }
  const add = useMutation({ mutationFn: () => send<UserRow>('POST', '/users', f), onSuccess: (u) => { setF(null); done(u) } })
  const ch = useMutation({ mutationFn: ({ id, ...b }: { id: string; role?: Role; is_active?: boolean; reset_password?: boolean; reset_mfa?: boolean }) => send<UserRow>('PATCH', `/users/${id}`, b), onSuccess: done })
  return <div className="space-y-4"><div className="flex justify-end"><button className="btn btn-main" onClick={() => setF({ email: '', name: '', role: 'analyst' })}><Plus size={17} aria-hidden />{t('newUser')}</button></div>{ch.error && <Failure error={ch.error} />}
    <div className="panel scroll-x"><Await q={q}>{(l) => <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('role')}</th><th>{t('mfa')}</th><th>{t('lastLogin')}</th><th /></tr></thead><tbody>{l.map((u) => <tr key={u.id} className={u.is_active ? '' : 'text-soft'}><td><b>{u.name}</b>{!u.is_active && ` (${t('inactive')})`}<bdi dir="ltr" className="block text-soft">{u.email}</bdi></td><td><Choice label={`${t('role')} ${u.name}`} value={u.role} onChange={(r) => ch.mutate({ id: u.id, role: r })} options={ROLES.map((r) => ({ value: r, label: t(`r_${r}`) }))} /></td><td>{u.totp_enabled ? t('yes') : t('no')}</td><td className="whitespace-nowrap">{u.last_login_at ? date(u.last_login_at, true) : t('never')}</td><td className="text-end"><span className="flex flex-wrap justify-end gap-1">{u.id !== me!.id && <><button className="btn btn-quiet min-h-9" onClick={() => ch.mutate({ id: u.id, reset_password: true })}>{t('resetPassword')}</button>{u.totp_enabled && <button className="btn btn-quiet min-h-9" onClick={() => ch.mutate({ id: u.id, reset_mfa: true })}>{t('resetMfa')}</button>}<button className="btn btn-quiet min-h-9" onClick={() => ch.mutate({ id: u.id, is_active: !u.is_active })}>{u.is_active ? t('deactivate') : t('activate')}</button></>}</span></td></tr>)}</tbody></table>}</Await></div>
    {f && <Dialog title={t('newUser')} onClose={() => setF(null)}><form className="space-y-4" onSubmit={(e) => { e.preventDefault(); add.mutate() }}><Field label={t('name')}>{(id) => <input id={id} className="field" required minLength={2} maxLength={120} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />}</Field><Field label={t('email')}>{(id) => <input id={id} dir="ltr" type="email" className="field" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />}</Field><fieldset><legend className="mb-1 font-medium">{t('role')}</legend>{ROLES.map((r) => <label key={r} className="flex items-start gap-2 py-1"><input type="radio" name="role" className="mt-1.5 size-4 accent-patina" checked={f.role === r} onChange={() => setF({ ...f, role: r })} /><span><b>{t(`r_${r}`)}</b><span className="block text-soft">{t(`rh_${r}`)}</span></span></label>)}</fieldset>{add.error && <Failure error={add.error} />}<div className="flex justify-end gap-2"><button type="button" className="btn" onClick={() => setF(null)}>{t('cancel')}</button><button className="btn btn-main" disabled={add.isPending}>{t('add')}</button></div></form></Dialog>}
    {secret && <Dialog title={secret.name} onClose={() => setSecret(null)}><p>{t('tempPassword', { n: secret.name })}</p><p className="my-4 text-xl"><Code>{secret.temporary_password}</Code></p><button className="btn btn-main" onClick={() => setSecret(null)}>{t('close')}</button></Dialog>}</div>
}

interface Entry { id: number; at: string; actor: string; action: string; object_type: string; object_id: string; ip: string; detail: Record<string, unknown> }
function Activity() {
  const { t, date } = useI18n()
  const q = useInfiniteQuery({ queryKey: ['activity'], initialPageParam: 0, queryFn: ({ pageParam }) => get<{ items: Entry[] }>('/activity' + query({ before: pageParam || undefined })), getNextPageParam: (l) => (l.items.length === 100 ? l.items[99].id : undefined) })
  const v = useMutation({ mutationFn: () => get<{ entries: number; intact: boolean; first_broken: number | null }>('/activity/verify') })
  return <div className="space-y-4"><div className="flex flex-wrap items-center gap-3"><button className="btn" disabled={v.isPending} onClick={() => v.mutate()}>{t('verifyLog')}</button>{v.data && <p role="status" className="font-medium">{v.data.intact ? t('logIntact', { n: v.data.entries }) : t('logBroken', { n: v.data.first_broken! })}</p>}</div>{v.error && <Failure error={v.error} />}
    <div className="panel scroll-x"><Await q={q}>{(d) => <table className="tbl"><thead><tr><th>{t('date')}</th><th>{t('actor')}</th><th>{t('event')}</th><th>{t('details')}</th><th>{t('ip')}</th></tr></thead><tbody>{d.pages.flatMap((p) => p.items).map((e) => <tr key={e.id}><td className="whitespace-nowrap">{date(e.at, true)}</td><td><bdi dir="ltr">{e.actor}</bdi></td><td><Code>{e.action}</Code></td><td className="max-w-md"><Code className="text-soft">{Object.entries(e.detail).map(([k, x]) => `${k}: ${typeof x === 'object' ? JSON.stringify(x) : x}`).join(', ').slice(0, 400)}</Code></td><td><Code>{e.ip}</Code></td></tr>)}</tbody></table>}</Await></div>{q.hasNextPage && <button className="btn" disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>{t('older')}</button>}</div>
}
function Sessions() {
  const { t, date } = useI18n()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['sessions'], queryFn: () => get<{ id: string; user: string; ip: string; user_agent: string; created_at: string; last_seen_at: string }[]>('/sessions') })
  const rm = useMutation({ mutationFn: (id: string) => send('DELETE', `/sessions/${id}`), onSuccess: () => qc.invalidateQueries({ queryKey: ['sessions'] }) })
  return <div className="panel scroll-x">{rm.error && <Failure error={rm.error} />}<Await q={q}>{(l) => <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('lastSeen')}</th><th>{t('ip')}</th><th>{t('browser')}</th><th /></tr></thead><tbody>{l.map((s) => <tr key={s.id}><td className="font-semibold">{s.user}</td><td className="whitespace-nowrap">{date(s.last_seen_at, true)}</td><td><Code>{s.ip}</Code></td><td className="max-w-md text-soft"><bdi dir="ltr">{s.user_agent}</bdi></td><td className="text-end"><button className="btn min-h-9" onClick={() => rm.mutate(s.id)}>{t('endSession')}</button></td></tr>)}</tbody></table>}</Await></div>
}
function Ai() {
  const { t } = useI18n()
  const { can } = useSession()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['ai'], queryFn: () => get<{ configured: boolean; enabled: boolean; host: string; model: string; external_allowed: boolean }>('/ai') })
  const m = useMutation({ mutationFn: (enabled: boolean) => send('PUT', '/ai', { enabled }), onSuccess: () => qc.invalidateQueries({ queryKey: ['ai'] }) })
  return <Await q={q}>{(d) => <Panel title={t('s_ai')}><div className="max-w-prose space-y-4"><p>{t('aiText')}</p>{d.configured ? <><p>{t('aiEndpoint', { h: d.host, m: d.model })}</p>{d.external_allowed && <Note>{t('aiExternal')}</Note>}{can('admin') && <button className="btn btn-main" disabled={m.isPending} onClick={() => m.mutate(!d.enabled)}>{d.enabled ? t('aiOff') : t('aiOn')}</button>}</> : <Note>{t('aiNotConfigured')}</Note>}{m.error && <Failure error={m.error} />}</div></Panel>}</Await>
}
