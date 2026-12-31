import { useMutation, useQuery } from '@tanstack/react-query'
import { FileText, RotateCw } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, NavLink, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { FindingsTable } from '../components/FindingsTable'
import { Meter, SevBars, Wall } from '../components/charts'
import { Await, Choice, Code, CodeList, Empty, Failure, Note, PageHead, Panel, SEV_COLOR, Severity } from '../components/ui'
import { SEVS, get, query, send, type AuditFull, type Brick, type Compliance, type Outcome, type Sev, type SevRow, type Status } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useMeta, useSession } from '../lib/session'
import type { Key } from '../lib/strings'
import { Setting, Tech, entry, range } from '../components/Tech'
import { ParseIssues, Progress } from './NewAudit'
import { Handling } from './Overview'

const TABS = ['overview', 'findings', 'rules', 'nat', 'objects', 'network', 'vpn', 'management', 'compliance', 'coverage', 'source'] as const
type Tab = (typeof TABS)[number]
type Dict = Record<string, any>
const useModel = <T,>(id: string, part: string) => useQuery({ queryKey: ['model', id, part], queryFn: () => get<T>(`/audits/${id}/model/${part}`), staleTime: 60_000 })
const rank = (s: Sev) => SEVS.indexOf(s)
const ref = (o: Dict) => (o.ref ? (o.ref as { start: number }).start : null)
const ports = (l: [number, number][]) => l.map(range)

export function AuditPage() {
  const { id = '', tab = 'overview' } = useParams()
  const { t, date, term, sep } = useI18n()
  const { can } = useSession()
  const nav = useNavigate()
  const q = useQuery({ queryKey: ['audit', id], queryFn: () => get<AuditFull>(`/audits/${id}`) })
  const again = useMutation({ mutationFn: () => send<{ id: string }>('POST', `/audits/${id}/rerun`), onSuccess: (r) => nav(`/audits/${r.id}`) })
  const cur: Tab = TABS.includes(tab as Tab) ? (tab as Tab) : 'overview'
  return <Await q={q}>{(a) => a.status === 'queued' || a.status === 'running' ? <><PageHead title={a.name} /><Progress id={id} onDone={() => void q.refetch()} /></> : a.status === 'failed' ? <><PageHead title={a.name} sub={a.firewall_name} /><div className="panel p-6" role="alert"><h2>{t('auditFailed')}</h2><p className="mt-2">{term(a.error_code)}</p>{a.error_detail && <Code className="text-soft">{a.error_detail}</Code>}<p className="mt-3 text-soft">{t('file')}: <Code>{a.config.filename}</Code></p></div></> : <>
    <PageHead title={a.name} sub={<><bdi>{a.firewall_name}</bdi>{sep}<bdi dir="ltr">{`${a.summary!.device.product} ${a.summary!.device.model} ${a.version}`}</bdi>{sep}<bdi>{date(a.finished_at, true)}</bdi></>}>{can('auditor') && <><button className="btn" disabled={again.isPending} onClick={() => again.mutate()}><RotateCw size={16} aria-hidden />{t('rerun')}</button><Link className="btn btn-main" to={`/reports?audit=${id}`}><FileText size={16} aria-hidden />{t('createReport')}</Link></>}</PageHead>
    {again.error && <div className="mb-4"><Failure error={again.error} /></div>}
    <nav aria-label={a.name} className="scroll-x mb-5 border-b border-stone"><div className="flex w-max gap-1">{TABS.map((x) => <NavLink key={x} to={`/audits/${id}/${x}`} aria-current={cur === x ? 'page' : undefined} className={`-mb-px border-b-[3px] px-3 py-2 whitespace-nowrap no-underline ${cur === x ? 'border-patina font-semibold text-ink' : 'border-transparent text-soft hover:text-ink'}`}>{t(`t_${x}`)}</NavLink>)}</div></nav>
    {cur === 'overview' && <Summary a={a} />}{cur === 'findings' && <FindingsTable auditId={id} />}{cur === 'rules' && <Rules id={id} />}{cur === 'nat' && <Nat id={id} />}{cur === 'objects' && <Objects id={id} />}{cur === 'network' && <Network id={id} a={a} />}{cur === 'vpn' && <Vpn id={id} />}{cur === 'management' && <Management id={id} />}{cur === 'compliance' && <Frameworks id={id} />}{cur === 'coverage' && <Coverage a={a} />}{cur === 'source' && <Source id={id} />}
  </>}</Await>
}

function Summary({ a }: { a: AuditFull }) {
  const { t, term, num } = useI18n()
  const nav = useNavigate()
  const s = a.summary!, st = s.stats
  const list = useQuery({ queryKey: ['findings', 'summary', a.id], queryFn: () => get<{ firewalls: { wall: Brick[]; id: string }[]; categories: (SevRow & { category: string })[]; zones: (SevRow & { zone: string })[] }>('/dashboard' + query({ firewall_id: a.firewall_id })) })
  const isLatest = list.data?.firewalls?.[0]?.id === a.id
  return <div className="space-y-5">
    <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]"><div className="space-y-5">
      <Panel><div className="grid gap-6 sm:grid-cols-[11rem_minmax(0,1fr)]"><div><p className="text-soft">{t('posture')}</p><p className="text-6xl leading-tight font-bold">{a.posture ?? '-'}</p><p className="text-soft">{t('coverage')}: {a.coverage}%</p></div>
        <div><div className="grid grid-cols-3 gap-4 sm:grid-cols-5">{SEVS.map((x) => <button key={x} className="group text-start" onClick={() => nav(`/audits/${a.id}/findings?severity=${x}`)}><span className="block text-3xl leading-tight font-bold group-hover:text-patina">{num(a.counts[x])}</span><Severity s={x} /></button>)}</div>
          <dl className="mt-5 flex flex-wrap gap-x-8 gap-y-2 border-t border-line pt-3">{([['rules', st.rules], ['natRules', st.nat_rules], ['objects', st.objects], ['interfaces', st.interfaces], ['tunnels', st.tunnels], ['admins', st.admins]] as [Key, number][]).map(([k, v]) => <div key={k}><dt className="text-soft">{t(k)}</dt><dd className="font-semibold">{num(v)}</dd></div>)}</dl></div></div>
        <p className="mt-4 text-soft">{t('postureNote')}</p></Panel>
      {isLatest && list.data!.firewalls[0].wall.length > 0 && <Panel title={t('wallTitle')} note={t('wallText')}><Wall bricks={list.data!.firewalls[0].wall} height={20} onPick={(b) => nav(`/audits/${a.id}/rules?key=${encodeURIComponent(b.key)}`)} /></Panel>}</div>
      <div className="space-y-5"><Panel title={t('remediation')}><Handling counts={a.remediation as Partial<Record<Status, number>>} /></Panel><Panel title={t('checks')}><ul>{(['issues_found', 'no_issue_found', 'not_assessable', 'not_applicable', 'disabled'] as const).filter((k) => st.checks[k]).map((k) => <li key={k} className="flex justify-between py-1"><span>{t(k)}</span><span className="tabular-nums">{st.checks[k]}</span></li>)}</ul><Link to={`/audits/${a.id}/coverage`}>{t('coverageTitle')}</Link></Panel></div></div>
    {isLatest && <div className="grid items-start gap-5 xl:grid-cols-2"><Panel title={t('byCategory')}><SevBars rows={list.data!.categories} head={t('category')} name={(r) => term('cat_' + r.category)} onPick={(r) => nav(`/audits/${a.id}/findings?category=${r.category}`)} /></Panel><Panel title={t('byZone')}><SevBars rows={list.data!.zones} head={t('zone')} name={(r) => <Code>{r.zone}</Code>} onPick={(r) => nav(`/audits/${a.id}/findings?zone=${encodeURIComponent(r.zone)}`)} /></Panel></div>}
    <div className="grid items-start gap-5 xl:grid-cols-2"><Panel title={t('topRules')} flush><table className="tbl"><tbody>{st.top_rules.slice(0, 8).map((r) => <tr key={r.key} className="link" onClick={() => nav(`/audits/${a.id}/rules?key=${encodeURIComponent(r.key)}`)}><td><Link to={`/audits/${a.id}/rules?key=${encodeURIComponent(r.key)}`}><Code>{`${r.id} ${r.name}`.trim()}</Code></Link></td><td><Severity s={r.severity} /></td><td className="num">{r.findings}</td></tr>)}</tbody></table></Panel>
      <Panel title={t('exposed')} flush>{st.exposed_services.length ? <table className="tbl"><tbody>{st.exposed_services.map((x, i) => <tr key={i}><td><Code>{x.service === 'any' ? t('any') : x.service}</Code>{x.risky && <span className="ms-2 text-soft">{t('sensitive')}</span>}</td><td>{t('rules')} <CodeList items={x.rules} /></td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('exposedNone')}</p>}</Panel></div>
    </div>
}

interface RuleRow { key: string; id: string; name: string; position: number; scope: string; ruleset: string; enabled: boolean; action: string; src_zones: string[]; dst_zones: string[]; src: string[]; dst: string[]; src_negate: boolean; dst_negate: boolean; services: string[]; applications: string[]; log: string; profiles: Record<string, string>; ref: { start: number } | null; findings: { id: string; number: string; severity: Sev; status: Status }[]; relations: { rule: string; key: string; kind: string }[] }
function Rules({ id }: { id: string }) {
  const { t, lang, num } = useI18n()
  const meta = useMeta().data!
  const q = useModel<{ rules: RuleRow[] }>(id, 'rules')
  const [sp, setSp] = useSearchParams()
  const [text, setText] = useState('')
  const [only, setOnly] = useState(false)
  const [limit, setLimit] = useState(150)
  const key = sp.get('key')
  const row = useRef<HTMLTableRowElement>(null)
  useEffect(() => { row.current?.scrollIntoView({ block: 'center' }) }, [key, q.data])
  const relTitle = (k: string) => { const base = k.replace(/_BY$/, ''); return meta.checks[base]?.title[lang].replace(/\{[^}]*\}/g, '…') ?? k }
  return <Await q={q}>{({ rules }) => {
    const n = text.trim().toLowerCase()
    const list = rules.filter((r) => (!only || r.findings.length) && (!n || [r.id, r.name, ...r.src, ...r.dst, ...r.services, ...r.src_zones, ...r.dst_zones, ...r.applications].some((x) => x.toLowerCase().includes(n))))
    const at = key ? list.findIndex((r) => r.key === key) : -1
    const show = list.slice(0, Math.max(limit, at + 20))
    const multi = new Set(rules.map((r) => r.scope)).size > 1
    return <div><div className="mb-3 flex flex-wrap items-center gap-4"><input type="search" className="field max-w-sm" placeholder={t('searchRules')} aria-label={t('searchRules')} value={text} onChange={(e) => { setText(e.target.value); if (key) setSp({}, { replace: true }) }} /><label className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-patina" checked={only} onChange={(e) => setOnly(e.target.checked)} />{t('onlyWithFindings')}</label><span className="text-soft">{num(list.length)} / {num(rules.length)}</span></div>
      <div className="panel scroll-x">{list.length ? <table className="tbl"><thead><tr><th>{t('rule')}</th><th>{t('from')}</th><th>{t('to')}</th><th>{t('source')}</th><th>{t('destination')}</th><th>{t('service')}</th><th>{t('action')}</th><th>{t('logging')}</th><th>{t('findings')}</th></tr></thead><tbody>{show.map((r) => <tr key={r.key} ref={r.key === key ? row : undefined} className={`${r.key === key ? 'bg-wash' : ''} ${r.enabled ? '' : 'text-soft'}`}>
        <td><Code className="font-semibold">{r.id}</Code>{r.name && <Code className="block text-soft">{r.name}</Code>}{multi && <Code className="block text-soft">{r.scope}</Code>}{!r.enabled && <span className="block">{t('disabledRule')}</span>}<span className="block text-soft">{t('line')} {ref(r)}</span></td><td><CodeList items={r.src_zones} /></td><td><CodeList items={r.dst_zones} /></td><td>{r.src_negate && '! '}<CodeList items={r.src} /></td><td>{r.dst_negate && '! '}<CodeList items={r.dst} /></td><td><CodeList items={r.services} />{r.applications.length > 0 && <span className="block text-soft"><CodeList items={r.applications} /></span>}</td><td>{t(r.action as Key)}</td><td>{t(`log_${r.log}` as Key)}</td>
        <td className="min-w-40">{[...r.findings].sort((x, y) => rank(x.severity) - rank(y.severity)).map((f) => <Link key={f.id} to={`/findings/${f.id}`} className="me-3 inline-flex items-center gap-1"><Severity s={f.severity} compact /><Code>{f.number}</Code></Link>)}{r.relations.map((x, i) => <button key={i} title={relTitle(x.kind)} className="block text-start text-soft hover:text-patina" onClick={() => setSp({ key: x.key })}>{t('relations')}: {t('ruleN', { a: x.rule })}</button>)}</td></tr>)}</tbody></table> : <Empty>{t('noRules')}</Empty>}{show.length < list.length && <div className="border-t border-line p-3 text-center"><button className="btn" onClick={() => setLimit(show.length + 300)}>{t('more', { n: num(list.length - show.length) })}</button></div>}</div></div>
  }}</Await>
}

function Nat({ id }: { id: string }) {
  const { t } = useI18n()
  const q = useModel<{ nat: Dict[] }>(id, 'nat')
  return <Await q={q}>{(d) => <div className="panel scroll-x">{d.nat.length ? <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('type')}</th><th>{t('interface')}</th><th>{t('publicSide')}</th><th>{t('internalSide')}</th><th>{t('ports')}</th><th className="num">{t('line')}</th></tr></thead><tbody>{d.nat.map((n) => <tr key={n.key} className={n.enabled ? '' : 'text-soft'}><td><Code className="font-semibold">{n.name || n.id}</Code>{!n.enabled && <span className="block">{t('disabledRule')}</span>}</td><td>{t(n.kind as Key)}</td><td><CodeList items={n.src_zones} /></td><td>{n.external ? <Code>{n.external}</Code> : <CodeList items={n.orig_dst} />}</td><td><Code>{n.mapped}</Code></td><td>{n.ext_ports.length ? <Code>{ports(n.ext_ports).join(', ')}{n.mapped_ports.length ? ` > ${ports(n.mapped_ports).join(', ')}` : ''}</Code> : n.kind === 'snat' ? '' : t('any')}</td><td className="num">{ref(n)}</td></tr>)}</tbody></table> : <Empty>{t('noNat')}</Empty>}</div>}</Await>
}

function Objects({ id }: { id: string }) {
  const { t, num } = useI18n()
  const q = useModel<Dict>(id, 'objects')
  const [kind, setKind] = useState<'addresses' | 'address_groups' | 'services' | 'service_groups'>('addresses')
  const [text, setText] = useState('')
  const [unused, setUnused] = useState(false)
  const [limit, setLimit] = useState(200)
  return <Await q={q}>{(d) => {
    const p = kind.startsWith('address') ? 'a' : 's'
    const dep = (o: Dict): Dict => d.dependencies[`${p}:${o.scope}/${o.name}`] ?? {}
    const refs = (o: Dict) => (dep(o).rules?.length ?? 0) + (dep(o).groups?.length ?? 0) + (dep(o).other?.length ?? 0) + (dep(o).nat?.length ?? 0)
    const n = text.trim().toLowerCase()
    const content = (o: Dict): string[] => o.members ?? (o.entries ? o.entries.map(entry) : [o.value])
    const list = (d[kind] as Dict[]).filter((o) => (!unused || (!refs(o) && !o.builtin)) && (!n || o.name.toLowerCase().includes(n) || content(o).some((x) => String(x).toLowerCase().includes(n))))
    return <div><div className="mb-3 flex flex-wrap items-center gap-3"><Choice label={t('objType')} value={kind} onChange={(v) => { setKind(v); setLimit(200) }} options={(['addresses', 'address_groups', 'services', 'service_groups'] as const).map((k) => ({ value: k, label: `${t(k)} (${num(d[k].length)})` }))} /><input type="search" className="field max-w-xs" placeholder={t('search')} aria-label={t('search')} value={text} onChange={(e) => setText(e.target.value)} /><label className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-patina" checked={unused} onChange={(e) => setUnused(e.target.checked)} />{t('unusedOnly')}</label></div>
      <div className="panel scroll-x">{list.length ? <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('content')}</th><th>{t('usedBy')}</th><th className="num">{t('line')}</th></tr></thead><tbody>{list.slice(0, limit).map((o) => { const x = dep(o); return <tr key={`${o.scope}/${o.name}`}><td><Code className="font-semibold">{o.name}</Code>{o.comment && <bdi className="block text-soft">{o.comment}</bdi>}</td><td><CodeList items={content(o)} max={6} /></td><td>{x.rules?.length > 0 && <span className="block">{t('rules')} <CodeList max={8} items={x.rules.map((k: string) => d.rules[k]?.id ?? k)} /></span>}{x.groups?.length > 0 && <span className="block">{t('groupsN')} <CodeList items={x.groups.map((k: string) => k.split('/').slice(1).join('/'))} /></span>}{x.nat?.length > 0 && <span className="block">{t('nat')} <CodeList items={x.nat} /></span>}{x.other?.length > 0 && <span className="block">{t('elsewhere')} <CodeList items={x.other} /></span>}{!refs(o) && <span className="text-soft">{t('notReferenced')}</span>}</td><td className="num">{ref(o)}</td></tr> })}</tbody></table> : <Empty>{t('none')}</Empty>}{list.length > limit && <div className="border-t border-line p-3 text-center"><button className="btn" onClick={() => setLimit(limit + 500)}>{t('more', { n: num(list.length - limit) })}</button></div>}</div></div>
  }}</Await>
}

function Network({ id, a }: { id: string; a: AuditFull }) {
  const { t, term } = useI18n()
  const q = useModel<{ interfaces: Dict[]; zones: Dict[] }>(id, 'network')
  const m = a.summary!.stats.zone_matrix ?? [], cls = a.summary!.stats.zones ?? []
  const src = [...new Set(m.map((x) => x.src))], dst = [...new Set(m.map((x) => x.dst))]
  return <div className="space-y-5">
    {m.length > 0 && <Panel title={t('matrix')} note={t('matrixText')}><div className="scroll-x"><table className="border-separate border-spacing-0.5"><thead><tr><th className="p-2 text-start font-medium text-soft">{t('from')} \ {t('to')}</th>{dst.map((z) => <th key={z} className="p-2 font-medium"><Code>{z}</Code></th>)}</tr></thead><tbody>{src.map((s) => <tr key={s}><th className="p-2 text-start font-medium"><Code>{s}</Code></th>{dst.map((z) => { const c = m.find((x) => x.src === s && x.dst === z); return <td key={z} className={`min-w-24 rounded-[3px] p-2 text-center ${c ? '' : 'bg-raise'}`} style={c ? { background: `color-mix(in oklab, var(--patina) ${Math.min(34, 10 + c.count * 4)}%, var(--surface))` } : undefined}>{c && <><b>{c.count || t('byDefault')}</b><span className="block text-sm">{c.any_service ? t('anyService') : t('limited')}</span></>}</td> })}</tr>)}</tbody></table></div></Panel>}
    <Panel title={t('classification')} note={t('classHint')} flush><table className="tbl"><thead><tr><th>{t('zone')}</th><th>{t('classification')}</th><th className="num">{t('confidence')}</th><th>{t('evidence')}</th></tr></thead><tbody>{cls.map((z, i) => <tr key={i}><td><Code className="font-semibold">{z.name}</Code>{cls.some((y) => y.scope !== z.scope) && <Code className="block text-soft">{z.scope}</Code>}</td><td>{term(z.kind)}</td><td className="num">{z.confidence}%</td><td>{z.evidence.map((e, j) => <span key={j} className="block">{term(e.code)} <Code className="text-soft">{e.detail}</Code></span>)}</td></tr>)}</tbody></table></Panel>
    <Await q={q}>{(d) => <Panel title={t('interfaces')} flush><table className="tbl"><thead><tr><th>{t('interface')}</th><th>{t('address')}</th><th>{t('zone')}</th><th>{t('type')}</th><th className="num">{t('line')}</th></tr></thead><tbody>{d.interfaces.map((i) => <tr key={i.scope + i.name} className={i.enabled ? '' : 'text-soft'}><td><Code className="font-semibold">{i.name}</Code>{(i.alias || i.description) && <bdi className="block text-soft">{i.alias || i.description}</bdi>}{!i.enabled && <span className="block">{t('disabledRule')}</span>}</td><td><CodeList items={i.ips} /></td><td><Code>{i.zone}</Code></td><td><Code>{[i.kind, i.role].filter(Boolean).join(' ')}</Code></td><td className="num">{ref(i)}</td></tr>)}</tbody></table></Panel>}</Await></div>
}

const val = (s: Dict | undefined, t: (k: Key) => string): ReactNode => (!s || s.origin === 'unknown' ? <span className="text-soft">{t('unknown')}</span> : <><Tech v={s.value} />{s.origin === 'default' && <span className="block text-sm text-soft">{t('o_default')}</span>}</>)
function Vpn({ id }: { id: string }) {
  const { t } = useI18n()
  const q = useModel<{ tunnels: Dict[]; remote_access: Dict[] }>(id, 'vpn')
  return <Await q={q}>{(d) => !d.tunnels.length && !d.remote_access.length ? <div className="panel"><Empty>{t('noVpn')}</Empty></div> : <div className="space-y-5">
    {d.tunnels.length > 0 && <Panel title={t('tunnels')} flush><table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('phase')}</th><th>{t('peer')}</th><th>IKE</th><th>{t('proposals')}</th><th>{t('dh')}</th><th>PFS</th><th className="num">{t('line')}</th></tr></thead><tbody>{d.tunnels.map((x) => <tr key={x.scope + x.phase + x.name}><td><Code className="font-semibold">{x.name}</Code></td><td>{x.phase}</td><td><Code>{x.peer}</Code></td><td>{x.phase === 1 ? val(x.ike_version, t) : ''}</td><td><CodeList max={8} items={x.proposals.map((p: Dict) => [p.encryption, p.hash].filter(Boolean).join('-'))} /></td><td>{x.dh_groups.length ? <CodeList items={x.dh_groups} /> : !x.dh_known && <span className="text-soft">{t('unknown')}</span>}</td><td>{x.phase === 2 ? val(x.pfs, t) : ''}</td><td className="num">{ref(x)}</td></tr>)}</tbody></table></Panel>}
    {d.remote_access.map((r) => <Panel key={r.scope + r.name} title={<>{t('remoteAccess')} <Code>{r.name}</Code></>}><dl className="grid gap-x-8 gap-y-3 sm:grid-cols-3"><div><dt className="text-soft">{t('interface')}</dt><dd><CodeList items={r.interfaces} /></dd></div><div><dt className="text-soft">{t('permitted')}</dt><dd>{r.sources.length ? <CodeList items={r.sources} /> : t('notRestricted')}</dd></div><div><dt className="text-soft">TLS</dt><dd>{val(r.min_tls, t)}</dd></div></dl></Panel>)}</div>}</Await>
}
function Management({ id }: { id: string }) {
  const { t } = useI18n()
  const q = useModel<Dict>(id, 'management')
  const yn = (v: boolean | null) => (v === null || v === undefined ? <span className="text-soft">{t('unknown')}</span> : v ? t('yes') : t('no'))
  return <Await q={q}>{(d) => <div className="space-y-5"><div className="grid items-start gap-5 xl:grid-cols-2">
    <Panel title={t('mgmtAccess')} flush>{d.access.length ? <table className="tbl"><thead><tr><th>{t('interface')}</th><th>{t('service')}</th><th>{t('permitted')}</th><th className="num">{t('line')}</th></tr></thead><tbody>{d.access.map((x: Dict, i: number) => <tr key={i}><td><Code>{x.interface}</Code></td><td><Code>{`${x.protocol}${x.port ? ' ' + x.port : ''}`}</Code></td><td>{x.sources === null ? t('notRestricted') : <CodeList items={x.sources} />}</td><td className="num">{ref(x)}</td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('unknown')}</p>}</Panel>
    <Panel title={t('admins')} flush>{d.admins.length ? <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('profile')}</th><th>{t('mfa')}</th><th>{t('trusted')}</th></tr></thead><tbody>{d.admins.map((x: Dict, i: number) => <tr key={i}><td><Code className="font-semibold">{x.name}</Code>{x.api && <span className="ms-2 text-soft">API</span>}</td><td><Code>{x.profile}</Code></td><td>{x.api ? '' : yn(x.mfa)}</td><td>{x.trusted_hosts.length ? <CodeList items={x.trusted_hosts} /> : t('notRestricted')}</td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('unknown')}</p>}</Panel>
    <Panel title={t('logTargets')} flush>{d.log_targets.length ? <table className="tbl"><thead><tr><th>{t('type')}</th><th>{t('destination')}</th><th>{t('transport')}</th></tr></thead><tbody>{d.log_targets.map((x: Dict, i: number) => <tr key={i}><td><Code>{x.kind}</Code></td><td><Code>{x.address}</Code></td><td>{x.transport === 'unknown' ? t('unknown') : <Code>{x.transport}</Code>}</td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('noTargets')}</p>}</Panel>
    <Panel title={t('snmp')} flush>{d.snmp.length ? <table className="tbl"><thead><tr><th>{t('name')}</th><th>{t('version')}</th><th>{t('permitted')}</th><th className="num">{t('line')}</th></tr></thead><tbody>{d.snmp.map((x: Dict, i: number) => <tr key={i}><td><Code className="font-semibold">{x.name}</Code>{x.write && <span className="block">{t('write')}</span>}</td><td><Code>{[x.version, x.security].filter(Boolean).join(' ')}</Code></td><td>{x.hosts.length ? <CodeList items={x.hosts} /> : t('notRestricted')}</td><td className="num">{ref(x)}</td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('noSnmp')}</p>}</Panel>
    <Panel title={t('ha')}>{d.ha?.enabled ? <dl className="space-y-1.5"><div className="flex justify-between gap-4"><dt className="text-soft">{t('type')}</dt><dd><Code>{d.ha.mode}</Code></dd></div>{Object.entries(d.ha.settings as Dict).map(([k, v]) => <div key={k} className="flex justify-between gap-4 border-t border-line pt-1.5"><dt><Code className="text-soft">{k}</Code></dt><dd className="text-end">{val(v, t)}</dd></div>)}</dl> : <p className="text-soft">{t('haOff')}</p>}</Panel></div>
    <Panel title={t('globalSettings')} flush><table className="tbl"><thead><tr><th>{t('setting')}</th><th>{t('value')}</th><th className="num">{t('line')}</th></tr></thead><tbody>{Object.entries(d.settings as Dict).map(([k, v]) => <tr key={k}><td><Setting k={k} /></td><td>{val(v, t)}</td><td className="num">{v.origin === 'explicit' ? ref(v) : ''}</td></tr>)}</tbody></table></Panel></div>}</Await>
}

function Frameworks({ id }: { id: string }) {
  const { t, lang } = useI18n()
  const q = useQuery({ queryKey: ['compliance', id], queryFn: () => get<Compliance[]>(`/audits/${id}/compliance`) })
  return <div className="space-y-5"><Note>{t('complianceNote')}</Note><Await q={q}>{(l) => <>{l.map((c) => <Panel key={c.framework} title={<bdi dir="ltr">{c.name}</bdi>} note={t('ofControls', { a: c.summary.findings, b: c.controls.length })} flush><table className="tbl"><thead><tr><th>{t('control')}</th><th>{t('reason')}</th><th>{t('status')}</th></tr></thead><tbody>{c.controls.map((k) => <tr key={k.ref}><td className="min-w-56"><a href={k.url} target="_blank" rel="noreferrer"><Code>{k.id}</Code></a> <bdi dir="ltr">{k.title}</bdi></td><td className="text-soft">{k.relevance[lang]}</td><td className="whitespace-nowrap">{k.status === 'findings' ? <><Link to={`/audits/${id}/findings?control=${encodeURIComponent(k.ref)}`} className="font-semibold">{t('c_findings', { n: k.findings })}</Link><span aria-hidden className="mt-1 flex h-2 w-28 gap-0.5">{SEVS.filter((s) => k.severities[s]).map((s) => <span key={s} className="swatch rounded-[1px]" style={{ flex: k.severities[s], background: SEV_COLOR[s] }} />)}</span></> : <span className="text-soft">{t(`c_${k.status}`)}</span>}</td></tr>)}</tbody></table></Panel>)}</>}</Await></div>
}

function Coverage({ a }: { a: AuditFull }) {
  const { t, term, num, lang } = useI18n()
  const meta = useMeta().data!
  const p = a.summary!.parse
  const [st, setSt] = useState('')
  const rows: [Key, number][] = [['cov_analyzed', p.analyzed], ['cov_not_evaluated', p.not_evaluated], ['cov_unsupported', p.unsupported], ['cov_errors', p.errors], ['cov_irrelevant', p.irrelevant], ['cov_structural', p.structural + p.blank_or_comment]]
  const order = ['issues_found', 'not_assessable', 'disabled', 'not_applicable', 'no_issue_found']
  const outs: Outcome[] = [...a.summary!.outcomes].filter((o) => !st || o.status === st).sort((x, y) => order.indexOf(x.status) - order.indexOf(y.status))
  const title = (c: string) => meta.checks[c]?.title[lang].replace(/\{[^}]*\}/g, '…') ?? c
  return <div className="space-y-5"><Note>{t('covNote')}</Note><div className="grid items-start gap-5 xl:grid-cols-2">
    <Panel title={t('lines')}><p className="mb-1.5"><b>{p.coverage_pct}%</b> {t('linesAnalysed')}</p><Meter value={p.coverage_pct} label={t('coverage')} /><table className="mt-3 w-full"><tbody>{rows.map(([k, v]) => <tr key={k} className="border-t border-line"><td className="py-1.5">{t(k)}</td><td className="text-end tabular-nums">{num(v)}</td></tr>)}<tr className="border-t border-stone font-semibold"><td className="py-1.5">{t('total')}</td><td className="text-end tabular-nums">{num(p.total_lines)}</td></tr></tbody></table></Panel>
    <Panel title={t('parserMessages')}><ParseIssues parse={p} /></Panel></div>
    <Panel title={t('sections')} flush><table className="tbl"><thead><tr><th>{t('sections')}</th><th>{t('status')}</th><th>{t('unread')}</th><th className="num">{t('line')}</th><th className="num">{t('lines')}</th></tr></thead><tbody>{[...p.sections].sort((x, y) => ['unknown', 'not_analyzed', 'partial', 'irrelevant', 'analyzed'].indexOf(x.status) - ['unknown', 'not_analyzed', 'partial', 'irrelevant', 'analyzed'].indexOf(y.status)).slice(0, 300).map((s, i) => <tr key={i}><td><Code>{[s.scope, s.path].filter((x) => x && x !== 'root').join(' / ')}</Code></td><td>{t(`sec_${s.status}` as Key)}</td><td><CodeList items={s.unread_keys} /></td><td className="num"><Link to={`/audits/${a.id}/source?line=${s.start}`}>{s.start}</Link></td><td className="num">{num(s.lines)}</td></tr>)}</tbody></table></Panel>
    <Panel title={t('checkOutcomes')} action={<Choice label={t('status')} value={st} onChange={setSt} options={[{ value: '', label: t('all') }, ...order.map((o) => ({ value: o, label: t(o as Key) }))]} />} flush><table className="tbl"><thead><tr><th>{t('checks')}</th><th>{t('status')}</th><th>{t('reason')}</th></tr></thead><tbody>{outs.map((o) => <tr key={o.check_id}><td>{title(o.check_id)}<Code className="block text-soft">{o.check_id}</Code></td><td>{o.findings ? <Link to={`/audits/${a.id}/findings?check_id=${o.check_id}`}>{t(o.status as Key)} ({o.findings})</Link> : t(o.status as Key)}</td><td>{o.reason && term(o.reason)}</td></tr>)}</tbody></table></Panel></div>
}

function Source({ id }: { id: string }) {
  const { t, num } = useI18n()
  const [sp, setSp] = useSearchParams()
  const line = Math.max(1, Number(sp.get('line')) || 1)
  const [go, setGo] = useState('')
  const start = Math.max(1, line - (line > 40 ? 40 : line - 1)), size = 500
  const q = useQuery({ queryKey: ['source', id, start], queryFn: () => get<{ start: number; total: number; lines: string[] }>(`/audits/${id}/source?start=${start}&end=${start + size - 1}`), placeholderData: (p) => p })
  const mark = useRef<HTMLSpanElement>(null)
  useEffect(() => { if (sp.get('line')) mark.current?.scrollIntoView({ block: 'center' }) }, [q.data, sp])
  return <Await q={q}>{(d) => <div><div className="mb-3 flex flex-wrap items-center gap-3"><form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (go) setSp({ line: go }) }}><input className="field w-32" type="number" min={1} max={d.total} aria-label={t('goLine')} placeholder={t('line')} value={go} onChange={(e) => setGo(e.target.value)} /><button className="btn">{t('goLine')}</button></form><span className="text-soft">{t('page', { a: num(d.start), b: num(d.start + d.lines.length - 1), n: num(d.total) })}. {t('maskNote')}</span></div>
    <pre className="snippet" tabIndex={0}>{d.lines.map((l, i) => { const n = d.start + i, on = n === line && sp.has('line'); return <span key={n} ref={on ? mark : undefined} className={`block ${on ? 'bg-wash' : ''}`}><span aria-hidden className="inline-block w-14 pe-4 text-right text-soft select-none">{n}</span>{l || ' '}</span> })}</pre>
    <div className="mt-3 flex justify-between"><button className="btn" disabled={d.start <= 1} onClick={() => setSp({ line: String(Math.max(1, d.start - size + 80)) })}>{t('previous')}</button><button className="btn" disabled={d.start + d.lines.length > d.total} onClick={() => setSp({ line: String(d.start + d.lines.length + 40) })}>{t('next')}</button></div></div>}</Await>
}
