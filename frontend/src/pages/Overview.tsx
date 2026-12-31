import { useQuery } from '@tanstack/react-query'
import { Upload } from 'lucide-react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Meter, SevBars, SevLegend, Trend, Wall } from '../components/charts'
import { Await, Choice, Code, CodeList, Empty, PageHead, Panel, Severity } from '../components/ui'
import { SEVS, STATUSES, get, query, type Dashboard, type FirewallInfo, type Status } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'

export const STATUS_COLOR: Record<Status, string> = { open: 'var(--stone)', under_review: 'color-mix(in oklab, var(--patina) 45%, var(--surface))', in_progress: 'var(--patina)', remediated: 'var(--good)', accepted_risk: 'color-mix(in oklab, var(--good) 65%, var(--surface))', false_positive: 'color-mix(in oklab, var(--good) 35%, var(--surface))' }

export function Handling({ counts }: { counts: Partial<Record<Status, number>> }) {
  const { t, term, num } = useI18n()
  const total = STATUSES.reduce((n, s) => n + (counts[s] ?? 0), 0)
  const done = (counts.remediated ?? 0) + (counts.accepted_risk ?? 0) + (counts.false_positive ?? 0)
  if (!total) return <p className="text-soft">{t('noOpen')}</p>
  return <div><div aria-hidden className="flex h-2 gap-0.5 overflow-hidden rounded-full">{STATUSES.filter((s) => counts[s]).map((s) => <span key={s} className="swatch" style={{ flex: counts[s], background: STATUS_COLOR[s] }} />)}</div>
    <p className="mt-2 font-semibold">{t('handled', { n: Math.floor((done / total) * 100) })}</p>
    <ul className="mt-1">{STATUSES.map((s) => <li key={s} className="flex items-center gap-2 py-1"><span aria-hidden className="swatch size-3 rounded-[2px]" style={{ background: STATUS_COLOR[s] }} /><span className="flex-1">{term(s)}</span><span className="tabular-nums">{num(counts[s] ?? 0)}</span></li>)}</ul></div>
}

export function Overview() {
  const { t, term, num, date, product } = useI18n()
  const { can } = useSession()
  const nav = useNavigate()
  const [sp, setSp] = useSearchParams()
  const fw = sp.get('firewall') ?? ''
  const list = useQuery({ queryKey: ['firewalls'], queryFn: () => get<FirewallInfo[]>('/firewalls') })
  const q = useQuery({ queryKey: ['dashboard', fw], queryFn: () => get<Dashboard>('/dashboard' + query({ firewall_id: fw })), placeholderData: (p) => p })
  const fq = (o: Record<string, string>) => nav('/findings' + query({ firewall_id: fw, status: ['open', 'under_review', 'in_progress'], ...o }))
  const newBtn = can('auditor') && <Link to="/audits/new" className="btn btn-main"><Upload size={17} aria-hidden />{t('newAudit')}</Link>
  return <>
    <PageHead title={t('overview')}>{(list.data?.length ?? 0) > 1 && <Choice label={t('firewall')} value={fw} onChange={(v) => setSp(v ? { firewall: v } : {}, { replace: true })} options={[{ value: '', label: t('allFirewalls') }, ...list.data!.map((f) => ({ value: f.id, label: f.name }))]} />}{newBtn}</PageHead>
    <Await q={q}>{(d) => d.empty ? <div className="panel"><Empty title={t('dashEmpty')} action={newBtn}>{t('dashEmptyText')}</Empty></div> : <div className={`space-y-5 ${q.isPlaceholderData ? 'opacity-60' : ''}`}>
      <Panel title={t('wallTitle')} note={t('wallText')} action={<SevLegend extra />}>
        <div className="divide-y divide-line">{d.firewalls.map((a) => <article key={a.id} className="grid gap-x-7 gap-y-3 py-4 first:pt-1 last:pb-0 md:grid-cols-[13rem_minmax(0,1fr)_7.5rem] md:items-center">
          <div className="min-w-0"><Link to={`/audits/${a.id}`} className="text-lg font-semibold break-words text-ink no-underline hover:text-patina hover:underline"><bdi>{a.firewall_name}</bdi></Link><p className="text-soft"><bdi dir="ltr">{`${product(a.vendor)} ${a.version}`}</bdi><br />{date(a.finished_at)}</p></div>
          <div><Wall bricks={a.wall} onPick={(b) => nav(`/audits/${a.id}/rules?key=${encodeURIComponent(b.key)}`)} /><p className="mt-2 flex flex-wrap gap-x-5 gap-y-1">{SEVS.slice(0, 4).map((s) => <span key={s} className="flex items-center gap-1.5"><Severity s={s} compact /><span className="font-semibold tabular-nums">{a.active[s]}</span></span>)}<span className="text-soft">{t('rules')}: {num(a.counts.rules)}</span></p></div>
          <div title={t('postureNote')} className="md:text-end"><p className="text-soft">{t('posture')}</p><p className="text-3xl leading-tight font-bold">{a.posture ?? '-'}<span className="text-base font-normal text-soft"> / 100</span></p></div></article>)}</div>
        <p className="mt-4 max-w-prose text-soft">{t('postureNote')}</p></Panel>

      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <Panel title={t('openFindings')}><div className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-5">{SEVS.map((s) => <button key={s} className="group rounded text-start" onClick={() => fq({ severity: s })}><span className="block text-4xl leading-tight font-bold group-hover:text-patina">{num(d.totals[s])}</span><Severity s={s} /></button>)}</div>
          <dl className="mt-5 grid grid-cols-2 gap-x-6 gap-y-2 border-t border-line pt-4 sm:grid-cols-4">{([['total', d.totals.findings], ['rulesAnalysed', d.totals.rules], ['objectsAnalysed', d.totals.objects], ['lowestPosture', d.posture.lowest ?? '-']] as const).map(([k, v]) => <div key={k}><dt className="text-soft">{t(k)}</dt><dd className="text-lg font-semibold">{typeof v === 'number' ? num(v) : v}</dd></div>)}</dl></Panel>
        <Panel title={t('remediation')}><Handling counts={d.remediation} /></Panel>
      </div>

      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Panel title={t('byCategory')}><SevBars rows={d.categories} head={t('category')} name={(r) => term('cat_' + r.category)} onPick={(r) => fq({ category: r.category })} /></Panel>
        <Panel title={t('byZone')}><SevBars rows={d.zones} head={t('zone')} name={(r) => <Code>{r.zone}</Code>} onPick={(r) => fq({ zone: r.zone })} /></Panel>
        <Panel title={t('topRules')} flush>{d.top_rules.length ? <table className="tbl"><thead><tr><th>{t('rule')}</th><th>{t('severity')}</th><th className="num">{t('findings')}</th></tr></thead><tbody>{d.top_rules.map((r) => <tr key={(r.audit_id ?? '') + r.key} className="link" onClick={() => nav(`/audits/${r.audit_id}/rules?key=${encodeURIComponent(r.key)}`)}><td><Link to={`/audits/${r.audit_id}/rules?key=${encodeURIComponent(r.key)}`} onClick={(e) => e.stopPropagation()}><Code>{`${r.id} ${r.name}`.trim()}</Code></Link>{d.firewalls.length > 1 && <span className="block text-soft">{r.firewall}</span>}</td><td><Severity s={r.severity} /></td><td className="num">{r.findings}</td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('noOpen')}</p>}</Panel>
        <Panel title={t('exposed')} flush>{d.exposed_services.length ? <table className="tbl"><thead><tr><th>{t('service')}</th><th>{t('rules')}</th></tr></thead><tbody>{d.exposed_services.map((s, i) => <tr key={i}><td><Code>{s.service === 'any' ? t('any') : s.service}</Code>{s.risky && <span className="block text-soft">{t('sensitive')}</span>}</td><td><CodeList items={s.rules} />{d.firewalls.length > 1 && <span className="block text-soft">{s.firewall}</span>}</td></tr>)}</tbody></table> : <p className="px-5 pb-4 text-soft">{t('exposedNone')}</p>}</Panel>
        <Panel title={t('complianceOverview')} note={t('complianceNote')}><ul className="space-y-3">{d.compliance.map((c) => { const n = c.summary.findings, all = n + c.summary.no_issue + c.summary.not_assessed; return <li key={c.framework}><div className="mb-1 flex flex-wrap justify-between gap-x-4"><bdi dir="ltr" className="font-medium">{c.name}</bdi><span className="text-soft">{t('ofControls', { a: n, b: all })}</span></div><Meter value={n} max={all} label={c.name} /></li> })}</ul></Panel>
        <Panel title={t('coverageTitle')}><ul className="space-y-3">{d.parsing.map((p) => <li key={p.audit_id}><div className="mb-1 flex flex-wrap justify-between gap-x-4"><Link to={`/audits/${p.audit_id}/coverage`} className="font-medium">{p.firewall}</Link><span className="font-semibold">{p.coverage}%</span></div><Meter value={p.coverage} label={`${t('coverage')} ${p.firewall}`} /><p className="mt-1 text-soft">{t('coverageLine', { e: p.errors, w: p.warnings, u: p.unsupported_lines })}</p></li>)}</ul></Panel>
      </div>
      {d.firewalls.length === 1 && d.trend.filter((p) => p.posture !== null).length > 1 && <Panel title={t('trend')}><Trend points={d.trend.filter((p) => p.posture !== null).map((p) => ({ at: p.at, posture: p.posture!, label: p.firewall }))} /></Panel>}
    </div>}</Await></>
}
