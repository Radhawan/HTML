import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, ArrowRight, Paperclip, Sparkles } from 'lucide-react'
import { useRef, useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router-dom'
import { HandleDialog, useTeam } from '../components/FindingsTable'
import { Await, Code, CodeList, Failure, Note, Severity, Snippet, StatusText } from '../components/ui'
import { download, get, send, type FindingFull, type HistoryItem, type RuleFacts, type Status } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import type { Key } from '../lib/strings'

const Text = ({ v }: { v?: string | string[] }) => (!v?.length ? null : typeof v === 'string' ? <p className="max-w-prose">{v}</p> : <ul className="max-w-prose list-disc ps-5">{v.map((x, i) => <li key={i} className="py-0.5">{x}</li>)}</ul>)
const Part = ({ title, children }: { title: string; children: ReactNode }) => <section className="space-y-2"><h2>{title}</h2>{children}</section>

export function Facts({ r }: { r: RuleFacts }) {
  const { t, term } = useI18n()
  const neg = (n: boolean) => (n ? '! ' : '')
  const rows: [Key, ReactNode][] = [['position', r.position], ['from', <CodeList key="a" items={r.src_zones} />], ['to', <CodeList key="b" items={r.dst_zones} />], ['source', <span key="c">{neg(r.src_negate)}<CodeList items={r.src} max={8} /></span>], ['destination', <span key="d">{neg(r.dst_negate)}<CodeList items={r.dst} max={8} /></span>],
    ['service', <span key="e"><CodeList items={r.services} max={8} />{r.service_ports && <Code className="block text-soft">{r.service_ports}</Code>}</span>], ['action', <Code key="f">{r.action}</Code>], ['logging', t(`log_${r.log}` as Key)], ['inspection', Object.keys(r.profiles).length ? <CodeList key="g" items={Object.values(r.profiles)} max={8} /> : term('none')]]
  if (r.applications.length) rows.push(['applications', <CodeList key="h" items={r.applications} />])
  if (r.users.length) rows.push(['users', <CodeList key="i" items={r.users} />])
  if (r.schedule) rows.push(['schedule', <Code key="j">{r.schedule}</Code>])
  if (r.nat || r.dnat.length) rows.push(['nat', <CodeList key="k" items={[...(r.nat ? [r.nat] : []), ...r.dnat.map((x) => (typeof x === 'string' ? x : [(x as Record<string, string>).name, (x as Record<string, string>).external, '>', (x as Record<string, string>).mapped].filter(Boolean).join(' ')))]} />])
  if (r.comment) rows.push(['comment', <bdi key="l">{r.comment}</bdi>])
  return <dl className="grid gap-x-8 sm:grid-cols-2">{rows.map(([k, v]) => <div key={k} className="grid grid-cols-[8rem_minmax(0,1fr)] gap-3 border-b border-line py-1.5"><dt className="text-soft">{t(k)}</dt><dd>{v}</dd></div>)}</dl>
}

function History({ f }: { f: FindingFull }) {
  const { t, term, date, sep } = useI18n()
  const { can } = useSession()
  const qc = useQueryClient()
  const input = useRef<HTMLInputElement>(null)
  const up = useMutation({ mutationFn: (x: File) => { const d = new FormData(); d.set('file', x); return send('POST', `/findings/${f.id}/evidence`, d) }, onSuccess: () => qc.invalidateQueries({ queryKey: ['finding', f.id] }) })
  const line = (h: HistoryItem) => h.kind === 'status' ? t('h_status', { a: term(h.old), b: term(h.new) }) : h.kind === 'assignee' ? (h.new ? t('h_assignee', { b: h.new }) : t('h_unassigned')) : h.kind === 'due_date' ? (h.new ? t('h_due_date', { b: date(h.new) }) : t('h_due_removed')) : t(`h_${h.kind}` as Key, { b: term(h.new) })
  return <section><h2 className="mb-2">{t('history')}</h2>{f.history.length ? <ol className="space-y-3 border-s-2 border-line ps-4">{[...f.history].reverse().map((h) => <li key={h.id}><p className="font-medium">{line(h)}</p>{h.note && <p className="break-words whitespace-pre-wrap">{h.note}</p>}{h.attachment && <button className="flex items-center gap-1.5 text-patina underline underline-offset-2" onClick={() => void download(`/evidence/${h.attachment!.id}`)}><Paperclip size={14} aria-hidden /><bdi className="break-all">{h.attachment.filename}</bdi></button>}<p className="text-soft"><bdi>{h.user ?? t('system')}</bdi>{sep}{date(h.at, true)}</p></li>)}</ol> : <p className="text-soft">{t('noHistory')}</p>}
    {can('analyst') && <div className="mt-4"><button className="btn w-full" disabled={up.isPending} onClick={() => input.current?.click()}><Paperclip size={16} aria-hidden />{t('addEvidence')}</button><p className="mt-1 text-soft">{t('evidenceHint')}</p><input ref={input} type="file" tabIndex={-1} aria-label={t('addEvidence')} className="sr-only" accept=".png,.jpg,.jpeg,.pdf,.txt,.log,.cfg,.conf" onChange={(e) => { const x = e.target.files?.[0]; if (x) up.mutate(x); e.target.value = '' }} />{up.error && <div className="mt-2"><Failure error={up.error} /></div>}</div>}</section>
}
function Ai({ f }: { f: FindingFull }) {
  const { t, lang } = useI18n()
  const { can } = useSession()
  const st = useQuery({ queryKey: ['ai'], queryFn: () => get<{ enabled: boolean }>('/ai'), staleTime: 60_000 })
  const m = useMutation({ mutationFn: (audience: string) => send<{ text: string; generated_by: string; evidence: { finding: string; lines: string[] } }>('POST', `/findings/${f.id}/explain`, { language: lang, audience }) })
  if (!st.data?.enabled || !can('analyst')) return null
  return <Part title={t('aiExplain')}><div className="flex flex-wrap gap-2"><button className="btn" disabled={m.isPending} onClick={() => m.mutate('technical')}><Sparkles size={16} aria-hidden />{t('aiTech')}</button><button className="btn" disabled={m.isPending} onClick={() => m.mutate('management')}>{t('aiMgmt')}</button></div>{m.error && <Failure error={m.error} />}{m.data && <div className="rounded border border-dashed border-patina p-4"><p className="max-w-prose whitespace-pre-wrap">{m.data.text}</p><p className="mt-3 text-soft">{t('aiLabel', { m: m.data.generated_by, n: m.data.evidence.finding, l: m.data.evidence.lines.join(', ') })}</p></div>}</Part>
}

export function FindingPage() {
  const { id } = useParams()
  const { t, term, lang, date, sep, product } = useI18n()
  const { can } = useSession()
  const team = useTeam()
  const [dlg, setDlg] = useState<Status | '' | null>(null)
  const q = useQuery({ queryKey: ['finding', id], queryFn: () => get<FindingFull>(`/findings/${id}`) })
  const [Prev, Next] = lang === 'ar' ? [ArrowRight, ArrowLeft] : [ArrowLeft, ArrowRight]
  return <Await q={q}>{(f) => { const x = f.text[lang], m = f.remediation; return <>
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><nav aria-label={t('audit')} className="min-w-0"><Link to={`/audits/${f.audit.id}/findings`}><bdi>{f.audit.name}</bdi></Link></nav><div className="flex gap-1">{f.previous ? <Link className="btn btn-quiet min-h-9" to={`/findings/${f.previous}`}><Prev size={16} aria-hidden />{t('previous')}</Link> : null}{f.next ? <Link className="btn btn-quiet min-h-9" to={`/findings/${f.next}`}>{t('next')}<Next size={16} aria-hidden /></Link> : null}</div></div>
    <header className="mb-6"><h1 className="max-w-4xl">{x.title}</h1><p className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1"><Severity s={f.severity} /><Code>{f.number}</Code><span>{term('cat_' + f.category)}</span><span>{term(f.assurance)}</span>{f.custom_id && <span>{t('orgRule')} <Code>{f.custom_id}</Code></span>}</p></header>
    <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_21rem]"><article className="panel min-w-0 space-y-7 p-5 sm:p-7">
      <Part title={t('f_what')}><Text v={x.what} /></Part>
      <Part title={t('affected')}><p>{term('st_' + f.subject.type)}{f.subject.id && <> <Code>{f.subject.id}</Code></>}{f.subject.name && f.subject.name !== f.subject.id && <> <Code>{f.subject.name}</Code></>}{f.subject.scope && f.subject.scope !== 'root' && <span className="text-soft"> <Code>{f.subject.scope}</Code></span>}{sep}<Link to={`/audits/${f.audit.id}`}><bdi>{f.firewall.name}</bdi></Link></p>{f.rule && <Facts r={f.rule} />}</Part>
      <Part title={t('f_evidence')}>{f.evidence.map((e, i) => <div key={i} className="space-y-1.5"><p className="flex flex-wrap items-center justify-between gap-x-4 text-soft"><span>{e.role !== 'primary' && `${t('relatedElement')}${sep}`}{t('line')} <Code>{e.start === e.end ? e.start : `${e.start}-${e.end}`}</Code> <Code>{e.path}</Code></span><Link to={`/audits/${f.audit.id}/source?line=${e.start}`}>{t('openInConfig')}</Link></p><Snippet text={e.snippet} first={e.start} label={`${t('f_evidence')} ${e.start}`} />{e.truncated && <p className="text-soft">{t('shortened')}</p>}</div>)}</Part>
      {x.why && <Part title={t('f_why')}><Text v={x.why} /></Part>}{x.attack && <Part title={t('f_attack')}><Text v={x.attack} /></Part>}{x.business_impact && <Part title={t('f_impact')}><Text v={x.business_impact} /></Part>}
      <Ai f={f} />
      <Part title={t('f_fix')}><Text v={x.recommendation} />{!!x.steps?.length && <ol className="max-w-prose list-decimal ps-6">{x.steps.map((s, i) => <li key={i} className="py-0.5">{s}</li>)}</ol>}</Part>
      <Part title={t('f_commands')}>{m.basis === 'vendor' ? <><p className="max-w-prose text-soft">{t('cmdVendor', { v: product(f.firewall.vendor) })} {m.reference && <a href={m.reference} target="_blank" rel="noreferrer">{t('cliReference')}</a>}</p><Snippet text={m.commands} label={t('f_commands')} /></> : <Note>{t('cmdGeneric')}</Note>}</Part>
      {x.expected && <Part title={t('f_expected')}><Text v={x.expected} /></Part>}
      <Part title={t('f_verify')}><Text v={x.verification} />{m.verify && <Snippet text={m.verify} label={t('f_verify')} />}</Part>
      {x.operational_impact && <Part title={t('f_op')}><Text v={x.operational_impact} /></Part>}
      <Part title={t('f_rollback')}><Text v={x.rollback} />{m.rollback && <Snippet text={m.rollback} label={t('f_rollback')} />}</Part>
      {f.related_findings.length > 0 && <Part title={t('f_related')}><ul>{f.related_findings.map((r) => <li key={r.id} className="flex flex-wrap items-center gap-x-3 border-b border-line py-1.5"><Severity s={r.severity} compact /><Code>{r.number}</Code><Link to={`/findings/${r.id}`} className="min-w-0">{r.title[lang]}</Link></li>)}</ul></Part>}
      {f.controls[lang].length > 0 && <Part title={t('f_refs')}><ul>{f.controls[lang].map((c, i) => <li key={i} className="border-b border-line py-2"><a href={c.url} target="_blank" rel="noreferrer"><bdi dir="ltr">{`${c.framework_name} ${c.control_id}`}</bdi></a> <bdi dir="ltr">{c.title}</bdi><p className="text-soft">{c.relevance} {t('confidence')}: {term(c.confidence)}</p></li>)}</ul></Part>}
    </article>
    <aside className="space-y-5 xl:sticky xl:top-6">
      <div className="panel p-5"><div className="flex items-start justify-between gap-3"><div><p className="text-soft">{t('score')}</p><p className="text-4xl leading-tight font-bold">{f.score}<span className="text-base font-normal text-soft"> / 100</span></p></div><div className="text-end"><p className="text-soft">{t('businessRisk')}</p><p className="text-xl font-semibold">{f.business_score}</p></div></div>
        <dl className="mt-4 grid grid-cols-2 gap-3"><div><dt className="text-soft">{t('priority')}</dt><dd className="font-semibold">{f.priority}</dd></div><div><dt className="text-soft">{t('confidence')}</dt><dd className="font-semibold">{f.confidence}%</dd></div></dl>
        <h3 className="mt-4 mb-1">{t('f_score')}</h3><ul>{f.factors.map((k, i) => <li key={i} className="flex justify-between gap-3 border-t border-line py-1.5"><span>{k.label[lang]}</span><span className="whitespace-nowrap text-soft tabular-nums" dir="ltr">{k.points > 0 ? '+' : ''}{k.points}</span></li>)}</ul></div>
      <div className="panel p-5"><h2 className="mb-2">{t('handling')}</h2><dl className="space-y-1.5"><div className="flex justify-between gap-3"><dt className="text-soft">{t('status')}</dt><dd><StatusText s={f.status} /></dd></div><div className="flex justify-between gap-3"><dt className="text-soft">{t('assignee')}</dt><dd>{team.data?.find((u) => u.id === f.assignee_id)?.name ?? t('nobody')}</dd></div>{f.due_date && <div className="flex justify-between gap-3"><dt className="text-soft">{t('dueDate')}</dt><dd>{date(f.due_date)}</dd></div>}{f.accepted_until && <div className="flex justify-between gap-3"><dt className="text-soft">{t('acceptedUntil')}</dt><dd>{date(f.accepted_until)}</dd></div>}<div className="flex justify-between gap-3"><dt className="text-soft">{t('firstSeen')}</dt><dd>{date(f.first_seen)}</dd></div></dl>
        {can('analyst') && <button className="btn btn-main mt-4 w-full" onClick={() => setDlg('')}>{t('changeStatus')}</button>}</div>
      <div className="panel p-5"><History f={f} /></div></aside></div>
    {dlg !== null && <HandleDialog ids={[f.id]} status={dlg} onClose={() => setDlg(null)} />}</> }}</Await>
}
