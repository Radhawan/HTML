import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { Check, CircleAlert, CircleDot, Copy, Info, OctagonAlert, TriangleAlert, X } from 'lucide-react'
import type { Sev, Status } from '../lib/api'
import { useI18n } from '../lib/i18n'

export const SEV_COLOR: Record<Sev, string> = { critical: 'var(--critical)', high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', info: 'var(--info)' }
const SEV_ICON = { critical: OctagonAlert, high: TriangleAlert, medium: CircleAlert, low: CircleDot, info: Info }

/** Severity is always icon and word, never colour alone. */
export function Severity({ s, compact }: { s: Sev; compact?: boolean }) {
  const { term } = useI18n()
  const I = SEV_ICON[s]
  return <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-medium" title={compact ? term(s) : undefined}><I size={16} strokeWidth={2.4} style={{ color: SEV_COLOR[s] }} aria-hidden />{compact ? <span className="sr-only">{term(s)}</span> : term(s)}</span>
}
export function StatusText({ s }: { s: Status }) {
  const { term } = useI18n()
  const done = s === 'remediated' || s === 'accepted_risk' || s === 'false_positive'
  return <span className={`inline-flex items-center gap-1.5 whitespace-nowrap ${done ? 'text-soft' : ''}`}><span aria-hidden className="inline-block size-2 rounded-full border-2" style={{ borderColor: done ? 'var(--good)' : s === 'open' ? 'var(--soft)' : 'var(--patina)', background: done ? 'var(--good)' : s === 'open' ? 'transparent' : 'var(--patina)' }} />{term(s)}</span>
}
/** Technical value: left to right in both languages. */
export const Code = ({ children, className = '' }: { children: ReactNode; className?: string }) => <bdi dir="ltr" className={`code ${className}`}>{children}</bdi>
export function CodeList({ items, max = 4 }: { items: (string | number)[]; max?: number }) {
  const { t, sep } = useI18n()
  const [open, setOpen] = useState(false)
  const show = open ? items : items.slice(0, max)
  return <span>{show.map((x, i) => <span key={i}>{i > 0 && sep}<Code>{x}</Code></span>)}{items.length > max && !open && <> <button type="button" className="text-patina underline underline-offset-2" onClick={(e) => { e.stopPropagation(); setOpen(true) }}>{t('more', { n: items.length - max })}</button></>}</span>
}

export function Panel({ title, note, action, children, className = '', flush }: { title?: ReactNode; note?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; flush?: boolean }) {
  return <section className={`panel min-w-0 ${className}`}>
    {title && <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 px-5 pt-4 pb-2"><div className="min-w-0"><h2>{title}</h2>{note && <p className="max-w-prose text-soft">{note}</p>}</div>{action}</header>}
    <div className={flush ? 'scroll-x pb-1' : `px-5 pb-5 ${title ? 'pt-1' : 'pt-5'}`}>{children}</div>
  </section>
}
export const PageHead = ({ title, sub, children }: { title: ReactNode; sub?: ReactNode; children?: ReactNode }) => <header className="mb-5 flex flex-wrap items-end justify-between gap-x-6 gap-y-3"><div className="min-w-0"><h1 className="break-words"><bdi>{title}</bdi></h1>{sub && <div className="mt-1 text-soft">{sub}</div>}</div>{children && <div className="flex flex-wrap items-center gap-2">{children}</div>}</header>
export const Empty = ({ title, children, action }: { title?: string; children?: ReactNode; action?: ReactNode }) => <div className="px-5 py-10 text-center">{title && <p className="text-lg font-semibold">{title}</p>}<div className="mx-auto max-w-prose text-soft">{children}</div>{action && <div className="mt-4">{action}</div>}</div>

export function Loading() {
  const { t } = useI18n()
  return <div role="status" className="flex items-center gap-3 px-2 py-10 text-soft"><span aria-hidden className="flex items-end gap-1">{[0, 1, 2].map((i) => <span key={i} className="h-2.5 w-5 animate-pulse rounded-[2px] bg-stone" style={{ animationDelay: `${i * 160}ms` }} />)}</span>{t('loading')}</div>
}
export function Failure({ error, retry }: { error: unknown; retry?: () => void }) {
  const { err, t } = useI18n()
  return <div role="alert" className="flex flex-wrap items-center gap-3 rounded border border-high bg-surface px-4 py-3"><TriangleAlert size={18} aria-hidden className="shrink-0 text-high" /><span className="min-w-0 flex-1">{err(error)}</span>{retry && <button className="btn" onClick={retry}>{t('retry')}</button>}</div>
}
export function Note({ children }: { children: ReactNode }) {
  return <p className="flex max-w-none items-start gap-2.5 rounded bg-wash px-4 py-2.5"><Info size={18} aria-hidden className="mt-1 shrink-0 text-patina" /><span>{children}</span></p>
}
/** Async content: keeps the previous render while refreshing. */
export function Await<T>({ q, children }: { q: { data?: T; error: unknown; isPending: boolean; refetch: () => void }; children: (d: T) => ReactNode }) {
  if (q.data !== undefined) return <>{children(q.data)}</>
  return q.error ? <Failure error={q.error} retry={() => q.refetch()} /> : <Loading />
}

export function Field({ label, hint, children, className = '' }: { label: ReactNode; hint?: ReactNode; children: (id: string, hintId?: string) => ReactNode; className?: string }) {
  const id = useId()
  return <div className={className}><label htmlFor={id} className="mb-1 block font-medium">{label}</label>{children(id, hint ? id + 'h' : undefined)}{hint && <p id={id + 'h'} className="mt-1 text-soft">{hint}</p>}</div>
}
export function Choice<T extends string>({ value, onChange, options, label, id, className = '' }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label?: string; id?: string; className?: string }) {
  return <select id={id} aria-label={label} className={`field ${className}`} value={value} onChange={(e) => onChange(e.target.value as T)}>{options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
}
export function Checks<T extends string>({ values, all, onChange, render }: { values: T[]; all: readonly T[]; onChange: (v: T[]) => void; render: (v: T) => ReactNode }) {
  return <div className="flex flex-wrap gap-x-5 gap-y-1.5">{all.map((v) => <label key={v} className="flex min-h-8 cursor-pointer items-center gap-2"><input type="checkbox" className="size-4 accent-patina" checked={values.includes(v)} onChange={(e) => onChange(e.target.checked ? all.filter((x) => x === v || values.includes(x)) : values.filter((x) => x !== v))} />{render(v)}</label>)}</div>
}

export function Snippet({ text, first, label }: { text: string; first?: number; label?: string }) {
  const { t } = useI18n()
  const [ok, setOk] = useState(false)
  const copy = async () => { try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1500) } catch { /* clipboard is not available */ } }
  return <div dir="ltr" className="flex items-start rounded border border-line bg-raise"><pre className="snippet min-w-0 flex-1 border-0 bg-transparent" tabIndex={0} aria-label={label}>{first === undefined ? text : text.split('\n').map((l, i) => <span key={i} className="block"><span aria-hidden className="inline-block w-12 select-none pe-4 text-right text-soft">{first + i}</span>{l}</span>)}</pre>
    <button type="button" onClick={copy} className="btn m-1.5 min-h-8 shrink-0 px-2" aria-label={t('copy')}>{ok ? <Check size={15} aria-hidden /> : <Copy size={15} aria-hidden />}<span className="text-sm">{ok ? t('copied') : t('copy')}</span></button></div>
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const { t } = useI18n()
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { const d = ref.current; if (d && !d.open) { if (d.showModal) d.showModal(); else d.setAttribute('open', '') } }, [])
  return <dialog ref={ref} onClose={onClose} onCancel={onClose} aria-label={title} className={`panel m-auto max-h-[90dvh] w-[calc(100%-2rem)] overflow-y-auto bg-surface p-0 text-ink backdrop:bg-black/50 ${wide ? 'max-w-4xl' : 'max-w-xl'}`}>
    <header className="flex items-start justify-between gap-4 px-6 pt-5"><h2>{title}</h2><button className="btn btn-quiet min-h-8 px-2" onClick={onClose} aria-label={t('close')}><X size={18} aria-hidden /></button></header><div className="px-6 pt-3 pb-6">{children}</div></dialog>
}
export function Confirm({ title, text, action, onYes, onClose, busy, error }: { title: string; text: string; action: string; onYes: () => void; onClose: () => void; busy?: boolean; error?: unknown }) {
  const { t } = useI18n()
  return <Dialog title={title} onClose={onClose}><p>{text}</p>{!!error && <div className="mt-3"><Failure error={error} /></div>}<div className="mt-5 flex justify-end gap-2"><button className="btn" onClick={onClose}>{t('cancel')}</button><button className="btn btn-danger" disabled={busy} onClick={onYes}>{action}</button></div></Dialog>
}

// ---------------------------------------------------------------- toast
const Toast = createContext<(m: string) => void>(() => {})
export const useToast = () => useContext(Toast)
export function ToastProvider({ children }: { children: ReactNode }) {
  const [msg, setMsg] = useState<{ m: string; k: number } | null>(null)
  const show = useCallback((m: string) => setMsg({ m, k: Date.now() }), [])
  useEffect(() => { if (msg) { const h = setTimeout(() => setMsg(null), 3500); return () => clearTimeout(h) } }, [msg])
  return <Toast.Provider value={show}>{children}<div role="status" aria-live="polite" className="pointer-events-none fixed inset-x-0 bottom-6 z-50 flex justify-center">{msg && <span key={msg.k} className="flex items-center gap-2 rounded bg-nav px-4 py-2.5 text-nav-ink shadow-lg"><Check size={17} aria-hidden />{msg.m}</span>}</div></Toast.Provider>
}
