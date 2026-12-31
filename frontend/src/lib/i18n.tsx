import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import type { Lang, Meta } from './api'
import { S, type Key } from './strings'

type Vars = Record<string, string | number>
interface I18n {
  lang: Lang; setLang: (l: Lang) => void; t: (k: Key, v?: Vars) => string; term: (code: string) => string; err: (e: unknown) => string
  date: (s: string | null | undefined, time?: boolean) => string; num: (n: number) => string; sep: string; iso: (s: string) => string; product: (id: string) => string; setTerms: (m: Meta['terms']) => void
}
const Ctx = createContext<I18n | null>(null)

/** Isolate inserted values so that names and numbers do not disturb the direction of the sentence. */
export const fill = (s: string, v?: Vars) => (v ? s.replace(/\{(\w+)\}/g, (m, k: string) => (k in v ? `\u2068${v[k]}\u2069` : m)) : s)
/** Isolates a name inside plain text, for example in a list box. */
export const iso = (s: string) => `\u2068${s}\u2069`
const PRODUCT: Record<string, string> = { fortios: 'FortiOS', panos: 'PAN-OS', cisco_asa: 'Cisco ASA' }
const product = (id: string) => PRODUCT[id] ?? id
/** The server sends UTC without a suffix. */
export const parseDate = (s: string) => new Date(/Z|[+-]\d\d:\d\d$/.test(s) ? s : s + 'Z')
const initial = (): Lang => { try { return localStorage.getItem('lang') === 'en' ? 'en' : 'ar' } catch { return 'ar' } }

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, set] = useState<Lang>(initial)
  const [terms, setTerms] = useState<Meta['terms']>({})
  useEffect(() => {
    document.documentElement.lang = lang
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr'
    try { localStorage.setItem('lang', lang) } catch { /* private mode */ }
  }, [lang])
  const i = lang === 'ar' ? 1 : 0
  const t = useCallback((k: Key, v?: Vars) => fill(S[k][i], v), [i])
  const value = useMemo<I18n>(() => {
    const loc = lang === 'ar' ? 'ar-u-nu-latn-ca-gregory' : 'en-GB'
    const term = (c: string) => terms[c]?.[i] ?? c
    return {
      lang, setLang: set, t, term, setTerms, sep: lang === 'ar' ? '، ' : ', ', iso, product,
      err: (e) => {
        const x = e as { code?: string; detail?: string }
        const k = `e_${x?.code}`
        const text = k in S ? t(k as Key) : x?.code && terms[x.code] ? term(x.code) : t('e_internal_error')
        return ['invalid_policy', 'invalid_rule', 'invalid_input', 'unsupported_vendor'].includes(x?.code ?? '') && x.detail ? `${text} (\u2066${x.detail}\u2069)` : text
      },
      date: (s, time) => (s ? new Intl.DateTimeFormat(loc, { dateStyle: 'medium', ...(time ? { timeStyle: 'short' } : {}) }).format(parseDate(s)) : ''),
      num: (n) => new Intl.NumberFormat('en-US').format(n),
    }
  }, [lang, i, t, terms])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}
export const useI18n = () => {
  const c = useContext(Ctx)
  if (!c) throw new Error('I18nProvider is missing')
  return c
}
