import type { ReactNode } from 'react'
import { useI18n } from '../lib/i18n'
import { Code } from './ui'

type Any = Record<string, unknown>
const PROTO: Record<number, string> = { 1: 'icmp', 6: 'tcp', 17: 'udp', 47: 'gre', 50: 'esp', 51: 'ah', 58: 'icmp6', 89: 'ospf', 132: 'sctp' }
export const range = (r: unknown): string => (Array.isArray(r) && r.length === 2 ? (r[0] === r[1] ? String(r[0]) : `${r[0]}-${r[1]}`) : String(r))
export const entry = (e: Any): string => {
  const p = e.proto === null || e.proto === undefined ? 'any' : PROTO[e.proto as number] ?? `proto ${e.proto}`
  return ['tcp', 'udp', 'sctp'].includes(p) ? `${p}/${range(e.dst)}` : e.icmp_type !== null && e.icmp_type !== undefined ? `${p} type ${e.icmp_type}` : p
}
const one = (x: unknown): string => {
  if (Array.isArray(x)) return range(x)
  if (x && typeof x === 'object') { const o = x as Any; return 'proto' in o ? entry(o) : 'encryption' in o ? [o.encryption, o.hash].filter(Boolean).join('-') : Object.entries(o).filter(([, v]) => v !== null && v !== '' && v !== false).map(([k, v]) => `${k}=${one(v)}`).join(' ') }
  return String(x)
}
/** Any value of the normalised model, readable, with technical text left to right. */
export function Tech({ v }: { v: unknown }): ReactNode {
  const { t, sep, term } = useI18n()
  if (v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length) || (typeof v === 'object' && v && !Array.isArray(v) && !Object.keys(v).length)) return <span className="text-soft">{t('empty')}</span>
  if (typeof v === 'boolean') return t(v ? 'yes' : 'no')
  if (Array.isArray(v)) return <>{v.map((x, i) => <span key={i}>{i > 0 && sep}<Code>{one(x)}</Code></span>)}</>
  if (typeof v === 'object') return <>{Object.entries(v as Any).map(([k, x], i) => <span key={k}>{i > 0 && sep}{term('fld_' + k) === 'fld_' + k ? <Code className="text-soft">{k}</Code> : <span className="text-soft">{term('fld_' + k)}</span>} <Tech v={x} /></span>)}</>
  return <Code>{String(v)}</Code>
}
/** Name of a normalised setting. Keys with a scope end in ".<scope>". */
export function Setting({ k }: { k: string }) {
  const { term } = useI18n()
  if (term(k) !== k) return <>{term(k)}</>
  const cut = k.lastIndexOf('.'), base = k.slice(0, cut)
  return cut > 0 && term(base) !== base ? <>{term(base)} <Code className="text-soft">{k.slice(cut + 1)}</Code></> : <Code>{k}</Code>
}
