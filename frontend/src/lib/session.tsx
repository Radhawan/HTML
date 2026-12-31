import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { ROLES, get, onSessionLost, send, setCsrf, type Lang, type Me, type Meta, type Role } from './api'
import { useI18n } from './i18n'

interface Session { me: Me | null; ready: boolean; enter: (m: Me) => void; leave: () => Promise<void>; can: (r: Role) => boolean; changeLang: (l: Lang) => void }
const Ctx = createContext<Session | null>(null)
export const useSession = () => { const c = useContext(Ctx); if (!c) throw new Error('SessionProvider is missing'); return c }

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null)
  const [ready, setReady] = useState(false)
  const { setLang } = useI18n()
  const qc = useQueryClient()
  const enter = useCallback((m: Me) => { setCsrf(m.csrf); setMe(m); setReady(true) }, [])
  useEffect(() => {
    onSessionLost((code) => { if (code === 'not_authenticated') { setMe(null); qc.clear() } else void get<Me>('/auth/me').then(enter).catch(() => {}) })
    get<Me>('/auth/me').then((m) => { enter(m); setLang(m.language) }).catch(() => setReady(true))
  }, [enter, qc, setLang])
  const leave = async () => { try { await send('POST', '/auth/logout') } finally { setMe(null); qc.clear() } }
  /** Only the texts change. Loaded data, filters and forms stay as they are. */
  const changeLang = (l: Lang) => { setLang(l); if (me) void send<Me>('PATCH', '/auth/me', { language: l }).catch(() => {}) }
  const can = (r: Role) => !!me && ROLES.indexOf(me.role) >= ROLES.indexOf(r)
  return <Ctx.Provider value={{ me, ready, enter, leave, can, changeLang }}>{children}</Ctx.Provider>
}
export function useMeta() {
  const { setTerms } = useI18n()
  const q = useQuery({ queryKey: ['meta'], queryFn: () => get<Meta>('/meta'), staleTime: Infinity })
  useEffect(() => { if (q.data) setTerms(q.data.terms) }, [q.data, setTerms])
  return q
}
