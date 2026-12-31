import { useQuery } from '@tanstack/react-query'
import { ArrowLeftRight, BrickWall, FileText, LayoutDashboard, ListChecks, LogOut, Menu, ScrollText, Settings as Cog, UserRound } from 'lucide-react'
import { Suspense, lazy, useEffect, useRef, useState } from 'react'
import { Link, NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Empty, Failure, Loading } from './components/ui'
import { get, type Bi } from './lib/api'
import { useI18n } from './lib/i18n'
import { useMeta, useSession } from './lib/session'
import type { Key } from './lib/strings'
import { Account, ForcedStep, Login } from './pages/Login'
import { Overview } from './pages/Overview'

const Audits = lazy(() => import('./pages/Audits').then((m) => ({ default: m.Audits })))
const NewAudit = lazy(() => import('./pages/NewAudit').then((m) => ({ default: m.NewAudit })))
const AuditPage = lazy(() => import('./pages/Audit').then((m) => ({ default: m.AuditPage })))
const Findings = lazy(() => import('./pages/Findings').then((m) => ({ default: m.Findings })))
const FindingPage = lazy(() => import('./pages/Finding').then((m) => ({ default: m.FindingPage })))
const Firewalls = lazy(() => import('./pages/Firewalls').then((m) => ({ default: m.Firewalls })))
const Compare = lazy(() => import('./pages/Compare').then((m) => ({ default: m.Compare })))
const Reports = lazy(() => import('./pages/Reports').then((m) => ({ default: m.Reports })))
const Settings = lazy(() => import('./pages/Settings').then((m) => ({ default: m.Settings })))

const NAV: [string, Key, typeof Cog][] = [['/', 'overview', LayoutDashboard], ['/audits', 'audits', ListChecks], ['/findings', 'findings', ScrollText], ['/firewalls', 'firewalls', BrickWall], ['/compare', 'compare', ArrowLeftRight], ['/reports', 'reports', FileText], ['/settings', 'settings', Cog]]

export function App() {
  const { me, ready } = useSession()
  const { lang } = useI18n()
  const pub = useQuery({ queryKey: ['public'], queryFn: () => get<{ name: Bi }>('/public'), staleTime: Infinity })
  const name = pub.data?.name[lang] ?? (lang === 'ar' ? 'سور' : 'Soor')
  useEffect(() => { document.title = name }, [name])
  if (!ready) return <div className="grid min-h-dvh place-items-center"><Loading /></div>
  if (!me) return <Login name={name} />
  if (me.must_change_password || me.mfa_required) return <ForcedStep name={name} />
  return <Shell name={name} />
}

function Shell({ name }: { name: string }) {
  const { t, lang } = useI18n()
  const { me, leave, changeLang } = useSession()
  const meta = useMeta()
  const loc = useLocation()
  const [open, setOpen] = useState(false)
  const main = useRef<HTMLElement>(null)
  const path = loc.pathname.split('/').slice(0, 3).join('/')
  useEffect(() => { setOpen(false); window.scrollTo(0, 0) }, [path])
  const item = 'flex min-h-10 items-center gap-3 rounded px-3 py-1.5 no-underline'
  return <div className="min-h-dvh lg:grid lg:grid-cols-[15rem_minmax(0,1fr)]">
    <a href="#main" className="btn sr-only focus:not-sr-only focus:fixed focus:top-2 focus:z-50">{t('skip')}</a>
    <aside className="bg-nav text-nav-ink lg:sticky lg:top-0 lg:flex lg:h-dvh lg:flex-col">
      <div className="flex items-center justify-between px-5 py-3 lg:pt-6 lg:pb-5"><Link to="/" className="flex items-center gap-2.5 text-2xl font-bold text-nav-ink no-underline"><img src="/icon.svg" alt="" width={30} height={30} />{name}</Link>
        <button className="btn border-nav-on bg-transparent text-nav-ink hover:bg-nav-on lg:hidden" aria-expanded={open} aria-controls="nav" onClick={() => setOpen(!open)}><Menu size={18} aria-hidden />{t('menu')}</button></div>
      <nav id="nav" className={`${open ? 'flex' : 'hidden'} flex-1 flex-col gap-0.5 overflow-y-auto px-3 pb-4 lg:flex`}>
        {NAV.map(([to, k, I]) => <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => `${item} ${isActive ? 'bg-nav-on font-semibold text-white' : 'text-nav-ink hover:bg-nav-on'}`}><I size={18} aria-hidden />{t(k)}</NavLink>)}
        <div className="mt-6 border-t border-nav-on pt-3 lg:mt-auto">
          <button lang={lang === 'ar' ? 'en' : 'ar'} className={`${item} w-full hover:bg-nav-on`} onClick={() => changeLang(lang === 'ar' ? 'en' : 'ar')}><span aria-hidden className="w-[18px] text-center font-bold">{lang === 'ar' ? 'E' : 'ع'}</span>{t('language')}</button>
          <NavLink to="/account" className={({ isActive }) => `${item} ${isActive ? 'bg-nav-on text-white' : 'text-nav-ink hover:bg-nav-on'}`}><UserRound size={18} aria-hidden className="shrink-0" /><span className="min-w-0"><span className="block truncate">{me!.name}</span><span className="block truncate text-sm opacity-75">{me!.organization}</span></span></NavLink>
          <button className={`${item} w-full hover:bg-nav-on`} onClick={() => void leave()}><LogOut size={18} aria-hidden className="rtl:-scale-x-100" />{t('signOut')}</button>
        </div>
      </nav>
    </aside>
    <main id="main" ref={main} tabIndex={-1} className="mx-auto w-full max-w-[1360px] min-w-0 px-4 py-6 outline-none sm:px-7 lg:py-8">
      {meta.error ? <Failure error={meta.error} retry={() => meta.refetch()} /> : !meta.data ? <Loading /> : <Suspense fallback={<Loading />}><Routes>
        <Route path="/" element={<Overview />} /><Route path="/audits" element={<Audits />} /><Route path="/audits/new" element={<NewAudit />} /><Route path="/audits/:id" element={<AuditPage />} /><Route path="/audits/:id/:tab" element={<AuditPage />} />
        <Route path="/findings" element={<Findings />} /><Route path="/findings/:id" element={<FindingPage />} /><Route path="/firewalls" element={<Firewalls />} /><Route path="/compare" element={<Compare />} /><Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<Navigate to="/settings/policy" replace />} /><Route path="/settings/:tab" element={<Settings />} /><Route path="/account" element={<Account />} />
        <Route path="*" element={<Empty title={t('pageNotFound')} action={<Link className="btn" to="/">{t('goOverview')}</Link>} />} />
      </Routes></Suspense>}
    </main>
  </div>
}
