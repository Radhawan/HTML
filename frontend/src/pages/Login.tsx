import { useMutation } from '@tanstack/react-query'
import { useState, type FormEvent, type ReactNode } from 'react'
import { Field, Failure, PageHead, Panel, useToast } from '../components/ui'
import { ApiError, send, type Me } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useSession } from '../lib/session'
import { applyTheme, theme, type Theme } from '../lib/theme'

/** Decorative wall behind the sign-in form. No data. */
function Courses() {
  return <div aria-hidden className="absolute inset-0 flex flex-col gap-1 overflow-hidden p-1 opacity-60">{Array.from({ length: 16 }, (_, r) => <div key={r} className="flex min-h-14 flex-1 gap-1" style={{ marginInlineStart: r % 2 ? '-5rem' : 0 }}>{Array.from({ length: 9 }, (_, i) => <span key={i} className="brick-in w-40 shrink-0 rounded-[3px] bg-nav-on" style={{ opacity: 0.35 + (((r * 7 + i * 5) % 9) / 9) * 0.65, animationDelay: `${(15 - r) * 35}ms` }} />)}</div>)}</div>
}
function Gate({ name, children }: { name: string; children: ReactNode }) {
  const { t, lang, setLang } = useI18n()
  return <div className="grid min-h-dvh lg:grid-cols-[minmax(0,1.15fr)_minmax(26rem,1fr)]">
    <div className="relative flex min-h-44 items-end overflow-hidden bg-nav p-7 text-nav-ink lg:p-14"><Courses /><div className="relative max-w-xl"><p className="text-5xl leading-tight font-bold lg:text-7xl">{name}</p><p className="mt-3 text-lg lg:text-2xl">{t('loginLine')}</p></div></div>
    <main className="flex flex-col bg-surface p-7 lg:p-14"><button lang={lang === 'ar' ? 'en' : 'ar'} className="btn btn-quiet self-end" onClick={() => setLang(lang === 'ar' ? 'en' : 'ar')}>{t('language')}</button><div className="my-auto w-full max-w-md py-8">{children}</div><p className="text-soft">{t('loginLocal')}</p></main>
  </div>
}

export function Login({ name }: { name: string }) {
  const { t, setLang } = useI18n()
  const { enter } = useSession()
  const [f, setF] = useState({ email: '', password: '', code: '' })
  const [needCode, setNeedCode] = useState(false)
  const m = useMutation({ mutationFn: () => send<Me>('POST', '/auth/login', f), onSuccess: (u) => { enter(u); setLang(u.language) }, onError: (e) => { if (e instanceof ApiError && e.code === 'code_required') setNeedCode(true) } })
  const submit = (e: FormEvent) => { e.preventDefault(); m.mutate() }
  const hideError = m.error instanceof ApiError && m.error.code === 'code_required'
  return <Gate name={name}><h1 className="mb-6">{t('signIn')}</h1><form onSubmit={submit} className="space-y-4">
    <Field label={t('email')}>{(id) => <input id={id} className="field" dir="ltr" type="email" autoComplete="username" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />}</Field>
    <Field label={t('password')}>{(id) => <input id={id} className="field" dir="ltr" type="password" autoComplete="current-password" required value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />}</Field>
    {needCode && <Field label={t('codeLabel')}>{(id) => <input id={id} autoFocus className="field" dir="ltr" inputMode="numeric" autoComplete="one-time-code" maxLength={7} required value={f.code} onChange={(e) => setF({ ...f, code: e.target.value })} />}</Field>}
    {m.error && !hideError && <Failure error={m.error} />}
    <button className="btn btn-main w-full" disabled={m.isPending}>{t('signIn')}</button></form></Gate>
}

function PasswordForm({ done }: { done?: () => void }) {
  const { t } = useI18n()
  const { enter } = useSession()
  const [f, setF] = useState({ current: '', new: '' })
  const m = useMutation({ mutationFn: () => send<Me>('POST', '/auth/password', f), onSuccess: (u) => { enter(u); setF({ current: '', new: '' }); done?.() } })
  return <form onSubmit={(e) => { e.preventDefault(); m.mutate() }} className="max-w-md space-y-4">
    <Field label={t('currentPassword')}>{(id) => <input id={id} className="field" dir="ltr" type="password" autoComplete="current-password" required value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} />}</Field>
    <Field label={t('newPassword')} hint={t('passwordHint')}>{(id, h) => <input id={id} aria-describedby={h} className="field" dir="ltr" type="password" autoComplete="new-password" required value={f.new} onChange={(e) => setF({ ...f, new: e.target.value })} />}</Field>
    {m.error && <Failure error={m.error} />}<button className="btn btn-main" disabled={m.isPending}>{t('changePassword')}</button></form>
}
function Mfa() {
  const { t } = useI18n()
  const { me, enter } = useSession()
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const start = useMutation({ mutationFn: () => send<{ uri: string; qr: string }>('POST', '/auth/mfa/start') })
  const finish = useMutation({ mutationFn: (on: boolean) => send<Me>('POST', on ? '/auth/mfa/enable' : '/auth/mfa/disable', { code, password }), onSuccess: (u) => { enter(u); setCode(''); setPassword(''); start.reset() } })
  const input = <Field label={t('codeLabel')}>{(id) => <input id={id} className="field" dir="ltr" inputMode="numeric" autoComplete="one-time-code" maxLength={7} required value={code} onChange={(e) => setCode(e.target.value)} />}</Field>
  if (me!.totp_enabled) return <form className="max-w-md space-y-4" onSubmit={(e) => { e.preventDefault(); finish.mutate(false) }}><p>{t('mfaOn')}</p><Field label={t('password')}>{(id) => <input id={id} className="field" dir="ltr" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>{input}{finish.error && <Failure error={finish.error} />}<button className="btn btn-danger">{t('mfaDisable')}</button></form>
  if (!start.data) return <div className="space-y-4"><p>{t('mfaOff')}</p>{start.error && <Failure error={start.error} />}<button className="btn btn-main" onClick={() => start.mutate()}>{t('mfaStart')}</button></div>
  const secret = /secret=([A-Z2-7]+)/.exec(start.data.uri)?.[1] ?? ''
  return <form className="max-w-md space-y-4" onSubmit={(e) => { e.preventDefault(); finish.mutate(true) }}><p>{t('mfaScan')}</p><img src={start.data.qr} alt="" width={210} height={210} className="rounded bg-white" /><p><bdi dir="ltr" className="code">{secret.match(/.{1,4}/g)?.join(' ')}</bdi></p>{input}{finish.error && <Failure error={finish.error} />}<button className="btn btn-main">{t('mfaConfirm')}</button></form>
}

export function ForcedStep({ name }: { name: string }) {
  const { t } = useI18n()
  const { me } = useSession()
  return <Gate name={name}><h1 className="mb-2">{me!.must_change_password ? t('changePassword') : t('mfa')}</h1><p className="mb-6 text-soft">{me!.must_change_password ? t('mustChange') : t('mfaMust')}</p>{me!.must_change_password ? <PasswordForm /> : <Mfa />}</Gate>
}
export function Account() {
  const { t } = useI18n()
  const { me } = useSession()
  const { sep } = useI18n()
  const toast = useToast()
  const [th, setTh] = useState<Theme>(theme())
  return <><PageHead title={t('account')} sub={<><bdi>{me!.name}</bdi>{sep}<bdi dir="ltr">{me!.email}</bdi>{sep}{t(`r_${me!.role}`)}</>} /><div className="grid items-start gap-5 lg:grid-cols-2">
    <Panel title={t('changePassword')}><PasswordForm done={() => toast(t('saved'))} /></Panel><Panel title={t('mfa')}><Mfa /></Panel>
    <Panel title={t('theme')}><div role="radiogroup" aria-label={t('theme')} className="flex flex-wrap gap-5">{(['auto', 'light', 'dark'] as Theme[]).map((v) => <label key={v} className="flex min-h-9 items-center gap-2"><input type="radio" name="theme" className="size-4 accent-patina" checked={th === v} onChange={() => { setTh(v); applyTheme(v) }} />{t(v === 'auto' ? 'themeAuto' : v === 'light' ? 'themeLight' : 'themeDark')}</label>)}</div></Panel></div></>
}
