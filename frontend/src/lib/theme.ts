export type Theme = 'auto' | 'light' | 'dark'
export const theme = (): Theme => { try { const v = localStorage.getItem('theme'); return v === 'light' || v === 'dark' ? v : 'auto' } catch { return 'auto' } }
const dark = () => window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
export function applyTheme(t: Theme = theme()) {
  try { localStorage.setItem('theme', t) } catch { /* private mode */ }
  document.documentElement.dataset.theme = t === 'auto' ? (dark() ? 'dark' : 'light') : t
}
if (typeof window !== 'undefined') window.matchMedia?.('(prefers-color-scheme: dark)').addEventListener?.('change', () => { if (theme() === 'auto') applyTheme('auto') })
