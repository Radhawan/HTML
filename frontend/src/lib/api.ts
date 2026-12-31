export type Lang = 'en' | 'ar'
export type Bi = Record<Lang, string>
export type Sev = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Status = 'open' | 'under_review' | 'in_progress' | 'remediated' | 'accepted_risk' | 'false_positive'
export type Role = 'viewer' | 'analyst' | 'auditor' | 'admin'
export const SEVS: Sev[] = ['critical', 'high', 'medium', 'low', 'info']
export const STATUSES: Status[] = ['open', 'under_review', 'in_progress', 'remediated', 'accepted_risk', 'false_positive']
export const ROLES: Role[] = ['viewer', 'analyst', 'auditor', 'admin']

export interface Me { id: string; email: string; name: string; role: Role; language: Lang; totp_enabled: boolean; must_change_password: boolean; mfa_required: boolean; csrf: string; organization: string }
export interface Meta {
  engine_version: string; max_upload_mb: number; terms: Record<string, [string, string]>; categories: string[]
  checks: Record<string, { category: string; title: Bi; max_severity: string | null; controls: string[] }>
  frameworks: Record<string, string>; controls: Record<string, string>; vendors: { id: string; product: string; supported: boolean }[]
}
export interface Counts extends Record<Sev, number> { total: number; rules: number; objects: number }
export interface AuditInfo {
  id: string; name: string; firewall_id: string; firewall_name: string; status: 'queued' | 'running' | 'completed' | 'failed'; stage: string; progress: number; error_code: string; error_detail: string
  vendor: string; version: string; posture: number | null; coverage: number | null; counts: Counts; options: { criticality?: string; environment?: string }; engine_version: string
  created_at: string; finished_at: string | null; config: { id: string; sha256: string; size: number; filename: string }
}
export interface ParseIssue { level: 'error' | 'warning' | 'info'; code: string; line: number | null; detail: string }
export interface ParseReport {
  total_lines: number; blank_or_comment: number; structural: number; analyzed: number; not_evaluated: number; unsupported: number; irrelevant: number; errors: number; coverage_pct: number; issues: ParseIssue[]
  sections: { path: string; scope: string; start: number; lines: number; status: string; unread_keys: string[] }[]
}
export interface Device { vendor: string; product: string; model: string; version: string; build: string; hostname: string; scopes: string[]; detection_confidence: number; detection_evidence: string[] }
export interface Outcome { check_id: string; module: string; status: string; findings: number; reason: string; detail: string }
export interface ZoneClass { scope: string; name: string; kind: string; confidence: number; evidence: { code: string; detail: string }[] }
export interface MatrixCell { src: string; dst: string; scope?: string; rules: string[]; count: number; any_service: boolean; any_any: boolean }
export interface AuditFull extends AuditInfo {
  remediation: Partial<Record<Status, number>>
  summary: null | {
    device: Device; parse: ParseReport; outcomes: Outcome[]; timings: Record<string, number>
    stats: { rules: number; rules_enabled: number; nat_rules: number; objects: number; tunnels: number; admins: number; interfaces: number; checks: Record<string, number>; top_rules: TopRule[]; exposed_services: Exposed[]; zones: ZoneClass[]; zone_matrix: MatrixCell[]; module_errors?: { module: string; error: string }[]; wall: [string, string, string, boolean, string][] }
  }
}
export interface TopRule { key: string; id: string; name: string; scope: string; findings: number; severity: Sev; score: number; firewall?: string; audit_id?: string }
export interface Exposed { service: string; rules: string[]; risky: boolean; firewall?: string; audit_id?: string }
export interface Subject { type: string; id: string; name: string; scope: string; position: number | null; key?: string }
export interface Finding {
  id: string; number: string; audit_id: string; check_id: string; category: string; severity: Sev; score: number; business_score: number; priority: string; confidence: number; assurance: 'confirmed' | 'potential'
  status: Status; assignee_id: string | null; due_date: string | null; accepted_until: string | null; first_seen: string; subject: Subject; line: number | null; zones: string[]; title: Bi; firewall?: string; vendor?: string
}
export interface FindingText { title: string; what: string; why?: string | string[]; attack?: string | string[]; business_impact?: string | string[]; recommendation: string; steps?: string[]; expected?: string | string[]; verification?: string | string[]; operational_impact?: string | string[]; rollback?: string | string[] }
export interface Control { framework: string; framework_name: string; control_id: string; title: string; relevance: string; url: string; confidence: string }
export interface Evidence { start: number; end: number; path: string; role: string; snippet: string; truncated: boolean }
export interface HistoryItem { id: string; at: string; user: string | null; kind: string; old: string; new: string; note: string | null; attachment?: { id: string; filename: string; size: number; media_type: string; sha256: string } }
export interface RuleFacts { id: string; name: string; position: number; scope: string; action: string; allow: boolean; enabled: boolean; src_zones: string[]; dst_zones: string[]; src: string[]; dst: string[]; src_negate: boolean; dst_negate: boolean; services: string[]; service_ports: string; applications: string[]; users: string[]; schedule: string | null; log: string; log_origin: string; profiles: Record<string, string>; ssl_inspection: string | null; nat: string; dnat: unknown[]; comment: string }
export interface FindingFull extends Omit<Finding, 'firewall'> {
  text: Record<Lang, FindingText>; controls: Record<Lang, Control[]>; factors: { name: string; points: number; weight: number; value: number; detail: string; label: Bi }[]; exposure: Bi | null; evidence: Evidence[]; related: Subject[]
  related_findings: { id: string; number: string; severity: Sev; title: Bi; status: Status; subject: Subject }[]; rule: RuleFacts | null
  remediation: { basis: 'vendor' | 'generic'; commands: string; verify: string; rollback: string; reference: string }; custom_id: string | null; previous: string | null; next: string | null; history: HistoryItem[]
  firewall: { id: string; name: string; vendor: string; version: string }; audit: { id: string; name: string; created_at: string }
}
export interface FindingList { total: number; facets: { severity: Partial<Record<Sev, number>>; category: Record<string, number>; status: Partial<Record<Status, number>> }; zones: string[]; items: Finding[] }
export interface Brick { from: string; to: string; name: string; key: string; count: number; severity: Sev | null; disabled: boolean; allow: boolean }
export interface FirewallInfo { id: string; name: string; vendor: string; model: string; version: string; environment: string; criticality: string; zone_overrides: Record<string, string>; sensitive_networks: string[]; created_at: string; last_audit: AuditInfo | null; hostname: string; audits: number }
export interface Compliance { framework: string; name: string; url: string; summary: Record<'findings' | 'no_issue' | 'not_assessed', number>; controls: { ref: string; id: string; title: string; url: string; relevance: Bi; status: 'findings' | 'no_issue' | 'not_assessed'; findings: number; severities: Partial<Record<Sev, number>>; checks_run: number; checks_total: number }[] }
export interface SevRow extends Record<Sev, number> { total: number }
export interface Dashboard {
  empty: boolean; firewalls: (AuditInfo & { active: Record<Sev, number>; wall: Brick[] })[]; totals: Counts & { findings: number }; posture: { lowest: number | null; average: number | null }
  categories: (SevRow & { category: string })[]; zones: (SevRow & { zone: string })[]; top_rules: TopRule[]; exposed_services: Exposed[]; remediation: Partial<Record<Status, number>>
  compliance: Pick<Compliance, 'framework' | 'name' | 'summary'>[]; parsing: { firewall: string; audit_id: string; errors: number; warnings: number; unsupported_lines: number; coverage: number }[]
  checks: Record<string, number>; trend: { at: string; audit_id: string; firewall: string; firewall_id: string; posture: number | null; counts: Counts }[]
}
export interface ReportInfo { id: string; audit_id: string; kind: string; format: string; language: Lang; status: string; error: string; filename: string; size: number; created_at: string; audit_name: string; firewall_name: string }

export class ApiError extends Error {
  constructor(public status: number, public code: string, public detail = '', public extra: Record<string, unknown> = {}) { super(code) }
}

let csrf = ''
export const setCsrf = (t: string) => { csrf = t }
let onLost: (code: string) => void = () => {}
/** Called when the server says the session has ended or needs an extra step. */
export const onSessionLost = (f: (code: string) => void) => { onLost = f }

async function call(method: string, path: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {}
  if (method !== 'GET') headers['x-csrf-token'] = csrf
  let payload: BodyInit | undefined
  if (body instanceof FormData) payload = body
  else if (body !== undefined) { headers['content-type'] = 'application/json'; payload = JSON.stringify(body) }
  let r: Response
  try { r = await fetch('/api' + path, { method, headers, body: payload, credentials: 'same-origin' }) } catch { throw new ApiError(0, 'network_error') }
  if (r.ok) return r
  let d: Record<string, unknown> = {}
  try { d = (await r.json()).detail ?? {} } catch { /* not JSON */ }
  const code = typeof d.code === 'string' ? d.code : 'internal_error'
  if (['not_authenticated', 'password_change_required', 'mfa_required'].includes(code)) onLost(code)
  throw new ApiError(r.status, code, typeof d.detail === 'string' ? d.detail : '', d)
}

export const get = async <T,>(p: string): Promise<T> => (await call('GET', p)).json()
export const send = async <T,>(m: 'POST' | 'PUT' | 'PATCH' | 'DELETE', p: string, b?: unknown): Promise<T> => (await call(m, p, b)).json()

export async function download(path: string, body?: unknown): Promise<void> {
  const r = await call(body === undefined ? 'GET' : 'POST', path, body)
  const cd = r.headers.get('content-disposition') ?? ''
  const name = decodeURIComponent(/filename\*=UTF-8''([^;]+)/.exec(cd)?.[1] ?? 'download')
  const url = URL.createObjectURL(await r.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

export const query = (o: Record<string, string | number | string[] | undefined>) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(o)) for (const x of Array.isArray(v) ? v : [v]) if (x !== undefined && x !== '') q.append(k, String(x))
  const s = q.toString()
  return s ? '?' + s : ''
}
