// API client. Every screen gets its data through these functions only.
// LIVE functions call the backend (backend/, proxied at /api in development).
// Nothing here is mocked any more.
import type {
  Assessment,
  AuditEntry,
  Role,
  ControlResult,
  ConfigFile,
  DashboardSummary,
  Device,
  DeviceModel,
  ExposureModel,
  NetworkMapModel,
  AlertChannel,
  AlertMessageInfo,
  AlertSettings,
  DriftDetail,
  DriftItem,
  ScheduleInfo,
  ScheduleInput,
  IntegrationSettings,
  TicketRef,
  CollectorInfo,
  CollectorInput,
  CollectorList,
  CollectorPull,
  NetboxResult,
  CustomControlInput,
  CustomFramework,
  CustomFrameworkInput,
  FrameworkControl,
  CatalogCheck,
  CheckCondition,
  CheckTestResult,
  ControlRef,
  CustomCheck,
  CustomCheckInput,
  AssessmentBaselines,
  BaselineDetail,
  BaselineInput,
  BaselineSuggestion,
  BaselineSummary,
  DueRules,
  RemChange,
  RemItem,
  RemediationModel,
  TimelineEvent,
  GatePolicy,
  ValidationRecord,
  ValidationResult,
  PrioritiesModel,
  RoutingDevice,
  TraceRequest,
  TraceResult,
  Finding,
  FindingHistory,
  FindingStatus,
  FrameworkId,
  FrameworkInfo,
  FrameworkSummary,
  IdentifyResult,
  Platform,
  Run,
  RunComparison,
  SearchResults,
  ParseStatus,
  ReportOptions,
  ReportType,
  ScoringOverride,
  User,
  Vendor,
} from './types'

export class ApiError extends Error {
  status: number
  constructor(message: string, status = 0) {
    super(message)
    this.status = status
  }
}

/** Fired when the API says the session has ended, so the app can show the sign-in screen. */
export const UNAUTHORIZED_EVENT = 'abh2:unauthorized'

async function http<T>(method: string, path: string, body?: unknown, as: 'json' | 'text' = 'json'): Promise<T> {
  let res: Response
  const form = body instanceof FormData
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: {
        Accept: as === 'json' ? 'application/json' : 'text/plain',
        // Required by the API on every change request (CSRF protection).
        'X-Requested-With': 'abh2',
        ...(body !== undefined && !form ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body === undefined ? undefined : form ? body : JSON.stringify(body),
    })
  } catch {
    throw new ApiError("Can't reach the ABH2 server. Check it is running and try again.")
  }
  if (res.status === 204) return undefined as T
  if (as === 'text' && res.ok) return (await res.text()) as T
  const payload = await res.json().catch(() => null)
  if (!res.ok) {
    if (res.status === 401 && path !== '/api/auth/login') window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    const detail = payload?.detail
    const message = typeof detail === 'string' ? detail : Array.isArray(detail) ? detail.map((d) => d.msg).join(' ') : `Request failed (${res.status}).`
    throw new ApiError(message, res.status)
  }
  return payload as T
}

// ---------------------------------------------------------------- LIVE: sign-in
// POST /api/auth/login
export type LoginResult = User | { mfaRequired: true; ticket: string }
export function login(email: string, password: string): Promise<LoginResult> {
  return http('POST', '/api/auth/login', { email, password })
}

// ---------------------------------------------------------------- LIVE: two-factor sign-in
export function verifyMfa(ticket: string, code: string): Promise<User> {
  return http('POST', '/api/auth/mfa/verify', { ticket, code })
}
export function startMfaSetup(): Promise<{ secret: string; uri: string; qrSvg: string }> {
  return http('POST', '/api/auth/mfa/setup')
}
export function enableMfa(code: string): Promise<{ recoveryCodes: string[] }> {
  return http('POST', '/api/auth/mfa/enable', { code })
}
export function disableMfa(code: string, password: string): Promise<void> {
  return http('POST', '/api/auth/mfa/disable', { code, password })
}
export function resetUserMfa(userId: string): Promise<void> {
  return http('POST', `/api/users/${encodeURIComponent(userId)}/mfa/reset`)
}

// ---------------------------------------------------------------- LIVE: API tokens
export interface ApiTokenInfo {
  id: string
  name: string
  prefix: string
  readOnly: boolean
  createdAt: string
  expiresAt: string | null
  lastUsedAt: string | null
  revoked: boolean
  token?: string
}
export function listTokens(): Promise<ApiTokenInfo[]> {
  return http('GET', '/api/tokens')
}
export function createToken(name: string, readOnly: boolean, expiresInDays: number | null): Promise<ApiTokenInfo> {
  return http('POST', '/api/tokens', { name, readOnly, expiresInDays })
}
export function revokeToken(id: string): Promise<void> {
  return http('DELETE', `/api/tokens/${encodeURIComponent(id)}`)
}

// ---------------------------------------------------------------- LIVE: organisation security (admin)
export function getSecurityPolicy(): Promise<{ requireMfaForAdmins: boolean }> {
  return http('GET', '/api/settings/security')
}
export function saveSecurityPolicy(requireMfaForAdmins: boolean): Promise<{ requireMfaForAdmins: boolean }> {
  return http('PUT', '/api/settings/security', { requireMfaForAdmins })
}
export interface DirectoryConfig {
  enabled: boolean
  url: string
  startTls: boolean
  bindDn: string
  baseDn: string
  userFilter: string
  adminGroup: string
  auditorGroup: string
  viewerGroup: string
  hasBindPassword: boolean
}
export function getDirectory(): Promise<DirectoryConfig> {
  return http('GET', '/api/settings/directory')
}
export function saveDirectory(cfg: Omit<DirectoryConfig, 'hasBindPassword'> & { bindPassword?: string }): Promise<DirectoryConfig> {
  return http('PUT', '/api/settings/directory', cfg)
}
// POST /api/auth/logout
export function logout(): Promise<void> {
  return http('POST', '/api/auth/logout')
}
// GET /api/auth/me
export function getMe(): Promise<User> {
  return http('GET', '/api/auth/me')
}

// POST /api/auth/password  (signs out your other browsers)
export function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  return http('POST', '/api/auth/password', { currentPassword, newPassword })
}

// ---------------------------------------------------------------- LIVE: administration (admin only)
export function listUsers(): Promise<User[]> {
  return http('GET', '/api/users')
}
export function createUser(input: { email: string; name: string; role: Role; password: string }): Promise<User> {
  return http('POST', '/api/users', input)
}
export function updateUser(id: string, changes: { name?: string; role?: Role; isActive?: boolean }): Promise<User> {
  return http('PATCH', `/api/users/${encodeURIComponent(id)}`, changes)
}
export function resetUserPassword(id: string, password: string): Promise<void> {
  return http('POST', `/api/users/${encodeURIComponent(id)}/password`, { password })
}
export function listAudit(params: { action?: string; before?: number; since?: string; until?: string; limit?: number }): Promise<{ items: AuditEntry[]; nextBefore: number | null }> {
  const q = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => v !== undefined && v !== '' && q.set(k, String(v)))
  return http('GET', `/api/audit?${q}`)
}
export function listAuditActions(): Promise<string[]> {
  return http('GET', '/api/audit/actions')
}

// ---------------------------------------------------------------- LIVE: assessments
// GET /api/assessments  (archived ones only when asked)
export function listAssessments(opts: { archived?: boolean } = {}): Promise<Assessment[]> {
  return http('GET', `/api/assessments${opts.archived ? '?archived=true' : ''}`)
}

// DELETE /api/assessments/:id  (admin; removes configs, findings, runs and reports)
export function deleteAssessment(id: string): Promise<void> {
  return http('DELETE', `/api/assessments/${encodeURIComponent(id)}`)
}

// GET /api/assessments/:id/search?q=
export function searchAssessment(assessmentId: string, q: string): Promise<SearchResults> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/search?q=${encodeURIComponent(q)}`)
}

// POST /api/assessments
export function createAssessment(input: { name: string; client: string; environment?: Platform[]; frameworks?: FrameworkId[] }): Promise<Assessment> {
  return http('POST', '/api/assessments', input)
}

// GET /api/assessments/:id
export function getAssessment(id: string): Promise<Assessment> {
  return http('GET', `/api/assessments/${encodeURIComponent(id)}`)
}

// PATCH /api/assessments/:id
export function updateAssessment(id: string, changes: { name?: string; client?: string; environment?: Platform[]; frameworks?: FrameworkId[]; status?: Assessment['status'] }): Promise<Assessment> {
  return http('PATCH', `/api/assessments/${encodeURIComponent(id)}`, changes)
}

// GET /api/frameworks  (catalogue with control counts)
export function listFrameworkCatalog(): Promise<FrameworkInfo[]> {
  return http('GET', '/api/frameworks')
}

// ---------------------------------------------------------------- LIVE: assessment runs
// POST /api/assessments/:id/runs  (checks, exposure, compliance and reports, with a live log)
export function startRun(assessmentId: string): Promise<Run> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/runs`)
}

// GET /api/assessments/:id/runs  (latest first, without events)
export function listRuns(assessmentId: string): Promise<Omit<Run, 'events'>[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/runs`)
}

// POST /api/jobs/:id/cancel  (stops at the next step; checks already done are kept)
export function cancelRun(runId: string): Promise<{ status: string }> {
  return http('POST', `/api/jobs/${encodeURIComponent(runId)}/cancel`)
}

// GET /api/assessments/:id/runs/compare?base=&target=
export function compareRuns(assessmentId: string, base: string, target: string): Promise<RunComparison> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/runs/compare?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`)
}

// GET /api/jobs/:id?after=seq  (state plus log lines after seq)
export function getRun(runId: string, after = 0): Promise<Run> {
  return http('GET', `/api/jobs/${encodeURIComponent(runId)}?after=${after}`)
}

// ---------------------------------------------------------------- LIVE: analysis
// GET /api/assessments/:id/summary  (dashboard, compared with the previous assessment)
export function getDashboard(assessmentId: string): Promise<DashboardSummary> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/summary`)
}

// GET /api/assessments/:id/exposure
export function getExposure(assessmentId: string): Promise<ExposureModel> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/exposure`)
}

// GET /api/assessments/:id/priorities: open findings ranked by what to fix first, and attack paths
export function getPriorities(assessmentId: string): Promise<PrioritiesModel> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/priorities`)
}

// Schedules, config drift and alerts
export function listSchedules(): Promise<ScheduleInfo[]> {
  return http('GET', '/api/schedules')
}
export function createSchedule(s: ScheduleInput): Promise<ScheduleInfo> {
  return http('POST', '/api/schedules', s)
}
export function updateSchedule(id: string, s: ScheduleInput): Promise<ScheduleInfo> {
  return http('PUT', `/api/schedules/${encodeURIComponent(id)}`, s)
}
export function deleteSchedule(id: string): Promise<void> {
  return http('DELETE', `/api/schedules/${encodeURIComponent(id)}`)
}
export function listDrift(assessmentId: string): Promise<DriftItem[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/drift`)
}
export function getDrift(id: number): Promise<DriftDetail> {
  return http('GET', `/api/drift/${id}`)
}
export function getAlerts(): Promise<AlertSettings> {
  return http('GET', '/api/alerts')
}
export function saveAlerts(body: Omit<AlertSettings, 'ruleLabels'> & { emailPassword?: string | null; teamsUrl?: string | null; slackUrl?: string | null; webhookUrl?: string | null }): Promise<AlertSettings> {
  return http('PUT', '/api/alerts', body)
}
export function testAlert(channel: AlertChannel): Promise<{ ok: boolean; message: string }> {
  return http('POST', '/api/alerts/test', { channel })
}
export function listAlertMessages(): Promise<AlertMessageInfo[]> {
  return http('GET', '/api/alerts/messages')
}

// Integrations: Jira, ServiceNow, SIEM
export function getIntegrations(): Promise<IntegrationSettings> {
  return http('GET', '/api/integrations')
}
export function getIntegrationStatus(): Promise<{ jira: boolean; servicenow: boolean; siem: boolean }> {
  return http('GET', '/api/integrations/status')
}
export function saveIntegrations(body: IntegrationSettings & { jiraToken?: string | null; servicenowPassword?: string | null }): Promise<IntegrationSettings> {
  return http('PUT', '/api/integrations', body)
}
export function testIntegration(system: 'jira' | 'servicenow' | 'siem'): Promise<{ ok: boolean; message: string }> {
  return http('POST', '/api/integrations/test', { system })
}
export function syncTickets(): Promise<{ checked: number; closed: number; failed: number }> {
  return http('POST', '/api/integrations/sync')
}
export function createTicket(findingId: string, system: 'jira' | 'servicenow'): Promise<TicketRef> {
  return http('POST', `/api/findings/${encodeURIComponent(findingId)}/tickets`, { system })
}
export function bulkTickets(assessmentId: string, ids: string[], system: 'jira' | 'servicenow'): Promise<{ created: TicketRef[]; error: string | null }> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/tickets`, { ids, system })
}

// Config collectors and NetBox labels
export function listCollectors(): Promise<CollectorList> {
  return http('GET', '/api/collectors')
}
export function createCollector(c: CollectorInput): Promise<CollectorInfo> {
  return http('POST', '/api/collectors', c)
}
export function updateCollector(id: string, c: CollectorInput): Promise<CollectorInfo> {
  return http('PUT', `/api/collectors/${encodeURIComponent(id)}`, c)
}
export function deleteCollector(id: string): Promise<void> {
  return http('DELETE', `/api/collectors/${encodeURIComponent(id)}`)
}
export function pullCollector(id: string): Promise<CollectorPull> {
  return http('POST', `/api/collectors/${encodeURIComponent(id)}/pull`)
}
export function collectorPulls(id: string): Promise<CollectorPull[]> {
  return http('GET', `/api/collectors/${encodeURIComponent(id)}/pulls`)
}
export function importNetbox(assessmentId: string, file: File): Promise<NetboxResult> {
  const body = new FormData()
  body.append('file', file)
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/netbox`, body)
}

// Compliance frameworks: built-in and custom
export function getFrameworkControls(id: string): Promise<FrameworkControl[]> {
  return http('GET', `/api/frameworks/${encodeURIComponent(id)}/controls`)
}
export function getCustomFramework(id: string): Promise<CustomFramework> {
  return http('GET', `/api/frameworks/custom/${encodeURIComponent(id)}`)
}
export function createCustomFramework(f: CustomFrameworkInput): Promise<CustomFramework> {
  return http('POST', '/api/frameworks/custom', f)
}
export function updateCustomFramework(id: string, f: CustomFrameworkInput): Promise<CustomFramework> {
  return http('PUT', `/api/frameworks/custom/${encodeURIComponent(id)}`, f)
}
export function deleteCustomFramework(id: string): Promise<void> {
  return http('DELETE', `/api/frameworks/custom/${encodeURIComponent(id)}`)
}
export function parseFrameworkCsv(file: File): Promise<{ controls: CustomControlInput[]; skipped: number; truncated: boolean }> {
  const body = new FormData()
  body.append('file', file)
  return http('POST', '/api/frameworks/parse-csv', body)
}
export const frameworkCsvUrl = (id: string) => `/api/frameworks/custom/${encodeURIComponent(id)}/export.csv`

// Check catalogue and check builder
export function listCatalog(): Promise<CatalogCheck[]> {
  return http('GET', '/api/checks')
}
export function listControls(): Promise<ControlRef[]> {
  return http('GET', '/api/checks/controls')
}
export function getCustomCheck(id: string): Promise<CustomCheck> {
  return http('GET', `/api/checks/custom/${encodeURIComponent(id)}`)
}
export function createCustomCheck(c: CustomCheckInput): Promise<CustomCheck> {
  return http('POST', '/api/checks/custom', c)
}
export function updateCustomCheck(id: string, c: CustomCheckInput): Promise<CustomCheck> {
  return http('PUT', `/api/checks/custom/${encodeURIComponent(id)}`, c)
}
export function deleteCustomCheck(id: string): Promise<void> {
  return http('DELETE', `/api/checks/custom/${encodeURIComponent(id)}`)
}
export function testCheck(body: { scope: string; conditions: CheckCondition[]; text?: string; deviceId?: string }): Promise<CheckTestResult> {
  return http('POST', '/api/checks/test', body)
}
export function importCheckPack(file: File): Promise<{ added: string[]; skipped: string[] }> {
  const body = new FormData()
  body.append('file', file)
  return http('POST', '/api/checks/custom/import', body)
}
export const checkPackUrl = '/api/checks/custom/export'

// Hardening baselines
export function listBaselines(): Promise<BaselineSummary[]> {
  return http('GET', '/api/baselines')
}
export function getBaseline(id: string): Promise<BaselineDetail> {
  return http('GET', `/api/baselines/${encodeURIComponent(id)}`)
}
export function suggestBaseline(file: File): Promise<BaselineSuggestion> {
  const body = new FormData()
  body.append('file', file)
  return http('POST', '/api/baselines/suggest', body)
}
export function createBaseline(b: BaselineInput): Promise<BaselineDetail> {
  return http('POST', '/api/baselines', b)
}
export function updateBaseline(id: string, b: BaselineInput): Promise<BaselineDetail> {
  return http('PUT', `/api/baselines/${encodeURIComponent(id)}`, b)
}
export function deleteBaseline(id: string): Promise<void> {
  return http('DELETE', `/api/baselines/${encodeURIComponent(id)}`)
}
export function importBaseline(file: File): Promise<BaselineDetail> {
  const body = new FormData()
  body.append('file', file)
  return http('POST', '/api/baselines/import', body)
}
export const baselineExportUrl = (id: string) => `/api/baselines/${encodeURIComponent(id)}/export`
export function getAssessmentBaselines(assessmentId: string): Promise<AssessmentBaselines> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/baselines`)
}
export const baselineDeviationsUrl = (assessmentId: string) => `/api/assessments/${encodeURIComponent(assessmentId)}/baselines/deviations.csv`

// Remediation: owners, due dates, progress and verified fixes
export function getRemediation(assessmentId: string): Promise<RemediationModel> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/remediation`)
}
export function updateRemediation(findingId: string, change: RemChange): Promise<RemItem> {
  return http('PATCH', `/api/findings/${encodeURIComponent(findingId)}/remediation`, change)
}
export function bulkRemediation(assessmentId: string, ids: string[], change: RemChange): Promise<{ changed: number }> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/remediation/bulk`, { ids, ...change })
}
export function getTimeline(findingId: string): Promise<TimelineEvent[]> {
  return http('GET', `/api/findings/${encodeURIComponent(findingId)}/timeline`)
}
export function setDueRules(rules: DueRules): Promise<DueRules> {
  return http('PUT', '/api/settings/remediation', rules)
}
export const remediationEvidenceUrl = (assessmentId: string) => `/api/assessments/${encodeURIComponent(assessmentId)}/remediation/evidence.csv`

// Change validation: check a proposed config for a device before deployment
export function validateChange(assessmentId: string, deviceId: string, proposal: File | string, failOn: GatePolicy): Promise<ValidationResult> {
  const body = new FormData()
  if (typeof proposal === 'string') body.append('text', proposal)
  else body.append('file', proposal)
  body.append('failOn', failOn)
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/devices/${encodeURIComponent(deviceId)}/validate`, body)
}
export function listValidations(assessmentId: string): Promise<ValidationRecord[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/validations`)
}

// Network map, modelled flows, path trace and routing
export function getNetworkMap(assessmentId: string): Promise<NetworkMapModel> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/network`)
}
export function traceNetwork(assessmentId: string, body: TraceRequest): Promise<TraceResult> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/network/trace`, body)
}
export function getRouting(assessmentId: string): Promise<RoutingDevice[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/network/routing`)
}

// GET /api/assessments/:id/compliance
export function listFrameworks(assessmentId: string): Promise<FrameworkSummary[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/compliance`)
}

// GET /api/assessments/:id/compliance/:frameworkId
export function getCompliance(assessmentId: string, frameworkId: string): Promise<ControlResult[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/compliance/${encodeURIComponent(frameworkId)}`)
}

// ---------------------------------------------------------------- LIVE: configs and devices
// GET /api/assessments/:id/devices
export function listDevices(assessmentId: string): Promise<Device[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/devices`)
}

// GET /api/assessments/:id/devices/:deviceId
export function getDevice(assessmentId: string, deviceId: string): Promise<{ device: Device; model: DeviceModel | null; findings: Finding[] }> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/devices/${encodeURIComponent(deviceId)}`)
}

// PATCH /api/assessments/:id/devices/:deviceId  { criticality }
export function updateDevice(assessmentId: string, deviceId: string, changes: { criticality?: Device['criticality']; site?: string }): Promise<Device> {
  return http('PATCH', `/api/assessments/${encodeURIComponent(assessmentId)}/devices/${encodeURIComponent(deviceId)}`, changes)
}

// ---------------------------------------------------------------- LIVE: known-vulnerability advisories
export interface AdvisorySummary {
  source: 'bundled' | 'imported'
  importedAt: string | null
  count: number
  bundledCount: number
  advisories: { cve: string; os: string; title: string; cvss: number; kev: boolean; source: string }[]
}
export function getAdvisories(): Promise<AdvisorySummary> {
  return http('GET', '/api/settings/advisories')
}
export function importAdvisories(file: File): Promise<AdvisorySummary> {
  const body = new FormData()
  body.append('file', file, file.name)
  return http('POST', '/api/settings/advisories', body)
}
export function revertAdvisories(): Promise<AdvisorySummary> {
  return http('DELETE', '/api/settings/advisories')
}

// GET /api/assessments/:id/devices/:deviceId/source  (secrets masked; reveal=true is admin-only and audited)
export function getDeviceSource(assessmentId: string, deviceId: string, reveal = false): Promise<string> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/devices/${encodeURIComponent(deviceId)}/source${reveal ? '?reveal=true' : ''}`, undefined, 'text')
}

// ---------------------------------------------------------------- LIVE: data retention (admin)
export interface RetentionPolicy {
  reportsDays: number
  runLogsDays: number
  archivedDays: number
}
export function getRetention(): Promise<RetentionPolicy> {
  return http('GET', '/api/settings/retention')
}
export function saveRetention(p: RetentionPolicy): Promise<RetentionPolicy> {
  return http('PUT', '/api/settings/retention', p)
}
export function applyRetention(): Promise<{ reports: number; runLogs: number; assessments: number }> {
  return http('POST', '/api/settings/retention/apply')
}

// GET /api/assessments/:id/configs
export function listConfigs(assessmentId: string): Promise<ConfigFile[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/configs`)
}

// DELETE /api/configs/:id  (also removes the device and its findings)
export function deleteConfig(configId: string): Promise<void> {
  return http('DELETE', `/api/configs/${encodeURIComponent(configId)}`)
}

export interface ImportResult {
  configId: string
  deviceId: string | null
  fileName: string
  size: number
  vendor: Vendor | null
  os: string | null
  hostname: string | null
  status: ParseStatus
  message: string
  warnings: string[]
  /** A newer export of a device already in the assessment: the name of the file it replaced. */
  replaced: string | null
}

// POST /api/assessments/:id/configs  (multipart). analyse=false only validates and parses; checks run in the assessment run.
export function importConfig(assessmentId: string, file: File, opts: { analyse?: boolean } = {}): Promise<ImportResult> {
  const body = new FormData()
  body.append('file', file, file.name)
  const q = opts.analyse === false ? '?analyse=false' : ''
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/configs${q}`, body)
}

export interface ArchiveImportResult {
  imported: ImportResult[]
  skipped: { file: string; reason: string }[]
}

// POST /api/assessments/:id/configs/archive  (multipart .zip; each file validated like a single upload)
export function importArchive(assessmentId: string, file: File): Promise<ArchiveImportResult> {
  const body = new FormData()
  body.append('file', file, file.name)
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/configs/archive`, body)
}

// POST /api/identify  (multipart): what is this file? Nothing is stored.
export function identifyConfig(file: File): Promise<IdentifyResult> {
  const body = new FormData()
  body.append('file', file, file.name)
  return http('POST', '/api/identify', body)
}

// ---------------------------------------------------------------- LIVE: findings
// GET /api/assessments/:id/findings  (severity already reflects organisation overrides)
export function listFindings(assessmentId: string): Promise<Finding[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/findings`)
}

// PATCH /api/findings/:id  { status, comment }  (a comment is required for accepted / false_positive)
export function updateFindingStatus(findingId: string, status: FindingStatus, comment = ''): Promise<Finding> {
  return http('PATCH', `/api/findings/${encodeURIComponent(findingId)}`, { status, comment })
}

// POST /api/assessments/:id/findings/status  { ids, status, comment }
export function bulkUpdateFindings(assessmentId: string, ids: string[], status: FindingStatus, comment = ''): Promise<{ changed: number }> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/findings/status`, { ids, status, comment })
}

// GET /api/findings/:id/history
export function getFindingHistory(findingId: string): Promise<FindingHistory[]> {
  return http('GET', `/api/findings/${encodeURIComponent(findingId)}/history`)
}

// POST /api/assessments/:id/reanalyse
export function reanalyse(assessmentId: string): Promise<{ devices: number; findings: number }> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/reanalyse`)
}

// ---------------------------------------------------------------- LIVE: settings
// GET /api/settings/scoring
export function getScoring(): Promise<ScoringOverride[]> {
  return http('GET', '/api/settings/scoring')
}

// PUT /api/settings/scoring  (admin only)
export function saveScoring(rows: ScoringOverride[]): Promise<ScoringOverride[]> {
  return http('PUT', '/api/settings/scoring', rows.map((r) => ({ checkId: r.checkId, severity: r.severity })))
}

/** The frameworks the backend assesses, for tab labels before data arrives. */
const FRAMEWORKS = [
  { id: 'cis', name: 'CIS Benchmarks (network devices)', version: 'v2.0' },
  { id: 'pci', name: 'PCI DSS', version: '4.0.1' },
  { id: 'nist', name: 'NIST SP 800-53', version: 'Rev. 5' },
  { id: 'iso', name: 'ISO/IEC 27001 Annex A', version: '2022' },
]
export function frameworkCatalog() {
  return FRAMEWORKS
}

// ---------------------------------------------------------------- LIVE: reports
export interface GeneratedReport {
  id: string
  type: ReportType
  /** Document control: version and review state. */
  version: string
  state: 'draft' | 'reviewed' | 'approved'
  reviewedBy: string | null
  reviewedAt: string | null
  approvedBy: string | null
  approvedAt: string | null
  createdById: string | null
  format: 'pdf' | 'docx' | 'html' | 'csv' | 'json'
  status: string
  fileName: string
  size: number
  createdAt: string
  createdBy: string | null
  downloadUrl: string
}

// POST /api/assessments/:id/reports  (generated on the server, offline)
export function generateReport(assessmentId: string, opts: ReportOptions, format: GeneratedReport['format']): Promise<GeneratedReport> {
  return http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/reports`, { ...opts, format })
}

/** Queue the export (rendered by the worker), then wait until it is ready. Large PDFs don't hold a request open. */
export async function generateReportInBackground(assessmentId: string, opts: ReportOptions, format: GeneratedReport['format'], onWait?: (seconds: number) => void): Promise<GeneratedReport> {
  const queued: GeneratedReport = await http('POST', `/api/assessments/${encodeURIComponent(assessmentId)}/reports?background=true`, { ...opts, format })
  const started = Date.now()
  for (;;) {
    await new Promise((r) => setTimeout(r, 1500))
    const r = (await listReports(assessmentId)).find((x) => x.id === queued.id)
    if (r?.status === 'done') return r
    if (!r || r.status === 'failed') throw new ApiError('The report could not be generated. The error has been logged.')
    const s = Math.round((Date.now() - started) / 1000)
    onWait?.(s)
    if (s > 900) throw new ApiError('The report is taking unusually long. Check that the worker service is running.')
  }
}

// GET /api/assessments/:id/reports/preview  (the report as HTML, for an in-app frame; nothing is stored)
export function reportPreviewUrl(assessmentId: string, o: ReportOptions): string {
  const q = new URLSearchParams({
    type: o.type,
    frameworks: o.frameworks.join(','),
    min_severity: o.minSeverity,
    include_evidence: String(o.includeEvidence),
    include_remediation: String(o.includeRemediation),
    client_name: o.clientName,
    prepared_by: o.preparedBy,
    classification: o.classification ?? 'Confidential',
    version: o.version ?? '',
    reviewed_by: o.reviewedBy ?? '',
    approved_by: o.approvedBy ?? '',
    format: 'html',
    device_ids: (o.deviceIds ?? []).join(','),
  })
  return `/api/assessments/${encodeURIComponent(assessmentId)}/reports/preview?${q}`
}

export function getReportPreview(assessmentId: string, o: ReportOptions): Promise<string> {
  return http('GET', reportPreviewUrl(assessmentId, o), undefined, 'text')
}

// GET /api/assessments/:id/reports
export function listReports(assessmentId: string): Promise<GeneratedReport[]> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/reports`)
}

// POST /api/reports/:id/review  (someone other than the author)
export function reviewReport(reportId: string): Promise<GeneratedReport> {
  return http('POST', `/api/reports/${encodeURIComponent(reportId)}/review`)
}

// POST /api/reports/:id/approve  (admin, not the author; becomes the next major version)
export function approveReport(reportId: string): Promise<GeneratedReport> {
  return http('POST', `/api/reports/${encodeURIComponent(reportId)}/approve`)
}

// GET /api/assessments/:id/reports/next-version?type=
export function nextReportVersion(assessmentId: string, type: ReportType): Promise<{ version: string }> {
  return http('GET', `/api/assessments/${encodeURIComponent(assessmentId)}/reports/next-version?type=${type}`)
}

// ---------------------------------------------------------------- LIVE: branding
export interface Branding {
  organisation: string
  hasLogo: boolean
}
export function getBranding(): Promise<Branding> {
  return http('GET', '/api/settings/branding')
}
export function saveBranding(organisation: string): Promise<Branding> {
  return http('PUT', '/api/settings/branding', { organisation })
}
export function uploadLogo(target: { assessmentId?: string }, file: File): Promise<unknown> {
  const body = new FormData()
  body.append('file', file, file.name)
  return http('POST', target.assessmentId ? `/api/assessments/${encodeURIComponent(target.assessmentId)}/logo` : '/api/settings/branding/logo', body)
}
export function removeLogo(target: { assessmentId?: string }): Promise<unknown> {
  return http('DELETE', target.assessmentId ? `/api/assessments/${encodeURIComponent(target.assessmentId)}/logo` : '/api/settings/branding/logo')
}
export const logoUrl = (target: { assessmentId?: string }, bust = 0) =>
  `${target.assessmentId ? `/api/assessments/${encodeURIComponent(target.assessmentId)}/logo` : '/api/settings/branding/logo'}?v=${bust}`

// DELETE /api/reports/:id
export function deleteReport(reportId: string): Promise<void> {
  return http('DELETE', `/api/reports/${encodeURIComponent(reportId)}`)
}
