// Domain types shared by the UI and (later) the backend API.
// Keep these in step with the backend's response schemas.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export type Vendor = 'cisco' | 'fortinet' | 'juniper' | 'paloalto'
export const VENDOR_LABEL: Record<Vendor, string> = {
  cisco: 'Cisco',
  fortinet: 'Fortinet',
  juniper: 'Juniper',
  paloalto: 'Palo Alto Networks',
}

export type DeviceRole = 'firewall' | 'router' | 'switch' | 'wireless'

export type FindingCategory =
  | 'Weak protocols'
  | 'Permissive rules'
  | 'Rule hygiene'
  | 'Management plane'
  | 'Authentication'
  | 'Logging & monitoring'
  | 'SNMP'
  | 'Cryptography'
  | 'Segmentation'
  | 'Software vulnerabilities'

export type FindingStatus = 'open' | 'accepted' | 'false_positive' | 'fixed'
export const STATUS_LABEL: Record<FindingStatus, string> = {
  open: 'Open',
  accepted: 'Risk accepted',
  false_positive: 'False positive',
  fixed: 'Fixed',
}

export type ParseStatus = 'parsed' | 'warnings' | 'failed'

export type Role = 'admin' | 'auditor' | 'viewer'

export interface User {
  id: string
  email: string
  name: string
  role: Role
  isActive: boolean
  lastLoginAt: string | null
  authSource?: 'local' | 'ldap'
  totpEnabled?: boolean
  /** An admin must set up two-factor sign-in before using the app (organisation policy). */
  mfaSetupRequired?: boolean
}

export interface Assessment {
  id: string
  name: string
  client: string
  createdAt: string // ISO date
  status: 'draft' | 'in_progress' | 'complete' | 'archived'
  previousAssessmentId?: string | null
  deviceCount: number
  openFindings: number
  criticalHigh: number
  compliancePct: number
  /** Wizard choices: expected platforms (empty = detect automatically) and the frameworks to assess against. */
  environment: Platform[]
  frameworks: FrameworkId[]
  files: number
  hasClientLogo: boolean
  lastRun: RunSummary | null
  /** The newest finished run; its results and reports stay available if a later run failed. */
  lastCompleteRun: RunSummary | null
  /** Devices were added or changed since the last run, so results are missing or out of date. */
  needsRun: boolean
}

export type Platform = 'cisco-ios' | 'cisco-asa' | 'cisco-nxos' | 'cisco-wlc' | 'fortinet' | 'juniper' | 'paloalto'
/** 'cis' | 'pci' | 'nist' | 'iso', or a custom framework's id ('x-…'). */
export type FrameworkId = string

export interface RunSummary {
  id: string
  status: RunStatus
  progress: number
  startedAt: string | null
  finishedAt: string | null
}

export type RunStatus = 'queued' | 'running' | 'done' | 'failed' | 'cancelled'
export type RunPhase = 'queued' | 'prepare' | 'checks' | 'exposure' | 'compliance' | 'report' | 'done'
export type RunEventLevel = 'info' | 'success' | 'warning' | 'finding' | 'violation' | 'error'

export interface RunEvent {
  seq: number
  at: string
  level: RunEventLevel
  phase: RunPhase
  message: string
  data: {
    severity?: Severity
    title?: string
    detail?: string
    hostname?: string
    deviceId?: string
    findingId?: string | null
    checkId?: string
    status?: FindingStatus
    framework?: FrameworkId
    control?: string
    lines?: number[]
    category?: string
    [k: string]: unknown
  }
}

export interface Run {
  id: string
  assessmentId: string
  status: RunStatus
  error: string | null
  progress: number
  phase: RunPhase
  counts: Partial<Record<Severity, number>>
  reports: GeneratedReportRef[]
  compliance: number | null
  frameworkScores: Partial<Record<FrameworkId, number | null>>
  findings: number | null
  seconds: number | null
  frameworks: FrameworkId[]
  createdAt: string
  startedAt: string | null
  finishedAt: string | null
  events: RunEvent[]
  lastSeq: number
  cancelRequested: boolean
  /** Finished runs keep a snapshot of their findings, so two can be compared. */
  comparable: boolean
}

export interface RunFindingRef {
  key: string
  hostname: string
  checkId: string
  title: string
  severity: Severity
  detail: string
}

export interface RunComparison {
  base: string
  target: string
  new: RunFindingRef[]
  fixed: RunFindingRef[]
  unchanged: number
}

export interface SearchResults {
  devices: { id: string; hostname: string; vendor: Vendor; os: string; role: DeviceRole }[]
  findings: { id: string; checkId: string; detail: string; severity: Severity; status: FindingStatus; hostname: string; title: string }[]
  controls: { framework: FrameworkId; id: string; title: string }[]
}

export interface GeneratedReportRef {
  id: string
  type: ReportType
  version?: string
  state?: 'draft' | 'reviewed' | 'approved'
  format: 'pdf' | 'docx' | 'html' | 'csv' | 'json'
  fileName: string
  size: number
  downloadUrl: string
}

export interface FrameworkInfo {
  id: FrameworkId
  name: string
  version: string
  controls: number
  /** Controls a configuration audit can test (the rest need process evidence). */
  assessable: number
  /** Controls with at least one check mapped. */
  mapped: number
  custom: boolean
  description: string
}
export interface FrameworkControl {
  id: string
  title: string
  section: string
  assessable: boolean
  checks: { id: string; title: string }[]
}
export interface CustomControlInput {
  id: string
  title: string
  section: string
  assessable: boolean
  checks: string[]
}
export interface CustomFrameworkInput {
  name: string
  version: string
  description: string
  shortName?: string
  controls: CustomControlInput[]
}
export interface CustomFramework extends CustomFrameworkInput {
  id: string
  warnings: string[]
}

export interface IdentifyResult {
  fileName: string
  size: number
  vendor: Vendor | null
  os: string | null
  version: string | null
  hostname: string | null
  platform: Platform | null
  role: DeviceRole | null
  status: ParseStatus
  message: string
  warnings: string[]
  interfaces: number
  rules: number
}

export interface Interface {
  name: string
  description: string
  ip: string
  zone: string
  vlan?: number
  status: 'enabled' | 'shutdown'
  line?: number
}

export interface RuleEntry {
  line?: number
  id: string
  name: string
  from: string
  to: string
  source: string
  destination: string
  service: string
  action: 'permit' | 'deny'
  log: boolean
  hits?: number
  flags: ('any-any' | 'shadowed' | 'redundant' | 'no-log' | 'disabled')[]
}

export interface NatEntry {
  line?: number
  id: string
  type: 'static' | 'dynamic' | 'pat'
  original: string
  translated: string
  interface: string
}

export interface RouteEntry {
  line?: number
  prefix: string
  nextHop: string
  protocol: 'static' | 'connected' | 'ospf' | 'bgp'
  metric: number
}

export interface ManagementService {
  line?: number | null
  service: string
  enabled: boolean
  restrictedTo: string
  secure: boolean
}

export interface KeyValue {
  key: string
  value: string
  /** Set by the check engine (phase 3). Absent = shown as configured, without a judgement. */
  ok?: boolean
  line?: number | null
}

export interface DeviceModel {
  interfaces: Interface[]
  zones: { name: string; interfaces: string[]; trust: 'untrusted' | 'semi' | 'trusted'; securityLevel?: number | null }[]
  rules: RuleEntry[]
  nat: NatEntry[]
  routes: RouteEntry[]
  management: ManagementService[]
  aaa: KeyValue[]
  logging: KeyValue[]
  snmp: KeyValue[]
  crypto: KeyValue[]
}

export interface Device {
  configFileId: string
  /** When the check engine last ran on this device. null = imported but not analysed yet. */
  analysedAt: string | null
  id: string
  hostname: string
  vendor: Vendor
  os: string
  version: string
  role: DeviceRole
  site: string
  fileName: string
  parseStatus: ParseStatus
  parseWarnings: string[]
  importedAt: string
  findings: Record<Severity, number>
  riskScore: number // 0-100
  compliancePct: number
  /** Business importance, used for CVSS environmental scores. */
  criticality: 'high' | 'medium' | 'low'
  /** Vulnerable features read from the config (web UI, SSL-VPN…): true on, false off, null can't tell. */
  features: Record<string, boolean | null>
}

export interface ComplianceRef {
  framework: string
  control: string
}

export interface Finding {
  id: string
  checkId: string
  title: string
  severity: Severity
  cvss: number
  category: FindingCategory
  deviceId: string
  hostname: string
  vendor: Vendor
  status: FindingStatus
  description: string
  impact: string
  evidence: { line: number; text: string }[]
  remediation: { summary: string; cli: string }
  compliance: ComplianceRef[]
  /** Severity before any organisation override (set by the API). */
  defaultSeverity?: Severity
  os?: string
  /** What exactly was found on this device, e.g. "Account netops is stored as reversible type 7". */
  detail?: string
  createdAt?: string
  updatedAt?: string
  /** CVSS v3.1 base vector the score is calculated from. */
  cvssVector?: string
  /** CVSS environmental score for the device's criticality. */
  envScore?: number | null
  criticality?: 'high' | 'medium' | 'low'
}

export interface AuditEntry {
  id: number
  at: string
  userName: string | null
  userEmail: string | null
  action: string
  targetType: string | null
  targetId: string | null
  detail: Record<string, unknown>
  ip: string | null
}

export interface FindingHistory {
  fromStatus: FindingStatus
  toStatus: FindingStatus
  comment: string
  userName: string | null
  at: string
}

export interface FrameworkSummary {
  id: string
  name: string
  version: string
  pass: number
  fail: number
  na: number
  /** Share of (device, control) checks passed, 0-100; null when nothing is in scope. */
  score?: number | null
}

export interface ControlResult {
  id: string
  title: string
  section: string
  result: 'pass' | 'fail' | 'na'
  evidence: string
  findingIds: string[]
  deviceIds: string[]
  findings?: { id: string; hostname: string; detail: string; status: FindingStatus; checkId: string }[]
}

export type ZoneAccess = 'allowed' | 'restricted' | 'blocked' | 'self'

export interface ExposureZone {
  name: string
  /** 0 = untrusted (internet) .. 100 = trusted. ASA security level where available. */
  level: number
  /** Holds the default route, so it stands for "everything else" (normally the internet). */
  default: boolean
  interfaces: string[]
  networks: string[]
}

export interface ExposureCell {
  access: ZoneAccess
  rules: number
  services: string[]
  /** Which ACL decided, or "security-level default" / "no inbound ACL". */
  acl?: string
}

export interface ExposureDevice {
  deviceId: string
  hostname: string
  zones: ExposureZone[]
  matrix: Record<string, Record<string, ExposureCell>>
}

export interface ExposedService {
  id: string
  deviceId: string
  hostname: string
  fromZone: string
  target: string
  /** Zones the rule lets traffic into. Empty for device management exposure. */
  reaches: string[]
  service: string
  port: string
  rule: string
  line: number | null
  severity: Severity
}

export interface ExposureModel {
  devices: ExposureDevice[]
  exposedServices: ExposedService[]
  segmentationGaps: number
  /** What the model does and doesn't cover, shown on the Exposure screen. */
  notes: string[]
}

export interface DashboardSummary {
  devices: number
  devicesPrev: number
  openFindings: number
  openFindingsPrev: number
  criticalHigh: number
  criticalHighPrev: number
  compliancePct: number
  compliancePctPrev: number
  bySeverity: Record<Severity, number>
  byCategory: { category: FindingCategory; count: number }[]
  riskiestDevices: Device[]
  frameworks: FrameworkSummary[]
  exposedCount: number
  segmentationGaps: number
  previousAssessmentName: string | null
}

export interface ScoringOverride {
  checkId: string
  title: string
  category?: string
  defaultSeverity: Severity
  severity: Severity
}

export type ReportType = 'executive' | 'technical' | 'compliance' | 'remediation' | 'device' | 'changes'

export interface ReportOptions {
  type: ReportType
  frameworks: string[]
  minSeverity: Severity
  includeRemediation: boolean
  includeEvidence: boolean
  clientName: string
  preparedBy: string
  /** Document control */
  classification?: 'Confidential' | 'Restricted' | 'Internal'
  version?: string
  reviewedBy?: string
  approvedBy?: string
  /** Device hardening report: these devices only (empty: all). */
  deviceIds?: string[]
}

export interface ConfigFile {
  id: string
  fileName: string
  size: number
  vendor: Vendor | null
  os: string | null
  osVersion: string | null
  hostname: string | null
  parseStatus: 'pending' | ParseStatus
  parseWarnings: string[]
  uploadedAt: string
  deviceId: string | null
  sha256: string
  platform: Platform | null
  role: DeviceRole | null
  interfaces: number
  rules: number
  /** Checks have run on this device (in an assessment run). */
  analysed: boolean
}

/* ---------- Network map (worked out from the uploaded configs) ---------- */
export type Trust = 'untrusted' | 'partly' | 'trusted'

export interface MapDevice {
  id: string
  hostname: string
  role: 'firewall' | 'router' | 'switch' | 'wireless'
  platform: string
  vendor: string
  version: string
  site: string
  criticality: string
  x: number
  y: number
  mgmtIp: string | null
  issues: Record<Severity, number>
  topIssue: { title: string; severity: Severity; findingId: string } | null
  interfaces: { name: string; address: string; zone: string; aclIn: string | null; aclOut: string | null }[]
}

export interface MapNetwork {
  id: string
  name: string
  cidr: string
  trust: Trust
  kind: 'lan' | 'remote' | 'internet' | 'segment'
  devices: string[]
  via: Record<string, string>
  x: number
  y: number
}

export interface MapLink {
  from: string
  fromIf: string
  to: string
  toIf: string
  subnet: string
}

export interface MapFlow {
  from: string
  to: string
  fromName: string
  toName: string
  services: string[]
  path: string[]
  risky: boolean
}

export interface NetworkMapModel {
  width: number
  height: number
  devices: MapDevice[]
  networks: MapNetwork[]
  links: MapLink[]
  flows: MapFlow[]
  notes: string[]
}

export interface TraceDecision {
  acl: string
  seq: string
  name: string
  text: string
  line: number | null
  action: 'permit' | 'deny'
  reason: string
  hostname?: string
}

export interface TraceHop {
  deviceId: string
  hostname: string
  in: string | null
  out: string | null
  lookup: string
  decisions: TraceDecision[]
}

export interface TraceResult {
  source: string
  destination: string
  protocol: string
  port: number | null
  verdict: 'allowed' | 'blocked' | 'no-route' | 'unknown' | 'loop'
  reason: string
  hops: TraceHop[]
  unresolved: string[]
  decidedAt?: string
  decidingRule?: TraceDecision | null
  sourceNetwork?: string | null
  destinationNetwork?: string | null
}

export interface TraceRequest {
  source: string
  destination: string
  protocol: 'tcp' | 'udp' | 'icmp' | 'any'
  port: number | null
}

export interface RoutingDevice {
  deviceId: string
  hostname: string
  protocols: string[]
  routes: { protocol: string; prefix: string; nextHop: string; line: number | null }[]
  peers: { protocol: string; address: string; remoteAs: string; authenticated: boolean; description: string; line: number | null }[]
}

/* ---------- Priorities (fix first, attack paths) ---------- */
export type WeaknessType = 'access' | 'management' | 'services' | 'segmentation' | 'hygiene'
export type ExposureLevel = 'internet' | 'untrusted' | 'internal'
export interface PriorityParts {
  severity: number
  exploit: number
  exposure: number
  criticality: number
}
export interface PriorityItem {
  id: string
  rank: number
  checkId: string
  title: string
  detail: string
  deviceId: string
  hostname: string
  type: WeaknessType
  severity: Severity
  cvss: number
  cvssVector: string
  knownExploited: boolean | null
  possiblyAffected: boolean
  ease: string
  exposure: ExposureLevel
  criticality: string
  parts: PriorityParts
  score: number
  fix: string
  cli: string
  evidenceLine: number | null
  paths: number
}
export interface AttackPathStep {
  kind: 'source' | 'device' | 'target'
  label: string
  networkId?: string | null
  deviceId?: string
  findingId?: string | null
  weakness?: string
  line?: number | null
}
export interface AttackPathModel {
  id: string
  name: string
  kind: 'flow' | 'takeover'
  services: string[]
  steps: AttackPathStep[]
}
export interface PrioritiesModel {
  summary: { open: number; fixFirst: number; internet: number; knownExploited: number; paths: number }
  fixFirstThreshold: number
  items: PriorityItem[]
  paths: AttackPathModel[]
  method: string[]
}

/* ---------- Change validation ---------- */
export type GatePolicy = 'high' | 'any' | 'none'
export interface ValidationFinding {
  checkId: string
  title: string
  severity: Severity
  detail: string
  category: string
  lines: { line: number; text: string }[]
}
export interface FlowChange {
  from: string
  to: string
  services: string[]
  risky: boolean
  servicesBefore?: string[]
  riskyBefore?: boolean
}
export interface DiffRow {
  kind: 'hunk' | 'ctx' | 'add' | 'del'
  text: string
  old?: number
  new?: number
  risk?: string
}
export interface ValidationResult {
  id: string
  verdict: 'pass' | 'fail' | 'report'
  exitCode: number
  policy: GatePolicy
  policyText: string
  reasons: string[]
  warnings: string[]
  device: { id: string; hostname: string; os: string }
  proposed: { hostname: string; os: string; version: string }
  counts: { new: number; resolved: number; unchanged: number; opened: number; closed: number; changed: number }
  newFindings: ValidationFinding[]
  resolvedFindings: ValidationFinding[]
  flows: { opened: FlowChange[]; closed: FlowChange[]; changed: FlowChange[] }
  diff: DiffRow[]
  diffTruncated: boolean
}
export interface ValidationRecord {
  id: string
  deviceId: string
  hostname: string
  user: string | null
  fileName: string
  via: 'web' | 'api'
  policy: GatePolicy
  verdict: 'pass' | 'fail' | 'report'
  counts: ValidationResult['counts']
  reasons: string[]
  createdAt: string
}

/* ---------- Remediation ---------- */
export type RemState = 'todo' | 'in_progress' | 'ready' | 'verified' | 'accepted'
export type WorkState = 'todo' | 'in_progress' | 'ready'
export interface RemItem {
  id: string
  checkId: string
  title: string
  detail: string
  deviceId: string
  hostname: string
  severity: Severity
  status: FindingStatus
  state: RemState
  workState: WorkState
  owner: { id: string; name: string } | null
  dueDate: string
  dueSource: 'set' | 'rule'
  daysLeft: number | null
  overdue: boolean
  firstSeen: string
  verifiedAt: string | null
  fix: string
  cli: string
  evidence: { line: number; text: string }[]
  tickets: TicketRef[]
}
export type DueRules = Record<Severity, number>
export interface RemediationModel {
  summary: { overdue: number; dueSoon: number; onTrack: number; readyToVerify: number; verified: number; accepted: number; unassigned: number }
  owners: { id: string | null; name: string; open: number; overdue: number }[]
  items: RemItem[]
  rules: DueRules
  users: { id: string; name: string }[]
}
export interface RemChange {
  ownerId?: string | null
  dueDate?: string | null
  workState?: WorkState
  note?: string
}
export interface TimelineEvent {
  at: string
  kind: 'found' | 'assigned' | 'due' | 'progress' | 'note' | 'verified' | 'reopened' | 'status'
  detail: string
  user: string | null
}

/* ---------- Hardening baselines ---------- */
export type BaselineRuleKind = 'required' | 'forbidden' | 'value'
export interface BaselineRule {
  id?: string
  kind: BaselineRuleKind
  pattern: string
  scope?: string
  regex?: boolean
  op?: 'le' | 'ge' | 'eq' | null
  value?: number | null
  zeroUnlimited?: boolean
  title?: string
}
export interface BaselineSummary {
  id: string
  name: string
  description: string
  platform: string
  roles: string[]
  hostnamePattern: string
  source: 'golden' | 'imported'
  enabled: boolean
  version: number
  ruleCounts: Record<BaselineRuleKind, number>
  createdBy: string | null
  updatedAt: string
}
export interface BaselineDetail extends BaselineSummary {
  rules: BaselineRule[]
}
export interface BaselineInput {
  name: string
  description: string
  platform: string
  roles: string[]
  hostnamePattern: string
  enabled: boolean
  rules: BaselineRule[]
}
export interface BaselineSuggestion {
  platform: string
  vendor: string
  role: string
  hostname: string
  fileName: string
  lines: { line: number; text: string; scope: string; kind: BaselineRuleKind | 'ignore'; reason: string; pattern?: string; op?: 'le' | 'ge'; value?: number; zeroUnlimited?: boolean }[]
}
export interface BaselineDeviation {
  ruleId: string
  kind: 'missing' | 'forbidden' | 'value'
  expected: string
  found: string
  line: number | null
  scope: string
  fix: string
}
export interface AssessmentBaselines {
  devices: {
    deviceId: string
    hostname: string
    os: string
    role: string
    baselines: { id: string; name: string; version: number; total: number; met: number; pct: number; deviations: BaselineDeviation[] }[]
  }[]
  covered: number
  uncovered: number
  pct: number | null
  deviations: number
}

/* ---------- Check catalogue and check builder ---------- */
export interface CatalogCheck {
  id: string
  title: string
  severity: Severity
  cvss: number
  category: string
  platforms: string[]
  roles: string[]
  source: 'abh2' | 'advisory' | 'custom'
  enabled: boolean
  frameworks: string[]
}
export type ConditionKind = 'contains' | 'not_contains' | 'regex' | 'not_regex' | 'value'
export interface CheckCondition {
  kind: ConditionKind
  pattern: string
  op?: 'le' | 'ge' | 'eq' | null
  value?: number | null
  zeroUnlimited?: boolean
}
export interface CustomCheckInput {
  title: string
  description: string
  impact: string
  fix: string
  cli: string
  severity: Severity
  vector: string
  platforms: string[]
  roles: string[]
  scope: string
  conditions: CheckCondition[]
  compliance: [string, string][]
  enabled: boolean
}
export interface CustomCheck extends CustomCheckInput {
  id: string
  chosenSeverity: Severity
  cvss: number
  version: number
  updatedAt: string | null
}
export interface ControlRef {
  framework: string
  control: string
  title: string
}
export interface CheckTestResult {
  source: string
  passed: boolean
  checked: number
  met: number
  deviations: BaselineDeviation[]
}

/* ---------- Config collectors ---------- */
export interface CollectorPull {
  id: number
  at: string | null
  trigger: 'manual' | 'schedule'
  found: number
  changed: number
  imported: number
  errors: string[]
  commit: string
  runJobId: string | null
}
export interface CollectorInput {
  name: string
  kind: 'folder' | 'git'
  path: string
  pattern: string
  assessmentId: string
  intervalMinutes: number
  runAfter: boolean
  enabled: boolean
}
export interface CollectorInfo extends CollectorInput {
  id: string
  assessmentName: string
  lastPullAt: string | null
  lastStatus: 'never' | 'ok' | 'warning' | 'error'
  lastMessage: string
  filesTracked: number
  lastPull: CollectorPull | null
}
export interface CollectorList {
  root: string
  rootExists: boolean
  folders: string[]
  collectors: CollectorInfo[]
}
export interface NetboxResult {
  rows: number
  matched: number
  updated: number
  unmatched: string[]
  unmatchedCount: number
}

/* ---------- Integrations ---------- */
export interface IntegrationSettings {
  jira: {
    enabled: boolean
    url: string
    project: string
    issueType: string
    authType: 'basic' | 'bearer'
    user: string
    minSeverity: Severity
    auto: boolean
    priorities: Record<Severity, string>
    tokenSet?: boolean
  }
  servicenow: {
    enabled: boolean
    url: string
    table: string
    assignmentGroup: string
    user: string
    minSeverity: Severity
    auto: boolean
    urgency: Record<Severity, number>
    resolvedStates: string[]
    passwordSet?: boolean
  }
  siem: { enabled: boolean; host: string; port: number; protocol: 'tls' | 'tcp' | 'udp'; format: 'cef' | 'json'; events: { audit: boolean; findings: boolean; runs: boolean } }
  tls: { caPem: string; allowInsecureHttp: boolean }
}
export interface TicketRef {
  system: 'jira' | 'servicenow'
  key: string
  url: string
  status: string
  done: boolean
}

/* ---------- Schedules, drift, alerts ---------- */
export interface ScheduleInput {
  assessmentId: string
  frequency: 'daily' | 'weekly' | 'monthly'
  hour: number
  minute: number
  weekday: number
  dayOfMonth: number
  enabled: boolean
}
export interface ScheduleInfo extends ScheduleInput {
  id: string
  assessmentName: string
  description: string
  nextRunAt: string | null
  lastRunAt: string | null
  lastJobId: string | null
  lastMessage: string
  timezone: string
}
export interface DriftItem {
  id: number
  at: string
  deviceId: string
  hostname: string
  oldFile: string
  newFile: string
  added: number
  removed: number
  newFindings: number
  fixedFindings: number
  source: 'upload' | 'collector'
}
export interface DriftDetail {
  id: number
  at: string
  hostname: string
  added: number
  removed: number
  diff: { kind: 'hunk' | 'ctx' | 'add' | 'del'; text: string }[]
  truncated: boolean
}
export type AlertChannel = 'email' | 'teams' | 'slack' | 'webhook'
export interface AlertSettings {
  rules: Record<string, boolean>
  ruleLabels: Record<string, string>
  email: { enabled: boolean; host: string; port: number; security: 'starttls' | 'tls' | 'none'; user: string; from: string; to: string[]; passwordSet?: boolean }
  teams: { enabled: boolean; urlSet?: boolean; host?: string }
  slack: { enabled: boolean; urlSet?: boolean; host?: string }
  webhook: { enabled: boolean; urlSet?: boolean; host?: string }
}
export interface AlertMessageInfo {
  id: number
  at: string
  kind: string
  title: string
  body: string
  status: 'pending' | 'sent' | 'failed'
  results: Record<string, string>
}
