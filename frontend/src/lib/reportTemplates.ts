// The report templates the server can produce. Shared by the Reports page and the wizard's results step.
import type { ReportType } from '../api/types'

export interface ReportTemplate {
  id: ReportType
  name: string
  audience: string
  purpose: string
  contents: string[]
  csv: string
}

export const REPORT_TEMPLATES: ReportTemplate[] = [
  {
    id: 'technical',
    name: 'Technical security audit',
    audience: 'Security and network engineers, auditors',
    purpose: 'The full audit: every finding with evidence, risk and vendor-specific remediation.',
    contents: ['Document control and approvals', 'Executive summary and overall rating', 'Scope, methodology and standards', 'CVSS-based risk rating method', 'Summary and detailed findings', 'Exposure analysis and compliance mapping', 'Asset inventory, evidence register (SHA-256), tests performed'],
    csv: 'CSV (findings)',
  },
  {
    id: 'executive',
    name: 'Executive summary',
    audience: 'Board, CISO and management',
    purpose: 'Overall risk rating, key findings in business terms, strategic recommendations and a 30/90/180-day roadmap.',
    contents: ['Document control', 'Overall risk rating and key figures', 'Key findings and business impact', 'Compliance posture and internet exposure', 'Strategic recommendations', 'Remediation roadmap'],
    csv: 'CSV (findings)',
  },
  {
    id: 'compliance',
    name: 'Compliance assessment',
    audience: 'Compliance, risk and audit teams',
    purpose: 'Statement of assessment and the control-by-control matrix for each framework, with evidence and gap remediation.',
    contents: ['Document control', 'Statement of assessment and basis', 'Results by framework and by device', 'Control matrix: result, tests, evidence, findings', 'Gap remediation', 'Scope, evidence register, tests performed'],
    csv: 'CSV (control matrix)',
  },
  {
    id: 'remediation',
    name: 'Remediation plan',
    audience: 'Network operations and change managers',
    purpose: 'A prioritised action register with due dates and owners, and device-by-device change commands.',
    contents: ['Document control', 'Priorities and target dates', 'Action register (owner, due, status)', 'Change plan by device with commands', 'Verification, closure and sign-off'],
    csv: 'CSV (action register)',
  },
  {
    id: 'device',
    name: 'Device hardening',
    audience: 'Device owners and network engineers',
    purpose: 'One section per device: profile, zone diagram, every check passed or failed, and the fixes for that platform.',
    contents: ['Document control', 'Device overview', 'Per device: profile, zone access diagram, check results, findings with evidence and fix commands', 'Risk rating method'],
    csv: 'CSV (findings)',
  },
  {
    id: 'changes',
    name: 'Changes since last assessment',
    audience: 'Management, auditors and change owners',
    purpose: 'What is new, fixed and still open since the previous run or assessment, with key measures before and after.',
    contents: ['Document control', 'Summary and key measures before and after', 'New, fixed and still-open findings', 'Trend chart', 'How the comparison works'],
    csv: 'CSV (findings)',
  },
]

export const TEMPLATE_BY_ID = Object.fromEntries(REPORT_TEMPLATES.map((t) => [t.id, t])) as Record<ReportType, ReportTemplate>
