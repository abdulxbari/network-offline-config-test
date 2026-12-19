// The assessment journey: the wizard's steps, what each platform and framework is, and where to resume.
import type { Assessment, FrameworkId, Platform } from '../api/types'

export type StepId = 'environment' | 'upload' | 'frameworks' | 'run' | 'report'

export const STEPS: { id: StepId; label: string; hint: string }[] = [
  { id: 'environment', label: 'Environment', hint: 'What you are assessing' },
  { id: 'upload', label: 'Upload configs', hint: 'Add and validate files' },
  { id: 'frameworks', label: 'Frameworks', hint: 'Standards to assess against' },
  { id: 'run', label: 'Run assessment', hint: 'Checks with a live log' },
  { id: 'report', label: 'Results & report', hint: 'Findings and downloads' },
]

export const stepIndex = (id: StepId) => STEPS.findIndex((s) => s.id === id)

/** Which steps can be opened for this assessment (later ones need the earlier ones done). */
export function reachable(a: Assessment | undefined): Record<StepId, boolean> {
  const devices = (a?.deviceCount ?? 0) > 0
  const ran = !!a?.lastRun
  return {
    environment: true,
    upload: !!a,
    frameworks: !!a && devices,
    run: !!a && devices && (ran || a.frameworks.length > 0),
    report: !!a?.lastCompleteRun,
  }
}

/** The step a user picking this assessment up again should land on. */
export function resumeStep(a: Assessment): StepId {
  if (a.deviceCount === 0) return 'upload'
  const run = a.lastRun
  if (!run) return a.needsRun ? 'frameworks' : 'run'
  const stopped = run.status === 'failed' || run.status === 'cancelled'
  if (run.status === 'queued' || run.status === 'running' || (stopped && !a.lastCompleteRun)) return 'run'
  if (stopped) return a.needsRun ? 'run' : 'report'
  return a.needsRun ? 'run' : 'report'
}

/** A short sentence on where the assessment stands and the one thing to do next. */
export function nextAction(a: Assessment): { text: string; cta: string; step: StepId } {
  const run = a.lastRun
  if (a.files === 0) return { text: 'No configuration files yet.', cta: 'Upload configs', step: 'upload' }
  if (a.deviceCount === 0) return { text: 'None of the uploaded files could be read as a device configuration.', cta: 'Review uploads', step: 'upload' }
  if (run?.status === 'running' || run?.status === 'queued') return { text: `The assessment is running (${run.progress}%).`, cta: 'Watch progress', step: 'run' }
  if (run?.status === 'failed' || run?.status === 'cancelled')
    return { text: run.status === 'cancelled' ? 'The last run was cancelled before it finished.' : 'The last run stopped before it finished.', cta: 'Run again', step: 'run' }
  // Analysed before assessment runs existed: results are there, the report and run log are not.
  if (!run && !a.needsRun) return { text: 'Findings exist from an earlier analysis. Run the assessment to produce the report.', cta: 'Run assessment', step: 'run' }
  if (!run) return { text: `${a.deviceCount} device${a.deviceCount === 1 ? ' is' : 's are'} ready, but no assessment has run yet.`, cta: 'Choose frameworks and run', step: 'frameworks' }
  if (a.needsRun) return { text: 'Configs were added or changed since the last run, so results are out of date.', cta: 'Run assessment again', step: 'run' }
  return { text: 'Assessment complete. The report is ready.', cta: 'Open results and report', step: 'report' }
}

export const wizardPath = (assessmentId: string, step?: StepId) => `/assess/${encodeURIComponent(assessmentId)}${step ? `/${step}` : ''}`

export interface PlatformInfo {
  id: Platform
  vendor: string
  product: string
  examples: string
  exportHow: string
}

export const PLATFORMS: PlatformInfo[] = [
  { id: 'cisco-ios', vendor: 'Cisco', product: 'IOS / IOS XE', examples: 'ISR and ASR routers, Catalyst switches', exportHow: 'show running-config  (save the output as .cfg or .txt)' },
  { id: 'cisco-asa', vendor: 'Cisco', product: 'ASA', examples: 'ASA and Firepower in ASA mode', exportHow: 'more system:running-config  (shows keys and communities unmasked)' },
  { id: 'cisco-nxos', vendor: 'Cisco', product: 'NX-OS', examples: 'Nexus data-centre switches (partial support)', exportHow: 'show running-config' },
  { id: 'cisco-wlc', vendor: 'Cisco', product: 'Catalyst 9800 WLC', examples: 'Wireless LAN controllers on IOS XE', exportHow: 'show running-config' },
  { id: 'fortinet', vendor: 'Fortinet', product: 'FortiGate (FortiOS)', examples: 'FortiGate firewalls', exportHow: 'System → Configuration → Backup  (unencrypted .conf)' },
  { id: 'juniper', vendor: 'Juniper', product: 'Junos OS', examples: 'SRX firewalls, MX routers, EX switches', exportHow: 'show configuration | display set  (or the hierarchical output)' },
  { id: 'paloalto', vendor: 'Palo Alto Networks', product: 'PAN-OS', examples: 'PA-series and VM-series firewalls', exportHow: 'Device → Setup → Operations → Export named configuration snapshot (.xml)' },
]
export const PLATFORM_BY_ID = Object.fromEntries(PLATFORMS.map((p) => [p.id, p])) as Record<Platform, PlatformInfo>
export const platformName = (p: Platform | null | undefined) => (p ? `${PLATFORM_BY_ID[p].vendor} ${PLATFORM_BY_ID[p].product}` : 'Unknown')

export const FRAMEWORK_TEXT: Record<string, { short: string; who: string; about: string } | undefined> = {
  cis: {
    short: 'CIS',
    who: 'Best general choice for hardening',
    about: 'Consensus hardening baselines for network devices: management access, authentication, logging, SNMP and crypto settings.',
  },
  pci: {
    short: 'PCI DSS',
    who: 'Required if you handle card payments',
    about: 'Applies wherever cardholder data is stored, processed or sent. Focuses on segmentation, encrypted admin access, unique IDs and logging.',
  },
  nist: {
    short: 'NIST',
    who: 'US federal and regulated suppliers',
    about: 'The NIST SP 800-53 control catalogue: access control, audit, configuration management and system protection.',
  },
  iso: {
    short: 'ISO 27001',
    who: 'Organisations certified to ISO 27001',
    about: 'Maps findings to the technical controls in Annex A of the international ISMS standard.',
  },
}

/** Files picked in step 1's "identify it for me", carried to the upload step so they aren't chosen twice. */
const carried = new Map<string, File[]>()
export const carryFiles = (assessmentId: string, files: File[]) => carried.set(assessmentId, files)
export const takeCarriedFiles = (assessmentId: string) => {
  const f = carried.get(assessmentId) ?? []
  carried.delete(assessmentId)
  return f
}

/** Short name of a framework: the built-in label, or a custom framework's own short form. */
export const fwShort = (id: FrameworkId, names?: Record<string, string>) => FRAMEWORK_TEXT[id]?.short ?? names?.[id] ?? id.replace(/^x-/, '').toUpperCase()
