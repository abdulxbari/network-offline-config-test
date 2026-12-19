import clsx from 'clsx'
import { Check, Download, Minus } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Button, Card, CodeBlock, PageHeader, TableBox, td, th } from '../../components/ui'
import { fmtDay } from '../../preview/admin'
import { CopyField, LocalNotice, Note, labelCls } from '../../components/formParts'
import { PreviewBanner } from '../../preview/PreviewBanner'

const LICENCE = {
  to: 'Example Security Services Ltd',
  edition: 'Professional (MSP)',
  validUntil: '2027-09-30',
  devices: { used: 212, limit: 250 },
  clients: { used: 4, limit: 10 },
}

const FEATURES: { name: string; included: boolean }[] = [
  { name: 'Hardening checks and reports', included: true },
  { name: 'Network map and exposure analysis', included: true },
  { name: 'Config collectors', included: true },
  { name: 'Multi-client mode and client portal', included: true },
  { name: 'Jira, ServiceNow and SIEM integrations', included: true },
  { name: 'Single sign-on', included: true },
  { name: 'Custom check builder', included: false },
]

const USAGE = [
  { month: '2026-12', devices: 212, assessments: 9 },
  { month: '2026-11', devices: 198, assessments: 7 },
  { month: '2026-10', devices: 184, assessments: 8 },
  { month: '2026-09', devices: 161, assessments: 5 },
  { month: '2026-08', devices: 149, assessments: 6 },
]

const monthLabel = (m: string) => new Date(`${m}-15T12:00:00`).toLocaleDateString(undefined, { month: 'long', year: 'numeric' })

export default function Licence() {
  const [notice, setNotice] = useState<string>()
  const [showReport, setShowReport] = useState(false)
  const devPct = Math.round((LICENCE.devices.used / LICENCE.devices.limit) * 100)
  const report = ['month,devices_audited,assessments_run', ...USAGE.map((u) => `${u.month},${u.devices},${u.assessments}`)].join('\n')

  return (
    <>
      <PageHeader title="Licence" description="What this installation is licensed for, how much is in use, and how to activate or renew without an internet connection." />
      <PreviewBanner feature="Licensing" />
      <div className="grid gap-4">
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Licence summary">
            <dl className="grid gap-4 text-sm sm:grid-cols-2">
              <Item label="Licensed to" value={LICENCE.to} />
              <Item label="Edition" value={LICENCE.edition} />
              <Item label="Valid until" value={fmtDay(LICENCE.validUntil)} />
              <Item label="Clients" value={`${LICENCE.clients.used} of ${LICENCE.clients.limit} used`} />
            </dl>
            <div className="mt-5">
              <div className="flex items-baseline justify-between text-sm">
                <span className="font-medium text-fg">Devices audited</span>
                <span className="num text-fg">
                  {LICENCE.devices.used} of {LICENCE.devices.limit} ({devPct}%)
                </span>
              </div>
              <div className="mt-1.5 h-2 bg-surface-2" role="img" aria-label={`${LICENCE.devices.used} of ${LICENCE.devices.limit} devices used, ${devPct} percent`}>
                <div className={clsx('h-full', devPct >= 90 ? 'bg-warn' : 'bg-fg')} style={{ width: `${Math.min(100, devPct)}%` }} />
              </div>
              {devPct >= 80 && <p className="mt-1.5 text-xs text-warn">{LICENCE.devices.limit - LICENCE.devices.used} devices left. Consider extending before your next large assessment.</p>}
            </div>
          </Card>
          <Card title="Features included">
            <ul className="space-y-2 text-sm">
              {FEATURES.map((f) => (
                <li key={f.name} className={clsx('flex items-center gap-2', f.included ? 'text-fg' : 'text-muted')}>
                  {f.included ? <Check size={15} className="text-ok" aria-hidden /> : <Minus size={15} aria-hidden />}
                  {f.name}
                  <span className="sr-only">{f.included ? '(included)' : '(not included)'}</span>
                  {!f.included && <span className="text-xs">· not in this edition</span>}
                </li>
              ))}
            </ul>
          </Card>
        </div>

        <Card title="Offline activation and renewal">
          <ol className="grid gap-6 lg:grid-cols-3">
            <Step n={1} title="Copy the activation request">
              <p className="text-sm text-muted">This code identifies this server. It contains no configs or findings.</p>
              <CopyField label="Activation request code" value="ABH2-ACT-7Q4M-K2XD-91FP-ZC3T-H8WN" />
            </Step>
            <Step n={2} title="Send it to ABH2 Technologies">
              <p className="text-sm text-muted">From any connected computer, email the code to your ABH2 Technologies account contact or paste it into the customer portal. You'll receive a licence file back.</p>
            </Step>
            <Step n={3} title="Import the licence file">
              <label className={labelCls}>
                Licence file (.abh2lic)
                <input
                  type="file"
                  accept=".abh2lic"
                  onChange={(e) => e.target.files?.[0] && setNotice(`Read ${e.target.files[0].name}: signature valid, licence would be updated (preview only).`)}
                  className="text-sm text-fg file:mr-3 file:border file:border-border-strong file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-fg"
                />
              </label>
              <LocalNotice text={notice} />
            </Step>
          </ol>
        </Card>

        <Card
          title="Usage report"
          bodyClassName="p-0"
          actions={
            <Button size="sm" onClick={() => setShowReport((v) => !v)} aria-expanded={showReport}>
              <Download size={14} aria-hidden /> Export usage report
            </Button>
          }
        >
          <TableBox label="Devices audited by month">
            <thead className="bg-surface-2/60">
              <tr>
                <th scope="col" className={th}>Month</th>
                <th scope="col" className={clsx(th, 'text-right')}>Distinct devices audited</th>
                <th scope="col" className={clsx(th, 'text-right')}>Assessments run</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {USAGE.map((u) => (
                <tr key={u.month}>
                  <th scope="row" className={clsx(td, 'text-left font-normal text-fg')}>{monthLabel(u.month)}</th>
                  <td className={clsx(td, 'num text-right')}>{u.devices}</td>
                  <td className={clsx(td, 'num text-right')}>{u.assessments}</td>
                </tr>
              ))}
            </tbody>
          </TableBox>
          {showReport && (
            <div className="border-t border-border p-4">
              <CodeBlock label="usage-report-2026-12.csv (preview)" code={report} />
            </div>
          )}
        </Card>

        <Note>
          <b>Near or over the limit.</b> At 80% you'll see a reminder here. If you go over, everything keeps working: existing devices are still assessed and reports still generate. New devices above the limit are
          flagged in results and reports until the licence is extended. Nothing is deleted or locked.
        </Note>
      </div>
    </>
  )
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="space-y-3">
      <h3 className="flex items-center gap-2 text-sm font-semibold text-fg">
        <span className="num inline-flex h-6 w-6 items-center justify-center bg-fg text-xs text-surface" aria-hidden>
          {n}
        </span>
        <span>
          <span className="sr-only">Step {n}: </span>
          {title}
        </span>
      </h3>
      {children}
    </li>
  )
}

function Item({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt className="text-xs font-medium text-muted">{label}</dt>
      <dd className="mt-0.5 text-fg">{value}</dd>
    </div>
  )
}
