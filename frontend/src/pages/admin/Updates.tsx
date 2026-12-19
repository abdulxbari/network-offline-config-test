import clsx from 'clsx'
import { Check, X } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Button, Card, PageHeader, TableBox, td, th } from '../../components/ui'
import { fmtDay } from '../../preview/admin'
import { LocalNotice, Note, StatusTag, labelCls } from '../../components/formParts'
import { PreviewBanner } from '../../preview/PreviewBanner'

interface Pack {
  version: string
  installed: string
  checks: number
  advisories: string
  note: string
}

const HISTORY: Pack[] = [
  { version: '2026.12.1', installed: '2026-12-08', checks: 412, advisories: '2026-12-05', note: '14 new checks, advisories to 5 Dec, CIS mappings updated' },
  { version: '2026.11.2', installed: '2026-11-21', checks: 398, advisories: '2026-11-18', note: 'Parser fixes for newer firewall exports' },
  { version: '2026.11.1', installed: '2026-11-03', checks: 395, advisories: '2026-10-31', note: '9 new checks, NIST 800-53 mappings' },
]

type Step = { label: string; detail: string; ok: boolean }

export default function Updates() {
  const [history, setHistory] = useState(HISTORY)
  const [file, setFile] = useState<string>()
  const [notice, setNotice] = useState<string>()
  const current = history[0]
  const bad = !!file && /bad|tamper/i.test(file)

  const steps: Step[] = [
    { label: 'File intact', detail: 'SHA-256 matches the checksum inside the pack.', ok: true },
    { label: 'Signed by ABH2 Technologies', detail: bad ? 'Signature does not match the ABH2 Technologies release key.' : 'Release key ABH2-REL-2027 · 4F2A 9C71 … 0B3E', ok: !bad },
    { label: 'Newer than installed content', detail: `2027.01.1 is newer than ${current.version}.`, ok: true },
  ]
  const allOk = steps.every((s) => s.ok)

  return (
    <>
      <PageHeader title="Content updates" description="Keep checks, advisories and framework mappings current with signed update packs, delivered as files. No internet connection needed." />
      <PreviewBanner feature="Signed update packs" />
      <div className="grid gap-4">
        <Card title="Installed content">
          <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
            <Item label="Content version" value={<span className="font-mono">{current.version}</span>} />
            <Item label="Checks" value={`${current.checks} checks`} />
            <Item label="Advisories (CVE) up to" value={fmtDay(current.advisories)} />
            <Item label="Frameworks" value="CIS Benchmarks, NIST SP 800-53, ISO 27001, PCI DSS 4.0, NCSC CAF" />
            <Item label="Platform parsers" value="Cisco IOS / IOS XE / ASA / NX-OS, Fortinet FortiOS, Palo Alto PAN-OS, Juniper Junos, Check Point" />
            <Item label="Last updated" value={fmtDay(current.installed)} />
          </dl>
        </Card>

        <Card title="Import an update pack">
          <div className="space-y-4">
            <p className="text-sm text-muted">
              Download the latest <span className="font-mono">.abh2pack</span> file from the ABH2 Technologies customer portal on a connected computer, then bring it across on approved media. Packs are checked before anything changes.
            </p>
            <label className={labelCls}>
              Update pack file
              <input
                type="file"
                accept=".abh2pack"
                onChange={(e) => (setFile(e.target.files?.[0]?.name), setNotice(undefined))}
                className="text-sm text-fg file:mr-3 file:border file:border-border-strong file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-fg"
              />
              <span className="font-normal">Tip for this preview: a file name containing “bad” shows a rejected pack.</span>
            </label>

            {file && (
              <div className="border border-border">
                <h3 className="border-b border-border bg-surface-2 px-4 py-2 text-sm font-semibold text-fg">
                  Checking <span className="font-mono font-normal">{file}</span>
                </h3>
                <ol className="divide-y divide-border">
                  {steps.map((s) => (
                    <li key={s.label} className="flex items-start gap-3 px-4 py-2.5 text-sm">
                      <span className={clsx('mt-0.5 inline-flex h-5 w-5 shrink-0 items-center justify-center', s.ok ? 'bg-ok-soft text-ok' : 'bg-fail-soft text-fail')} aria-hidden>
                        {s.ok ? <Check size={13} /> : <X size={13} />}
                      </span>
                      <span>
                        <span className="font-medium text-fg">
                          {s.label}: {s.ok ? 'passed' : 'failed'}
                        </span>
                        <span className="block font-mono text-xs text-muted">{s.detail}</span>
                      </span>
                    </li>
                  ))}
                </ol>
                {allOk ? (
                  <div className="space-y-3 border-t border-border px-4 py-3">
                    <h4 className="text-sm font-semibold text-fg">Pack 2027.01.1 contains</h4>
                    <ul className="list-disc space-y-1 pl-5 text-sm text-fg">
                      <li>11 new checks and 6 updated checks</li>
                      <li>Advisories updated to 12 Jan 2027 (23 new example entries)</li>
                      <li>Framework mappings: PCI DSS 4.0.1 refresh, NCSC CAF 3.2</li>
                      <li>Parser update for newer Junos exports</li>
                    </ul>
                    <p className="text-xs text-muted">Existing findings are not changed until you re-run checks on an assessment.</p>
                    <div className="flex flex-wrap items-center gap-3">
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={() => {
                          setHistory((h) => [{ version: '2027.01.1', installed: '2026-12-19', checks: 423, advisories: '2027-01-12', note: '11 new checks, advisories to 12 Jan, PCI DSS 4.0.1' }, ...h])
                          setFile(undefined)
                          setNotice('Applied 2027.01.1 (preview only).')
                        }}
                      >
                        Apply update
                      </Button>
                      <Button size="sm" onClick={() => setFile(undefined)}>
                        Cancel
                      </Button>
                    </div>
                  </div>
                ) : (
                  <p role="alert" className="border-t border-border bg-fail-soft px-4 py-3 text-sm text-fail">
                    Rejected: the signature is not valid, so this pack may have been altered or did not come from ABH2 Technologies. Nothing was changed. Get a fresh copy from the customer portal.
                  </p>
                )}
              </div>
            )}
            <LocalNotice text={notice} />
          </div>
        </Card>

        <Card title="Update history" bodyClassName="p-0">
          <TableBox label="Update history">
            <thead className="bg-surface-2/60">
              <tr>
                <th scope="col" className={th}>Version</th>
                <th scope="col" className={th}>Installed</th>
                <th scope="col" className={th}>What changed</th>
                <th scope="col" className={th}>State</th>
                <th scope="col" className={th}>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {history.map((h, i) => (
                <tr key={h.version}>
                  <td className={clsx(td, 'font-mono')}>{h.version}</td>
                  <td className={clsx(td, 'whitespace-nowrap')}>{fmtDay(h.installed)}</td>
                  <td className={clsx(td, 'text-xs text-muted')}>{h.note}</td>
                  <td className={td}>{i === 0 ? <StatusTag tone="ok">In use</StatusTag> : <StatusTag tone="muted">Previous</StatusTag>}</td>
                  <td className={clsx(td, 'text-right')}>
                    {i === 1 && (
                      <Button
                        size="sm"
                        onClick={() => {
                          if (!window.confirm(`Roll back to ${h.version}? Checks added in ${history[0].version} will no longer run.`)) return
                          setHistory((rows) => rows.slice(1))
                          setNotice(`Rolled back to ${h.version} (preview only).`)
                        }}
                      >
                        Roll back to this
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </TableBox>
        </Card>
        <Note>The last three packs are kept so you can roll back if an update causes a problem.</Note>
      </div>
    </>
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
