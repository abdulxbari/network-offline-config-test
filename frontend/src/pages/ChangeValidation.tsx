import clsx from 'clsx'
import { CircleCheck, CircleX, FileUp, GitPullRequest, Info, TriangleAlert } from 'lucide-react'
import { useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { listDevices, listValidations, validateChange } from '../api/client'
import type { Device, FlowChange, GatePolicy, ValidationFinding, ValidationResult } from '../api/types'
import { Button, Card, CodeBlock, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityBadge, TableBox, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

const GATES: { value: GatePolicy; label: string }[] = [
  { value: 'high', label: 'Fail on new critical or high, or risky traffic' },
  { value: 'any', label: 'Fail on any new finding or traffic' },
  { value: 'none', label: 'Report only' },
]
const VERDICT = {
  pass: { label: 'Pass', Icon: CircleCheck, cls: 'border-ok/40 bg-ok-soft', text: 'text-ok' },
  fail: { label: 'Fail', Icon: CircleX, cls: 'border-fail/40 bg-fail-soft', text: 'text-fail' },
  report: { label: 'Report only', Icon: Info, cls: 'border-border-strong bg-surface-2', text: 'text-fg' },
} as const

/* ---------- input panel ---------- */
function ProposalForm({ devices, busy, onValidate }: { devices: Device[]; busy: boolean; onValidate: (deviceId: string, proposal: File | string, gate: GatePolicy) => void }) {
  const [device, setDevice] = useState(devices[0]?.id ?? '')
  const [text, setText] = useState('')
  const [file, setFile] = useState<File>()
  const [gate, setGate] = useState<GatePolicy>('high')
  const picker = useRef<HTMLInputElement>(null)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const proposal = file ?? text
    if (device && proposal) onValidate(device, proposal, gate)
  }

  return (
    <Card title="Proposed change">
      <form className="space-y-4" onSubmit={submit}>
        <Select label="Device" value={device} onChange={setDevice} options={devices.map((d) => ({ value: d.id, label: `${d.hostname} · ${d.os}` }))} />
        <div className="flex flex-col gap-1 text-xs font-medium text-muted">
          <span id="cv-file-label">Proposed configuration file</span>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="sm" onClick={() => picker.current?.click()} aria-describedby="cv-file-label">
              <FileUp size={14} aria-hidden /> Choose file
            </Button>
            <span className="text-xs text-muted">{file ? file.name : 'No file chosen. Or paste below.'}</span>
            {file && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => {
                  setFile(undefined)
                  if (picker.current) picker.current.value = ''
                }}
              >
                Remove
              </Button>
            )}
          </div>
          <input
            ref={picker}
            type="file"
            accept=".conf,.cfg,.txt,.xml,.set,.log"
            className="sr-only"
            tabIndex={-1}
            aria-label="Choose a proposed configuration file"
            onChange={(e) => setFile(e.target.files?.[0])}
          />
        </div>
        <label className="flex flex-col gap-1 text-xs font-medium text-muted">
          Or paste the proposed configuration
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={12}
            disabled={!!file}
            spellCheck={false}
            placeholder="The full configuration as it would be after the change"
            className="border border-border-strong bg-surface p-2.5 font-mono text-[12.5px] leading-relaxed text-fg disabled:opacity-50"
          />
        </label>
        <Select label="Gate policy" value={gate} onChange={(v) => setGate(v as GatePolicy)} options={GATES} />
        <p className="text-xs text-muted">
          Give the whole configuration as it would be after the change. It's compared with the last uploaded configuration for this device, using the same checks and network model. Nothing is sent to the
          device, and the proposed file isn't stored.
        </p>
        <Button type="submit" variant="primary" disabled={busy || !device || (!file && !text.trim())}>
          {busy ? 'Validating…' : 'Validate'}
        </Button>
      </form>
    </Card>
  )
}

/* ---------- result ---------- */
function Counter({ label, value, tone }: { label: string; value: ReactNode; tone?: 'fail' | 'ok' }) {
  return (
    <div className="border border-border p-3">
      <p className="text-xs font-medium text-muted">{label}</p>
      <p className={clsx('type-h3 num mt-1', tone === 'fail' ? 'text-fail' : tone === 'ok' ? 'text-ok' : 'text-fg')}>{value}</p>
    </div>
  )
}

function DiffView({ r }: { r: ValidationResult }) {
  const added = r.diff.filter((l) => l.kind === 'add').length
  const removed = r.diff.filter((l) => l.kind === 'del').length
  if (!r.diff.length) return <p className="text-sm text-muted">The proposed configuration is the same as the current one.</p>
  return (
    <div className="overflow-hidden border border-border bg-surface-2">
      <div className="border-b border-border px-3 py-1.5 text-xs font-medium text-muted">
        {r.device.hostname} · current → proposed · <span className="text-fg">+{added}</span> added, <span className="text-fg">−{removed}</span> removed · secrets are masked
      </div>
      <div className="max-h-[560px] overflow-auto" role="region" aria-label="Configuration differences" tabIndex={0}>
        <table className="w-full border-collapse font-mono text-[12.5px] leading-relaxed">
          <tbody>
            {r.diff.map((l, i) =>
              l.kind === 'hunk' ? (
                <tr key={i} className="bg-surface">
                  <td colSpan={4} className="px-3 py-1 font-sans text-xs text-muted">
                    {l.text}
                  </td>
                </tr>
              ) : (
                <tr key={i} className={clsx(l.kind === 'add' && 'bg-ok-soft', l.kind === 'del' && 'bg-fail-soft', l.risk && 'outline outline-1 -outline-offset-1 outline-fail')}>
                  <td className="w-10 px-2 text-right text-xs text-muted select-none">{l.kind === 'del' ? l.old : l.new}</td>
                  <td className="w-6 px-1 text-center text-muted select-none">
                    <span aria-hidden>{l.kind === 'add' ? '+' : l.kind === 'del' ? '−' : ' '}</span>
                    <span className="sr-only">{l.kind === 'add' ? 'Added' : l.kind === 'del' ? 'Removed' : 'Unchanged'}</span>
                  </td>
                  <td className="pr-3 whitespace-pre text-fg">{l.text}</td>
                  <td className={clsx('px-3 text-right font-sans text-xs', l.risk && 'min-w-56')}>
                    {l.risk && (
                      <span className="inline-flex items-center gap-1 font-semibold text-fail">
                        <TriangleAlert size={12} aria-hidden /> {l.risk}
                      </span>
                    )}
                  </td>
                </tr>
              ),
            )}
          </tbody>
        </table>
      </div>
      {r.diffTruncated && <p className="border-t border-border px-3 py-1.5 text-xs text-muted">The difference is very long; only the first part is shown.</p>}
    </div>
  )
}

function FindingList({ items, tone }: { items: ValidationFinding[]; tone: 'new' | 'resolved' }) {
  if (!items.length) return <p className="text-sm text-muted">{tone === 'new' ? 'None.' : 'None.'}</p>
  return (
    <ul className="divide-y divide-border">
      {items.map((f, i) => (
        <li key={f.checkId + i} className="py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <span className={clsx('text-sm font-medium', tone === 'resolved' ? 'text-muted line-through decoration-1' : 'text-fg')}>{f.title}</span>
            <span className="font-mono text-xs text-muted">{f.checkId}</span>
          </div>
          {f.detail && <p className="mt-1 text-xs text-muted">{f.detail}</p>}
          {tone === 'new' && f.lines.length > 0 && (
            <pre className="mt-1 overflow-x-auto bg-surface-2 px-2 py-1 font-mono text-xs text-fg">{f.lines.map((l) => `${l.line}  ${l.text}`).join('\n')}</pre>
          )}
        </li>
      ))}
    </ul>
  )
}

function FlowTable({ r }: { r: ValidationResult }) {
  const rows: (FlowChange & { change: string })[] = [
    ...r.flows.opened.map((f) => ({ ...f, change: 'Newly allowed' })),
    ...r.flows.changed.map((f) => ({ ...f, change: 'Services change' })),
    ...r.flows.closed.map((f) => ({ ...f, change: 'No longer allowed' })),
  ]
  if (!rows.length) return <p className="text-sm text-muted">No change to which networks can reach which.</p>
  return (
    <TableBox label="Changes to traffic between networks">
      <thead className="bg-surface-2/60">
        <tr>
          <th scope="col" className={th}>From → to</th>
          <th scope="col" className={th}>Change</th>
          <th scope="col" className={th}>Services after</th>
          <th scope="col" className={th}>Risk</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-border">
        {rows.map((f, i) => (
          <tr key={i}>
            <td className={clsx(td, 'text-fg')}>
              {f.from} → {f.to}
            </td>
            <td className={clsx(td, f.change === 'No longer allowed' ? 'text-ok' : 'text-fg')}>{f.change}</td>
            <td className={clsx(td, 'font-mono text-xs')}>
              {f.change === 'No longer allowed' ? '—' : f.services.join(', ')}
              {f.servicesBefore && <span className="block text-muted">was {f.servicesBefore.join(', ')}</span>}
            </td>
            <td className={td}>{f.risky && f.change !== 'No longer allowed' ? <span className="font-semibold text-fail">Risky</span> : <span className="text-muted">—</span>}</td>
          </tr>
        ))}
      </tbody>
    </TableBox>
  )
}

function Result({ r }: { r: ValidationResult }) {
  const v = VERDICT[r.verdict]
  return (
    <div className="space-y-4" aria-live="polite">
      <div className={clsx('flex items-start gap-3 border px-4 py-3', v.cls)}>
        <v.Icon size={22} className={clsx('mt-0.5 shrink-0', v.text)} aria-hidden />
        <div>
          <p className={clsx('type-h4', v.text)}>{v.label}</p>
          <p className="text-sm text-fg">{r.reasons.length ? r.reasons.join(' · ') : r.verdict === 'pass' ? 'Nothing the gate policy fails on.' : 'Shown for information; the gate never fails in this mode.'}</p>
          <p className="mt-1 text-xs text-muted">
            {r.policyText} · {r.device.hostname} · exit code {r.exitCode}
          </p>
        </div>
      </div>
      {r.warnings.length > 0 && (
        <div className="border border-warn/40 bg-warn-soft px-4 py-3 text-sm text-fg" role="note">
          <ul className="list-disc pl-5">
            {r.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Counter label="New findings" value={r.counts.new} tone={r.counts.new ? 'fail' : undefined} />
        <Counter label="Resolved findings" value={r.counts.resolved} tone={r.counts.resolved ? 'ok' : undefined} />
        <Counter label="Traffic newly allowed" value={r.counts.opened + r.counts.changed} tone={r.counts.opened ? 'fail' : undefined} />
        <Counter label="Traffic no longer allowed" value={r.counts.closed} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`New findings (${r.newFindings.length})`}>
          <FindingList items={r.newFindings} tone="new" />
        </Card>
        <Card title={`Resolved findings (${r.resolvedFindings.length})`}>
          <FindingList items={r.resolvedFindings} tone="resolved" />
        </Card>
      </div>
      <Card title="Traffic between networks" bodyClassName="p-0">
        <div className="p-4">
          <FlowTable r={r} />
        </div>
      </Card>
      <Card title="Configuration differences">
        <DiffView r={r} />
      </Card>
    </div>
  )
}

/* ---------- pipeline ---------- */
function PipelineCard({ assessmentId }: { assessmentId: string }) {
  const origin = window.location.origin
  const cmd = `curl -sf -H "Authorization: Bearer $ABH2_TOKEN" \\
  -F "file=@candidate.conf" -F "failOn=high" \\
  ${origin}/api/assessments/${assessmentId}/devices/<device-id>/validate > result.json
exit $(jq .exitCode result.json)`
  return (
    <Card
      title={
        <span className="flex items-center gap-2">
          <GitPullRequest size={16} aria-hidden /> Use it in your pipeline
        </span>
      }
    >
      <p className="mb-3 text-sm text-muted">
        Call the same check from a change process or CI job with an API token (Settings → API tokens; it needs write access). The result's <span className="font-mono">exitCode</span> is 0 to pass and 1 to fail.
        The device ID is in the address of its page under Devices.
      </p>
      <CodeBlock code={cmd} label="Example (bash)" />
    </Card>
  )
}

function History({ version }: { version: number }) {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => listValidations(assessmentId), [assessmentId, version])
  return (
    <Card title="Recent validations" bodyClassName="p-0">
      {loading && !data ? (
        <LoadingRows rows={3} />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : !data?.length ? (
        <p className="px-5 py-4 text-sm text-muted">No validations yet in this assessment.</p>
      ) : (
        <TableBox label="Recent validations">
          <thead className="bg-surface-2/60">
            <tr>
              <th scope="col" className={th}>When</th>
              <th scope="col" className={th}>Device</th>
              <th scope="col" className={th}>File</th>
              <th scope="col" className={th}>By</th>
              <th scope="col" className={th}>Result</th>
              <th scope="col" className={clsx(th, 'text-right')}>New / resolved</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {data.map((v) => (
              <tr key={v.id}>
                <td className={clsx(td, 'whitespace-nowrap text-muted')}>{new Date(v.createdAt).toLocaleString()}</td>
                <td className={clsx(td, 'font-mono text-xs')}>{v.hostname}</td>
                <td className={clsx(td, 'text-xs text-muted')}>{v.fileName}</td>
                <td className={clsx(td, 'text-xs text-muted')}>
                  {v.user ?? '—'}
                  {v.via === 'api' && ' (API)'}
                </td>
                <td className={td}>
                  <span className={clsx('px-1.5 py-0.5 text-xs font-semibold', v.verdict === 'fail' ? 'bg-fail-soft text-fail' : v.verdict === 'pass' ? 'bg-ok-soft text-ok' : 'bg-surface-2 text-fg')}>
                    {VERDICT[v.verdict].label}
                  </span>
                  {v.reasons.length > 0 && <span className="block text-xs text-muted">{v.reasons.join(' · ')}</span>}
                </td>
                <td className={clsx(td, 'num text-right')}>
                  {v.counts.new} / {v.counts.resolved}
                </td>
              </tr>
            ))}
          </tbody>
        </TableBox>
      )}
    </Card>
  )
}

export default function ChangeValidation() {
  const { assessmentId } = useAssessment()
  const { can } = useAuth()
  const devices = useAsync(() => listDevices(assessmentId), [assessmentId])
  const [result, setResult] = useState<ValidationResult>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [version, setVersion] = useState(0)

  const run = async (deviceId: string, proposal: File | string, gate: GatePolicy) => {
    setBusy(true)
    setError(undefined)
    try {
      setResult(await validateChange(assessmentId, deviceId, proposal, gate))
      setVersion((n) => n + 1)
    } catch (e) {
      setResult(undefined)
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const header = <PageHeader title="Change validation" description="Check a proposed configuration before it's deployed: what findings it adds or fixes and what traffic it opens or closes. Use the result as a pass or fail gate." />
  if (devices.loading && !devices.data)
    return (
      <>
        {header}
        <LoadingRows rows={6} />
      </>
    )
  if (devices.error)
    return (
      <>
        {header}
        <ErrorState error={devices.error} onRetry={devices.reload} />
      </>
    )
  const list = (devices.data ?? []).filter((d) => d.parseStatus !== 'failed')
  if (!list.length)
    return (
      <>
        {header}
        <Card>
          <EmptyState
            title="Upload the current configurations first"
            body="A proposed change is compared with the device's current configuration, so this assessment needs its devices uploaded."
            action={
              <Link to={wizardPath(assessmentId, 'upload')} className="type-label inline-flex h-10 items-center bg-primary px-4 text-primary-fg">
                Upload configurations
              </Link>
            }
          />
        </Card>
      </>
    )

  return (
    <>
      {header}
      <div className="grid gap-4 xl:grid-cols-[400px_minmax(0,1fr)]">
        <div className="space-y-4">
          {can('auditor') ? (
            <ProposalForm key={assessmentId} devices={list} busy={busy} onValidate={run} />
          ) : (
            <Card>
              <p className="text-sm text-muted">Validating a change needs the auditor or admin role. You can see earlier results below.</p>
            </Card>
          )}
          <PipelineCard assessmentId={assessmentId} />
        </div>
        <div className="min-w-0 space-y-4">
          {error && (
            <div role="alert" className="border border-fail/40 bg-fail-soft px-4 py-3 text-sm text-fail">
              {error}
            </div>
          )}
          {result ? (
            <Result r={result} />
          ) : (
            !error && (
              <Card>
                <EmptyState icon={<GitPullRequest size={20} aria-hidden />} title="No validation yet" body="Choose a device, give the proposed configuration and select Validate." />
              </Card>
            )
          )}
          <History version={version} />
        </div>
      </div>
    </>
  )
}
