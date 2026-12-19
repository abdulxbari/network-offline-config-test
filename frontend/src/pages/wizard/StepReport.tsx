import clsx from 'clsx'
import { ArrowRight, ChevronDown, Download, ExternalLink, FileText, Loader2, RotateCw, Settings2 } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { generateReport, getRun, listFindings, listFrameworks, type GeneratedReport } from '../../api/client'
import type { Finding, GeneratedReportRef, ReportOptions, ReportType, Severity } from '../../api/types'
import { REPORT_TEMPLATES, TEMPLATE_BY_ID } from '../../lib/reportTemplates'
import { BrandIcon } from '../../components/icons'
import { Button, CodeBlock, ErrorState, SEV_BAR, SEV_LABEL, SeverityBadge, SeverityStack, Skeleton } from '../../components/ui'
import { useAuth } from '../../lib/auth'
import { fmtBytes, fmtDate, plural } from '../../lib/format'
import { wizardPath } from '../../lib/journey'
import { useAsync } from '../../lib/useAsync'
import { StepFooter, type StepProps } from './Wizard'

const SEV_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

function download(url: string) {
  const a = document.createElement('a')
  a.href = url
  a.click()
}

export default function StepReport({ assessment }: StepProps) {
  const navigate = useNavigate()
  const { can } = useAuth()
  const runId = assessment.lastCompleteRun!.id
  const data = useAsync(() => Promise.all([getRun(runId, 1_000_000_000), listFindings(assessment.id), listFrameworks(assessment.id)]), [runId, assessment.id])

  if (data.error) return <ErrorState error={data.error} onRetry={data.reload} />
  if (!data.data)
    return (
      <div className="space-y-4" role="status" aria-label="Loading results">
        <Skeleton className="h-28" />
        <div className="grid gap-4 lg:grid-cols-2">
          <Skeleton className="h-64" />
          <Skeleton className="h-64" />
        </div>
      </div>
    )

  const [run, findings, frameworks] = data.data
  const open = findings.filter((f) => f.status === 'open')
  const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, open.filter((f) => f.severity === s).length])) as Record<Severity, number>
  const scored = frameworks.filter((f) => f.score != null)
  // The run's figure: share of (device, control) checks passed across the chosen frameworks, as in the log and the report.
  const compliance = run.compliance ?? (scored.length ? Math.round(scored.reduce((a, f) => a + (f.score ?? 0), 0) / scored.length) : null)
  const finished = run.finishedAt ?? run.createdAt

  return (
    <>
      {/* Outcome */}
      <section className="border border-border bg-surface p-5" aria-labelledby="outcome-h">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 id="outcome-h" className="text-xl font-bold text-fg">
            Assessment complete
          </h2>
          <p className="text-sm text-muted">
            {fmtDate(finished)} ·{' '}
            {new Date(finished).toLocaleTimeString(undefined, {
              hour: '2-digit',
              minute: '2-digit',
            })}{' '}
            · {plural(assessment.deviceCount, 'device')} · took {run.seconds ?? '–'} s
          </p>
        </div>
        <dl className="mt-4 grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4">
          <Kpi k="Open findings" v={open.length} />
          <Kpi k="Critical + high" v={counts.critical + counts.high} tone={counts.critical + counts.high > 0 ? 'bad' : undefined} />
          <Kpi k="Compliance" v={compliance == null ? '–' : `${compliance}%`} sub="of device checks pass" />
          <Kpi k="Devices assessed" v={assessment.deviceCount} />
        </dl>
        {assessment.needsRun && (
          <p className="mt-3 text-sm text-warn">
            Configs changed after this run.{' '}
            <Link to={wizardPath(assessment.id, 'run')} className="font-semibold underline">
              Run again
            </Link>{' '}
            to bring the results up to date.
          </p>
        )}
      </section>

      <div className="mt-6 grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Reports reports={run.reports} assessmentId={assessment.id} frameworks={assessment.frameworks} client={assessment.client} canGenerate={can('auditor')} />

        <section className="border border-border bg-surface" aria-labelledby="sev-h">
          <header className="border-b border-border px-5 py-3.5">
            <h2 id="sev-h" className="type-h4 text-fg">
              Findings by severity
            </h2>
          </header>
          <div className="p-5">
            <SeverityStack counts={counts} className="h-3" />
            <ul className="mt-4 grid grid-cols-5 gap-2">
              {SEV_ORDER.map((s) => (
                <li key={s}>
                  <Link to={`/findings?severity=${s}`} className="block border border-border p-2.5 hover:border-border-strong">
                    <span className="flex items-center gap-1.5 text-xs text-muted">
                      <span className={clsx('h-2 w-2 shrink-0', SEV_BAR[s])} aria-hidden />
                      {SEV_LABEL[s]}
                    </span>
                    <span className="num mt-1 block text-xl font-bold text-fg">{counts[s]}</span>
                  </Link>
                </li>
              ))}
            </ul>
            <h3 className="type-caption mt-6 text-muted">Compliance by framework</h3>
            <ul className="mt-2 space-y-3">
              {frameworks.map((f) => (
                <li key={f.id}>
                  <div className="flex items-baseline justify-between gap-2 text-sm">
                    <Link to={`/compliance?framework=${f.id}`} className="font-semibold text-fg hover:underline">
                      {f.name} <span className="font-normal text-muted">{f.version}</span>
                    </Link>
                    <span className="num font-bold text-fg">{f.score == null ? '–' : `${f.score}%`}</span>
                  </div>
                  <div className="mt-1 h-1.5 bg-surface-2">
                    <div className="h-full bg-primary" style={{ width: `${f.score ?? 0}%` }} />
                  </div>
                  <div className="num mt-1 text-xs text-muted">
                    {plural(f.pass, 'control')} met · <span className={f.fail ? 'font-semibold text-fail' : ''}>{f.fail} not met</span> · {f.na} not assessable
                  </div>
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>

      <FailedChecks findings={open} />

      <section className="mt-6" aria-labelledby="explore-h">
        <h2 id="explore-h" className="type-h4 text-fg">
          Explore the results
        </h2>
        <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {(
            [
              ['/findings', 'warning', 'Findings', 'Triage, accept risk or mark fixed'],
              ['/devices', 'server', 'Devices', 'Per-device config, issues and source'],
              ['/exposure', 'network', 'Exposure', 'Zone-to-zone access and exposed services'],
              ['/compliance', 'verify', 'Compliance', 'Control-by-control results and evidence'],
            ] as const
          ).map(([to, icon, t, d]) => (
            <Link key={to} to={to} className="group flex items-start gap-3 border border-border bg-surface p-4 hover:border-border-strong">
              <BrandIcon name={icon} size={24} />
              <span className="min-w-0">
                <span className="flex items-center gap-1 text-sm font-semibold text-fg">
                  {t} <ArrowRight size={14} className="transition-transform group-hover:translate-x-0.5" aria-hidden />
                </span>
                <span className="text-xs text-muted">{d}</span>
              </span>
            </Link>
          ))}
        </div>
      </section>

      <StepFooter back={{ to: wizardPath(assessment.id, 'run'), label: 'Run log' }} note="Fixed something? Upload the new configs and run again.">
        {can('auditor') && (
          <Button onClick={() => navigate(wizardPath(assessment.id, 'upload'))}>
            <RotateCw size={15} aria-hidden /> Re-assess with new configs
          </Button>
        )}
        {can('auditor') && (
          <Button variant="primary" onClick={() => navigate('/assess/new')}>
            Start a new assessment
          </Button>
        )}
      </StepFooter>
    </>
  )
}

function Kpi({ k, v, sub, tone }: { k: string; v: string | number; sub?: string; tone?: 'bad' }) {
  return (
    <div className="bg-surface p-4">
      <dt className="type-caption text-muted">{k}</dt>
      <dd className={clsx('num mt-1 text-[1.75rem] leading-none font-[750]', tone === 'bad' ? 'text-critical' : 'text-fg')}>{v}</dd>
      {sub && <dd className="mt-1 text-xs text-muted">{sub}</dd>}
    </div>
  )
}

const FORMATS: { label: (t: ReportType) => string; format: GeneratedReport['format'] }[] = [
  { label: () => 'Word', format: 'docx' },
  { label: () => 'HTML', format: 'html' },
  { label: (t) => TEMPLATE_BY_ID[t].csv, format: 'csv' },
  { label: () => 'JSON', format: 'json' },
]

function Reports({ reports, assessmentId, frameworks, client, canGenerate }: { reports: GeneratedReportRef[]; assessmentId: string; frameworks: string[]; client: string; canGenerate: boolean }) {
  const [busy, setBusy] = useState<string>()
  const [made, setMade] = useState<GeneratedReport[]>([])
  const [err, setErr] = useState<string>()
  const [type, setType] = useState<ReportType>('technical')
  const exportAs = async (format: GeneratedReport['format']) => {
    setBusy(format)
    setErr(undefined)
    try {
      const opts: ReportOptions = { type, frameworks, minSeverity: type === 'executive' ? 'medium' : 'low', includeEvidence: true, includeRemediation: true, clientName: client, preparedBy: 'ABH2 Technologies' }
      const r = await generateReport(assessmentId, opts, format)
      setMade((m) => [r, ...m])
      download(r.downloadUrl)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(undefined)
    }
  }
  const byType = new Map(reports.map((r) => [r.type, r]))
  return (
    <section className="border border-border bg-surface" aria-labelledby="rep-h">
      <header className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
        <h2 id="rep-h" className="type-h4 text-fg">
          Your reports
        </h2>
        <Link to="/reports" className="inline-flex items-center gap-1 text-xs font-semibold text-muted hover:text-fg">
          <Settings2 size={13} aria-hidden /> Customise and preview
        </Link>
      </header>
      <ul className="divide-y divide-border">
        {REPORT_TEMPLATES.map((t) => {
          const r = byType.get(t.id)
          return (
            <li key={t.id} className="flex items-start gap-3 px-5 py-3.5">
              <FileText size={20} className="mt-0.5 shrink-0 text-fg" aria-hidden />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-fg">{t.name}</div>
                <div className="text-xs text-muted">{t.purpose}</div>
                {r ? (
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <a href={`${r.downloadUrl}?inline=true`} target="_blank" rel="noopener" className="inline-flex h-8 items-center gap-1.5 border border-border-strong px-3 text-[13px] font-semibold text-fg hover:bg-surface-2">
                      <ExternalLink size={14} aria-hidden /> View
                    </a>
                    <a href={r.downloadUrl} className="inline-flex h-8 items-center gap-1.5 bg-primary px-3 text-[13px] font-semibold text-primary-fg hover:opacity-90">
                      <Download size={14} aria-hidden /> PDF
                    </a>
                    <span className="num text-xs text-muted">
                      v{r.version ?? '0.1'} · {r.state === 'approved' ? 'Approved' : 'Draft'} · {fmtBytes(r.size)}
                    </span>
                  </div>
                ) : (
                  <div className="mt-1 text-xs text-muted">Not generated by this run. Create it from Reports.</div>
                )}
              </div>
            </li>
          )
        })}
      </ul>
      {canGenerate && (
        <div className="border-t border-border px-5 py-4">
          <h3 className="type-caption text-muted">Export in other formats</h3>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <select value={type} onChange={(e) => setType(e.target.value as ReportType)} className="h-8 border border-border-strong bg-surface px-2 text-[13px] text-fg" aria-label="Template to export">
              {REPORT_TEMPLATES.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
            {FORMATS.map((x) => (
              <Button key={x.format} size="sm" onClick={() => exportAs(x.format)} disabled={!!busy}>
                {busy === x.format ? <Loader2 size={14} className="animate-spin" aria-hidden /> : <Download size={14} aria-hidden />} {x.label(type)}
              </Button>
            ))}
          </div>
          {err && (
            <p role="alert" className="mt-2 text-sm text-fail">
              {err}
            </p>
          )}
          {made.length > 0 && (
            <ul className="mt-2 space-y-1 text-xs text-muted">
              {made.map((r) => (
                <li key={r.id}>
                  Ready:{' '}
                  <a href={r.downloadUrl} className="link">
                    {r.fileName}
                  </a>{' '}
                  ({fmtBytes(r.size)})
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}

function FailedChecks({ findings }: { findings: Finding[] }) {
  const groups = useMemo(() => {
    const m = new Map<string, Finding[]>()
    findings.forEach((f) => m.set(f.checkId, [...(m.get(f.checkId) ?? []), f]))
    return [...m.values()].sort((a, b) => SEV_ORDER.indexOf(a[0].severity) - SEV_ORDER.indexOf(b[0].severity) || b.length - a.length)
  }, [findings])
  const [openId, setOpenId] = useState<string | null>(groups[0]?.[0].checkId ?? null)
  const [all, setAll] = useState(false)
  const shown = all ? groups : groups.slice(0, 8)
  return (
    <section className="mt-6 border border-border bg-surface" aria-labelledby="failed-h">
      <header className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border px-5 py-3.5">
        <h2 id="failed-h" className="type-h4 text-fg">
          Failed checks and how to fix them
        </h2>
        <span className="text-xs text-muted">
          {plural(groups.length, 'check')} failed · {plural(findings.length, 'open finding')}
        </span>
      </header>
      {groups.length === 0 ? (
        <p className="px-5 py-8 text-center text-sm text-muted">Every check passed, or every finding has been resolved.</p>
      ) : (
        <ul className="divide-y divide-border">
          {shown.map((g) => {
            const f = g[0]
            const isOpen = openId === f.checkId
            const hosts = [...new Set(g.map((x) => x.hostname))]
            return (
              <li key={f.checkId}>
                <button onClick={() => setOpenId(isOpen ? null : f.checkId)} aria-expanded={isOpen} className="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-surface-2/60">
                  <SeverityBadge severity={f.severity} className="shrink-0" />
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-semibold text-fg">{f.title}</span>
                    <span className="block truncate text-xs text-muted">
                      {f.checkId} · {plural(hosts.length, 'device')}: {hosts.join(', ')}
                    </span>
                  </span>
                  <ChevronDown size={16} className={clsx('shrink-0 text-muted transition-transform', isOpen && 'rotate-180')} aria-hidden />
                </button>
                {isOpen && (
                  <div className="grid gap-4 px-5 pb-5 lg:grid-cols-2">
                    <div className="space-y-3 text-sm">
                      <p className="text-fg">{f.description}</p>
                      <p>
                        <span className="font-semibold text-fg">Impact. </span>
                        <span className="text-muted">{f.impact}</span>
                      </p>
                      <div>
                        <div className="font-semibold text-fg">Where</div>
                        <ul className="mt-1 space-y-0.5 text-muted">
                          {g.slice(0, 6).map((x) => (
                            <li key={x.id}>
                              <Link to={`/devices/${x.deviceId}`} className="font-mono text-[13px] text-fg hover:underline">
                                {x.hostname}
                              </Link>{' '}
                              · {x.detail}
                            </li>
                          ))}
                          {g.length > 6 && <li>and {g.length - 6} more</li>}
                        </ul>
                      </div>
                    </div>
                    <div className="space-y-2 text-sm">
                      <div className="font-semibold text-fg">Remediation</div>
                      <p className="text-muted">{f.remediation.summary}</p>
                      {f.remediation.cli && <CodeBlock code={f.remediation.cli} label={`Fix for ${f.hostname}`} />}
                    </div>
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {groups.length > 8 && (
        <div className="border-t border-border px-5 py-2.5 text-sm">
          <button className="font-semibold text-fg hover:underline" onClick={() => setAll((a) => !a)}>
            {all ? 'Show fewer' : `Show all ${groups.length} failed checks`}
          </button>
        </div>
      )}
    </section>
  )
}
