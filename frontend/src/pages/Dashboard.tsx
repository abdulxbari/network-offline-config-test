import clsx from 'clsx'
import { ArrowDownRight, ArrowRight, ArrowUpRight, Minus, Network, Upload } from 'lucide-react'
import { Link } from 'react-router-dom'
import { getDashboard } from '../api/client'
import { SEVERITIES, VENDOR_LABEL, type DashboardSummary } from '../api/types'
import { JourneyBanner } from '../components/JourneyBanner'
import { Card, EmptyState, ErrorState, PageHeader, SEV_BAR, SEV_LABEL, SeverityStack, Skeleton, Truncate } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { plural } from '../lib/format'
import { useAsync } from '../lib/useAsync'

function Delta({ now, prev, goodWhen, unit = '', hasPrev }: { now: number; prev: number; goodWhen: 'up' | 'down' | 'neutral'; unit?: string; hasPrev: boolean }) {
  if (!hasPrev) return <span className="text-xs text-muted">No previous assessment</span>
  const diff = now - prev
  if (diff === 0)
    return (
      <span className="inline-flex items-center gap-1 text-xs text-muted">
        <Minus size={12} aria-hidden /> No change vs previous
      </span>
    )
  const good = goodWhen === 'neutral' ? null : (diff > 0) === (goodWhen === 'up')
  const Icon = diff > 0 ? ArrowUpRight : ArrowDownRight
  return (
    <span className={clsx('inline-flex items-center gap-1 text-xs font-medium', good === null ? 'text-muted' : good ? 'text-ok' : 'text-fail')}>
      <Icon size={13} aria-hidden />
      {diff > 0 ? '+' : '−'}
      {Math.abs(diff)}
      {unit} vs previous
    </span>
  )
}

function Kpi({ label, value, unit, children, to, keyCorner }: { label: string; value: string | number; unit?: string; children: React.ReactNode; to: string; keyCorner?: boolean }) {
  return (
    <Link to={to} className={clsx('group border border-border bg-surface p-5 transition-colors hover:border-border-strong', keyCorner && 'key-corner')}>
      <div className="type-caption text-muted">{label}</div>
      <div className="num mt-2 text-[2rem] leading-none font-[750] tracking-[-0.015em] text-fg">
        {value}
        {unit && <span className="ml-0.5 text-lg font-medium text-muted">{unit}</span>}
      </div>
      <div className="mt-1.5">{children}</div>
    </Link>
  )
}

function DashboardSkeleton() {
  return (
    <div role="status" aria-label="Loading dashboard">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-[112px]" />
        ))}
      </div>
      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <Skeleton className="h-72 lg:col-span-2" />
        <Skeleton className="h-72" />
        <Skeleton className="h-64 lg:col-span-2" />
        <Skeleton className="h-64" />
      </div>
    </div>
  )
}

export default function Dashboard() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => getDashboard(assessmentId), [assessmentId])

  return (
    <>
      <PageHeader
        title="Dashboard"
        description={data?.previousAssessmentName ? `Changes are compared with “${data.previousAssessmentName}”.` : 'Risk and compliance for the selected assessment.'}
      />
      <JourneyBanner />
      {loading && !data ? (
        <DashboardSkeleton />
      ) : error ? (
        <Card>
          <ErrorState error={error} onRetry={reload} />
        </Card>
      ) : data && data.devices === 0 ? (
        <Card>
          <EmptyState
            icon={<Upload size={20} />}
            title="No device configs in this assessment yet"
            body="Upload exported configuration files from Cisco, Fortinet, Juniper or Palo Alto devices, then run the assessment. Everything runs offline on this machine."
          />
        </Card>
      ) : data ? (
        <DashboardBody d={data} />
      ) : null}
    </>
  )
}

function DashboardBody({ d }: { d: DashboardSummary }) {
  const hasPrev = d.previousAssessmentName !== null
  const maxSev = Math.max(1, ...SEVERITIES.map((s) => d.bySeverity[s]))
  const maxCat = Math.max(1, ...d.byCategory.map((c) => c.count))
  return (
    <>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4 lg:gap-6">
        <Kpi keyCorner label="Critical + high findings (open)" value={d.criticalHigh} to="/findings?severity=critical,high">
          <Delta now={d.criticalHigh} prev={d.criticalHighPrev} goodWhen="down" hasPrev={hasPrev} />
        </Kpi>
        <Kpi label="Open findings" value={d.openFindings} to="/findings">
          <Delta now={d.openFindings} prev={d.openFindingsPrev} goodWhen="down" hasPrev={hasPrev} />
        </Kpi>
        <Kpi label="Compliance checks passed" value={d.compliancePct} unit="%" to="/compliance">
          <Delta now={d.compliancePct} prev={d.compliancePctPrev} goodWhen="up" unit=" pts" hasPrev={hasPrev} />
        </Kpi>
        <Kpi label="Devices audited" value={d.devices} to="/devices">
          <Delta now={d.devices} prev={d.devicesPrev} goodWhen="neutral" hasPrev={hasPrev} />
        </Kpi>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3 lg:gap-6">
        <Card
          className="lg:col-span-2"
          title="Riskiest devices"
          actions={
            <Link to="/devices" className="inline-flex items-center gap-1 text-xs font-medium link">
              All devices <ArrowRight size={12} aria-hidden />
            </Link>
          }
          bodyClassName="p-0"
        >
          <ul className="divide-y divide-border">
            {d.riskiestDevices.map((dev) => {
              const open = SEVERITIES.reduce((n, s) => n + dev.findings[s], 0)
              return (
                <li key={dev.id}>
                  <Link to={`/devices/${dev.id}`} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-2 px-4 py-3 hover:bg-surface-2 sm:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)_64px]">
                    <div className="min-w-0">
                      <Truncate text={dev.hostname} className="text-sm font-medium text-fg" />
                      <div className="text-xs text-muted">
                        {VENDOR_LABEL[dev.vendor]} {dev.os} · {dev.site}
                      </div>
                    </div>
                    <div className="col-span-2 row-start-2 sm:col-span-1 sm:row-start-auto">
                      <SeverityStack counts={dev.findings} />
                      <div className="num mt-1 text-xs text-muted">
                        {dev.findings.critical} critical · {dev.findings.high} high · {plural(open, 'open finding')}
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="num text-lg font-semibold text-fg">{dev.riskScore}</div>
                      <div className="text-[11px] text-muted">risk / 100</div>
                    </div>
                  </Link>
                </li>
              )
            })}
          </ul>
        </Card>

        <Card title="Open findings by severity">
          <ul className="space-y-3">
            {SEVERITIES.map((s) => (
              <li key={s}>
                <Link to={`/findings?severity=${s}`} className="grid grid-cols-[64px_1fr_36px] items-center gap-3 rounded text-sm hover:bg-surface-2">
                  <span className="text-muted">{SEV_LABEL[s]}</span>
                  <span className="h-2.5 rounded-sm bg-surface-2">
                    <span className={clsx('block h-full rounded-sm', SEV_BAR[s])} style={{ width: `${(d.bySeverity[s] / maxSev) * 100}%` }} />
                  </span>
                  <span className="num text-right font-medium text-fg">{d.bySeverity[s]}</span>
                </Link>
              </li>
            ))}
          </ul>
          <p className="mt-4 text-xs text-muted">Accepted, false-positive and fixed findings are not counted.</p>
        </Card>

        <Card
          className="lg:col-span-2"
          title="Compliance by framework"
          actions={
            <Link to="/compliance" className="inline-flex items-center gap-1 text-xs font-medium link">
              Details <ArrowRight size={12} aria-hidden />
            </Link>
          }
        >
          <ul className="space-y-4">
            {d.frameworks.map((f) => {
              const pct = f.score ?? 0
              return (
                <li key={f.id}>
                  <Link to={`/compliance?framework=${f.id}`} className="block rounded hover:bg-surface-2">
                    <div className="flex items-baseline justify-between gap-3 text-sm">
                      <span className="min-w-0 truncate font-medium text-fg">
                        {f.name} <span className="font-normal text-muted">{f.version}</span>
                      </span>
                      <span className="num shrink-0 font-semibold text-fg">{pct}%</span>
                    </div>
                    <div className="mt-1.5 flex h-2 gap-px overflow-hidden bg-surface-2">
                      <div className="bg-ok" style={{ width: `${pct}%` }} />
                      {f.score != null && <div className="bg-fail" style={{ width: `${100 - pct}%` }} />}
                    </div>
                    <div className="num mt-1 text-xs text-muted">
                      {f.score == null ? 'No device in scope' : `${f.pass} controls met on every device · ${f.fail} failed on at least one · ${f.na} not assessable`}
                    </div>
                  </Link>
                </li>
              )
            })}
          </ul>
        </Card>

        <div className="grid gap-4">
          <Card title="Exposure">
            <div className="grid grid-cols-2 gap-3">
              <Link to="/exposure" className="rounded-md bg-surface-2 p-3 hover:ring-1 hover:ring-border-strong">
                <div className={clsx('num text-2xl font-semibold', d.exposedCount ? 'text-critical' : 'text-fg')}>{d.exposedCount}</div>
                <div className="text-xs text-muted">critical or high-risk services reachable from untrusted zones</div>
              </Link>
              <Link to="/exposure" className="rounded-md bg-surface-2 p-3 hover:ring-1 hover:ring-border-strong">
                <div className={clsx('num text-2xl font-semibold', d.segmentationGaps ? 'text-high' : 'text-fg')}>{d.segmentationGaps}</div>
                <div className="text-xs text-muted">open paths from a less-trusted to a more-trusted zone</div>
              </Link>
            </div>
            <Link to="/exposure" className="mt-3 inline-flex items-center gap-1.5 text-xs font-medium link">
              <Network size={13} aria-hidden /> Open zone matrix
            </Link>
          </Card>
          <Card title="Top finding categories">
            {d.byCategory.length === 0 ? (
              <p className="text-sm text-muted">No open findings.</p>
            ) : (
              <ul className="space-y-2.5">
                {d.byCategory.slice(0, 5).map((c) => (
                  <li key={c.category}>
                    <Link to={`/findings?category=${encodeURIComponent(c.category)}`} className="block rounded text-sm hover:bg-surface-2">
                      <div className="flex justify-between gap-2">
                        <span className="truncate text-fg">{c.category}</span>
                        <span className="num font-medium text-fg">{c.count}</span>
                      </div>
                      <div className="mt-1 h-1.5 rounded-sm bg-surface-2">
                        <div className="h-full bg-muted" style={{ width: `${(c.count / maxCat) * 100}%` }} />
                      </div>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </>
  )
}
