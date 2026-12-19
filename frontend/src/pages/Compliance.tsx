import clsx from 'clsx'
import { ChevronDown, ClipboardCheck } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { frameworkCatalog, getCompliance, listFrameworks } from '../api/client'
import type { ControlResult } from '../api/types'
import { Card, EmptyState, ErrorState, LoadingRows, PageHeader, ResultBadge, Skeleton, Tabs } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAsync } from '../lib/useAsync'

export default function Compliance() {
  const { assessmentId } = useAssessment()
  const [params, setParams] = useSearchParams()
  const catalog = frameworkCatalog()
  const summaries = useAsync(() => listFrameworks(assessmentId), [assessmentId])
  // Only the frameworks chosen for this assessment are shown.
  const framework = params.get('framework') ?? summaries.data?.[0]?.id ?? catalog[0].id
  const focus = params.get('control')
  const [result, setResult] = useState<'all' | 'fail' | 'pass' | 'na'>('all')
  const [openIds, setOpenIds] = useState<Set<string>>(new Set(focus ? [focus] : []))

  const controls = useAsync(() => getCompliance(assessmentId, framework), [assessmentId, framework])

  useEffect(() => {
    if (focus) {
      setOpenIds(new Set([focus]))
      setTimeout(() => document.getElementById(`ctl-${focus}`)?.scrollIntoView({ block: 'center' }), 50)
    }
  }, [focus, controls.data])

  const summary = summaries.data?.find((s) => s.id === framework)
  const grouped = useMemo(() => {
    const g = new Map<string, ControlResult[]>()
    ;(controls.data ?? []).filter((c) => result === 'all' || c.result === result).forEach((c) => g.set(c.section, [...(g.get(c.section) ?? []), c]))
    return [...g.entries()]
  }, [controls.data, result])

  const toggle = (id: string) =>
    setOpenIds((s) => {
      const n = new Set(s)
      if (n.has(id)) n.delete(id)
      else n.add(id)
      return n
    })

  const noDevices = summaries.data && summaries.data.length === 0

  return (
    <>
      <PageHeader title="Compliance" description="Pass/fail results for each control, with the evidence and findings behind them." />
      {summaries.error ? (
        <Card>
          <ErrorState error={summaries.error} onRetry={summaries.reload} />
        </Card>
      ) : noDevices ? (
        <Card>
          <EmptyState icon={<ClipboardCheck size={20} />} title="Nothing to assess yet" body="Upload device configs to see compliance results." action={<Link to="/import" className="text-sm font-medium link">Upload configs</Link>} />
        </Card>
      ) : (
        <Card bodyClassName="p-0">
          <div className="px-2 pt-1">
            <Tabs
              label="Frameworks"
              tabs={(summaries.data ?? catalog).map((f) => ({ id: f.id, label: f.name.replace(' (network devices)', '') }))}
              value={framework}
              onChange={(id) => {
                setParams({ framework: id }, { replace: true })
                setResult('all')
              }}
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border p-4">
            {summary ? (
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
                <div>
                  <div className="num text-2xl font-semibold text-fg">{summary.score ?? 0}%</div>
                  <div className="text-xs text-muted">of device checks pass</div>
                </div>
                <div className="num flex gap-4 text-sm">
                  <span>
                    <b className="text-ok">{summary.pass}</b> <span className="text-muted">met on every device</span>
                  </span>
                  <span>
                    <b className="text-fail">{summary.fail}</b> <span className="text-muted">failed on at least one</span>
                  </span>
                  <span>
                    <b className="text-info">{summary.na}</b> <span className="text-muted">not assessable</span>
                  </span>
                </div>
                <span className="text-xs text-muted">
                  {catalog.find((c) => c.id === framework)?.name} {summary.version}
                </span>
              </div>
            ) : (
              <Skeleton className="h-10 w-64" />
            )}
            <div className="flex gap-1 rounded-md bg-surface-2 p-1" role="group" aria-label="Filter by result">
              {(['all', 'fail', 'pass', 'na'] as const).map((r) => (
                <button key={r} aria-pressed={result === r} onClick={() => setResult(r)} className={clsx('rounded px-2.5 py-1 text-xs font-medium', result === r ? 'bg-surface text-fg' : 'text-muted hover:text-fg')}>
                  {r === 'all' ? 'All' : r === 'fail' ? 'Failed' : r === 'pass' ? 'Passed' : 'N/A'}
                </button>
              ))}
            </div>
          </div>

          {controls.loading && !controls.data ? (
            <LoadingRows />
          ) : controls.error ? (
            <ErrorState error={controls.error} onRetry={controls.reload} />
          ) : grouped.length === 0 ? (
            <EmptyState title="No controls match this filter" />
          ) : (
            grouped.map(([section, items]) => (
              <section key={section}>
                <h2 className="border-b border-border bg-surface-2/60 px-4 py-2 text-xs font-semibold text-muted">{section}</h2>
                <ul className="divide-y divide-border">
                  {items.map((c) => {
                    const open = openIds.has(c.id)
                    return (
                      <li key={c.id} id={`ctl-${c.id}`} className={clsx(focus === c.id && 'bg-accent-soft/40')}>
                        <button onClick={() => toggle(c.id)} aria-expanded={open} className="grid w-full grid-cols-[70px_minmax(0,1fr)_auto_16px] items-center gap-3 px-4 py-3 text-left hover:bg-surface-2/60">
                          <span className="font-mono text-xs font-medium text-fg">{c.id}</span>
                          <span className="text-sm text-fg">{c.title}</span>
                          <ResultBadge result={c.result} />
                          <ChevronDown size={16} className={clsx('text-muted transition-transform', open && 'rotate-180')} aria-hidden />
                        </button>
                        {open && (
                          <div className="space-y-2 px-4 pb-4 text-sm sm:pl-[98px]">
                            <p className="text-fg">{c.evidence}</p>
                            {(c.findings ?? []).length > 0 && (
                              <ul className="space-y-1">
                                {(c.findings ?? []).slice(0, 8).map((f) => (
                                  <li key={f.id}>
                                    <Link to={`/findings?status=all&finding=${f.id}`} className="link text-sm">
                                      <span className="font-medium">{f.hostname}</span>: {f.detail || f.checkId}
                                    </Link>
                                    {f.status === 'accepted' && <span className="ml-2 text-xs text-muted">(risk accepted)</span>}
                                  </li>
                                ))}
                                {(c.findings ?? []).length > 8 && <li className="text-xs text-muted">+{(c.findings ?? []).length - 8} more</li>}
                              </ul>
                            )}
                          </div>
                        )}
                      </li>
                    )
                  })}
                </ul>
              </section>
            ))
          )}
        </Card>
      )}
    </>
  )
}
