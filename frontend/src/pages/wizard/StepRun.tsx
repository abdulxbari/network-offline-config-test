import clsx from 'clsx'
import { AlertTriangle, ArrowDownToLine, ArrowRight, Check, CheckCircle2, CircleAlert, Download, Info, Loader2, Play, RotateCw, ShieldX, XCircle } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ApiError, cancelRun, compareRuns, getRun, listRuns, startRun } from '../../api/client'
import type { Run, RunComparison, RunEvent, RunPhase, Severity } from '../../api/types'
import { Button, Card, ErrorState, SEV_BAR, SEV_LABEL, SeverityBadge, Skeleton } from '../../components/ui'
import { useAuth } from '../../lib/auth'
import { fmtDate, plural } from '../../lib/format'
import { useAsync } from '../../lib/useAsync'
import { fwShort, wizardPath } from '../../lib/journey'
import { Review } from './StepFrameworks'
import { StepFooter, type StepProps } from './Wizard'

const PHASES: { id: Exclude<RunPhase, 'queued' | 'done'>; label: string }[] = [
  { id: 'prepare', label: 'Prepare' },
  { id: 'checks', label: 'Device checks' },
  { id: 'exposure', label: 'Exposure model' },
  { id: 'compliance', label: 'Compliance' },
  { id: 'report', label: 'Report' },
]
const PHASE_LABEL: Record<RunPhase, string> = { queued: 'Queued', prepare: 'Prepare', checks: 'Checks', exposure: 'Exposure', compliance: 'Compliance', report: 'Report', done: 'Done' }
const active = (r?: Run) => r?.status === 'queued' || r?.status === 'running'

/** Follows a run: loads its whole log, then polls for new lines until it ends. */
function useRun(runId: string | undefined, onEnd: () => void) {
  const [run, setRun] = useState<Run>()
  const [events, setEvents] = useState<RunEvent[]>([])
  const [error, setError] = useState<Error>()
  const endRef = useRef(onEnd)
  useEffect(() => {
    endRef.current = onEnd
  }, [onEnd])

  useEffect(() => {
    if (!runId) return
    let live = true
    let seq = 0
    let timer: number | undefined
    setEvents([])
    setRun(undefined)
    const tick = async () => {
      try {
        let r = await getRun(runId, seq)
        let batch = r.events
        // A long finished log arrives in pages of 500.
        while (r.events.length === 500 && live) {
          seq = r.lastSeq
          r = await getRun(runId, seq)
          batch = batch.concat(r.events)
        }
        if (!live) return
        seq = r.lastSeq
        if (batch.length) setEvents((e) => e.concat(batch))
        setRun(r)
        setError(undefined)
        if (active(r)) timer = window.setTimeout(tick, 700)
        else endRef.current()
      } catch (e) {
        if (!live) return
        setError(e as Error)
        timer = window.setTimeout(tick, 3000) // keep trying: the run carries on server-side
      }
    }
    void tick()
    return () => {
      live = false
      window.clearTimeout(timer)
    }
  }, [runId])
  return { run, events, error }
}

export default function StepRun({ assessment, reload }: StepProps) {
  const navigate = useNavigate()
  const { can } = useAuth()
  const [runId, setRunId] = useState<string | undefined>(assessment.lastRun?.id)
  const [starting, setStarting] = useState(false)
  const [startErr, setStartErr] = useState<string>()
  // Ask for a new run when there is none yet, or the configs changed since the last one.
  const [confirming, setConfirming] = useState(() => !assessment.lastRun || (assessment.needsRun && !['queued', 'running'].includes(assessment.lastRun.status)))
  const onEnd = useCallback(() => reload(), [reload])
  const { run, events, error } = useRun(confirming ? undefined : runId, onEnd)

  // Another tab may have started a run: pick it up.
  useEffect(() => {
    if (!confirming) return
    void listRuns(assessment.id).then((r) => {
      if (r[0] && active(r[0] as Run)) {
        setRunId(r[0].id)
        setConfirming(false)
      }
    })
  }, [assessment.id, confirming])

  const start = async () => {
    setStarting(true)
    setStartErr(undefined)
    try {
      const r = await startRun(assessment.id)
      setRunId(r.id)
      setConfirming(false)
      document.getElementById('main')?.scrollTo({ top: 0 }) // show the progress panel, not wherever the button was
      reload()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        const r = await listRuns(assessment.id)
        setRunId(r[0]?.id)
        setConfirming(false)
      } else setStartErr((e as Error).message)
    } finally {
      setStarting(false)
    }
  }

  if (confirming)
    return (
      <>
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
          <Card title={assessment.lastRun ? 'Run the assessment again' : 'Ready to run'}>
            {assessment.needsRun && assessment.lastRun && (
              <p className="mb-4 flex items-start gap-2 border border-border border-l-4 border-l-[var(--note)] px-4 py-2.5 text-sm text-fg">
                <Info size={15} className="mt-0.5 shrink-0 text-note" aria-hidden />
                Configs were added or changed since the last run. Run again so the findings, compliance results and report cover every device.
              </p>
            )}
            <Review assessment={assessment} frameworks={assessment.frameworks} />
          </Card>
          <aside aria-label="Options" className="space-y-3 text-sm text-muted">
            <p>To change the frameworks, go back a step. To add or replace files, go back to Upload configs.</p>
            {assessment.lastRun && (
              <button className="font-semibold text-fg hover:underline" onClick={() => setConfirming(false)}>
                View the last run's log instead
              </button>
            )}
          </aside>
        </div>
        <StepFooter back={{ to: wizardPath(assessment.id, 'frameworks'), label: 'Frameworks' }} note={startErr && <span role="alert" className="text-fail">{startErr}</span>}>
          {can('auditor') && (
            <Button variant="primary" onClick={start} disabled={starting}>
              <Play size={15} aria-hidden /> {starting ? 'Starting…' : 'Start assessment'}
            </Button>
          )}
        </StepFooter>
      </>
    )

  if (!run) return error ? <ErrorState error={error} onRetry={() => setRunId((x) => x)} /> : <Skeleton className="h-[480px]" />

  const done = run.status === 'done'
  const failed = run.status === 'failed' || run.status === 'cancelled'
  const cancel = async () => {
    if (!window.confirm('Stop this run? Checks already done are kept, but no reports are produced until you run it again.')) return
    try {
      await cancelRun(run.id)
    } catch (e) {
      setStartErr((e as Error).message)
    }
  }
  return (
    <>
      <StatusPanel run={run} events={events} deviceCount={assessment.deviceCount} />
      {error && <p className="mt-3 text-sm text-warn">Lost contact with the server; retrying. The run carries on regardless.</p>}
      <div className="mt-6 grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Discoveries run={run} events={events} assessmentId={assessment.id} />
        <ActivityLog events={events} running={active(run)} name={`${assessment.client}-${assessment.name}`} />
      </div>
      <StepFooter
        back={{ to: wizardPath(assessment.id, 'frameworks'), label: 'Frameworks' }}
        note={
          startErr ? <span role="alert" className="text-fail">{startErr}</span>
          : done ? `Finished in ${run.seconds ?? '–'} s. The reports were generated automatically.`
          : run.status === 'cancelled' ? 'The run was cancelled. Your files and earlier results are untouched.'
          : failed ? 'The run stopped. Your files and earlier results are untouched.'
          : 'You can leave this page; the run carries on and you can come back to it.'
        }
      >
        {failed && assessment.lastCompleteRun && <Button onClick={() => navigate(wizardPath(assessment.id, 'report'))}>Previous results</Button>}
        {failed && can('auditor') && (
          <Button onClick={start} disabled={starting}>
            <RotateCw size={15} aria-hidden /> Run again
          </Button>
        )}
        {done && (
          <Button variant="primary" onClick={() => navigate(wizardPath(assessment.id, 'report'))}>
            View results and report <ArrowRight size={15} aria-hidden />
          </Button>
        )}
        {!done && !failed && can('auditor') && (
          <Button variant="ghost" onClick={cancel} disabled={run.cancelRequested}>
            {run.cancelRequested ? 'Cancelling…' : 'Cancel run'}
          </Button>
        )}
        {!done && !failed && (
          <Button variant="primary" disabled>
            <Loader2 size={15} className="animate-spin" aria-hidden /> Assessing…
          </Button>
        )}
      </StepFooter>
      <RunHistory assessmentId={assessment.id} current={run.id} refreshKey={run.status} onOpen={(id) => setRunId(id)} />
    </>
  )
}

const STATUS_TEXT: Record<Run['status'], string> = { queued: 'Queued', running: 'Running', done: 'Complete', failed: 'Stopped', cancelled: 'Cancelled' }

/** Every run of this assessment: open its log, or compare two finished runs (new, fixed, unchanged findings). */
function RunHistory({ assessmentId, current, refreshKey, onOpen }: { assessmentId: string; current: string; refreshKey: string; onOpen: (id: string) => void }) {
  const runs = useAsync(() => listRuns(assessmentId), [assessmentId, refreshKey])
  const finished = (runs.data ?? []).filter((r) => r.comparable)
  const [pair, setPair] = useState<{ base?: string; target?: string }>({})
  const base = pair.base ?? finished[1]?.id
  const target = pair.target ?? finished[0]?.id
  const [cmp, setCmp] = useState<{ data?: RunComparison; error?: string; busy?: boolean }>({})
  if (!runs.data || runs.data.length < 2) return null
  const label = (r: Omit<Run, 'events'>) => `${fmtDate(r.createdAt)} ${new Date(r.createdAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })} · ${r.findings ?? '–'} findings`
  const compare = async () => {
    if (!base || !target) return
    setCmp({ busy: true })
    try {
      setCmp({ data: await compareRuns(assessmentId, base, target) })
    } catch (e) {
      setCmp({ error: (e as Error).message })
    }
  }
  return (
    <section className="mt-8 border border-border bg-surface" aria-labelledby="hist-h">
      <header className="border-b border-border px-5 py-3.5">
        <h2 id="hist-h" className="type-h4 text-fg">Run history</h2>
      </header>
      <ul className="divide-y divide-border">
        {runs.data.map((r) => (
          <li key={r.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-2.5 text-sm">
            <span className="num w-44 shrink-0 text-muted">{fmtDate(r.createdAt)} {new Date(r.createdAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</span>
            <span className={clsx('w-24 shrink-0 font-semibold', r.status === 'done' ? 'text-ok' : r.status === 'failed' || r.status === 'cancelled' ? 'text-fail' : 'text-fg')}>{STATUS_TEXT[r.status]}</span>
            <span className="min-w-0 flex-1 text-muted">
              {r.findings != null ? `${r.findings} open findings` : '–'}
              {r.seconds != null && ` · ${r.seconds} s`}
              {r.frameworks.length > 0 && ` · ${r.frameworks.map((f) => fwShort(f)).join(', ')}`}
            </span>
            {r.id === current ? <span className="text-xs font-semibold text-fg">Shown above</span> : (
              <button className="text-xs font-semibold text-fg hover:underline" onClick={() => { onOpen(r.id); document.getElementById('main')?.scrollTo({ top: 0 }) }}>
                View log
              </button>
            )}
          </li>
        ))}
      </ul>
      {finished.length >= 2 && (
        <div className="border-t border-border px-5 py-4">
          <h3 className="text-sm font-semibold text-fg">Compare two runs</h3>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
            <select value={base} onChange={(e) => setPair((p) => ({ ...p, base: e.target.value }))} className="h-9 border border-border-strong bg-surface px-2 text-fg" aria-label="Earlier run">
              {finished.map((r) => <option key={r.id} value={r.id}>{label(r)}</option>)}
            </select>
            <span className="text-muted">→</span>
            <select value={target} onChange={(e) => setPair((p) => ({ ...p, target: e.target.value }))} className="h-9 border border-border-strong bg-surface px-2 text-fg" aria-label="Later run">
              {finished.map((r) => <option key={r.id} value={r.id}>{label(r)}</option>)}
            </select>
            <Button size="sm" onClick={compare} disabled={cmp.busy || base === target}>{cmp.busy ? 'Comparing…' : 'Compare'}</Button>
          </div>
          {cmp.error && <p role="alert" className="mt-2 text-sm text-fail">{cmp.error}</p>}
          {cmp.data && (
            <div className="mt-4">
              <p className="text-sm text-fg">
                <b className="text-fail">{cmp.data.new.length} new</b> · <b className="text-ok">{cmp.data.fixed.length} fixed</b> · {cmp.data.unchanged} unchanged
              </p>
              <div className="mt-3 grid gap-4 lg:grid-cols-2">
                {(['new', 'fixed'] as const).map((k) => (
                  <div key={k}>
                    <h4 className="type-caption text-muted">{k === 'new' ? 'New findings' : 'Fixed findings'}</h4>
                    <ul className="mt-1 max-h-72 divide-y divide-border overflow-y-auto border border-border">
                      {cmp.data![k].length === 0 && <li className="px-3 py-2 text-sm text-muted">None</li>}
                      {cmp.data![k].map((x) => (
                        <li key={x.key} className="flex gap-2 px-3 py-2 text-sm">
                          <SeverityBadge severity={x.severity} className="h-fit shrink-0" />
                          <span className="min-w-0"><b className="text-fg">{x.title}</b><span className="block text-xs text-muted">{x.hostname} · {x.detail}</span></span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  )
}

function useElapsed(run: Run) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!active(run)) return
    const t = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(t)
  }, [run])
  const start = run.startedAt ? Date.parse(run.startedAt) : Date.parse(run.createdAt)
  const end = run.finishedAt ? Date.parse(run.finishedAt) : now
  const s = Math.max(0, Math.round((end - start) / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`
}

function StatusPanel({ run, events, deviceCount }: { run: Run; events: RunEvent[]; deviceCount: number }) {
  const elapsed = useElapsed(run)
  const done = run.status === 'done'
  const failed = run.status === 'failed' || run.status === 'cancelled'
  const cur = PHASES.findIndex((p) => p.id === run.phase)
  const last = [...events].reverse().find((e) => e.level !== 'finding' && e.level !== 'violation')
  const checked = new Set(events.filter((e) => e.phase === 'checks' && e.message.startsWith('Analysing')).map((e) => e.data.hostname)).size
  const title = done ? 'Assessment complete' : run.status === 'cancelled' ? 'Run cancelled' : failed ? 'The run stopped' : run.status === 'queued' ? 'Starting…' : run.phase === 'checks' ? `Checking device ${Math.max(checked, 1)} of ${deviceCount}` : `${PHASE_LABEL[run.phase]}…`

  return (
    <section className={clsx('border bg-surface', failed ? 'border-fail/60' : 'border-border')} aria-labelledby="run-title">
      <div className="flex flex-wrap items-start justify-between gap-4 px-5 pt-5">
        <div className="flex min-w-0 items-start gap-3">
          {done ? <CheckCircle2 size={26} className="shrink-0 text-ok" aria-hidden /> : failed ? <XCircle size={26} className="shrink-0 text-fail" aria-hidden /> : <Loader2 size={26} className="shrink-0 animate-spin text-fg" aria-hidden />}
          <div className="min-w-0">
            <h2 id="run-title" className="text-xl font-bold text-fg" aria-live="polite">
              {title}
            </h2>
            <p className="mt-0.5 truncate text-sm text-muted">{failed ? run.error : last?.message ?? 'Waiting for the server…'}</p>
          </div>
        </div>
        <div className="num flex gap-6 text-right">
          <div>
            <div className="type-caption text-muted">Elapsed</div>
            <div className="text-lg font-bold text-fg">{elapsed}</div>
          </div>
          <div>
            <div className="type-caption text-muted">Progress</div>
            <div className="text-lg font-bold text-fg">{run.progress}%</div>
          </div>
        </div>
      </div>
      <div className="mx-5 mt-4 h-2 bg-surface-2" role="progressbar" aria-valuenow={run.progress} aria-valuemin={0} aria-valuemax={100} aria-label="Assessment progress">
        <div className={clsx('h-full transition-[width] duration-500', failed ? 'bg-fail' : done ? 'bg-ok' : 'bg-primary')} style={{ width: `${run.progress}%` }} />
      </div>
      <ol className="mt-4 grid grid-cols-5 border-t border-border">
        {PHASES.map((p, i) => {
          const state = done || i < cur ? 'done' : i === cur ? (failed ? 'failed' : 'active') : 'todo'
          return (
            <li key={p.id} className={clsx('flex items-center justify-center gap-2 px-2 py-3 text-[13px] sm:justify-start sm:px-4', i > 0 && 'border-l border-border', state === 'todo' ? 'text-muted' : 'font-semibold text-fg')}>
              {state === 'done' ? <Check size={15} className="shrink-0 text-ok" strokeWidth={2.5} aria-hidden /> : state === 'active' ? <Loader2 size={15} className="shrink-0 animate-spin" aria-hidden /> : state === 'failed' ? <XCircle size={15} className="shrink-0 text-fail" aria-hidden /> : <span className="h-2 w-2 shrink-0 border border-border-strong" aria-hidden />}
              <span className="hidden truncate sm:inline">{p.label}</span>
              <span className="sr-only">{`${p.label}: ${state === 'todo' ? 'not started' : state}`}</span>
            </li>
          )
        })}
      </ol>
    </section>
  )
}

const SEVS: Severity[] = ['critical', 'high', 'medium', 'low']

function Discoveries({ run, events, assessmentId }: { run: Run; events: RunEvent[]; assessmentId: string }) {
  const [tab, setTab] = useState<'findings' | 'compliance'>('findings')
  const findings = useMemo(() => events.filter((e) => e.level === 'finding').reverse(), [events])
  const violations = useMemo(() => events.filter((e) => e.level === 'violation').reverse(), [events])
  const list = tab === 'findings' ? findings : violations
  return (
    <section className="flex min-h-[420px] min-w-0 flex-col border border-border bg-surface" aria-labelledby="disc-h">
      <header className="border-b border-border px-5 py-3.5">
        <h2 id="disc-h" className="type-h4 text-fg">
          Discovered so far
        </h2>
      </header>
      <div className="grid grid-cols-3 border-b border-border sm:grid-cols-5">
        {SEVS.map((s) => (
          <div key={s} className="border-r border-b border-border px-3 py-3 sm:border-b-0">
            <div className="flex items-center gap-1.5 text-xs text-muted">
              <span className={clsx('h-2 w-2 shrink-0', SEV_BAR[s])} aria-hidden /> {SEV_LABEL[s]}
            </div>
            <div className="num mt-1 text-2xl leading-none font-bold text-fg">{run.counts[s] ?? 0}</div>
          </div>
        ))}
        <div className="px-3 py-3">
          <div className="flex items-center gap-1.5 text-xs text-muted">
            <ShieldX size={12} aria-hidden /> Controls failed
          </div>
          <div className="num mt-1 text-2xl leading-none font-bold text-fg">{violations.length}</div>
        </div>
      </div>
      <div role="tablist" aria-label="Discoveries" className="flex gap-4 overflow-x-auto border-b border-border px-5">
        {(
          [
            ['findings', `Vulnerabilities and misconfigurations`, findings.length],
            ['compliance', 'Compliance gaps', violations.length],
          ] as const
        ).map(([id, label, n]) => (
          <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)} className={clsx('-mb-px shrink-0 border-b-2 py-2.5 text-left text-[13px] font-semibold', tab === id ? 'border-primary text-fg' : 'border-transparent text-muted hover:text-fg')}>
            {label} <span className="num text-muted">({n})</span>
          </button>
        ))}
      </div>
      <div role="tabpanel" className="max-h-[520px] flex-1 overflow-y-auto"><ul className="divide-y divide-border">
        {list.length === 0 ? (
          <li className="px-5 py-10 text-center text-sm text-muted">{active(run) ? 'Nothing yet. Issues appear here as soon as they are found.' : tab === 'findings' ? 'No issues found.' : 'No compliance gaps.'}</li>
        ) : (
          list.map((e) =>
            e.level === 'finding' ? (
              <li key={e.seq} className="flex gap-3 px-5 py-3">
                {e.data.severity && <SeverityBadge severity={e.data.severity} className="h-fit shrink-0" />}
                <div className="min-w-0 text-sm">
                  <div className="font-semibold text-fg">{e.data.title}</div>
                  <div className="text-muted">
                    {e.data.deviceId ? (
                      <Link to={`/devices/${e.data.deviceId}`} className="font-mono text-[13px] text-fg hover:underline">
                        {e.data.hostname}
                      </Link>
                    ) : (
                      <span className="font-mono text-[13px]">{e.data.hostname}</span>
                    )}{' '}
                    · {e.data.detail}
                    {e.data.status && e.data.status !== 'open' && <span className="ml-1 text-xs">({e.data.status.replace('_', ' ')})</span>}
                  </div>
                </div>
              </li>
            ) : (
              <li key={e.seq} className="flex gap-3 px-5 py-3">
                <span className="h-fit shrink-0 bg-fail-soft px-1.5 py-0.5 text-xs font-semibold text-fail">{e.data.framework ? fwShort(e.data.framework) : ''} {e.data.control}</span>
                <div className="min-w-0 text-sm">
                  <div className="font-semibold text-fg">{e.data.title}</div>
                  <div className="text-muted">{e.message.split('. ').slice(1).join('. ')}</div>
                </div>
              </li>
            ),
          )
        )}
      </ul></div>
      {!active(run) && run.status === 'done' && (
        <div className="border-t border-border px-5 py-2.5 text-right text-sm">
          <Link to={tab === 'findings' ? '/findings' : '/compliance'} className="font-semibold text-fg hover:underline" onClick={() => localStorage.setItem('abh2.assessment', assessmentId)}>
            Open {tab === 'findings' ? 'all findings' : 'compliance'} →
          </Link>
        </div>
      )}
    </section>
  )
}

type LogFilter = 'all' | 'issues' | 'progress'
const LEVEL_ICON = { info: Info, success: CheckCircle2, warning: AlertTriangle, finding: CircleAlert, violation: ShieldX, error: XCircle } as const
const LEVEL_CLS = { info: 'text-muted', success: 'text-ok', warning: 'text-warn', finding: 'text-high', violation: 'text-fail', error: 'text-fail' } as const

function ActivityLog({ events, running, name }: { events: RunEvent[]; running: boolean; name: string }) {
  const [filter, setFilter] = useState<LogFilter>('all')
  const [follow, setFollow] = useState(true)
  const box = useRef<HTMLDivElement>(null)
  const shown = useMemo(
    () => events.filter((e) => (filter === 'issues' ? ['warning', 'finding', 'violation', 'error'].includes(e.level) : filter === 'progress' ? ['info', 'success', 'error'].includes(e.level) : true)),
    [events, filter],
  )
  useEffect(() => {
    if (follow && box.current) box.current.scrollTop = box.current.scrollHeight
  }, [shown, follow])

  const download = () => {
    const text = events.map((e) => `${new Date(e.at).toISOString()}  ${e.level.toUpperCase().padEnd(9)} ${PHASE_LABEL[e.phase].padEnd(10)} ${e.message}`).join('\n')
    const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `ABH2_${name.replace(/[^\w-]+/g, '-')}_run-log.txt`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <section className="flex min-h-[420px] min-w-0 flex-col border border-border bg-surface" aria-labelledby="log-h">
      <header className="flex flex-wrap items-center gap-2 border-b border-border px-5 py-2.5">
        <h2 id="log-h" className="type-h4 mr-auto inline-flex items-center gap-2 text-fg">
          Activity log
          {running && <span className="h-2 w-2 animate-pulse bg-ok" aria-label="live" />}
        </h2>
        <select value={filter} onChange={(e) => setFilter(e.target.value as LogFilter)} className="h-8 border border-border-strong bg-surface px-2 text-[13px] text-fg" aria-label="Show log lines">
          <option value="all">All events ({events.length})</option>
          <option value="issues">Issues only</option>
          <option value="progress">Progress only</option>
        </select>
        <button onClick={() => setFollow((f) => !f)} aria-pressed={follow} className={clsx('inline-flex h-8 items-center gap-1 border px-2 text-[13px]', follow ? 'border-primary bg-primary text-primary-fg' : 'border-border-strong text-fg')} title="Keep the newest line in view">
          <ArrowDownToLine size={14} aria-hidden /> Follow
        </button>
        <button onClick={download} disabled={!events.length} className="inline-flex h-8 items-center gap-1 border border-border-strong px-2 text-[13px] text-fg disabled:opacity-50" title="Download the log as text">
          <Download size={14} aria-hidden /> <span className="sr-only sm:not-sr-only">Log</span>
        </button>
      </header>
      <div
        ref={box}
        role="log"
        aria-label="Assessment activity"
        tabIndex={0}
        onScroll={(e) => {
          const el = e.currentTarget
          const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24
          if (!atBottom && follow && running) setFollow(false)
        }}
        className="max-h-[600px] flex-1 overflow-y-auto bg-surface-2/40 py-2 font-mono text-[12px] leading-[1.6]"
      >
        {shown.length === 0 ? (
          <p className="px-5 py-8 text-center font-sans text-sm text-muted">{events.length ? 'No lines match this filter.' : 'Waiting for the first event…'}</p>
        ) : (
          shown.map((e) => {
            const Icon = LEVEL_ICON[e.level]
            return (
              <div key={e.seq} className={clsx('grid grid-cols-[58px_14px_minmax(0,1fr)] gap-2 px-3 py-0.5 hover:bg-surface-2 sm:grid-cols-[64px_16px_78px_minmax(0,1fr)] sm:px-4', e.level === 'error' && 'bg-fail-soft')}>
                <span className="text-muted">{new Date(e.at).toLocaleTimeString(undefined, { hour12: false })}</span>
                <Icon size={13} className={clsx('mt-[3px]', LEVEL_CLS[e.level])} aria-label={e.level} />
                <span className="hidden truncate text-muted sm:block">{PHASE_LABEL[e.phase]}</span>
                <span className={clsx('break-words', e.level === 'finding' || e.level === 'violation' ? 'text-fg' : e.level === 'success' ? 'text-fg' : 'text-fg/85')}>{e.message}</span>
              </div>
            )
          })
        )}
      </div>
      {!follow && running && (
        <button onClick={() => setFollow(true)} className="border-t border-border py-2 text-[13px] font-semibold text-fg hover:bg-surface-2">
          New lines below · jump to latest
        </button>
      )}
      <footer className="border-t border-border px-5 py-2 text-xs text-muted">{plural(events.length, 'event')}</footer>
    </section>
  )
}
