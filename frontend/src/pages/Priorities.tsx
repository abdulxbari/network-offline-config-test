import clsx from 'clsx'
import { ArrowRight, ChevronRight, Target } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { getPriorities } from '../api/client'
import type { AttackPathModel, ExposureLevel, PriorityItem, PriorityParts, WeaknessType } from '../api/types'
import { Button, Card, CodeBlock, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityBadge, TableBox, Tabs, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

const TYPE_LABEL: Record<WeaknessType, string> = {
  access: 'Permissive access',
  management: 'Weak management',
  services: 'Unsafe services',
  segmentation: 'Segmentation gaps',
  hygiene: 'Hardening and visibility',
}
const EXPOSURE_LABEL: Record<ExposureLevel, string> = { internet: 'Internet', untrusted: 'Untrusted zone', internal: 'Internal only' }
const PART_MAX: Record<keyof PriorityParts, number> = { severity: 40, exploit: 25, exposure: 25, criticality: 10 }
const PART_LABEL: Record<keyof PriorityParts, string> = {
  severity: 'Severity for this device',
  exploit: 'Known exploited and ease of use',
  exposure: 'Exposure',
  criticality: 'Device criticality',
}
const CRIT_LABEL: Record<string, string> = { high: 'High', medium: 'Medium', low: 'Low' }
const PAGE = 50

type Tab = 'ranked' | 'paths'

export default function Priorities() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => getPriorities(assessmentId), [assessmentId])
  const [tab, setTab] = useState<Tab>('ranked')
  const [params, setParams] = useSearchParams()
  const byId = useMemo(() => new Map((data?.items ?? []).map((i) => [i.id, i])), [data])
  const open = byId.get(params.get('finding') ?? '')
  const setOpen = (id?: string) => {
    const next = new URLSearchParams(params)
    if (id) next.set('finding', id)
    else next.delete('finding')
    setParams(next, { replace: true })
  }

  const header = <PageHeader title="Priorities" description="Fix the weaknesses that open a way in first: permissive access, weak management, unsafe services and segmentation gaps." />
  if (loading && !data)
    return (
      <>
        {header}
        <LoadingRows rows={8} />
      </>
    )
  if (error)
    return (
      <>
        {header}
        <ErrorState error={error} onRetry={reload} />
      </>
    )
  if (!data || !data.items.length)
    return (
      <>
        {header}
        <Card>
          <EmptyState
            icon={<Target size={20} aria-hidden />}
            title="Nothing to prioritise"
            body="There are no open findings in this assessment. Upload configurations and run the assessment to see what to fix first."
            action={
              <Link to={wizardPath(assessmentId)} className="type-label inline-flex h-10 items-center bg-primary px-4 text-primary-fg">
                Go to the assessment
              </Link>
            }
          />
        </Card>
      </>
    )

  const s = data.summary
  return (
    <>
      {header}
      <dl className="mb-6 grid grid-cols-2 gap-px border border-border bg-border lg:grid-cols-4">
        <Stat label="Fix first" value={s.fixFirst} hint={`Score ${data.fixFirstThreshold} or more, of ${s.open} open`} />
        <Stat label="Reachable from the internet" value={s.internet} hint="Weaknesses an attacker on the internet can use" />
        <Stat label="Known exploited (CISA KEV)" value={s.knownExploited} hint="Vulnerabilities used in real attacks" />
        <Stat label="Attack paths" value={s.paths} hint="Ways in, from the network map" />
      </dl>

      <div className="mb-4">
        <Tabs<Tab>
          label="Priority views"
          value={tab}
          onChange={setTab}
          tabs={[
            { id: 'ranked', label: 'Ranked list', count: data.items.length },
            { id: 'paths', label: 'Attack paths', count: data.paths.length },
          ]}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_300px]">
        <div className="min-w-0">{tab === 'ranked' ? <RankedList items={data.items} onOpen={setOpen} /> : <AttackPaths paths={data.paths} byId={byId} onOpen={setOpen} />}</div>
        <HowScoreWorks method={data.method} />
      </div>

      <FindingDrawer f={open} onClose={() => setOpen()} />
    </>
  )
}

function Stat({ label, value, hint }: { label: string; value: number; hint: string }) {
  return (
    <div className="bg-surface px-4 py-4">
      <dt className="text-xs font-medium text-muted">{label}</dt>
      <dd className="num mt-1 text-3xl font-semibold text-fg">{value}</dd>
      <dd className="mt-1 text-xs text-muted">{hint}</dd>
    </div>
  )
}

function ScoreBar({ value, label }: { value: number; label: string }) {
  return (
    <div className="flex items-center gap-2">
      <span className="num w-8 shrink-0 text-right font-semibold text-fg">{value}</span>
      <div className="h-1.5 w-full min-w-12 bg-surface-2" role="img" aria-label={label}>
        <div className={clsx('h-full', value >= 70 ? 'bg-fail' : 'bg-fg/60')} style={{ width: `${value}%` }} />
      </div>
    </div>
  )
}

function ExposureTag({ e }: { e: ExposureLevel }) {
  return (
    <span className={clsx('inline-flex px-1.5 py-0.5 text-xs font-medium whitespace-nowrap', e === 'internet' ? 'bg-fail-soft text-fail' : e === 'untrusted' ? 'bg-warn-soft text-warn' : 'bg-surface-2 text-muted')}>
      {EXPOSURE_LABEL[e]}
    </span>
  )
}

function KevText({ f }: { f: PriorityItem }) {
  if (f.knownExploited === null) return <span className="text-muted">Not a CVE</span>
  if (!f.knownExploited) return <span className="text-muted">No</span>
  return <span className="font-semibold text-fail">{f.possiblyAffected ? 'Yes (version possibly affected)' : 'Yes'}</span>
}

/* ---------- Ranked list ---------- */
function RankedList({ items, onOpen }: { items: PriorityItem[]; onOpen: (id: string) => void }) {
  const [type, setType] = useState<'all' | WeaknessType>('all')
  const [exposure, setExposure] = useState<'all' | ExposureLevel>('all')
  const [shown, setShown] = useState(PAGE)
  const rows = useMemo(() => items.filter((f) => (type === 'all' || f.type === type) && (exposure === 'all' || f.exposure === exposure)), [items, type, exposure])
  const types = (Object.keys(TYPE_LABEL) as WeaknessType[]).filter((k) => items.some((i) => i.type === k))

  return (
    <Card bodyClassName="p-0">
      <div className="flex flex-wrap items-end gap-3 border-b border-border px-4 py-3">
        <Select
          label="Weakness type"
          value={type}
          onChange={(v) => {
            setType(v as typeof type)
            setShown(PAGE)
          }}
          options={[{ value: 'all', label: 'All types' }, ...types.map((k) => ({ value: k, label: TYPE_LABEL[k] }))]}
        />
        <Select
          label="Exposure"
          value={exposure}
          onChange={(v) => {
            setExposure(v as typeof exposure)
            setShown(PAGE)
          }}
          options={[{ value: 'all', label: 'Any exposure' }, ...(Object.keys(EXPOSURE_LABEL) as ExposureLevel[]).map((k) => ({ value: k, label: EXPOSURE_LABEL[k] }))]}
        />
        <p className="ml-auto text-xs text-muted" role="status">
          Showing {Math.min(shown, rows.length)} of {rows.length}
          {rows.length !== items.length && ` (${items.length} open in all)`}
        </p>
      </div>
      {rows.length === 0 ? (
        <EmptyState title="No findings match these filters" body="Try another weakness type or exposure." />
      ) : (
        <TableBox label="Findings ranked by priority score">
          <thead className="bg-surface-2">
            <tr>
              <th scope="col" className={th}>Rank</th>
              <th scope="col" className={th}>Finding</th>
              <th scope="col" className={th}>Device</th>
              <th scope="col" className={clsx(th, 'w-36')}>Score</th>
              <th scope="col" className={th}>Severity (CVSS)</th>
              <th scope="col" className={th}>Known exploited</th>
              <th scope="col" className={th}>Exposure</th>
              <th scope="col" className={clsx(th, 'text-right')}>Attack paths</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {rows.slice(0, shown).map((f) => (
              <tr key={f.id} className="hover:bg-surface-2/60">
                <td className={clsx(td, 'num text-muted')}>{f.rank}</td>
                <td className={clsx(td, 'min-w-64')}>
                  <button onClick={() => onOpen(f.id)} className="text-left font-medium text-fg underline-offset-2 hover:underline">
                    {f.title}
                  </button>
                  <div className="text-xs text-muted">
                    {TYPE_LABEL[f.type]} · <span className="font-mono">{f.checkId}</span>
                  </div>
                </td>
                <td className={clsx(td, 'font-mono text-xs')}>{f.hostname}</td>
                <td className={td}>
                  <ScoreBar value={f.score} label={`Priority score ${f.score} out of 100`} />
                </td>
                <td className={td}>
                  <span className="flex items-center gap-1.5">
                    <SeverityBadge severity={f.severity} />
                    <span className="num text-xs text-muted">{f.cvss.toFixed(1)}</span>
                  </span>
                </td>
                <td className={clsx(td, 'text-xs')}>
                  <KevText f={f} />
                </td>
                <td className={td}>
                  <ExposureTag e={f.exposure} />
                </td>
                <td className={clsx(td, 'num text-right', f.paths ? 'font-semibold text-fg' : 'text-muted')}>{f.paths || '—'}</td>
              </tr>
            ))}
          </tbody>
        </TableBox>
      )}
      {rows.length > shown && (
        <div className="border-t border-border px-4 py-3">
          <Button size="sm" onClick={() => setShown((n) => n + PAGE)}>
            Show {Math.min(PAGE, rows.length - shown)} more
          </Button>
        </div>
      )}
    </Card>
  )
}

/* ---------- Attack paths ---------- */
function AttackPaths({ paths, byId, onOpen }: { paths: AttackPathModel[]; byId: Map<string, PriorityItem>; onOpen: (id: string) => void }) {
  const counts = useMemo(() => {
    const c = new Map<string, number>()
    for (const p of paths) for (const s of p.steps) if (s.findingId) c.set(s.findingId, (c.get(s.findingId) ?? 0) + 1)
    return c
  }, [paths])
  if (!paths.length)
    return (
      <Card>
        <EmptyState
          title="No attack paths found"
          body="The configurations don't let a less-trusted network reach a more-trusted one, and no device's management or known-vulnerable service faces the internet."
        />
      </Card>
    )
  const flows = paths.filter((p) => p.kind === 'flow')
  const takeovers = paths.filter((p) => p.kind === 'takeover')
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted">
        Each path is worked out from the configurations alone: a way an attacker on a less-trusted network could reach a more-trusted one, or take control of a device. Fixing any one step breaks the
        chain. See them drawn on the <Link to="/network" className="underline">network map</Link>.
      </p>
      {flows.length > 0 && <h2 className="type-h4 text-fg">Into more-trusted networks ({flows.length})</h2>}
      {flows.map((p) => (
        <PathCard key={p.id} path={p} byId={byId} counts={counts} onOpen={onOpen} />
      ))}
      {takeovers.length > 0 && <h2 className="type-h4 pt-2 text-fg">Control of a device from the internet ({takeovers.length})</h2>}
      {takeovers.map((p) => (
        <PathCard key={p.id} path={p} byId={byId} counts={counts} onOpen={onOpen} />
      ))}
    </div>
  )
}

function PathCard({ path, byId, counts, onOpen }: { path: AttackPathModel; byId: Map<string, PriorityItem>; counts: Map<string, number>; onOpen: (id: string) => void }) {
  return (
    <Card title={path.name} actions={path.services.length ? <span className="font-mono text-xs text-muted">{path.services.join(', ')}</span> : undefined}>
      <ol className="flex flex-wrap items-stretch gap-2" aria-label={`Steps in ${path.name}`}>
        {path.steps.map((s, i) => {
          const f = s.findingId ? byId.get(s.findingId) : undefined
          const closes = s.findingId ? (counts.get(s.findingId) ?? 0) : 0
          return (
            <li key={i} className="flex items-stretch gap-2">
              <div className={clsx('flex w-full max-w-64 min-w-40 flex-col gap-1 border px-3 py-2 text-sm', s.kind === 'device' ? 'border-border-strong bg-surface' : 'border-border bg-surface-2')}>
                <span className="text-[11px] font-semibold tracking-wide text-muted uppercase">{s.kind === 'source' ? 'Starts at' : s.kind === 'target' ? 'Reaches' : 'Through'}</span>
                <span className={clsx('font-medium text-fg', s.kind === 'device' && 'font-mono text-[13px]')}>{s.label}</span>
                {f ? (
                  <>
                    <button onClick={() => onOpen(f.id)} className="text-left text-xs text-fg underline underline-offset-2">
                      {f.title}
                    </button>
                    <span className="text-xs text-muted">
                      Fixing this closes <b className="text-fg">{closes}</b> {closes === 1 ? 'path' : 'paths'}
                    </span>
                  </>
                ) : (
                  s.weakness && <span className="text-xs text-muted">{s.weakness}</span>
                )}
                {s.deviceId && s.line && (
                  <Link to={`/devices/${s.deviceId}?line=${s.line}`} className="text-xs text-muted underline">
                    Config line {s.line}
                  </Link>
                )}
              </div>
              {i < path.steps.length - 1 && <ArrowRight size={16} className="shrink-0 self-center text-muted" aria-label="then" />}
            </li>
          )
        })}
      </ol>
    </Card>
  )
}

/* ---------- Explainer ---------- */
function HowScoreWorks({ method }: { method: string[] }) {
  return (
    <Card title="How the score works" className="h-fit">
      <ul className="space-y-2 text-sm">
        {(Object.keys(PART_MAX) as (keyof PriorityParts)[]).map((k) => (
          <li key={k} className="flex justify-between gap-3">
            <span className="text-fg">{PART_LABEL[k]}</span>
            <span className="num text-muted">up to {PART_MAX[k]}</span>
          </li>
        ))}
      </ul>
      <ul className="mt-3 space-y-2 border-t border-border pt-3 text-xs text-muted">
        {method.slice(1).map((m) => (
          <li key={m}>{m}</li>
        ))}
      </ul>
    </Card>
  )
}

/* ---------- Drawer ---------- */
function FindingDrawer({ f, onClose }: { f?: PriorityItem; onClose: () => void }) {
  return (
    <Drawer
      open={!!f}
      onClose={onClose}
      title={
        f && (
          <div>
            <div className="text-xs text-muted">
              Rank {f.rank} · <span className="font-mono">{f.hostname}</span>
            </div>
            <h2 className="type-h4 text-fg">{f.title}</h2>
          </div>
        )
      }
      footer={
        <div className="flex flex-wrap justify-end gap-2">
          {f && (
            <Link to={`/findings?finding=${f.id}&status=all`} className="type-label inline-flex h-10 items-center border border-border-strong px-4 text-fg hover:bg-surface-2">
              Open in Findings
            </Link>
          )}
          <Button onClick={onClose}>Close</Button>
        </div>
      }
    >
      {f && (
        <div className="space-y-6">
          <section>
            <h3 className="mb-2 text-sm font-semibold text-fg">
              Priority score: <span className="num">{f.score}</span> / 100
            </h3>
            <dl className="space-y-3">
              {(Object.keys(PART_MAX) as (keyof PriorityParts)[]).map((k) => (
                <div key={k}>
                  <dt className="flex justify-between text-xs text-muted">
                    <span>{PART_LABEL[k]}</span>
                    <span className="num">
                      {f.parts[k]} of {PART_MAX[k]}
                    </span>
                  </dt>
                  <dd className="mt-1 h-2 bg-surface-2" role="img" aria-label={`${PART_LABEL[k]}: ${f.parts[k]} of ${PART_MAX[k]}`}>
                    <div className="h-full bg-fg/70" style={{ width: `${(f.parts[k] / PART_MAX[k]) * 100}%` }} />
                  </dd>
                </div>
              ))}
            </dl>
          </section>

          <section className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-3">
            <Fact label="Severity">
              <SeverityBadge severity={f.severity} /> <span className="num text-xs text-muted">CVSS {f.cvss.toFixed(1)}</span>
            </Fact>
            <Fact label="Known exploited">
              <KevText f={f} />
            </Fact>
            <Fact label="Ease of use">{f.ease}</Fact>
            <Fact label="Exposure">
              <ExposureTag e={f.exposure} />
            </Fact>
            <Fact label="Device criticality">{CRIT_LABEL[f.criticality] ?? f.criticality}</Fact>
            <Fact label="Attack paths">{f.paths ? `Part of ${f.paths}` : 'None found'}</Fact>
          </section>

          <section>
            <h3 className="mb-1 text-sm font-semibold text-fg">What was found</h3>
            <p className="text-sm text-muted">{f.detail}</p>
            {f.evidenceLine && (
              <Link to={`/devices/${f.deviceId}?line=${f.evidenceLine}`} className="mt-1 inline-flex items-center gap-1 text-xs text-fg underline">
                Open line {f.evidenceLine} in the configuration <ArrowRight size={12} aria-hidden />
              </Link>
            )}
            {f.cvssVector && <p className="mt-1 font-mono text-xs text-muted">{f.cvssVector}</p>}
          </section>

          <section>
            <h3 className="mb-1 flex items-center gap-1 text-sm font-semibold text-fg">
              <ChevronRight size={14} aria-hidden /> Fix: {f.fix}
            </h3>
            {f.cli && <CodeBlock code={f.cli} label="Commands" />}
            <p className="mt-2 text-xs text-muted">Test in a change window, then upload the updated config and run the assessment to confirm the finding is gone.</p>
          </section>
        </div>
      )}
    </Drawer>
  )
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="border border-border px-3 py-2">
      <div className="text-xs text-muted">{label}</div>
      <div className="mt-1 flex flex-wrap items-center gap-1 text-fg">{children}</div>
    </div>
  )
}
