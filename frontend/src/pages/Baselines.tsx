import clsx from 'clsx'
import { Download, FileUp, Layers, Plus, Trash2, Upload } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  baselineDeviationsUrl,
  baselineExportUrl,
  createBaseline,
  deleteBaseline,
  getAssessmentBaselines,
  getBaseline,
  importBaseline,
  listBaselines,
  suggestBaseline,
  updateBaseline,
} from '../api/client'
import type { AssessmentBaselines, BaselineDetail, BaselineDeviation, BaselineInput, BaselineRule, BaselineSummary } from '../api/types'
import { Button, Card, CodeBlock, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, TableBox, Tabs, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { useAsync } from '../lib/useAsync'

type Tab = 'baselines' | 'deviations'
type DraftKind = BaselineRule['kind'] | 'ignore'
interface Draft {
  key: number
  kind: DraftKind
  pattern: string
  scope: string
  regex: boolean
  op: 'le' | 'ge' | 'eq'
  value: number
  zeroUnlimited: boolean
  line?: number
  reason?: string
}

const inputCls = 'h-9 w-full min-w-0 border border-border-strong bg-surface px-2.5 text-sm text-fg'
const labelCls = 'flex flex-col gap-1 text-xs font-semibold text-muted'
const PLATFORMS = ['IOS', 'IOS XE', 'NX-OS', 'ASA', 'FortiOS', 'Junos OS', 'PAN-OS']
const ROLES = ['firewall', 'router', 'switch', 'wireless'] as const
const KIND_LABEL: Record<DraftKind, string> = { required: 'Required', forbidden: 'Forbidden', value: 'Value rule', ignore: 'Ignore' }
const OP_LABEL = { le: 'at most', ge: 'at least', eq: 'exactly' } as const
const DEV_LABEL: Record<BaselineDeviation['kind'], string> = { missing: 'Required line missing', forbidden: 'Forbidden line present', value: 'Value outside the rule' }

export default function Baselines() {
  const [tab, setTab] = useState<Tab>('baselines')
  const { can } = useAuth()
  const list = useAsync(() => listBaselines(), [])
  const [editing, setEditing] = useState<string | 'new' | undefined>()
  const [notice, setNotice] = useState<string>()
  const importer = useRef<HTMLInputElement>(null)

  return (
    <>
      <PageHeader
        title="Hardening baselines"
        description="Turn your organisation's approved (golden) configuration into rules, and test every device against it in each assessment run."
        actions={
          can('auditor') && (
            <>
              <Button onClick={() => importer.current?.click()}>
                <Upload size={16} aria-hidden /> Import baseline
              </Button>
              <Button variant="primary" onClick={() => setEditing('new')}>
                <Plus size={16} aria-hidden /> New from golden config
              </Button>
              <input
                ref={importer}
                type="file"
                accept=".json,application/json"
                className="sr-only"
                tabIndex={-1}
                aria-label="Choose a baseline file to import"
                onChange={async (e) => {
                  const f = e.target.files?.[0]
                  e.target.value = ''
                  if (!f) return
                  try {
                    const b = await importBaseline(f)
                    setNotice(`Imported "${b.name}" with ${b.rules.length} rules.`)
                    list.reload()
                  } catch (err) {
                    setNotice(err instanceof Error ? err.message : String(err))
                  }
                }}
              />
            </>
          )
        }
      />
      {notice && (
        <div role="status" className="mb-6 flex items-start justify-between gap-3 border border-border bg-surface-2 px-4 py-3 text-sm text-fg">
          <p>{notice}</p>
          <button className="text-xs text-muted underline" onClick={() => setNotice(undefined)}>
            Dismiss
          </button>
        </div>
      )}
      <div className="mb-4">
        <Tabs<Tab>
          label="Baseline views"
          value={tab}
          onChange={setTab}
          tabs={[
            { id: 'baselines', label: 'Baselines', count: list.data?.length },
            { id: 'deviations', label: 'Deviations in this assessment' },
          ]}
        />
      </div>
      {tab === 'baselines' ? (
        list.loading && !list.data ? (
          <LoadingRows rows={4} />
        ) : list.error ? (
          <ErrorState error={list.error} onRetry={list.reload} />
        ) : (
          <Library baselines={list.data ?? []} onOpen={setEditing} canEdit={can('auditor')} onNew={() => setEditing('new')} />
        )
      ) : (
        <Deviations />
      )}
      <BaselineDrawer
        target={editing}
        canEdit={can('auditor')}
        canDelete={can('admin')}
        onClose={() => setEditing(undefined)}
        onSaved={(msg) => {
          setEditing(undefined)
          setNotice(msg)
          list.reload()
        }}
      />
    </>
  )
}

/* ---------- library ---------- */
function Library({ baselines, onOpen, canEdit, onNew }: { baselines: BaselineSummary[]; onOpen: (id: string) => void; canEdit: boolean; onNew: () => void }) {
  if (!baselines.length)
    return (
      <Card>
        <EmptyState
          icon={<Layers size={20} aria-hidden />}
          title="No baselines yet"
          body="Upload a configuration your organisation has approved for a platform. ABH2 proposes a rule for each line; you choose which lines are required, forbidden or limited to a value. Devices on that platform are then checked against it in every run."
          action={canEdit ? <Button variant="primary" onClick={onNew}>New from golden config</Button> : undefined}
        />
      </Card>
    )
  return (
    <Card bodyClassName="p-0">
      <TableBox label="Baselines">
        <thead className="bg-surface-2">
          <tr>
            <th scope="col" className={th}>Baseline</th>
            <th scope="col" className={th}>Platform</th>
            <th scope="col" className={th}>Applies to</th>
            <th scope="col" className={clsx(th, 'text-right')}>Rules</th>
            <th scope="col" className={th}>Source</th>
            <th scope="col" className={th}>Updated</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {baselines.map((b) => (
            <tr key={b.id} className="hover:bg-surface-2/60">
              <td className={clsx(td, 'min-w-56')}>
                <button onClick={() => onOpen(b.id)} className="text-left font-medium text-fg underline-offset-2 hover:underline">
                  {b.name}
                </button>
                <div className="text-xs text-muted">
                  Version {b.version}
                  {!b.enabled && ' · turned off'}
                </div>
              </td>
              <td className={td}>{b.platform}</td>
              <td className={clsx(td, 'text-xs text-muted')}>
                {b.roles.length ? b.roles.join(', ') : 'All roles'} · <span className="font-mono">{b.hostnamePattern}</span>
              </td>
              <td className={clsx(td, 'num text-right text-xs')}>
                {b.ruleCounts.required} required · {b.ruleCounts.forbidden} forbidden · {b.ruleCounts.value} value
              </td>
              <td className={clsx(td, 'text-xs')}>{b.source === 'golden' ? 'Golden config' : 'Imported'}</td>
              <td className={clsx(td, 'text-xs whitespace-nowrap text-muted')}>
                {new Date(b.updatedAt).toLocaleDateString()}
                {b.createdBy && <span className="block">by {b.createdBy}</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </TableBox>
    </Card>
  )
}

/* ---------- create / edit ---------- */
let seq = 0
const toDraft = (r: BaselineRule): Draft => ({
  key: ++seq,
  kind: r.kind,
  pattern: r.pattern,
  scope: r.scope ?? '',
  regex: !!r.regex,
  op: r.op ?? 'le',
  value: r.value ?? 0,
  zeroUnlimited: !!r.zeroUnlimited,
})
const toRule = (d: Draft): BaselineRule =>
  d.kind === 'value'
    ? { kind: 'value', pattern: d.pattern.trim(), scope: d.scope.trim(), regex: d.regex, op: d.op, value: d.value, zeroUnlimited: d.zeroUnlimited }
    : { kind: d.kind as BaselineRule['kind'], pattern: d.pattern.trim(), scope: d.scope.trim(), regex: d.regex }

function BaselineDrawer({ target, canEdit, canDelete, onClose, onSaved }: { target?: string; canEdit: boolean; canDelete: boolean; onClose: () => void; onSaved: (msg: string) => void }) {
  return (
    <Drawer open={!!target} onClose={onClose} title={<h2 className="type-h4 text-fg">{target === 'new' ? 'New baseline from a golden configuration' : 'Baseline'}</h2>}>
      {target && <Editor key={target} id={target === 'new' ? undefined : target} canEdit={canEdit} canDelete={canDelete} onSaved={onSaved} onClose={onClose} />}
    </Drawer>
  )
}

function Editor({ id, canEdit, canDelete, onSaved, onClose }: { id?: string; canEdit: boolean; canDelete: boolean; onSaved: (msg: string) => void; onClose: () => void }) {
  const existing = useAsync<BaselineDetail | undefined>(() => (id ? getBaseline(id) : Promise.resolve(undefined)), [id])
  const [form, setForm] = useState<Omit<BaselineInput, 'rules'>>()
  const [drafts, setDrafts] = useState<Draft[]>()
  const [hideIgnored, setHideIgnored] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const picker = useRef<HTMLInputElement>(null)

  // Load an existing baseline into the form once.
  if (id && existing.data && !form) {
    const b = existing.data
    setForm({ name: b.name, description: b.description, platform: b.platform, roles: b.roles, hostnamePattern: b.hostnamePattern, enabled: b.enabled })
    setDrafts(b.rules.map(toDraft))
  }

  const readGolden = async (f?: File) => {
    if (!f) return
    setBusy(true)
    setError(undefined)
    try {
      const s = await suggestBaseline(f)
      setForm({ name: `Golden ${s.platform} – ${s.hostname}`, description: `Made from ${s.fileName}.`, platform: s.platform, roles: [s.role], hostnamePattern: '*', enabled: true })
      setDrafts(
        s.lines.map((l) => ({
          key: ++seq,
          kind: l.kind,
          pattern: l.pattern ?? l.text,
          scope: l.scope,
          regex: false,
          op: l.op ?? 'le',
          value: l.value ?? 0,
          zeroUnlimited: !!l.zeroUnlimited,
          line: l.line,
          reason: l.reason,
        })),
      )
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const save = async () => {
    if (!form || !drafts) return
    const rules = drafts.filter((d) => d.kind !== 'ignore' && d.pattern.trim()).map(toRule)
    if (!rules.length) return setError('Keep at least one rule (not ignored).')
    setBusy(true)
    setError(undefined)
    try {
      const b = id ? await updateBaseline(id, { ...form, rules }) : await createBaseline({ ...form, rules })
      onSaved(`${id ? 'Saved' : 'Created'} "${b.name}" (version ${b.version}, ${b.rules.length} rules). Devices are checked against it in the next assessment run; the Deviations tab shows results now.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    if (!id || !existing.data || !window.confirm(`Delete the baseline "${existing.data.name}"? Its deviations disappear from the next run.`)) return
    try {
      await deleteBaseline(id)
      onSaved(`Deleted "${existing.data.name}".`)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  if (id && existing.loading && !existing.data) return <LoadingRows rows={6} />
  if (id && existing.error) return <ErrorState error={existing.error} onRetry={existing.reload} />

  if (!form || !drafts)
    return (
      <div className="space-y-4">
        <p className="text-sm text-muted">
          Choose a configuration your organisation has approved for one platform. ABH2 reads it and proposes a rule for each line; names, addresses, descriptions, interface
          settings and anything holding a secret are proposed as “ignore”. Secrets are never stored in a baseline.
        </p>
        <Button variant="primary" disabled={busy} onClick={() => picker.current?.click()}>
          <FileUp size={16} aria-hidden /> {busy ? 'Reading…' : 'Choose golden configuration'}
        </Button>
        <input ref={picker} type="file" className="sr-only" tabIndex={-1} aria-label="Choose a golden configuration file" onChange={(e) => void readGolden(e.target.files?.[0])} />
        {error && (
          <p role="alert" className="text-sm text-fail">
            {error}
          </p>
        )}
      </div>
    )

  const shown = drafts.filter((d) => !(hideIgnored && d.kind === 'ignore'))
  const counts = drafts.reduce<Record<DraftKind, number>>((c, d) => ({ ...c, [d.kind]: c[d.kind] + 1 }), { required: 0, forbidden: 0, value: 0, ignore: 0 })
  const set = (key: number, p: Partial<Draft>) => setDrafts((ds) => ds?.map((d) => (d.key === key ? { ...d, ...p } : d)))
  const ro = !canEdit

  return (
    <div className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-2">
        <label className={clsx(labelCls, 'sm:col-span-2')}>
          Name
          <input className={inputCls} value={form.name} disabled={ro} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </label>
        <label className={labelCls}>
          Platform
          <input className={inputCls} list="baseline-platforms" value={form.platform} disabled={ro} onChange={(e) => setForm({ ...form, platform: e.target.value })} />
          <datalist id="baseline-platforms">
            {PLATFORMS.map((p) => (
              <option key={p} value={p} />
            ))}
          </datalist>
        </label>
        <label className={labelCls}>
          Hostnames it applies to
          <input className={clsx(inputCls, 'font-mono')} value={form.hostnamePattern} disabled={ro} onChange={(e) => setForm({ ...form, hostnamePattern: e.target.value })} placeholder="* or e.g. br-*" />
        </label>
        <fieldset className="sm:col-span-2">
          <legend className="text-xs font-semibold text-muted">Device roles (none ticked = all)</legend>
          <div className="mt-1 flex flex-wrap gap-4">
            {ROLES.map((r) => (
              <label key={r} className="flex items-center gap-2 text-sm text-fg capitalize">
                <input
                  type="checkbox"
                  disabled={ro}
                  checked={form.roles.includes(r)}
                  onChange={(e) => setForm({ ...form, roles: e.target.checked ? [...form.roles, r] : form.roles.filter((x) => x !== r) })}
                />
                {r}
              </label>
            ))}
            <label className="ml-auto flex items-center gap-2 text-sm text-fg">
              <input type="checkbox" disabled={ro} checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Check devices against it
            </label>
          </div>
        </fieldset>
      </div>

      <section>
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-fg">
            Rules <span className="font-normal text-muted">({counts.required} required · {counts.forbidden} forbidden · {counts.value} value{counts.ignore ? ` · ${counts.ignore} ignored` : ''})</span>
          </h3>
          <div className="flex items-center gap-3">
            {counts.ignore > 0 && (
              <label className="flex items-center gap-2 text-xs text-muted">
                <input type="checkbox" checked={hideIgnored} onChange={(e) => setHideIgnored(e.target.checked)} /> Hide ignored lines
              </label>
            )}
            {canEdit && (
              <Button size="sm" onClick={() => setDrafts((ds) => [...(ds ?? []), { key: ++seq, kind: 'required', pattern: '', scope: '', regex: false, op: 'le', value: 0, zeroUnlimited: false }])}>
                <Plus size={14} aria-hidden /> Add rule
              </Button>
            )}
          </div>
        </div>
        <p className="mb-2 text-xs text-muted">
          A <b>scope</b> such as <span className="font-mono">line vty</span> applies the rule inside every block that starts with it. In a value rule, write <span className="font-mono">{'{n}'}</span> where the number goes.
        </p>
        <ul className="max-h-[52vh] divide-y divide-border overflow-y-auto border border-border">
          {shown.map((d) => (
            <li key={d.key} className={clsx('grid gap-2 px-2 py-2 sm:grid-cols-[120px_minmax(0,1fr)]', d.kind === 'ignore' && 'opacity-60')}>
              <select aria-label="Rule type" disabled={ro} value={d.kind} onChange={(e) => set(d.key, { kind: e.target.value as DraftKind })} className="h-8 border border-border-strong bg-surface px-1.5 text-xs text-fg">
                {(Object.keys(KIND_LABEL) as DraftKind[]).map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABEL[k]}
                  </option>
                ))}
              </select>
              <div className="min-w-0 space-y-1.5">
                <div className="flex gap-2">
                  {d.scope && <span className="shrink-0 self-center bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-muted">{d.scope}</span>}
                  <input aria-label="Configuration line" disabled={ro} value={d.pattern} onChange={(e) => set(d.key, { pattern: e.target.value })} className="h-8 min-w-0 flex-1 border border-border-strong bg-surface px-2 font-mono text-xs text-fg" />
                  {canEdit && (
                    <button type="button" className="shrink-0 p-1 text-muted hover:text-fail" aria-label="Remove rule" onClick={() => setDrafts((ds) => ds?.filter((x) => x.key !== d.key))}>
                      <Trash2 size={14} aria-hidden />
                    </button>
                  )}
                </div>
                {d.kind !== 'ignore' && (
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                    <label className="flex items-center gap-1">
                      Scope
                      <input disabled={ro} value={d.scope} onChange={(e) => set(d.key, { scope: e.target.value })} placeholder="whole config" className="h-7 w-36 border border-border-strong bg-surface px-1.5 font-mono text-xs text-fg" />
                    </label>
                    {d.kind === 'value' && (
                      <>
                        <label className="flex items-center gap-1">
                          n is
                          <select disabled={ro} value={d.op} onChange={(e) => set(d.key, { op: e.target.value as Draft['op'] })} className="h-7 border border-border-strong bg-surface px-1 text-xs text-fg">
                            {(Object.keys(OP_LABEL) as Draft['op'][]).map((o) => (
                              <option key={o} value={o}>
                                {OP_LABEL[o]}
                              </option>
                            ))}
                          </select>
                        </label>
                        <input aria-label="Allowed value" type="number" min={0} disabled={ro} value={d.value} onChange={(e) => set(d.key, { value: Number(e.target.value) })} className="num h-7 w-20 border border-border-strong bg-surface px-1.5 text-right text-xs text-fg" />
                        <label className="flex items-center gap-1">
                          <input type="checkbox" disabled={ro} checked={d.zeroUnlimited} onChange={(e) => set(d.key, { zeroUnlimited: e.target.checked })} /> 0 means no limit
                        </label>
                      </>
                    )}
                    <label className="flex items-center gap-1">
                      <input type="checkbox" disabled={ro} checked={d.regex} onChange={(e) => set(d.key, { regex: e.target.checked })} /> Regular expression
                    </label>
                  </div>
                )}
                {d.kind === 'ignore' && d.reason && <p className="text-xs text-muted">{d.reason}</p>}
              </div>
            </li>
          ))}
        </ul>
      </section>

      {error && (
        <p role="alert" className="text-sm text-fail">
          {error}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
        {canEdit && (
          <Button variant="primary" disabled={busy} onClick={() => void save()}>
            {busy ? 'Saving…' : id ? 'Save as a new version' : 'Create baseline'}
          </Button>
        )}
        {id && (
          <a href={baselineExportUrl(id)} download className="type-label inline-flex h-10 items-center gap-2 border border-border-strong px-4 text-fg hover:bg-surface-2">
            <Download size={16} aria-hidden /> Export
          </a>
        )}
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
        {id && canDelete && (
          <Button variant="ghost" className="ml-auto text-fail" onClick={() => void remove()}>
            Delete
          </Button>
        )}
      </div>
    </div>
  )
}

/* ---------- deviations ---------- */
function ScoreBar({ pct }: { pct: number }) {
  return (
    <div className="h-1.5 w-full bg-surface-2" role="img" aria-label={`${pct}% of the baseline met`}>
      <div className={clsx('h-full', pct >= 90 ? 'bg-ok' : pct >= 70 ? 'bg-fg/60' : 'bg-fail')} style={{ width: `${pct}%` }} />
    </div>
  )
}

function Deviations() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => getAssessmentBaselines(assessmentId), [assessmentId])
  const [picked, setPicked] = useState<string>()
  const covered = useMemo(() => (data?.devices ?? []).filter((d) => d.baselines.length).sort((a, b) => worst(a) - worst(b)), [data])
  if (loading && !data) return <LoadingRows rows={5} />
  if (error) return <ErrorState error={error} onRetry={reload} />
  if (!data?.devices.length) return <Card><EmptyState title="No devices in this assessment" body="Upload configurations to compare them with your baselines." /></Card>
  if (!covered.length)
    return (
      <Card>
        <EmptyState
          icon={<Layers size={20} aria-hidden />}
          title="No baseline covers these devices"
          body={`This assessment has ${data.devices.length} device${data.devices.length === 1 ? '' : 's'} (${[...new Set(data.devices.map((d) => d.os))].join(', ')}). Create a baseline for one of these platforms to see deviations.`}
        />
      </Card>
    )
  const current = covered.find((d) => d.deviceId === picked) ?? covered[0]
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted">
          {data.covered} of {data.devices.length} devices have a baseline · {data.pct ?? 0}% of baseline rules met · {data.deviations} deviation{data.deviations === 1 ? '' : 's'}
          {data.uncovered > 0 && ` · ${data.uncovered} device${data.uncovered === 1 ? '' : 's'} without a baseline for their platform`}
        </p>
        <a href={baselineDeviationsUrl(assessmentId)} download className="type-label inline-flex h-9 items-center gap-2 border border-border-strong px-3 text-[13px] text-fg hover:bg-surface-2">
          <Download size={14} aria-hidden /> Export evidence (CSV)
        </a>
      </div>
      <div className="grid gap-4 lg:grid-cols-[300px_minmax(0,1fr)]">
        <Card title="Devices" bodyClassName="p-0">
          <ul className="divide-y divide-border">
            {covered.map((d) => {
              const pct = worst(d)
              const n = d.baselines.reduce((s, b) => s + b.deviations.length, 0)
              return (
                <li key={d.deviceId}>
                  <button onClick={() => setPicked(d.deviceId)} className={clsx('w-full px-4 py-3 text-left hover:bg-surface-2', current.deviceId === d.deviceId && 'bg-surface-2 shadow-[inset_3px_0_0_var(--fg)]')} aria-pressed={current.deviceId === d.deviceId}>
                    <span className="flex justify-between gap-2 text-sm">
                      <span className="font-mono text-fg">{d.hostname}</span>
                      <span className="num font-semibold text-fg">{pct}%</span>
                    </span>
                    <span className="mt-1.5 block">
                      <ScoreBar pct={pct} />
                    </span>
                    <span className="mt-1 block text-xs text-muted">
                      {n} deviation{n === 1 ? '' : 's'} · {d.os}
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
        </Card>
        <div className="min-w-0 space-y-4">
          {current.baselines.map((b) => (
            <Card key={b.id} title={`${current.hostname} against ${b.name}`} actions={<span className="num text-sm text-muted">{b.met} of {b.total} met · version {b.version}</span>}>
              {b.deviations.length === 0 ? (
                <p className="text-sm text-ok">Meets every rule in this baseline.</p>
              ) : (
                <ul className="space-y-4">
                  {b.deviations.map((x, i) => (
                    <li key={i} className="border border-border p-3">
                      <div className="flex flex-wrap items-center gap-2 text-sm">
                        <span className="bg-fail-soft px-1.5 py-0.5 text-xs font-semibold text-fail">{DEV_LABEL[x.kind]}</span>
                        {x.scope && <span className="font-mono text-xs text-muted">{x.scope}</span>}
                        {x.line && (
                          <Link to={`/devices/${current.deviceId}?line=${x.line}`} className="ml-auto text-xs text-muted underline">
                            Line {x.line}
                          </Link>
                        )}
                      </div>
                      <dl className="mt-2 grid gap-1 text-sm sm:grid-cols-[90px_1fr]">
                        <dt className="text-muted">Expected</dt>
                        <dd className="font-mono text-xs text-fg">{x.expected}</dd>
                        <dt className="text-muted">Found</dt>
                        <dd className="font-mono text-xs text-fg">{x.found}</dd>
                      </dl>
                      <div className="mt-2">
                        <CodeBlock code={x.fix} label="Suggested fix" />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          ))}
        </div>
      </div>
    </div>
  )
}

const worst = (d: AssessmentBaselines['devices'][number]) => Math.min(...d.baselines.map((b) => b.pct))
