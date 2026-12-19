import clsx from 'clsx'
import { Copy, Download, FlaskConical, Plus, Search, Trash2, Upload } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import {
  checkPackUrl,
  createCustomCheck,
  deleteCustomCheck,
  getCustomCheck,
  importCheckPack,
  listCatalog,
  listControls,
  listDevices,
  testCheck,
  updateCustomCheck,
} from '../api/client'
import type { CatalogCheck, CheckCondition, CheckTestResult, ConditionKind, CustomCheckInput, Severity } from '../api/types'
import { Button, Card, CodeBlock, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityBadge, TableBox, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { useAsync } from '../lib/useAsync'

const inputCls = 'h-9 w-full min-w-0 border border-border-strong bg-surface px-2.5 text-sm text-fg disabled:opacity-60'
const labelCls = 'flex flex-col gap-1 text-xs font-semibold text-muted'
const SOURCE_LABEL = { abh2: 'ABH2', advisory: 'Known vulnerability', custom: 'Custom' } as const
const KIND_LABEL: Record<ConditionKind, string> = {
  contains: 'Must contain the line',
  not_contains: 'Must not contain the line',
  regex: 'Must match the pattern',
  not_regex: 'Must not match the pattern',
  value: 'Number in the line must be',
}
const PLATFORMS = ['IOS', 'IOS XE', 'NX-OS', 'ASA', 'FortiOS', 'Junos OS', 'PAN-OS']
const ROLES = ['firewall', 'router', 'switch', 'wireless'] as const
const SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const PAGE = 60

const blank = (): CustomCheckInput => ({
  title: '',
  description: '',
  impact: '',
  fix: '',
  cli: '',
  severity: 'medium',
  vector: '',
  platforms: [],
  roles: [],
  scope: '',
  conditions: [{ kind: 'contains', pattern: '' }],
  compliance: [],
  enabled: true,
})

export default function CheckBuilder() {
  const { can } = useAuth()
  const cat = useAsync(() => listCatalog(), [])
  const [q, setQ] = useState('')
  const [source, setSource] = useState('all')
  const [sev, setSev] = useState('all')
  const [shown, setShown] = useState(PAGE)
  const [editing, setEditing] = useState<{ id?: string; draft?: CustomCheckInput }>()
  const [msg, setMsg] = useState<string>()
  const fileRef = useRef<HTMLInputElement>(null)

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return (cat.data ?? [])
      .filter((c) => (source === 'all' || c.source === source) && (sev === 'all' || c.severity === sev) && (!needle || `${c.id} ${c.title} ${c.category}`.toLowerCase().includes(needle)))
      .sort((a, b) => Number(b.source === 'custom') - Number(a.source === 'custom') || a.id.localeCompare(b.id))
  }, [cat.data, q, source, sev])
  const customCount = (cat.data ?? []).filter((c) => c.source === 'custom').length

  return (
    <>
      <PageHeader
        title="Check builder"
        description="Write your own checks without code, test them on a configuration, and share them as a check pack. They run in every assessment like the built-in checks."
        actions={
          <>
            {can('auditor') && (
              <Button onClick={() => fileRef.current?.click()}>
                <Upload size={16} aria-hidden /> Import pack
              </Button>
            )}
            <a href={checkPackUrl} download className="type-label inline-flex h-10 items-center gap-2 border border-border-strong bg-surface px-4 text-fg hover:bg-surface-2">
              <Download size={16} aria-hidden /> Export pack
            </a>
            {can('auditor') && (
              <Button variant="primary" onClick={() => setEditing({ draft: blank() })}>
                <Plus size={16} aria-hidden /> New check
              </Button>
            )}
            <input
              ref={fileRef}
              type="file"
              accept=".json,application/json"
              className="sr-only"
              tabIndex={-1}
              aria-label="Choose a check pack to import"
              onChange={async (e) => {
                const f = e.target.files?.[0]
                e.target.value = ''
                if (!f) return
                try {
                  const r = await importCheckPack(f)
                  setMsg(`Imported ${r.added.length} check${r.added.length === 1 ? '' : 's'}${r.skipped.length ? `; skipped ${r.skipped.length}: ${r.skipped.join(' ')}` : ''}.`)
                  cat.reload()
                } catch (err) {
                  setMsg(err instanceof Error ? err.message : String(err))
                }
              }}
            />
          </>
        }
      />
      {msg && (
        <div role="status" className="mb-6 flex items-start justify-between gap-3 border border-border bg-surface-2 px-4 py-3 text-sm text-fg">
          <p>{msg}</p>
          <button className="text-xs text-muted underline" onClick={() => setMsg(undefined)}>
            Dismiss
          </button>
        </div>
      )}
      {cat.loading && !cat.data ? (
        <LoadingRows rows={8} />
      ) : cat.error ? (
        <ErrorState error={cat.error} onRetry={cat.reload} />
      ) : (
        <Card bodyClassName="p-0">
          <div className="flex flex-wrap items-end gap-3 border-b border-border px-4 py-3">
            <label className={clsx(labelCls, 'min-w-56 flex-1')}>
              Search
              <span className="relative">
                <Search size={14} className="absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden />
                <input className={clsx(inputCls, 'pl-8')} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Check ID, title or category" />
              </span>
            </label>
            <Select label="Source" value={source} onChange={setSource} options={[{ value: 'all', label: 'All' }, { value: 'custom', label: `Custom (${customCount})` }, { value: 'abh2', label: 'ABH2' }, { value: 'advisory', label: 'Known vulnerabilities' }]} />
            <Select label="Severity" value={sev} onChange={setSev} options={[{ value: 'all', label: 'All' }, ...SEVS.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))]} />
            <p className="ml-auto text-xs text-muted" role="status">
              {rows.length} checks
            </p>
          </div>
          {rows.length === 0 ? (
            <EmptyState title="No checks match" body="Try another search or filter." />
          ) : (
            <TableBox label="Checks">
              <thead className="bg-surface-2">
                <tr>
                  <th scope="col" className={th}>Check</th>
                  <th scope="col" className={th}>Platforms</th>
                  <th scope="col" className={th}>Severity</th>
                  <th scope="col" className={th}>Frameworks</th>
                  <th scope="col" className={th}>Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {rows.slice(0, shown).map((c) => (
                  <CheckRow key={c.id} c={c} onOpen={() => setEditing({ id: c.id })} />
                ))}
              </tbody>
            </TableBox>
          )}
          {rows.length > shown && (
            <div className="border-t border-border px-4 py-3">
              <Button size="sm" onClick={() => setShown((n) => n + PAGE)}>
                Show more
              </Button>
            </div>
          )}
        </Card>
      )}
      <Drawer
        open={!!editing}
        onClose={() => setEditing(undefined)}
        title={<h2 className="type-h4 text-fg">{editing?.id ? editing.id : 'New check'}</h2>}
      >
        {editing && (
          <CheckEditor
            key={editing.id ?? 'new'}
            id={editing.id}
            draft={editing.draft}
            catalog={cat.data ?? []}
            canEdit={can('auditor')}
            canDelete={can('admin')}
            onDone={(text, reopen) => {
              setMsg(text)
              cat.reload()
              setEditing(reopen)
            }}
          />
        )}
      </Drawer>
    </>
  )
}

function CheckRow({ c, onOpen }: { c: CatalogCheck; onOpen: () => void }) {
  return (
    <tr className={clsx('hover:bg-surface-2/60', !c.enabled && 'opacity-60')}>
      <td className={clsx(td, 'min-w-64')}>
        <button onClick={onOpen} className="text-left font-medium text-fg underline-offset-2 hover:underline">
          {c.title}
        </button>
        <div className="font-mono text-xs text-muted">
          {c.id} · {c.category}
          {!c.enabled && ' · turned off'}
        </div>
      </td>
      <td className={clsx(td, 'text-xs text-muted')}>{c.platforms.length ? c.platforms.join(', ') : 'All'}</td>
      <td className={td}>
        <span className="flex items-center gap-1.5">
          <SeverityBadge severity={c.severity} />
          <span className="num text-xs text-muted">{c.cvss.toFixed(1)}</span>
        </span>
      </td>
      <td className={clsx(td, 'max-w-60 text-xs text-muted')}>{c.frameworks.join(', ') || '—'}</td>
      <td className={clsx(td, 'text-xs')}>{SOURCE_LABEL[c.source]}</td>
    </tr>
  )
}

/* ---------- editor ---------- */
function CheckEditor({
  id,
  draft,
  catalog,
  canEdit,
  canDelete,
  onDone,
}: {
  id?: string
  draft?: CustomCheckInput
  catalog: CatalogCheck[]
  canEdit: boolean
  canDelete: boolean
  onDone: (msg: string, reopen?: { id?: string; draft?: CustomCheckInput }) => void
}) {
  const isCustom = !id || id.startsWith('CUS-')
  const existing = useAsync(() => (id && isCustom ? getCustomCheck(id) : Promise.resolve(undefined)), [id])
  const [form, setForm] = useState<CustomCheckInput | undefined>(draft)
  const [err, setErr] = useState<string>()
  const [busy, setBusy] = useState(false)
  if (!form && existing.data) setForm({ ...existing.data, severity: existing.data.chosenSeverity })

  if (id && !isCustom) {
    const c = catalog.find((x) => x.id === id)
    if (!c) return null
    return (
      <div className="space-y-4">
        <p className="text-sm text-muted">This is a built-in check from {c.source === 'advisory' ? 'the bundled vulnerability advisories' : 'ABH2'}. It can't be edited, but you can start a custom check from it.</p>
        <dl className="grid grid-cols-[110px_1fr] gap-2 text-sm">
          <dt className="text-muted">Title</dt>
          <dd className="text-fg">{c.title}</dd>
          <dt className="text-muted">Severity</dt>
          <dd>
            <SeverityBadge severity={c.severity} /> <span className="num text-xs text-muted">CVSS {c.cvss.toFixed(1)}</span>
          </dd>
          <dt className="text-muted">Category</dt>
          <dd className="text-fg">{c.category}</dd>
          <dt className="text-muted">Platforms</dt>
          <dd className="text-fg">{c.platforms.join(', ') || 'All'}</dd>
          <dt className="text-muted">Frameworks</dt>
          <dd className="text-fg">{c.frameworks.join(', ') || '—'}</dd>
        </dl>
        {canEdit && (
          <Button onClick={() => onDone('', { draft: { ...blank(), title: `${c.title} (our standard)`, severity: c.severity, platforms: c.platforms } })}>
            <Copy size={14} aria-hidden /> Start a custom check from this
          </Button>
        )}
      </div>
    )
  }
  if (id && existing.loading && !existing.data) return <LoadingRows rows={6} />
  if (id && existing.error) return <ErrorState error={existing.error} onRetry={existing.reload} />
  if (!form) return null

  const up = <K extends keyof CustomCheckInput>(k: K, v: CustomCheckInput[K]) => setForm({ ...form, [k]: v })
  const ro = !canEdit
  const save = async () => {
    setBusy(true)
    setErr(undefined)
    try {
      const saved = id ? await updateCustomCheck(id, form) : await createCustomCheck(form)
      onDone(`${id ? 'Saved' : 'Created'} ${saved.id} (version ${saved.version}). It runs on matching devices in the next assessment run.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  const remove = async () => {
    if (!id || !window.confirm(`Delete ${id}? Its findings are removed from every assessment.`)) return
    try {
      await deleteCustomCheck(id)
      onDone(`Deleted ${id}.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <div className="space-y-5">
      <label className={labelCls}>
        Title
        <input className={inputCls} disabled={ro} value={form.title} onChange={(e) => up('title', e.target.value)} placeholder="e.g. No SNMP v1/v2c communities" />
      </label>
      <label className={labelCls}>
        What it checks and why
        <textarea className={clsx(inputCls, 'h-20 py-2')} disabled={ro} value={form.description} onChange={(e) => up('description', e.target.value)} />
      </label>

      <fieldset className="space-y-2">
        <legend className="text-xs font-semibold text-muted">Where it runs</legend>
        <div className="flex flex-wrap gap-x-4 gap-y-1.5">
          {PLATFORMS.map((p) => (
            <label key={p} className="flex items-center gap-2 text-sm text-fg">
              <input type="checkbox" disabled={ro} checked={form.platforms.includes(p)} onChange={(e) => up('platforms', e.target.checked ? [...form.platforms, p] : form.platforms.filter((x) => x !== p))} /> {p}
            </label>
          ))}
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1.5">
          {ROLES.map((r) => (
            <label key={r} className="flex items-center gap-2 text-sm text-fg capitalize">
              <input type="checkbox" disabled={ro} checked={form.roles.includes(r)} onChange={(e) => up('roles', e.target.checked ? [...form.roles, r] : form.roles.filter((x) => x !== r))} /> {r}
            </label>
          ))}
        </div>
        <p className="text-xs text-muted">Nothing ticked means every platform or every role.</p>
        <label className={labelCls}>
          Look inside every block starting with (optional)
          <input className={clsx(inputCls, 'font-mono')} disabled={ro} value={form.scope} onChange={(e) => up('scope', e.target.value)} placeholder="e.g. line vty  (blank = the whole configuration)" />
        </label>
      </fieldset>

      <Conditions value={form.conditions} onChange={(c) => up('conditions', c)} readOnly={ro} />

      <div className="grid gap-3 sm:grid-cols-2">
        <Select label="Severity" value={form.severity} onChange={(v) => up('severity', v as Severity)} options={SEVS.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))} />
        <label className={labelCls}>
          Or a CVSS v3.1 vector (sets the severity)
          <input className={clsx(inputCls, 'font-mono text-xs')} disabled={ro} value={form.vector} onChange={(e) => up('vector', e.target.value.trim())} placeholder="CVSS:3.1/AV:N/AC:L/…" />
        </label>
      </div>
      <label className={labelCls}>
        How to fix it
        <textarea className={clsx(inputCls, 'h-16 py-2')} disabled={ro} value={form.fix} onChange={(e) => up('fix', e.target.value)} />
      </label>
      <label className={labelCls}>
        Fix commands (optional; otherwise ABH2 suggests them per finding)
        <textarea className={clsx(inputCls, 'h-20 py-2 font-mono text-xs')} disabled={ro} value={form.cli} onChange={(e) => up('cli', e.target.value)} />
      </label>
      <ControlPicker value={form.compliance} onChange={(v) => up('compliance', v)} readOnly={ro} />
      <label className="flex items-center gap-2 text-sm text-fg">
        <input type="checkbox" disabled={ro} checked={form.enabled} onChange={(e) => up('enabled', e.target.checked)} /> Run this check in assessments
      </label>

      <LiveTest scope={form.scope} conditions={form.conditions} />

      {err && (
        <p role="alert" className="text-sm text-fail">
          {err}
        </p>
      )}
      <div className="flex flex-wrap gap-2 border-t border-border pt-4">
        {canEdit && (
          <Button variant="primary" disabled={busy} onClick={() => void save()}>
            {busy ? 'Saving…' : id ? 'Save as a new version' : 'Create check'}
          </Button>
        )}
        {id && canDelete && (
          <Button variant="ghost" className="ml-auto text-fail" onClick={() => void remove()}>
            <Trash2 size={14} aria-hidden /> Delete
          </Button>
        )}
      </div>
    </div>
  )
}

function Conditions({ value, onChange, readOnly }: { value: CheckCondition[]; onChange: (c: CheckCondition[]) => void; readOnly: boolean }) {
  const set = (i: number, p: Partial<CheckCondition>) => onChange(value.map((c, j) => (j === i ? { ...c, ...p } : c)))
  return (
    <fieldset className="space-y-2">
      <legend className="text-xs font-semibold text-muted">Conditions the configuration must meet (each one not met is a finding)</legend>
      {value.map((c, i) => (
        <div key={i} className="space-y-1.5 border border-border p-2">
          <div className="flex gap-2">
            <select aria-label={`Condition ${i + 1} type`} disabled={readOnly} value={c.kind} onChange={(e) => set(i, { kind: e.target.value as ConditionKind, ...(e.target.value === 'value' ? { op: 'le', value: 10 } : {}) })} className="h-9 shrink-0 border border-border-strong bg-surface px-1.5 text-xs text-fg">
              {(Object.keys(KIND_LABEL) as ConditionKind[]).map((k) => (
                <option key={k} value={k}>
                  {KIND_LABEL[k]}
                </option>
              ))}
            </select>
            <input aria-label={`Condition ${i + 1} line or pattern`} disabled={readOnly} value={c.pattern} onChange={(e) => set(i, { pattern: e.target.value })} className="h-9 min-w-0 flex-1 border border-border-strong bg-surface px-2 font-mono text-xs text-fg" placeholder={c.kind === 'value' ? 'exec-timeout {n} 0' : c.kind.includes('regex') ? '^snmp-server community ' : 'service password-encryption'} />
            {!readOnly && value.length > 1 && (
              <button type="button" className="p-1 text-muted hover:text-fail" aria-label={`Remove condition ${i + 1}`} onClick={() => onChange(value.filter((_, j) => j !== i))}>
                <Trash2 size={14} aria-hidden />
              </button>
            )}
          </div>
          {c.kind === 'value' && (
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
              <span>
                <span className="font-mono">{'{n}'}</span> is
              </span>
              <select aria-label="Comparison" disabled={readOnly} value={c.op ?? 'le'} onChange={(e) => set(i, { op: e.target.value as 'le' | 'ge' | 'eq' })} className="h-7 border border-border-strong bg-surface px-1 text-xs text-fg">
                <option value="le">at most</option>
                <option value="ge">at least</option>
                <option value="eq">exactly</option>
              </select>
              <input aria-label="Value" type="number" min={0} disabled={readOnly} value={c.value ?? 0} onChange={(e) => set(i, { value: Number(e.target.value) })} className="num h-7 w-20 border border-border-strong bg-surface px-1.5 text-right text-xs text-fg" />
              <label className="flex items-center gap-1">
                <input type="checkbox" disabled={readOnly} checked={!!c.zeroUnlimited} onChange={(e) => set(i, { zeroUnlimited: e.target.checked })} /> 0 means no limit
              </label>
            </div>
          )}
        </div>
      ))}
      {!readOnly && (
        <Button size="sm" onClick={() => onChange([...value, { kind: 'contains', pattern: '' }])}>
          <Plus size={14} aria-hidden /> Add condition
        </Button>
      )}
    </fieldset>
  )
}

function ControlPicker({ value, onChange, readOnly }: { value: [string, string][]; onChange: (v: [string, string][]) => void; readOnly: boolean }) {
  const ctl = useAsync(() => listControls(), [])
  const [q, setQ] = useState('')
  const has = (f: string, c: string) => value.some(([a, b]) => a === f && b === c)
  const list = (ctl.data ?? []).filter((c) => !q || `${c.framework} ${c.control} ${c.title}`.toLowerCase().includes(q.toLowerCase()))
  return (
    <fieldset>
      <legend className="text-xs font-semibold text-muted">Compliance controls it supports ({value.length})</legend>
      <input className={clsx(inputCls, 'mt-1')} placeholder="Filter by framework, control ID or title" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter controls" />
      <ul className="mt-2 max-h-40 divide-y divide-border overflow-y-auto border border-border">
        {list.map((c) => (
          <li key={c.framework + c.control}>
            <label className="flex items-center gap-2 px-2 py-1.5 text-xs text-fg">
              <input
                type="checkbox"
                disabled={readOnly}
                checked={has(c.framework, c.control)}
                onChange={(e) => onChange(e.target.checked ? [...value, [c.framework, c.control]] : value.filter(([a, b]) => !(a === c.framework && b === c.control)))}
              />
              <span className="font-mono uppercase">{c.framework}</span> <span className="font-mono">{c.control}</span> <span className="text-muted">{c.title}</span>
            </label>
          </li>
        ))}
      </ul>
    </fieldset>
  )
}

function LiveTest({ scope, conditions }: { scope: string; conditions: CheckCondition[] }) {
  const { assessmentId } = useAssessment()
  const devices = useAsync(() => listDevices(assessmentId), [assessmentId])
  const [target, setTarget] = useState('text')
  const [text, setText] = useState('')
  const [result, setResult] = useState<CheckTestResult>()
  const [err, setErr] = useState<string>()
  const run = async () => {
    setErr(undefined)
    setResult(undefined)
    try {
      setResult(await testCheck({ scope, conditions, ...(target === 'text' ? { text } : { deviceId: target }) }))
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }
  return (
    <section className="border border-border bg-surface-2 p-3">
      <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold text-fg">
        <FlaskConical size={14} aria-hidden /> Test it
      </h3>
      <Select
        label="Test against"
        value={target}
        onChange={setTarget}
        options={[{ value: 'text', label: 'Text I paste' }, ...(devices.data ?? []).filter((d) => d.parseStatus !== 'failed').map((d) => ({ value: d.id, label: `${d.hostname} (this assessment)` }))]}
      />
      {target === 'text' && (
        <label className={clsx(labelCls, 'mt-2')}>
          Configuration
          <textarea className={clsx(inputCls, 'h-28 py-2 font-mono text-xs')} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
        </label>
      )}
      <Button size="sm" className="mt-2" onClick={() => void run()}>
        Test
      </Button>
      {err && (
        <p role="alert" className="mt-2 text-sm text-fail">
          {err}
        </p>
      )}
      {result && (
        <div className="mt-3 space-y-2" aria-live="polite">
          <p className={clsx('text-sm font-semibold', result.passed ? 'text-ok' : 'text-fail')}>
            {result.passed ? 'Passes' : `Would create ${result.deviations.length} finding${result.deviations.length === 1 ? '' : 's'}`} · {result.met} of {result.checked} met on {result.source}
          </p>
          {result.deviations.map((d, i) => (
            <div key={i} className="border border-border bg-surface p-2 text-xs">
              <p className="text-fg">
                {d.scope && <span className="font-mono text-muted">{d.scope} · </span>}
                Expected <span className="font-mono">{d.expected}</span>; found <span className="font-mono">{d.found}</span>
                {d.line && <span className="text-muted"> (line {d.line})</span>}
              </p>
              <div className="mt-1">
                <CodeBlock code={d.fix} label="Suggested fix" />
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
