import clsx from 'clsx'
import { FileUp, FolderInput, Plus, RefreshCw, ShieldCheck } from 'lucide-react'
import { useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { collectorPulls, createCollector, deleteCollector, importNetbox, listAssessments, listCollectors, pullCollector, updateCollector } from '../api/client'
import type { CollectorInfo, CollectorInput, CollectorPull } from '../api/types'
import { Button, Card, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, TableBox, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

const inputCls = 'h-9 w-full min-w-0 border border-border-strong bg-surface px-2.5 text-sm text-fg disabled:opacity-60'
const labelCls = 'flex flex-col gap-1 text-xs font-semibold text-muted'
const INTERVALS = [
  { value: 0, label: 'Only when I select Pull now' },
  { value: 60, label: 'Every hour' },
  { value: 360, label: 'Every 6 hours' },
  { value: 1440, label: 'Every day' },
  { value: 10080, label: 'Every week' },
]
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : 'Never')
const STATUS = { never: ['Not pulled yet', 'bg-surface-2 text-muted'], ok: ['OK', 'bg-ok-soft text-ok'], warning: ['Pulled with problems', 'bg-warn-soft text-warn'], error: ['Error', 'bg-fail-soft text-fail'] } as const

export default function Collectors() {
  const { can } = useAuth()
  const { data, error, loading, reload } = useAsync(() => listCollectors(), [])
  const [editing, setEditing] = useState<CollectorInfo | 'new'>()
  const [msg, setMsg] = useState<string>()

  return (
    <>
      <PageHeader
        title="Config collectors"
        description="Bring in saved configuration files automatically instead of uploading them by hand."
        actions={
          can('admin') && (
            <Button variant="primary" onClick={() => setEditing('new')}>
              <Plus size={16} aria-hidden /> Add collector
            </Button>
          )
        }
      />
      <div className="mb-6 flex items-start gap-3 border border-border bg-surface-2 px-4 py-3 text-sm" role="note">
        <ShieldCheck size={18} className="mt-0.5 shrink-0 text-fg" aria-hidden />
        <p className="text-fg">
          Collectors only read configuration files already saved on this server: a folder where your backup tool (for example Oxidized or RANCID) writes, or a read-only copy of its Git repository.
          They never log in to devices, scan or send traffic.
          {data && (
            <span className="mt-1 block text-muted">
              Collector folder on the server: <span className="font-mono text-fg">{data.root}</span>
              {!data.rootExists && ' (doesn\'t exist yet: create it, or mount your backups there)'}
            </span>
          )}
        </p>
      </div>
      {msg && (
        <div role="status" className="mb-6 flex items-start justify-between gap-3 border border-border bg-surface px-4 py-3 text-sm text-fg">
          <p>{msg}</p>
          <button className="text-xs text-muted underline" onClick={() => setMsg(undefined)}>
            Dismiss
          </button>
        </div>
      )}
      {loading && !data ? (
        <LoadingRows rows={4} />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <div className="space-y-6">
          <Card bodyClassName="p-0" title="Collectors">
            {!data?.collectors.length ? (
              <EmptyState
                icon={<FolderInput size={20} aria-hidden />}
                title="No collectors yet"
                body={can('admin') ? 'Add one to import new and changed configuration files from a folder on this server, on a schedule or when you ask.' : 'An administrator can add collectors.'}
              />
            ) : (
              <TableBox label="Collectors">
                <thead className="bg-surface-2">
                  <tr>
                    <th scope="col" className={th}>Collector</th>
                    <th scope="col" className={th}>Folder</th>
                    <th scope="col" className={th}>Feeds</th>
                    <th scope="col" className={th}>Schedule</th>
                    <th scope="col" className={th}>Last pull</th>
                    <th scope="col" className={th}>Status</th>
                    <th scope="col" className={th}>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {data.collectors.map((c) => (
                    <Row key={c.id} c={c} canPull={can('auditor')} onOpen={() => setEditing(c)} onPulled={(t) => (setMsg(t), reload())} />
                  ))}
                </tbody>
              </TableBox>
            )}
          </Card>
          <NetboxCard onDone={setMsg} />
        </div>
      )}
      <Drawer open={!!editing} onClose={() => setEditing(undefined)} title={<h2 className="type-h4 text-fg">{editing === 'new' ? 'Add collector' : editing?.name}</h2>}>
        {editing && data && (
          <Editor
            key={editing === 'new' ? 'new' : editing.id}
            c={editing === 'new' ? undefined : editing}
            folders={data.folders}
            canEdit={can('admin')}
            onDone={(t) => {
              setMsg(t)
              setEditing(undefined)
              reload()
            }}
          />
        )}
      </Drawer>
    </>
  )
}

function Row({ c, canPull, onOpen, onPulled }: { c: CollectorInfo; canPull: boolean; onOpen: () => void; onPulled: (msg: string) => void }) {
  const [busy, setBusy] = useState(false)
  const [label, cls] = STATUS[c.lastStatus]
  const pull = async () => {
    setBusy(true)
    try {
      const p = await pullCollector(c.id)
      onPulled(`${c.name}: ${p.changed} of ${p.found} files new or changed, ${p.imported} imported${p.errors.length ? `; ${p.errors.length} problem(s): ${p.errors.slice(0, 3).join('; ')}` : ''}${p.runJobId ? '. An assessment run has started.' : '.'}`)
    } catch (e) {
      onPulled(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <tr className={clsx(!c.enabled && 'opacity-60')}>
      <td className={clsx(td, 'min-w-44')}>
        <button onClick={onOpen} className="text-left font-medium text-fg underline-offset-2 hover:underline">
          {c.name}
        </button>
        <div className="text-xs text-muted">{c.kind === 'git' ? 'Backup tool Git copy' : 'Folder'}{!c.enabled && ' · turned off'}</div>
      </td>
      <td className={clsx(td, 'font-mono text-xs')}>
        {c.path || '/'}
        <span className="block text-muted">{c.pattern}</span>
      </td>
      <td className={clsx(td, 'text-xs')}>
        <Link to={wizardPath(c.assessmentId)} className="text-fg underline-offset-2 hover:underline">
          {c.assessmentName}
        </Link>
      </td>
      <td className={clsx(td, 'text-xs text-muted')}>{INTERVALS.find((i) => i.value === c.intervalMinutes)?.label ?? `Every ${c.intervalMinutes} minutes`}</td>
      <td className={clsx(td, 'text-xs whitespace-nowrap text-muted')}>
        {when(c.lastPullAt)}
        {c.lastPull?.commit && <span className="block font-mono">commit {c.lastPull.commit.slice(0, 10)}</span>}
      </td>
      <td className={td}>
        <span className={clsx('px-1.5 py-0.5 text-xs font-semibold whitespace-nowrap', cls)}>{label}</span>
        {c.lastMessage && <span className="mt-0.5 block text-xs text-muted">{c.lastMessage}</span>}
      </td>
      <td className={td}>
        {canPull && (
          <Button size="sm" disabled={busy} onClick={() => void pull()}>
            <RefreshCw size={14} aria-hidden className={clsx(busy && 'animate-spin')} /> {busy ? 'Pulling…' : 'Pull now'}
          </Button>
        )}
      </td>
    </tr>
  )
}

function Editor({ c, folders, canEdit, onDone }: { c?: CollectorInfo; folders: string[]; canEdit: boolean; onDone: (msg: string) => void }) {
  const { assessmentId } = useAssessment()
  const assessments = useAsync(() => listAssessments(), [])
  const history = useAsync<CollectorPull[]>(() => (c ? collectorPulls(c.id) : Promise.resolve([])), [c?.id])
  const [form, setForm] = useState<CollectorInput>(
    c ?? { name: '', kind: 'folder', path: '', pattern: '*', assessmentId, intervalMinutes: 360, runAfter: true, enabled: true },
  )
  const [err, setErr] = useState<string>()
  const [busy, setBusy] = useState(false)
  const ro = !canEdit
  const save = async () => {
    setBusy(true)
    setErr(undefined)
    try {
      const saved = c ? await updateCollector(c.id, form) : await createCollector(form)
      onDone(`${c ? 'Saved' : 'Added'} ${saved.name}. Select Pull now to import its files${form.intervalMinutes ? ', or wait for the schedule' : ''}.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  const remove = async () => {
    if (!c || !window.confirm(`Delete the collector ${c.name}? Configurations it already imported stay in the assessment.`)) return
    try {
      await deleteCollector(c.id)
      onDone(`Deleted ${c.name}.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }
  return (
    <div className="space-y-4">
      <label className={labelCls}>
        Name
        <input className={inputCls} disabled={ro} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Oxidized backups" />
      </label>
      <fieldset>
        <legend className="text-xs font-semibold text-muted">Source</legend>
        <div className="mt-1 flex flex-wrap gap-4 text-sm text-fg">
          {(['folder', 'git'] as const).map((k) => (
            <label key={k} className="flex items-center gap-2">
              <input type="radio" name="kind" disabled={ro} checked={form.kind === k} onChange={() => setForm({ ...form, kind: k })} />
              {k === 'folder' ? 'A folder of configuration files' : "A backup tool's Git working copy (records the commit)"}
            </label>
          ))}
        </div>
      </fieldset>
      <label className={labelCls}>
        Folder inside the collector folder
        <input className={clsx(inputCls, 'font-mono')} list="collector-folders" disabled={ro} value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} placeholder="e.g. oxidized" />
        <datalist id="collector-folders">
          {folders.map((f) => (
            <option key={f} value={f} />
          ))}
        </datalist>
      </label>
      <label className={labelCls}>
        Files to import (pattern)
        <input className={clsx(inputCls, 'font-mono')} disabled={ro} value={form.pattern} onChange={(e) => setForm({ ...form, pattern: e.target.value })} placeholder="* or configs/* or *.cfg" />
      </label>
      <label className={labelCls}>
        Assessment it feeds
        <select className={inputCls} disabled={ro} value={form.assessmentId} onChange={(e) => setForm({ ...form, assessmentId: e.target.value })}>
          {(assessments.data ?? []).map((a) => (
            <option key={a.id} value={a.id}>
              {a.client} · {a.name}
            </option>
          ))}
        </select>
      </label>
      <label className={labelCls}>
        Pull
        <select className={inputCls} disabled={ro} value={form.intervalMinutes} onChange={(e) => setForm({ ...form, intervalMinutes: Number(e.target.value) })}>
          {INTERVALS.map((i) => (
            <option key={i.value} value={i.value}>
              {i.label}
            </option>
          ))}
        </select>
      </label>
      <label className="flex items-center gap-2 text-sm text-fg">
        <input type="checkbox" disabled={ro} checked={form.runAfter} onChange={(e) => setForm({ ...form, runAfter: e.target.checked })} /> Run the assessment when something changed
      </label>
      <label className="flex items-center gap-2 text-sm text-fg">
        <input type="checkbox" disabled={ro} checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Collector is on
      </label>
      {err && (
        <p role="alert" className="text-sm text-fail">
          {err}
        </p>
      )}
      <div className="flex flex-wrap gap-2 border-t border-border pt-4">
        {canEdit && (
          <Button variant="primary" disabled={busy || !form.name.trim()} onClick={() => void save()}>
            {busy ? 'Saving…' : c ? 'Save' : 'Add collector'}
          </Button>
        )}
        {c && canEdit && (
          <Button variant="ghost" className="ml-auto text-fail" onClick={() => void remove()}>
            Delete
          </Button>
        )}
      </div>
      {c && (
        <section>
          <h3 className="mb-2 text-sm font-semibold text-fg">Recent pulls</h3>
          {history.loading && !history.data ? (
            <LoadingRows rows={3} />
          ) : !history.data?.length ? (
            <p className="text-sm text-muted">No pulls yet.</p>
          ) : (
            <ul className="divide-y divide-border border border-border text-sm">
              {history.data.map((p) => (
                <li key={p.id} className="px-3 py-2">
                  <span className="text-fg">{when(p.at)}</span> <span className="text-xs text-muted">({p.trigger === 'schedule' ? 'scheduled' : 'by hand'})</span>
                  <span className="block text-xs text-muted">
                    {p.changed} of {p.found} new or changed · {p.imported} imported{p.commit && ` · commit ${p.commit.slice(0, 10)}`}
                  </span>
                  {p.errors.length > 0 && <span className="block text-xs text-warn">{p.errors.slice(0, 3).join('; ')}</span>}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  )
}

function NetboxCard({ onDone }: { onDone: (msg: string) => void }) {
  const { assessmentId } = useAssessment()
  const { can } = useAuth()
  const picker = useRef<HTMLInputElement>(null)
  return (
    <Card title="Label devices from NetBox">
      <p className="text-sm text-muted">
        Upload a NetBox device export (CSV) to set each device's site, and its criticality from a <span className="font-mono">criticality</span> column or a{' '}
        <span className="font-mono">criticality-high</span> / <span className="font-mono">-medium</span> / <span className="font-mono">-low</span> tag. Devices are matched by name in the current assessment.
      </p>
      {can('auditor') && (
        <>
          <Button className="mt-3" onClick={() => picker.current?.click()}>
            <FileUp size={16} aria-hidden /> Upload NetBox export
          </Button>
          <input
            ref={picker}
            type="file"
            accept=".csv,text/csv"
            className="sr-only"
            tabIndex={-1}
            aria-label="Choose a NetBox device export"
            onChange={async (e) => {
              const f = e.target.files?.[0]
              e.target.value = ''
              if (!f) return
              try {
                const r = await importNetbox(assessmentId, f)
                onDone(`NetBox: ${r.matched} of ${r.rows} devices matched, ${r.updated} updated.${r.unmatchedCount ? ` Not in this assessment: ${r.unmatched.slice(0, 8).join(', ')}${r.unmatchedCount > 8 ? '…' : ''}.` : ''}`)
              } catch (err) {
                onDone(err instanceof Error ? err.message : String(err))
              }
            }}
          />
        </>
      )}
    </Card>
  )
}
