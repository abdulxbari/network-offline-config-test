import clsx from 'clsx'
import { BookOpen, Download, FileUp, Plus, Trash2 } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import {
  createCustomFramework,
  deleteCustomFramework,
  frameworkCsvUrl,
  getCustomFramework,
  getFrameworkControls,
  listCatalog,
  listFrameworkCatalog,
  parseFrameworkCsv,
  updateCustomFramework,
} from '../api/client'
import type { CustomControlInput, CustomFrameworkInput, FrameworkInfo } from '../api/types'
import { Button, Card, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader } from '../components/ui'
import { FRAMEWORK_TEXT } from '../lib/journey'
import { useAuth } from '../lib/auth'
import { useAsync } from '../lib/useAsync'

const inputCls = 'h-9 w-full min-w-0 border border-border-strong bg-surface px-2.5 text-sm text-fg disabled:opacity-60'
const labelCls = 'flex flex-col gap-1 text-xs font-semibold text-muted'
// Regional frameworks not bundled: their control lists come as content packs or a CSV you import. Never invented here.
const PACKS = ['NIS2 Directive', 'DORA', 'CIS Controls v8', 'UAE IA Standard', 'Saudi NCA ECC', 'SAMA Cyber Security Framework', 'HIPAA Security Rule']

export default function Frameworks() {
  const { can } = useAuth()
  const list = useAsync(() => listFrameworkCatalog(), [])
  const [viewing, setViewing] = useState<FrameworkInfo>()
  const [editing, setEditing] = useState<{ id?: string; draft?: CustomFrameworkInput }>()
  const [msg, setMsg] = useState<string>()
  const builtIn = (list.data ?? []).filter((f) => !f.custom)
  const custom = (list.data ?? []).filter((f) => f.custom)

  return (
    <>
      <PageHeader
        title="Frameworks"
        description="Compliance frameworks your findings are mapped to. Use the built-in ones, or add your organisation's own or a regional framework from a CSV."
        actions={
          can('auditor') && (
            <Button variant="primary" onClick={() => setEditing({ draft: { name: '', version: '', description: '', controls: [] } })}>
              <Plus size={16} aria-hidden /> New framework
            </Button>
          )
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
      {list.loading && !list.data ? (
        <LoadingRows rows={4} />
      ) : list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className="space-y-8">
          <section>
            <h2 className="type-h4 mb-3 text-fg">Built in</h2>
            <FrameworkGrid items={builtIn} onOpen={setViewing} />
          </section>
          <section>
            <h2 className="type-h4 mb-3 text-fg">Your frameworks</h2>
            {custom.length ? (
              <FrameworkGrid items={custom} onOpen={(f) => setEditing({ id: f.id })} />
            ) : (
              <Card>
                <EmptyState
                  icon={<BookOpen size={20} aria-hidden />}
                  title="No frameworks of your own yet"
                  body="Add your organisation's network standard, or a regional framework, from a CSV of controls (id, title, section, checks). Map each control to the checks that test it; assessments and reports then use it like a built-in framework."
                />
              </Card>
            )}
          </section>
          <section>
            <h2 className="type-h4 mb-1 text-fg">Regional frameworks</h2>
            <p className="mb-3 text-sm text-muted">
              Not bundled yet. Each will arrive as a signed content pack with controls mapped by ABH2; until then you can add one from a CSV of its controls, using the official text you're licensed to use.
            </p>
            <ul className="flex flex-wrap gap-2">
              {PACKS.map((p) => (
                <li key={p} className="border border-border bg-surface px-3 py-1.5 text-sm text-muted">
                  {p}
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}
      <Drawer open={!!viewing} onClose={() => setViewing(undefined)} title={viewing && <h2 className="type-h4 text-fg">{viewing.name} {viewing.version}</h2>}>
        {viewing && <ControlsView id={viewing.id} />}
      </Drawer>
      <Drawer open={!!editing} onClose={() => setEditing(undefined)} title={<h2 className="type-h4 text-fg">{editing?.id ? 'Framework' : 'New framework'}</h2>}>
        {editing && (
          <Editor
            key={editing.id ?? 'new'}
            id={editing.id}
            draft={editing.draft}
            canEdit={can('auditor')}
            canDelete={can('admin')}
            onDone={(text) => {
              setMsg(text)
              setEditing(undefined)
              list.reload()
            }}
          />
        )}
      </Drawer>
    </>
  )
}

function FrameworkGrid({ items, onOpen }: { items: FrameworkInfo[]; onOpen: (f: FrameworkInfo) => void }) {
  return (
    <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
      {items.map((f) => {
        const t = FRAMEWORK_TEXT[f.id]
        return (
          <li key={f.id} className="flex flex-col border border-border bg-surface p-4">
            <h3 className="type-h4 text-fg">{f.name}</h3>
            <div className="text-xs text-muted">
              {f.version}
              {f.custom && ' · your framework'}
            </div>
            <p className="mt-2 flex-1 text-sm text-muted">{t?.about ?? (f.description || 'Your organisation\'s framework.')}</p>
            <div className="mt-3 text-sm text-fg">
              <span className="num font-semibold">{f.mapped}</span> of <span className="num">{f.assessable}</span> testable controls mapped to checks
            </div>
            <div className="mt-1.5 h-1.5 bg-surface-2" role="img" aria-label={`${f.mapped} of ${f.assessable} testable controls mapped`}>
              <div className="h-full bg-fg/70" style={{ width: `${f.assessable ? Math.min(100, (f.mapped / f.assessable) * 100) : 0}%` }} />
            </div>
            <p className="mt-1 text-xs text-muted">{f.controls - f.assessable} more need process evidence a configuration can't show</p>
            <Button size="sm" className="mt-3 self-start" onClick={() => onOpen(f)}>
              {f.custom ? 'Open' : 'View controls'}
            </Button>
          </li>
        )
      })}
    </ul>
  )
}

function ControlsView({ id }: { id: string }) {
  const { data, error, loading, reload } = useAsync(() => getFrameworkControls(id), [id])
  const [q, setQ] = useState('')
  if (loading && !data) return <LoadingRows rows={6} />
  if (error) return <ErrorState error={error} onRetry={reload} />
  const rows = (data ?? []).filter((c) => !q || `${c.id} ${c.title} ${c.section}`.toLowerCase().includes(q.toLowerCase()))
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted">Procedural controls (policies, training, reviews) need evidence a configuration audit can't provide; they show as not assessable in results.</p>
      <input className={inputCls} placeholder="Filter controls" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter controls" />
      <ul className="divide-y divide-border border border-border">
        {rows.map((c) => (
          <li key={c.id} className="px-3 py-2.5 text-sm">
            <div className="flex flex-wrap items-baseline gap-2">
              <span className="font-mono text-xs text-fg">{c.id}</span>
              <span className="text-fg">{c.title}</span>
              {!c.assessable && <span className="bg-surface-2 px-1.5 text-xs text-muted">Procedural</span>}
            </div>
            <div className="mt-0.5 text-xs text-muted">{c.section}</div>
            {c.checks.length > 0 && <div className="mt-1 text-xs text-muted">Tested by: {c.checks.map((k) => `${k.id} ${k.title}`).join(' · ')}</div>}
          </li>
        ))}
      </ul>
    </div>
  )
}

function Editor({ id, draft, canEdit, canDelete, onDone }: { id?: string; draft?: CustomFrameworkInput; canEdit: boolean; canDelete: boolean; onDone: (msg: string) => void }) {
  const existing = useAsync(() => (id ? getCustomFramework(id) : Promise.resolve(undefined)), [id])
  const catalog = useAsync(() => listCatalog(), [])
  const [form, setForm] = useState<CustomFrameworkInput | undefined>(draft)
  const [err, setErr] = useState<string>()
  const [note, setNote] = useState<string>()
  const [busy, setBusy] = useState(false)
  const picker = useRef<HTMLInputElement>(null)
  if (!form && existing.data) setForm(existing.data)
  const checkTitles = useMemo(() => Object.fromEntries((catalog.data ?? []).map((c) => [c.id, c.title])), [catalog.data])

  if (id && existing.loading && !existing.data) return <LoadingRows rows={6} />
  if (id && existing.error) return <ErrorState error={existing.error} onRetry={existing.reload} />
  if (!form) return null
  const ro = !canEdit
  const setControl = (i: number, p: Partial<CustomControlInput>) => setForm({ ...form, controls: form.controls.map((c, j) => (j === i ? { ...c, ...p } : c)) })

  const readCsv = async (f?: File) => {
    if (!f) return
    setErr(undefined)
    try {
      const r = await parseFrameworkCsv(f)
      setForm({ ...form, name: form.name || f.name.replace(/\.[^.]+$/, ''), controls: r.controls })
      setNote(`Read ${r.controls.length} controls${r.skipped ? `; skipped ${r.skipped} rows without an id or title` : ''}${r.truncated ? '; the file was cut at 2000 controls' : ''}.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }
  const save = async () => {
    setBusy(true)
    setErr(undefined)
    try {
      const saved = id ? await updateCustomFramework(id, form) : await createCustomFramework(form)
      onDone(`${id ? 'Saved' : 'Created'} ${saved.name} (${saved.controls.length} controls).${saved.warnings.length ? ` ${saved.warnings.join('; ')}.` : ''} Choose it for an assessment in the framework step.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  const remove = async () => {
    if (!id || !window.confirm(`Delete ${form.name}? Assessments using it switch to their other frameworks.`)) return
    try {
      await deleteCustomFramework(id)
      onDone(`Deleted ${form.name}.`)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <div className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_140px]">
        <label className={labelCls}>
          Name
          <input className={inputCls} disabled={ro} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Group network security standard" />
        </label>
        <label className={labelCls}>
          Version
          <input className={inputCls} disabled={ro} value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} placeholder="e.g. 2027" />
        </label>
        <label className={clsx(labelCls, 'sm:col-span-2')}>
          Description
          <input className={inputCls} disabled={ro} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </label>
      </div>

      {canEdit && (
        <div className="border border-border bg-surface-2 p-3 text-sm">
          <p className="text-muted">
            Import controls from a CSV with a header row: <span className="font-mono">id, title</span>, and optionally <span className="font-mono">section, checks, assessable</span>. Checks are check IDs separated
            by ; or spaces.
          </p>
          <Button size="sm" className="mt-2" onClick={() => picker.current?.click()}>
            <FileUp size={14} aria-hidden /> Import CSV
          </Button>
          <input ref={picker} type="file" accept=".csv,text/csv" className="sr-only" tabIndex={-1} aria-label="Choose a CSV of controls" onChange={(e) => void readCsv(e.target.files?.[0])} />
          {note && (
            <p className="mt-2 text-xs text-fg" role="status">
              {note}
            </p>
          )}
        </div>
      )}

      <section>
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-fg">Controls ({form.controls.length})</h3>
          {canEdit && (
            <Button size="sm" onClick={() => setForm({ ...form, controls: [...form.controls, { id: '', title: '', section: '', assessable: true, checks: [] }] })}>
              <Plus size={14} aria-hidden /> Add control
            </Button>
          )}
        </div>
        <datalist id="check-ids">
          {(catalog.data ?? []).map((c) => (
            <option key={c.id} value={c.id}>
              {c.title}
            </option>
          ))}
        </datalist>
        <ul className="max-h-[50vh] divide-y divide-border overflow-y-auto border border-border">
          {form.controls.map((c, i) => (
            <li key={i} className="space-y-1.5 px-2 py-2">
              <div className="flex gap-2">
                <input aria-label="Control id" disabled={ro} value={c.id} onChange={(e) => setControl(i, { id: e.target.value })} className="h-8 w-24 shrink-0 border border-border-strong bg-surface px-2 font-mono text-xs text-fg" placeholder="ID" />
                <input aria-label="Control title" disabled={ro} value={c.title} onChange={(e) => setControl(i, { title: e.target.value })} className="h-8 min-w-0 flex-1 border border-border-strong bg-surface px-2 text-xs text-fg" placeholder="Title" />
                {canEdit && (
                  <button type="button" className="p-1 text-muted hover:text-fail" aria-label={`Remove control ${c.id}`} onClick={() => setForm({ ...form, controls: form.controls.filter((_, j) => j !== i) })}>
                    <Trash2 size={14} aria-hidden />
                  </button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <input aria-label="Section" disabled={ro} value={c.section} onChange={(e) => setControl(i, { section: e.target.value })} className="h-7 w-40 border border-border-strong bg-surface px-1.5 text-xs text-fg" placeholder="Section" />
                <label className="flex items-center gap-1">
                  <input type="checkbox" disabled={ro} checked={!c.assessable} onChange={(e) => setControl(i, { assessable: !e.target.checked })} /> Procedural (not testable from configs)
                </label>
              </div>
              {c.assessable && (
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  {c.checks.map((k) => (
                    <span key={k} className="inline-flex items-center gap-1 bg-surface-2 px-1.5 py-0.5 font-mono text-fg" title={checkTitles[k] ?? 'Unknown check'}>
                      {k}
                      {canEdit && (
                        <button type="button" aria-label={`Unmap ${k}`} className="text-muted hover:text-fail" onClick={() => setControl(i, { checks: c.checks.filter((x) => x !== k) })}>
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                  {canEdit && (
                    <input
                      list="check-ids"
                      aria-label={`Map a check to ${c.id || 'this control'}`}
                      placeholder="+ check ID"
                      className="h-7 w-32 border border-border-strong bg-surface px-1.5 font-mono text-xs text-fg"
                      onKeyDown={(e) => {
                        if (e.key !== 'Enter') return
                        e.preventDefault()
                        const v = e.currentTarget.value.trim()
                        if (v && !c.checks.includes(v)) setControl(i, { checks: [...c.checks, v] })
                        e.currentTarget.value = ''
                      }}
                    />
                  )}
                </div>
              )}
            </li>
          ))}
        </ul>
      </section>

      {err && (
        <p role="alert" className="text-sm text-fail">
          {err}
        </p>
      )}
      <div className="flex flex-wrap gap-2 border-t border-border pt-4">
        {canEdit && (
          <Button variant="primary" disabled={busy || !form.name.trim() || !form.controls.length} onClick={() => void save()}>
            {busy ? 'Saving…' : id ? 'Save' : 'Create framework'}
          </Button>
        )}
        {id && (
          <a href={frameworkCsvUrl(id)} download className="type-label inline-flex h-10 items-center gap-2 border border-border-strong px-4 text-fg hover:bg-surface-2">
            <Download size={16} aria-hidden /> Export CSV
          </a>
        )}
        {id && canDelete && (
          <Button variant="ghost" className="ml-auto text-fail" onClick={() => void remove()}>
            Delete
          </Button>
        )}
      </div>
    </div>
  )
}
