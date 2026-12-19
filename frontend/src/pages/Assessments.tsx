import clsx from 'clsx'
import { Archive, ArchiveRestore, FolderPlus, MoreHorizontal, Pencil, Plus, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { deleteAssessment, listAssessments, updateAssessment } from '../api/client'
import type { Assessment } from '../api/types'
import { Button, Card, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, TableBox, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { fmtDate } from '../lib/format'
import { nextAction, resumeStep, stepIndex, STEPS, wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

const STATUS: Record<Assessment['status'], { label: string; cls: string }> = {
  draft: { label: 'Draft', cls: 'bg-info-soft text-info' },
  in_progress: { label: 'In progress', cls: 'bg-low-soft text-low' },
  complete: { label: 'Complete', cls: 'bg-ok-soft text-ok' },
  archived: { label: 'Archived', cls: 'bg-surface-2 text-muted' },
}

type Dialog = { kind: 'rename' | 'delete'; a: Assessment } | null

export default function Assessments() {
  const { assessmentId, setAssessmentId } = useAssessment()
  const { can } = useAuth()
  const navigate = useNavigate()
  const [showArchived, setShowArchived] = useState(false)
  const { data, error, loading, reload } = useAsync(() => listAssessments({ archived: showArchived }), [showArchived])
  const [dialog, setDialog] = useState<Dialog>(null)
  const [msg, setMsg] = useState<string>()

  const open = (a: Assessment) => {
    setAssessmentId(a.id)
    navigate(wizardPath(a.id, resumeStep(a)))
  }
  const archive = async (a: Assessment, on: boolean) => {
    // Unarchived assessments return to "in progress"; the next run marks them complete again.
    await updateAssessment(a.id, { status: on ? 'archived' : 'in_progress' })
    setMsg(on ? `“${a.name}” archived. Show archived assessments to find it again.` : `“${a.name}” restored.`)
    reload()
  }

  return (
    <>
      <PageHeader
        title="Assessments"
        description="Each assessment is one engagement: a set of device configs assessed together. Pick one up where it left off."
        actions={
          can('auditor') && (
            <Button variant="primary" onClick={() => navigate('/assess/new')}>
              <Plus size={15} aria-hidden /> New assessment
            </Button>
          )
        }
      />
      {msg && (
        <div role="status" className="mb-4 border border-border border-l-4 border-l-[var(--note)] bg-surface px-4 py-2.5 text-sm text-fg">
          {msg}
        </div>
      )}
      <Card bodyClassName="p-0">
        {loading && !data ? (
          <LoadingRows rows={4} />
        ) : error ? (
          <ErrorState error={error} onRetry={reload} />
        ) : !data?.length && !showArchived ? (
          <EmptyState icon={<FolderPlus size={20} />} title="No assessments yet" body="Start one for each client or engagement. The steps guide you from uploading configs to the finished report." action={can('auditor') && <Button variant="primary" onClick={() => navigate('/assess/new')}>New assessment</Button>} />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5 text-xs text-muted">
              <span>{data?.length ?? 0} assessments</span>
              <label className="flex items-center gap-2">
                <input type="checkbox" className="accent-[var(--fg)]" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} /> Show archived
              </label>
            </div>
            <TableBox label="Assessments">
              <thead className="bg-surface-2/60">
                <tr>
                  <th className={th}>Assessment</th>
                  <th className={th}>Progress</th>
                  <th className={clsx(th, 'text-right')}>Devices</th>
                  <th className={clsx(th, 'text-right')}>Open findings</th>
                  <th className={clsx(th, 'text-right')}>Critical + high</th>
                  <th className={clsx(th, 'text-right')}>Compliance</th>
                  <th className={th}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {data?.map((a) => (
                  <tr key={a.id} className={clsx('hover:bg-surface-2/60', a.id === assessmentId && 'bg-accent-soft/40', a.status === 'archived' && 'opacity-70')}>
                    <td className={clsx(td, 'min-w-[200px]')}>
                      <div className="font-medium text-fg">{a.name}</div>
                      <div className="text-xs text-muted">
                        {a.client} · {fmtDate(a.createdAt)}
                      </div>
                    </td>
                    <td className={clsx(td, 'min-w-[170px]')}>{a.status === 'archived' ? <span className={clsx('px-2 py-0.5 text-xs font-medium', STATUS.archived.cls)}>Archived</span> : <Progress a={a} />}</td>
                    <td className={clsx(td, 'num text-right')}>{a.deviceCount}</td>
                    <td className={clsx(td, 'num text-right')}>{a.deviceCount ? a.openFindings : '–'}</td>
                    <td className={clsx(td, 'num text-right', a.criticalHigh > 0 && 'font-semibold text-critical')}>{a.deviceCount ? a.criticalHigh : '–'}</td>
                    <td className={clsx(td, 'num text-right')}>{a.deviceCount ? `${a.compliancePct}%` : '–'}</td>
                    <td className={clsx(td, 'text-right whitespace-nowrap')}>
                      <span className="inline-flex items-center gap-1">
                        {a.status !== 'archived' && (
                          <Button size="sm" variant={a.id === assessmentId ? 'primary' : 'secondary'} onClick={() => open(a)} aria-label={`${nextAction(a).cta}: ${a.client} ${a.name}`}>
                            {resumeStep(a) === 'report' ? 'Open results' : 'Continue'}
                          </Button>
                        )}
                        {can('auditor') && (
                          <RowMenu
                            label={`More actions for ${a.client} ${a.name}`}
                            items={[
                              { icon: Pencil, label: 'Rename', onClick: () => setDialog({ kind: 'rename', a }) },
                              a.status === 'archived'
                                ? { icon: ArchiveRestore, label: 'Restore', onClick: () => void archive(a, false) }
                                : { icon: Archive, label: 'Archive', onClick: () => void archive(a, true) },
                              ...(can('admin') ? [{ icon: Trash2, label: 'Delete…', danger: true, onClick: () => setDialog({ kind: 'delete', a }) }] : []),
                            ]}
                          />
                        )}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </TableBox>
          </>
        )}
      </Card>
      {dialog?.kind === 'rename' && <RenameDrawer a={dialog.a} onClose={() => setDialog(null)} onDone={() => (setDialog(null), reload())} />}
      {dialog?.kind === 'delete' && (
        <DeleteDrawer
          a={dialog.a}
          onClose={() => setDialog(null)}
          onDone={() => {
            setMsg(`“${dialog.a.name}” and everything in it was deleted.`)
            setDialog(null)
            reload()
          }}
        />
      )}
    </>
  )
}

type MenuItem = { icon: typeof Pencil; label: string; onClick: () => void; danger?: boolean }

function RowMenu({ label, items }: { label: string; items: MenuItem[] }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !ref.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', close)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', close)
    }
  }, [open])
  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen((o) => !o)} aria-haspopup="menu" aria-expanded={open} aria-label={label} className="grid h-8 w-8 place-items-center text-muted hover:bg-surface-2 hover:text-fg">
        <MoreHorizontal size={16} />
      </button>
      {open && (
        <div role="menu" className="absolute right-0 z-20 mt-1 w-40 border border-border bg-surface py-1 text-left">
          {items.map((it) => (
            <button
              key={it.label}
              role="menuitem"
              autoFocus={it === items[0]}
              onClick={() => {
                setOpen(false)
                it.onClick()
              }}
              className={clsx('flex w-full items-center gap-2 px-3 py-2 text-sm hover:bg-surface-2', it.danger ? 'text-fail' : 'text-fg')}
            >
              <it.icon size={14} aria-hidden /> {it.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

const field = 'mt-1 h-10 w-full border border-border-strong bg-surface px-3 text-sm text-fg'

function RenameDrawer({ a, onClose, onDone }: { a: Assessment; onClose: () => void; onDone: () => void }) {
  const [client, setClient] = useState(a.client)
  const [name, setName] = useState(a.name)
  const [err, setErr] = useState<string>()
  const [busy, setBusy] = useState(false)
  const save = async () => {
    if (!client.trim() || !name.trim()) return setErr('Enter a client and an assessment name.')
    setBusy(true)
    try {
      await updateAssessment(a.id, { client: client.trim(), name: name.trim() })
      onDone()
    } catch (e) {
      setErr((e as Error).message)
      setBusy(false)
    }
  }
  return (
    <Drawer
      open
      onClose={onClose}
      title="Rename assessment"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={save} disabled={busy}>
            {busy ? 'Saving…' : 'Save'}
          </Button>
        </>
      }
    >
      <label className="block text-sm font-semibold text-fg">
        Client or organisation
        <input value={client} onChange={(e) => setClient(e.target.value)} className={field} />
      </label>
      <label className="mt-4 block text-sm font-semibold text-fg">
        Assessment name
        <input value={name} onChange={(e) => setName(e.target.value)} className={field} />
      </label>
      <p className="mt-3 text-xs text-muted">Reports generated from now on use the new name. Reports already generated keep the old one.</p>
      {err && <p role="alert" className="mt-3 text-sm text-fail">{err}</p>}
    </Drawer>
  )
}

function DeleteDrawer({ a, onClose, onDone }: { a: Assessment; onClose: () => void; onDone: () => void }) {
  const [typed, setTyped] = useState('')
  const [err, setErr] = useState<string>()
  const [busy, setBusy] = useState(false)
  const ok = typed.trim() === a.name
  const del = async () => {
    setBusy(true)
    try {
      await deleteAssessment(a.id)
      onDone()
    } catch (e) {
      setErr((e as Error).message)
      setBusy(false)
    }
  }
  return (
    <Drawer
      open
      onClose={onClose}
      title="Delete assessment"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" onClick={del} disabled={!ok || busy}>
            {busy ? 'Deleting…' : 'Delete permanently'}
          </Button>
        </>
      }
    >
      <p className="text-sm text-fg">
        This permanently deletes <b>{a.client} · {a.name}</b>: its {a.files} configuration file{a.files === 1 ? '' : 's'}, devices, findings and their history, runs and generated reports. It cannot be undone. The deletion is recorded in the audit log.
      </p>
      <p className="mt-3 text-sm text-muted">If you only want it out of the way, archive it instead.</p>
      <label className="mt-4 block text-sm font-semibold text-fg">
        Type the assessment name to confirm: <span className="font-mono font-normal">{a.name}</span>
        <input value={typed} onChange={(e) => setTyped(e.target.value)} className={field} autoComplete="off" />
      </label>
      {err && <p role="alert" className="mt-3 text-sm text-fail">{err}</p>}
    </Drawer>
  )
}

function Progress({ a }: { a: Assessment }) {
  const n = nextAction(a)
  const at = stepIndex(n.step)
  const complete = n.step === 'report'
  return (
    <div>
      <div className="flex items-center gap-2">
        <span className={clsx('px-2 py-0.5 text-xs font-medium', complete ? STATUS.complete.cls : STATUS[a.status === 'complete' ? 'in_progress' : a.status].cls)}>
          {complete ? 'Complete' : `Step ${at + 1} of ${STEPS.length}`}
        </span>
        <span className="flex gap-0.5" aria-hidden>
          {STEPS.map((s, i) => (
            <span key={s.id} className={clsx('h-1.5 w-4', complete || i < at ? 'bg-primary' : i === at ? 'bg-accent' : 'bg-surface-2')} />
          ))}
        </span>
      </div>
      <div className="mt-1 truncate text-xs text-muted" title={n.text}>
        {complete ? 'Report ready' : STEPS[at].label}
        {a.needsRun && a.lastRun ? ' · results out of date' : ''}
      </div>
    </div>
  )
}
