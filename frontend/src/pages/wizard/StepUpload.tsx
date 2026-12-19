import clsx from 'clsx'
import { AlertTriangle, ArrowRight, CheckCircle2, ChevronDown, FileText, Loader2, Lock, Trash2, Upload, X, XCircle } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { deleteConfig, importArchive, importConfig, listConfigs } from '../../api/client'
import type { ConfigFile } from '../../api/types'
import { Button, Card, ErrorState, LoadingRows } from '../../components/ui'
import { useAuth } from '../../lib/auth'
import { fmtBytes, plural } from '../../lib/format'
import { PLATFORMS, platformName, takeCarriedFiles, wizardPath } from '../../lib/journey'
import { useAsync } from '../../lib/useAsync'
import { StepFooter, type StepProps } from './Wizard'

type Pending = { key: string; file: File; error?: string }
type Notice = { key: string; text: string; tone: 'info' | 'warn' }
const ACCEPT = '.cfg,.conf,.txt,.xml,.set,.log,.config,.zip'

export default function StepUpload({ assessment, reload }: StepProps) {
  const navigate = useNavigate()
  const { can } = useAuth()
  const files = useAsync(() => listConfigs(assessment.id), [assessment.id])
  const [pending, setPending] = useState<Pending[]>([])
  const [notices, setNotices] = useState<Notice[]>([])
  const note = (text: string, tone: Notice['tone'] = 'info') => setNotices((n) => [{ key: crypto.randomUUID(), text, tone }, ...n].slice(0, 6))
  const [removing, setRemoving] = useState<string | null>(null)
  const [drag, setDrag] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const canEdit = can('auditor')

  const upload = (list: File[]) => {
    if (!list.length) return
    const rows = list.map((file) => ({ key: crypto.randomUUID(), file }))
    setPending((p) => [...rows, ...p])
    // One at a time: predictable server load, and results appear in order.
    void rows.reduce(
      (chain, row) =>
        chain.then(() =>
          (row.file.name.toLowerCase().endsWith('.zip')
            ? importArchive(assessment.id, row.file).then((res) => {
                note(`${row.file.name}: ${res.imported.length} file${res.imported.length === 1 ? '' : 's'} added${res.imported.filter((x) => x.replaced).length ? `, ${res.imported.filter((x) => x.replaced).length} replacing older exports` : ''}.`)
                res.skipped.forEach((x) => note(`${x.file} (in ${row.file.name}) skipped: ${x.reason}`, 'warn'))
              })
            : importConfig(assessment.id, row.file, { analyse: false }).then((res) => {
                if (res.replaced) note(`${res.fileName} is a newer export of ${res.hostname}; it replaced ${res.replaced}. Finding statuses carry over.`)
              })
          )
            .then(() => {
              setPending((p) => p.filter((x) => x.key !== row.key))
              files.reload()
              reload()
            })
            .catch((e: Error) => setPending((p) => p.map((x) => (x.key === row.key ? { ...x, error: e.message } : x)))),
        ),
      Promise.resolve(),
    )
    if (input.current) input.current.value = ''
  }

  // Files identified in step 1 are uploaded on arrival.
  const carried = useRef(false)
  useEffect(() => {
    if (carried.current) return
    carried.current = true
    upload(takeCarriedFiles(assessment.id))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [assessment.id])

  const remove = async (f: ConfigFile) => {
    setRemoving(f.id)
    try {
      await deleteConfig(f.id)
      files.reload()
      reload()
    } finally {
      setRemoving(null)
    }
  }

  const list = files.data ?? []
  const ready = list.filter((f) => f.deviceId)
  const invalid = list.filter((f) => !f.deviceId)
  const uploading = pending.filter((p) => !p.error).length
  const expected = assessment.environment
  const unexpected = expected.length ? ready.filter((f) => f.platform && !expected.includes(f.platform)) : []
  const exportHelp = expected.length ? PLATFORMS.filter((p) => expected.includes(p.id)) : PLATFORMS

  return (
    <>
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-6">
          {canEdit ? (
            <div
              onDragOver={(e) => {
                e.preventDefault()
                setDrag(true)
              }}
              onDragLeave={() => setDrag(false)}
              onDrop={(e) => {
                e.preventDefault()
                setDrag(false)
                upload([...e.dataTransfer.files])
              }}
              className={clsx('border-2 border-dashed bg-surface px-6 py-9 text-center transition-colors', drag ? 'border-accent bg-accent-soft' : 'border-border-strong')}
            >
              <div className="mx-auto mb-3 grid h-11 w-11 place-items-center bg-surface-2 text-fg">
                <Upload size={20} aria-hidden />
              </div>
              <p className="text-sm font-semibold text-fg">Drag configuration exports here</p>
              <p className="mt-1 text-sm text-muted">One file per device, or a .zip of many. A newer export of a device that's already here replaces the old one.</p>
              <Button variant="primary" className="mt-3" onClick={() => input.current?.click()}>
                Choose files
              </Button>
              <input ref={input} type="file" multiple accept={ACCEPT} className="sr-only" tabIndex={-1} onChange={(e) => upload([...(e.target.files ?? [])])} aria-label="Choose configuration files" />
              <p className="mt-4 inline-flex items-center gap-1 text-xs text-muted">
                <Lock size={11} aria-hidden /> Read on this server only. Up to 20 MB per file.
              </p>
            </div>
          ) : (
            <Card>
              <p className="text-sm text-muted">You have view-only access. Ask an auditor or admin to upload configs.</p>
            </Card>
          )}

          <section aria-labelledby="files-h">
            <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
              <h2 id="files-h" className="type-h4 text-fg">
                {uploading ? `Validating ${plural(uploading, 'file')}…` : 'Uploaded files'}
              </h2>
              {list.length > 0 && (
                <p className="text-sm text-muted" aria-live="polite">
                  <span className="font-semibold text-ok">{ready.length} ready</span>
                  {invalid.length > 0 && <> · <span className="font-semibold text-fail">{invalid.length} can't be assessed</span></>}
                </p>
              )}
            </div>

            {notices.length > 0 && (
              <ul className="mb-3 space-y-1" aria-live="polite">
                {notices.map((n) => (
                  <li key={n.key} className={clsx('flex items-start gap-2 border border-border border-l-4 bg-surface px-3 py-2 text-sm text-fg', n.tone === 'warn' ? 'border-l-[var(--warn)]' : 'border-l-[var(--note)]')}>
                    <span className="flex-1">{n.text}</span>
                    <button onClick={() => setNotices((x) => x.filter((y) => y.key !== n.key))} className="p-0.5 text-muted hover:text-fg" aria-label="Dismiss">
                      <X size={14} />
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {files.error ? (
              <ErrorState error={files.error} onRetry={files.reload} />
            ) : files.loading && !files.data ? (
              <LoadingRows rows={2} />
            ) : list.length === 0 && pending.length === 0 ? (
              <div className="border border-dashed border-border px-5 py-8 text-center text-sm text-muted">No files yet. Each file you add is checked here before it can be assessed.</div>
            ) : (
              <ul className="space-y-2">
                {pending.map((p) => (
                  <li key={p.key} className="flex items-center gap-3 border border-border bg-surface px-4 py-3">
                    {p.error ? <XCircle size={18} className="shrink-0 text-fail" aria-hidden /> : <Loader2 size={18} className="shrink-0 animate-spin text-muted" aria-hidden />}
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-semibold text-fg">{p.file.name}</div>
                      <div className={clsx('text-sm', p.error ? 'text-fail' : 'text-muted')}>{p.error ?? 'Uploading and validating…'}</div>
                    </div>
                    {p.error && (
                      <button onClick={() => setPending((x) => x.filter((y) => y.key !== p.key))} className="p-1 text-muted hover:text-fg" aria-label={`Dismiss ${p.file.name}`}>
                        <X size={15} />
                      </button>
                    )}
                  </li>
                ))}
                {list.map((f) => (
                  <FileCard key={f.id} f={f} expected={expected} canEdit={canEdit} removing={removing === f.id} onRemove={() => remove(f)} />
                ))}
              </ul>
            )}
            {unexpected.length > 0 && (
              <p className="mt-3 flex items-start gap-2 border border-border border-l-4 border-l-[var(--warn)] bg-surface px-4 py-2.5 text-sm text-fg">
                <AlertTriangle size={15} className="mt-0.5 shrink-0 text-warn" aria-hidden />
                <span>
                  {plural(unexpected.length, 'file')} {unexpected.length === 1 ? "isn't" : "aren't"} one of the platforms you selected in step 1. {unexpected.length === 1 ? 'It' : 'They'} will still be assessed; check you uploaded the right export.
                </span>
              </p>
            )}
          </section>
        </div>

        <aside aria-label="Help" className="space-y-4 lg:sticky lg:top-4 lg:self-start">
          <div className="border border-border bg-surface p-5">
            <h2 className="type-h4 text-fg">How to export</h2>
            <dl className="mt-3 space-y-3 text-sm">
              {exportHelp.map((p) => (
                <div key={p.id}>
                  <dt className="font-semibold text-fg">
                    {p.vendor} {p.product}
                  </dt>
                  <dd className="mt-0.5 font-mono text-xs break-words text-muted">{p.exportHow}</dd>
                </div>
              ))}
            </dl>
          </div>
          <div className="border border-border bg-surface p-5 text-sm">
            <h2 className="type-h4 text-fg">What "ready" means</h2>
            <ul className="mt-2 space-y-1.5 text-muted">
              <li className="flex gap-2"><CheckCircle2 size={15} className="mt-0.5 shrink-0 text-ok" aria-hidden /> Vendor and OS recognised, and the config was read.</li>
              <li className="flex gap-2"><AlertTriangle size={15} className="mt-0.5 shrink-0 text-warn" aria-hidden /> Read with warnings: some parts were skipped, the rest is assessed.</li>
              <li className="flex gap-2"><XCircle size={15} className="mt-0.5 shrink-0 text-fail" aria-hidden /> Can't be assessed: not a config, or a format we don't read.</li>
            </ul>
          </div>
        </aside>
      </div>

      <StepFooter
        back={{ to: wizardPath(assessment.id, 'environment') }}
        note={
          ready.length
            ? `${plural(ready.length, 'device')} ready for assessment${invalid.length ? `; ${plural(invalid.length, 'file')} will be skipped` : ''}.`
            : 'Add at least one configuration that can be read to continue.'
        }
      >
        <Button variant="primary" disabled={!ready.length || uploading > 0} onClick={() => navigate(wizardPath(assessment.id, 'frameworks'))}>
          Continue to frameworks <ArrowRight size={15} aria-hidden />
        </Button>
      </StepFooter>
    </>
  )
}

function FileCard({ f, expected, canEdit, removing, onRemove }: { f: ConfigFile; expected: string[]; canEdit: boolean; removing: boolean; onRemove: () => void }) {
  const [open, setOpen] = useState(false)
  const ok = !!f.deviceId
  const warn = ok && f.parseStatus === 'warnings'
  const mismatch = ok && expected.length > 0 && f.platform && !expected.includes(f.platform)
  return (
    <li className={clsx('border bg-surface', ok ? 'border-border' : 'border-fail/50')}>
      <div className="flex items-start gap-3 px-4 py-3">
        {!ok ? <XCircle size={18} className="mt-0.5 shrink-0 text-fail" aria-hidden /> : warn ? <AlertTriangle size={18} className="mt-0.5 shrink-0 text-warn" aria-hidden /> : <CheckCircle2 size={18} className="mt-0.5 shrink-0 text-ok" aria-hidden />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="inline-flex min-w-0 items-center gap-1.5 text-sm font-semibold text-fg">
              <FileText size={14} className="shrink-0 text-muted" aria-hidden />
              <span className="truncate">{f.fileName}</span>
            </span>
            <span className={clsx('px-1.5 py-0.5 text-xs font-semibold', !ok ? 'bg-fail-soft text-fail' : warn ? 'bg-warn-soft text-warn' : 'bg-ok-soft text-ok')}>
              {!ok ? "Can't be assessed" : warn ? 'Ready, with warnings' : 'Ready'}
            </span>
            {f.analysed && <span className="text-xs text-muted">Assessed</span>}
          </div>
          {ok ? (
            <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 text-sm xl:grid-cols-4">
              <Detail k="Platform" v={`${platformName(f.platform)} ${f.osVersion ?? ''}`} />
              <Detail k="Hostname" v={f.hostname ?? '–'} mono />
              <Detail k="Role" v={f.role ? f.role[0].toUpperCase() + f.role.slice(1) : '–'} />
              <Detail k="Contents" v={`${f.interfaces} interfaces · ${f.rules} rules`} />
            </dl>
          ) : (
            <p className="mt-1 text-sm text-fg">{f.parseWarnings[0] ?? 'This file could not be read.'}</p>
          )}
          {mismatch && <p className="mt-2 text-xs text-warn">Not one of the platforms selected in step 1.</p>}
          {(f.parseWarnings.length > (ok ? 0 : 1) || ok) && (
            <button onClick={() => setOpen((o) => !o)} className="mt-2 inline-flex items-center gap-1 text-xs font-semibold text-muted hover:text-fg" aria-expanded={open}>
              <ChevronDown size={13} className={clsx('transition-transform', open && 'rotate-180')} aria-hidden /> {open ? 'Hide' : 'File'} details
              {warn && ` and ${plural(f.parseWarnings.length, 'warning')}`}
            </button>
          )}
          {open && (
            <div className="mt-2 space-y-2 border-t border-border pt-2 text-xs">
              <div className="num text-muted">
                {fmtBytes(f.size)} · SHA-256 <span className="font-mono break-all">{f.sha256}</span>
              </div>
              {f.parseWarnings.length > 0 && (
                <ul className="list-disc space-y-1 pl-4 text-fg">
                  {f.parseWarnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
        {canEdit && (
          <button onClick={onRemove} disabled={removing} className="p-1 text-muted hover:text-fail disabled:opacity-50" aria-label={`Remove ${f.fileName}`} title="Remove this file">
            {removing ? <Loader2 size={15} className="animate-spin" /> : <Trash2 size={15} />}
          </button>
        )}
      </div>
    </li>
  )
}

function Detail({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{k}</dt>
      <dd className={clsx('truncate text-fg', mono && 'font-mono text-[13px]')} title={v}>
        {v}
      </dd>
    </div>
  )
}
