import clsx from 'clsx'
import { AlertTriangle, ArrowRight, Check, CheckCircle2, FileSearch, Loader2, Upload, X, XCircle } from 'lucide-react'
import { useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { createAssessment, identifyConfig, updateAssessment } from '../../api/client'
import type { Assessment, IdentifyResult, Platform } from '../../api/types'
import { Button, Card } from '../../components/ui'
import { useAssessment } from '../../lib/assessment'
import { useAuth } from '../../lib/auth'
import { fmtBytes } from '../../lib/format'
import { carryFiles, PLATFORMS, platformName, wizardPath } from '../../lib/journey'
import { StepFooter } from './Wizard'

const field = 'h-10 w-full border border-border-strong bg-surface px-3 text-sm text-fg placeholder:text-muted'

type Identified = { key: string; file: File; result?: IdentifyResult; error?: string }

export default function StepEnvironment({ assessment }: { assessment?: Assessment }) {
  const navigate = useNavigate()
  const { setAssessmentId } = useAssessment()
  const { can } = useAuth()
  const [client, setClient] = useState(assessment?.client ?? '')
  const [name, setName] = useState(assessment?.name ?? '')
  const [platforms, setPlatforms] = useState<Platform[]>(assessment?.environment ?? [])
  const [unsure, setUnsure] = useState(false)
  const [identified, setIdentified] = useState<Identified[]>([])
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()
  const [touched, setTouched] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const [drag, setDrag] = useState(false)
  const editable = can('auditor')

  const toggle = (p: Platform) => setPlatforms((cur) => (cur.includes(p) ? cur.filter((x) => x !== p) : [...cur, p]))

  const identify = (list: FileList | null) => {
    if (!list?.length) return
    const rows = [...list].map((file) => ({ key: crypto.randomUUID(), file }))
    setIdentified((cur) => [...cur, ...rows])
    rows.forEach((row) =>
      identifyConfig(row.file)
        .then((result) => {
          setIdentified((cur) => cur.map((x) => (x.key === row.key ? { ...x, result } : x)))
          // Recognised platforms are selected for the user.
          if (result.platform && result.status !== 'failed') setPlatforms((cur) => (cur.includes(result.platform!) ? cur : [...cur, result.platform!]))
        })
        .catch((e: Error) => setIdentified((cur) => cur.map((x) => (x.key === row.key ? { ...x, error: e.message } : x)))),
    )
    if (input.current) input.current.value = ''
  }

  const clientErr = touched && !client.trim() ? 'Enter the client or organisation name.' : undefined
  const nameErr = touched && !name.trim() ? 'Give this assessment a name.' : undefined
  const pending = identified.some((x) => !x.result && !x.error)
  const usable = identified.filter((x) => x.result && x.result.status !== 'failed')

  const submit = async () => {
    setTouched(true)
    if (!client.trim() || !name.trim()) {
      // Take the user to the first field that needs attention.
      document.querySelector<HTMLInputElement>(!client.trim() ? '#client-input' : '#name-input')?.focus()
      return
    }
    setBusy(true)
    setErr(undefined)
    try {
      const input = { client: client.trim(), name: name.trim(), environment: platforms }
      const a = assessment ? await updateAssessment(assessment.id, input) : await createAssessment(input)
      // Files identified here go straight into the upload step, so they aren't chosen twice.
      if (usable.length) carryFiles(a.id, usable.map((x) => x.file))
      setAssessmentId(a.id)
      navigate(wizardPath(a.id, 'upload'))
    } catch (e) {
      setErr((e as Error).message)
      setBusy(false)
    }
  }

  if (!editable)
    return (
      <Card>
        <p className="text-sm text-muted">You have view-only access. An auditor or admin sets up assessments; you can open the results of existing ones.</p>
      </Card>
    )

  return (
    <>
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="space-y-6">
          <Card title="1. About this assessment">
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block">
                <span className="text-sm font-semibold text-fg">Client or organisation</span>
                <input id="client-input" autoFocus={!assessment} value={client} onChange={(e) => setClient(e.target.value)} placeholder="e.g. Acme Bank" className={clsx(field, 'mt-1.5', clientErr && 'border-fail')} aria-invalid={!!clientErr} aria-describedby="client-err" />
                {clientErr && <span id="client-err" className="mt-1 block text-xs text-fail">{clientErr}</span>}
              </label>
              <label className="block">
                <span className="text-sm font-semibold text-fg">Assessment name</span>
                <input id="name-input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Data centre firewall review, Q1 2027" className={clsx(field, 'mt-1.5', nameErr && 'border-fail')} aria-invalid={!!nameErr} aria-describedby="name-err" />
                {nameErr && <span id="name-err" className="mt-1 block text-xs text-fail">{nameErr}</span>}
              </label>
            </div>
          </Card>

          <Card title="2. What are you assessing?">
            <p className="mb-4 text-sm text-muted">Select every platform in scope. We'll show the export steps for these platforms and warn you if an uploaded file is a different one. You don't have to get this right: each file's platform and role are detected automatically, and the checks are chosen from that.</p>
            <fieldset>
              <legend className="sr-only">Platforms in scope</legend>
              <div className="grid gap-2 sm:grid-cols-2">
                {PLATFORMS.map((p) => {
                  const on = platforms.includes(p.id)
                  return (
                    <label key={p.id} className={clsx('relative flex cursor-pointer items-start gap-3 border p-3.5 transition-colors', on ? 'border-primary bg-surface-2' : 'border-border hover:border-border-strong')}>
                      <input type="checkbox" checked={on} onChange={() => toggle(p.id)} className="peer sr-only" aria-label={`${p.vendor} ${p.product}`} />
                      <span className={clsx('mt-0.5 grid h-[18px] w-[18px] shrink-0 place-items-center border peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent', on ? 'border-primary bg-primary text-primary-fg' : 'border-border-strong')} aria-hidden>
                        {on && <Check size={13} strokeWidth={3} />}
                      </span>
                      <span className="min-w-0">
                        <span className="block text-sm font-semibold text-fg">
                          {p.vendor} {p.product}
                        </span>
                        <span className="block text-xs text-muted">{p.examples}</span>
                      </span>
                    </label>
                  )
                })}
              </div>
            </fieldset>

            <div className="mt-4 border-t border-border pt-4">
              {!unsure ? (
                <button onClick={() => setUnsure(true)} className="inline-flex items-center gap-2 text-sm font-semibold text-fg hover:underline">
                  <FileSearch size={16} aria-hidden /> Not sure? Let us identify a config file for you
                </button>
              ) : (
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-fg">
                      <FileSearch size={16} aria-hidden /> Identify a configuration
                    </h3>
                    <button onClick={() => setUnsure(false)} className="p-1 text-muted hover:text-fg" aria-label="Close identify">
                      <X size={15} />
                    </button>
                  </div>
                  <p className="mt-1 text-sm text-muted">Drop one or more exports. We'll read them on this server and tell you what they are. Recognised platforms are selected above, and the files are carried into the next step.</p>
                  <div
                    onDragOver={(e) => {
                      e.preventDefault()
                      setDrag(true)
                    }}
                    onDragLeave={() => setDrag(false)}
                    onDrop={(e) => {
                      e.preventDefault()
                      setDrag(false)
                      identify(e.dataTransfer.files)
                    }}
                    className={clsx('mt-3 flex flex-wrap items-center justify-center gap-3 border-2 border-dashed px-4 py-5 text-sm', drag ? 'border-accent bg-accent-soft' : 'border-border-strong')}
                  >
                    <Upload size={16} className="text-muted" aria-hidden />
                    <span className="text-muted">Drag a file here or</span>
                    <Button size="sm" onClick={() => input.current?.click()}>
                      Choose a file
                    </Button>
                    <input ref={input} type="file" multiple className="sr-only" tabIndex={-1} onChange={(e) => identify(e.target.files)} aria-label="Choose a file to identify" />
                  </div>
                  {identified.length > 0 && (
                    <ul className="mt-3 divide-y divide-border border border-border" aria-live="polite">
                      {identified.map((x) => (
                        <li key={x.key} className="flex items-start gap-3 px-3 py-2.5 text-sm">
                          {x.error ? (
                            <XCircle size={16} className="mt-0.5 shrink-0 text-fail" aria-hidden />
                          ) : !x.result ? (
                            <Loader2 size={16} className="mt-0.5 shrink-0 animate-spin text-muted" aria-hidden />
                          ) : x.result.status === 'failed' ? (
                            <XCircle size={16} className="mt-0.5 shrink-0 text-fail" aria-hidden />
                          ) : x.result.status === 'warnings' ? (
                            <AlertTriangle size={16} className="mt-0.5 shrink-0 text-warn" aria-hidden />
                          ) : (
                            <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-ok" aria-hidden />
                          )}
                          <div className="min-w-0 flex-1">
                            <div className="truncate font-medium text-fg">{x.file.name}</div>
                            <div className="text-muted">
                              {x.error ??
                                (!x.result
                                  ? 'Reading…'
                                  : x.result.status === 'failed'
                                    ? x.result.message
                                    : `${platformName(x.result.platform)} ${x.result.version ?? ''} · ${x.result.role ?? 'device'}${x.result.hostname ? ` · ${x.result.hostname}` : ''} · ${x.result.interfaces} interfaces, ${x.result.rules} rules`)}
                            </div>
                          </div>
                          <span className="num shrink-0 text-xs text-muted">{fmtBytes(x.file.size)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
          </Card>
        </div>

        <aside aria-label="How this works" className="space-y-4 lg:sticky lg:top-4 lg:self-start">
          <div className="border border-border bg-surface p-5">
            <h2 className="type-h4 text-fg">How this works</h2>
            <ol className="mt-3 space-y-3 text-sm">
              {[
                ['Describe the environment', 'Client, name and the platforms in scope.'],
                ['Upload configs', 'Each file is validated and its device details shown.'],
                ['Pick frameworks', 'CIS, PCI DSS, NIST or ISO 27001.'],
                ['Run', 'Watch checks, findings and compliance results live.'],
                ['Get the reports', 'Technical, executive, compliance and remediation reports are generated for you.'],
              ].map(([t, d], i) => (
                <li key={t} className="flex gap-3">
                  <span className="num grid h-5 w-5 shrink-0 place-items-center bg-surface-2 text-xs font-bold text-fg">{i + 1}</span>
                  <span>
                    <span className="block font-semibold text-fg">{t}</span>
                    <span className="text-muted">{d}</span>
                  </span>
                </li>
              ))}
            </ol>
          </div>
          <p className="px-1 text-xs text-muted">Everything runs on this server. No configuration data leaves it.</p>
        </aside>
      </div>

      <StepFooter
        note={
          err ? (
            <span role="alert" className="text-fail">{err}</span>
          ) : platforms.length ? (
            `${platforms.length} platform${platforms.length > 1 ? 's' : ''} selected`
          ) : (
            'No platform selected: files will be identified automatically when you upload them.'
          )
        }
      >
        <Button variant="primary" onClick={submit} disabled={busy || pending}>
          {busy ? 'Saving…' : pending ? 'Identifying…' : 'Continue to upload'} <ArrowRight size={15} aria-hidden />
        </Button>
      </StepFooter>
    </>
  )
}
