import clsx from 'clsx'
import { Check, Play } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ApiError, listFrameworkCatalog, startRun, updateAssessment } from '../../api/client'
import type { Assessment, FrameworkId } from '../../api/types'
import { Button, Card, Skeleton } from '../../components/ui'
import { useAuth } from '../../lib/auth'
import { plural } from '../../lib/format'
import { FRAMEWORK_TEXT, fwShort, platformName, wizardPath } from '../../lib/journey'
import { useAsync } from '../../lib/useAsync'
import { StepFooter, type StepProps } from './Wizard'

const ORDER: FrameworkId[] = ['cis', 'pci', 'nist', 'iso']
const rank = (id: FrameworkId) => (ORDER.includes(id) ? ORDER.indexOf(id) : ORDER.length)

export default function StepFrameworks({ assessment }: StepProps) {
  const navigate = useNavigate()
  const { can } = useAuth()
  const catalog = useAsync(() => listFrameworkCatalog(), [])
  const [chosen, setChosen] = useState<FrameworkId[]>(assessment.frameworks)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()

  const toggle = (id: FrameworkId) => setChosen((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id]))
  const all = catalog.data?.map((f) => f.id) ?? []

  const start = async () => {
    if (!chosen.length) return setErr('Choose at least one framework.')
    setBusy(true)
    setErr(undefined)
    try {
      await updateAssessment(assessment.id, { frameworks: chosen })
      await startRun(assessment.id)
      navigate(wizardPath(assessment.id, 'run'))
    } catch (e) {
      // A run already going: show it rather than an error.
      if (e instanceof ApiError && e.status === 409) return navigate(wizardPath(assessment.id, 'run'))
      setErr((e as Error).message)
      setBusy(false)
    }
  }

  return (
    <>
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
        <section aria-labelledby="fw-h">
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h2 id="fw-h" className="type-h4 text-fg">Which standards should this be assessed against?</h2>
              <p className="mt-1 text-sm text-muted">Every check runs regardless. Frameworks decide how results are mapped to controls, and what the compliance section of the report covers.</p>
            </div>
            {all.length > 0 && (
              <button className="text-sm font-semibold text-fg hover:underline" onClick={() => setChosen(chosen.length === all.length ? [] : all)}>
                {chosen.length === all.length ? 'Clear all' : 'Select all'}
              </button>
            )}
          </div>
          {catalog.loading && !catalog.data ? (
            <div className="grid gap-3 sm:grid-cols-2">
              {[0, 1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-40" />
              ))}
            </div>
          ) : (
            <fieldset>
              <legend className="sr-only">Frameworks</legend>
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
                {[...(catalog.data ?? [])].sort((a, b) => rank(a.id) - rank(b.id)).map((f) => {
                  const on = chosen.includes(f.id)
                  const t = FRAMEWORK_TEXT[f.id] ?? { about: f.description || 'Your organisation\'s own framework, with its controls mapped to checks.', who: 'Custom framework' }
                  return (
                    <label key={f.id} className={clsx('relative flex cursor-pointer flex-col border bg-surface p-4 transition-colors', on ? 'border-primary shadow-[inset_0_0_0_1px_var(--primary)]' : 'border-border hover:border-border-strong')}>
                      <span className="flex items-start gap-3">
                        <input type="checkbox" checked={on} onChange={() => toggle(f.id)} className="peer sr-only" aria-label={`${f.name} ${f.version}`} />
                        <span className={clsx('mt-0.5 grid h-[18px] w-[18px] shrink-0 place-items-center border peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent', on ? 'border-primary bg-primary text-primary-fg' : 'border-border-strong')} aria-hidden>
                          {on && <Check size={13} strokeWidth={3} />}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block text-[15px] font-bold text-fg">{f.name}</span>
                          <span className="num block text-xs text-muted">
                            {f.version} · {f.mapped} of {f.controls} controls mapped to checks
                          </span>
                        </span>
                      </span>
                      <span className="mt-3 text-sm text-fg">{t.about}</span>
                      <span className="type-caption mt-3 text-muted">{t.who}</span>
                    </label>
                  )
                })}
              </div>
            </fieldset>
          )}
        </section>

        <aside aria-label="Review" className="lg:sticky lg:top-4 lg:self-start">
          <Card title="Review before you start">
            <Review assessment={assessment} frameworks={chosen} names={Object.fromEntries((catalog.data ?? []).map((f) => [f.id, `${f.name} ${f.version}`]))} />
          </Card>
        </aside>
      </div>

      <StepFooter
        back={{ to: wizardPath(assessment.id, 'upload') }}
        note={err ? <span role="alert" className="text-fail">{err}</span> : chosen.length ? `${plural(chosen.length, 'framework')} selected.` : 'Choose at least one framework.'}
      >
        {can('auditor') && (
          <Button variant="primary" onClick={start} disabled={busy || !chosen.length}>
            <Play size={15} aria-hidden /> {busy ? 'Starting…' : 'Start assessment'}
          </Button>
        )}
      </StepFooter>
    </>
  )
}

/** What will be assessed, shown before a run starts. */
export function Review({ assessment, frameworks, names }: { assessment: Assessment; frameworks: FrameworkId[]; names?: Record<string, string> }) {
  return (
    <dl className="space-y-4 text-sm">
      <div>
        <dt className="type-caption text-muted">Client and assessment</dt>
        <dd className="mt-0.5 font-semibold text-fg">
          {assessment.client} · {assessment.name}
        </dd>
      </div>
      <div>
        <dt className="type-caption text-muted">Platforms you selected</dt>
        <dd className="mt-0.5 text-fg">{assessment.environment.length ? assessment.environment.map(platformName).join(', ') : 'Detected from the files'}</dd>
      </div>
      <div>
        <dt className="type-caption text-muted">Devices</dt>
        <dd className="mt-0.5 text-fg">
          {plural(assessment.deviceCount, 'device')} from {plural(assessment.files, 'file')}
          {assessment.files > assessment.deviceCount && <span className="text-muted"> ({assessment.files - assessment.deviceCount} skipped)</span>}
        </dd>
      </div>
      <div>
        <dt className="type-caption text-muted">Frameworks</dt>
        <dd className="mt-0.5 text-fg">{frameworks.length ? frameworks.map((f) => fwShort(f, names)).join(', ') : <span className="text-fail">None selected</span>}</dd>
      </div>
      <div className="border-t border-border pt-4">
        <dt className="type-caption text-muted">What happens next</dt>
        <dd className="mt-1.5">
          <ol className="space-y-1 text-muted">
            <li>1. Security checks on every device</li>
            <li>2. Zone exposure modelling</li>
            <li>3. Compliance evaluation</li>
            <li>4. Four reports (PDF): technical audit, executive summary, compliance assessment and remediation plan</li>
          </ol>
          <p className="mt-2 text-xs text-muted">You can watch each step in the live log. Finding statuses you set earlier are kept.</p>
        </dd>
      </div>
    </dl>
  )
}
