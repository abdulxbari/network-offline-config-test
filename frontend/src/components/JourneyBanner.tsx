import clsx from 'clsx'
import { ArrowRight, Check } from 'lucide-react'
import { Link, useLocation } from 'react-router-dom'
import { getAssessment } from '../api/client'
import { useAssessment } from '../lib/assessment'
import { nextAction, stepIndex, STEPS, wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

/**
 * Where the current assessment stands in the journey and the one next thing to do.
 * Full on the dashboard; compact above result pages, shown only while results are missing or out of date.
 */
export function JourneyBanner({ compact }: { compact?: boolean }) {
  const { assessmentId } = useAssessment()
  const { pathname } = useLocation()
  const { data: a } = useAsync(() => getAssessment(assessmentId), [assessmentId, pathname])
  if (!a) return null
  const next = nextAction(a)
  const complete = next.step === 'report'
  if (compact && complete) return null
  const at = stepIndex(next.step)

  if (compact)
    return (
      <div className="mb-6 flex flex-wrap items-center gap-3 border border-border border-l-4 border-l-[var(--note)] bg-surface px-4 py-2.5 text-sm">
        <span className="min-w-0 flex-1 text-fg">
          <span className="font-semibold">Step {at + 1} of {STEPS.length}.</span> {next.text}
        </span>
        <Link to={wizardPath(a.id, next.step)} className="inline-flex items-center gap-1 font-semibold text-fg hover:underline">
          {next.cta} <ArrowRight size={14} aria-hidden />
        </Link>
      </div>
    )

  return (
    <section className="mb-6 border border-border bg-surface" aria-label="Assessment progress">
      <div className="flex flex-wrap items-center gap-4 px-5 py-4">
        <div className="min-w-0 flex-1">
          <div className="type-caption text-muted">{complete ? `All ${STEPS.length} steps done` : `Step ${at + 1} of ${STEPS.length}: ${STEPS[at].label}`}</div>
          <p className="mt-0.5 text-[15px] font-semibold text-fg">{next.text}</p>
        </div>
        <Link to={wizardPath(a.id, next.step)} className={clsx('inline-flex h-10 items-center gap-2 px-4 text-sm font-semibold', complete ? 'border border-border-strong text-fg hover:bg-surface-2' : 'bg-primary text-primary-fg hover:opacity-90')}>
          {next.cta} <ArrowRight size={15} aria-hidden />
        </Link>
      </div>
      <ol className="grid grid-cols-5 border-t border-border">
        {STEPS.map((s, i) => {
          const done = complete || i < at
          return (
            <li key={s.id} className={clsx('flex items-center gap-2 px-3 py-2 text-xs', i > 0 && 'border-l border-border', i === at && !complete ? 'font-semibold text-fg' : done ? 'text-fg' : 'text-muted')}>
              <span className={clsx('grid h-4 w-4 shrink-0 place-items-center text-[10px] font-bold', done ? 'bg-primary text-primary-fg' : i === at ? 'bg-accent text-accent-fg' : 'border border-border-strong')} aria-hidden>
                {done ? <Check size={11} strokeWidth={3} /> : i + 1}
              </span>
              <span className="hidden truncate sm:inline">{s.label}</span>
              <span className="sr-only">{done ? ' done' : i === at ? ' current' : ''}</span>
            </li>
          )
        })}
      </ol>
    </section>
  )
}
