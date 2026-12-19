import clsx from 'clsx'
import { ArrowLeft, Check } from 'lucide-react'
import { useEffect, type ReactNode } from 'react'
import { Link, Navigate, useNavigate, useParams } from 'react-router-dom'
import { getAssessment } from '../../api/client'
import type { Assessment } from '../../api/types'
import { Button, ErrorState, Skeleton } from '../../components/ui'
import { useAssessment } from '../../lib/assessment'
import { reachable, resumeStep, STEPS, stepIndex, wizardPath, type StepId } from '../../lib/journey'
import { useAsync } from '../../lib/useAsync'
import StepEnvironment from './StepEnvironment'
import StepFrameworks from './StepFrameworks'
import StepReport from './StepReport'
import StepRun from './StepRun'
import StepUpload from './StepUpload'

export interface StepProps {
  assessment: Assessment
  reload: () => void
}

/** The guided assessment: environment → upload → frameworks → run (live log) → results and report. */
export default function Wizard() {
  const { assessmentId: id, step } = useParams<{ assessmentId: string; step: StepId }>()
  const { setAssessmentId } = useAssessment()
  const a = useAsync(() => (id ? getAssessment(id) : Promise.resolve(undefined)), [id])

  // The header's assessment picker follows the assessment open in the wizard.
  useEffect(() => {
    if (id) setAssessmentId(id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id])

  if (!id) return <Frame current="environment">{<StepEnvironment />}</Frame>
  if (a.error) return <Frame current={step ?? 'environment'}><ErrorState error={a.error} onRetry={a.reload} /></Frame>
  if (!a.data) return <Frame current={step ?? 'environment'}><Skeleton className="h-96" /></Frame>

  const assessment = a.data
  if (!step || !STEPS.some((s) => s.id === step)) return <Navigate to={wizardPath(id, resumeStep(assessment))} replace />
  const open = reachable(assessment)
  if (!open[step]) return <Navigate to={wizardPath(id, resumeStep(assessment))} replace />

  const props = { assessment, reload: a.reload }
  return (
    <Frame current={step} assessment={assessment}>
      {step === 'environment' && <StepEnvironment assessment={assessment} />}
      {step === 'upload' && <StepUpload {...props} />}
      {step === 'frameworks' && <StepFrameworks {...props} />}
      {step === 'run' && <StepRun {...props} />}
      {step === 'report' && <StepReport {...props} />}
    </Frame>
  )
}

function Frame({ current, assessment, children }: { current: StepId; assessment?: Assessment; children: ReactNode }) {
  return (
    <div className="mx-auto max-w-[1280px]">
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <Link to="/assessments" className="type-caption inline-flex items-center gap-1 text-muted hover:text-fg">
            <ArrowLeft size={13} aria-hidden /> All assessments
          </Link>
          <h1 className="type-h2 mt-1 truncate text-fg">{assessment ? `${assessment.client} · ${assessment.name}` : 'New assessment'}</h1>
        </div>
      </div>
      <Stepper current={current} assessment={assessment} />
      <div className="mt-8">{children}</div>
    </div>
  )
}

function Stepper({ current, assessment }: { current: StepId; assessment?: Assessment }) {
  const open = reachable(assessment)
  const cur = stepIndex(current)
  const ran = !!assessment?.lastCompleteRun
  // A step counts as done once the journey has moved past it (or, for the run, once a run has finished).
  const done = (i: number) => {
    const id = STEPS[i].id
    if (!assessment) return false
    if (id === 'environment') return true
    if (id === 'upload') return assessment.deviceCount > 0
    if (id === 'frameworks') return !!assessment.lastRun || cur > i
    if (id === 'run') return ran && !assessment.needsRun
    return false
  }
  return (
    <nav aria-label="Assessment steps">
      <ol className="grid grid-cols-5 border border-border bg-surface">
        {STEPS.map((s, i) => {
          const isCur = i === cur
          const isDone = !isCur && done(i)
          const can = !!assessment && open[s.id] && !isCur
          const body = (
            <>
              <span
                className={clsx(
                  'grid h-7 w-7 shrink-0 place-items-center text-[13px] font-bold',
                  isCur ? 'bg-accent text-accent-fg' : isDone ? 'bg-primary text-primary-fg' : 'border border-border-strong text-muted',
                )}
                aria-hidden
              >
                {isDone ? <Check size={15} strokeWidth={2.5} /> : i + 1}
              </span>
              <span className="hidden min-w-0 text-left md:block">
                <span className={clsx('block truncate text-[13px] font-semibold', isCur || isDone ? 'text-fg' : 'text-muted')}>{s.label}</span>
                <span className="hidden truncate text-xs text-muted xl:block">{s.hint}</span>
              </span>
              <span className="sr-only md:hidden">{s.label}</span>
              <span className="sr-only">{isCur ? ' (current step)' : isDone ? ' (done)' : can ? '' : ' (not available yet)'}</span>
            </>
          )
          const cls = clsx(
            'flex h-full w-full items-center justify-center gap-3 px-3 py-3 md:justify-start',
            isCur && 'shadow-[inset_0_-3px_0_var(--accent)]',
          )
          return (
            <li key={s.id} className={clsx('min-w-0', i > 0 && 'border-l border-border')} aria-current={isCur ? 'step' : undefined}>
              {can ? (
                <Link to={wizardPath(assessment!.id, s.id)} className={clsx(cls, 'hover:bg-surface-2')}>
                  {body}
                </Link>
              ) : (
                <div className={cls}>{body}</div>
              )}
            </li>
          )
        })}
      </ol>
      <p className="mt-2 text-xs text-muted md:hidden">
        Step {cur + 1} of {STEPS.length}: <span className="font-semibold text-fg">{STEPS[cur].label}</span>
      </p>
    </nav>
  )
}

/** The same footer on every step: back on the left, the one next action on the right. */
export function StepFooter({ back, children, note }: { back?: { to: string; label?: string }; children?: ReactNode; note?: ReactNode }) {
  const navigate = useNavigate()
  return (
    <div className="z-10 -mx-5 mt-8 sm:sticky sm:bottom-0 flex flex-wrap items-center gap-3 border-t border-border bg-bg/95 px-5 py-4 backdrop-blur sm:-mx-8 sm:px-8">
      {back && (
        <Button variant="ghost" onClick={() => navigate(back.to)}>
          <ArrowLeft size={15} aria-hidden /> {back.label ?? 'Back'}
        </Button>
      )}
      <div className="min-w-0 flex-1 text-sm text-muted">{note}</div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  )
}
