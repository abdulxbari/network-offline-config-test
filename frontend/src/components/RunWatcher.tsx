import { CheckCircle2, X, XCircle } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { getAssessment } from '../api/client'
import type { Assessment } from '../api/types'
import { useAssessment } from '../lib/assessment'
import { wizardPath } from '../lib/journey'

/**
 * Tells the user when an assessment run finishes while they are elsewhere in the app.
 * Polls only while the current assessment has a run in progress.
 */
export function RunWatcher() {
  const { assessmentId } = useAssessment()
  const { pathname } = useLocation()
  const [toast, setToast] = useState<{ a: Assessment; ok: boolean }>()
  const watching = useRef<string | null>(null)

  useEffect(() => {
    let live = true
    let timer: number | undefined
    const tick = async () => {
      try {
        const a = await getAssessment(assessmentId)
        if (!live) return
        const run = a.lastRun
        const running = run && (run.status === 'queued' || run.status === 'running')
        if (running) watching.current = run.id
        else if (run && watching.current === run.id) {
          watching.current = null
          // On the run screen the user already sees the result.
          if (!window.location.pathname.endsWith('/run')) setToast({ a, ok: run.status === 'done' })
        }
        timer = window.setTimeout(tick, running ? 4000 : 20000)
      } catch {
        timer = window.setTimeout(tick, 20000)
      }
    }
    void tick()
    return () => {
      live = false
      window.clearTimeout(timer)
    }
  }, [assessmentId])

  if (!toast || pathname.endsWith('/run')) return null
  return (
    <div role="status" className="fixed right-4 bottom-4 z-50 flex max-w-sm items-start gap-3 border border-border bg-surface p-4">
      {toast.ok ? <CheckCircle2 size={20} className="shrink-0 text-ok" aria-hidden /> : <XCircle size={20} className="shrink-0 text-fail" aria-hidden />}
      <div className="min-w-0 text-sm">
        <div className="font-semibold text-fg">{toast.ok ? 'Assessment complete' : 'The run stopped'}</div>
        <div className="truncate text-muted">
          {toast.a.client} · {toast.a.name}
        </div>
        <Link to={wizardPath(toast.a.id, toast.ok ? 'report' : 'run')} onClick={() => setToast(undefined)} className="mt-1 inline-block font-semibold text-fg underline">
          {toast.ok ? 'Open results and reports' : 'See what happened'}
        </Link>
      </div>
      <button onClick={() => setToast(undefined)} className="p-0.5 text-muted hover:text-fg" aria-label="Dismiss">
        <X size={15} />
      </button>
    </div>
  )
}
