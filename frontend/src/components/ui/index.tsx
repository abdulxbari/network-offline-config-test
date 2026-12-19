import clsx from 'clsx'
import { AlertTriangle, Check, Copy, RotateCw, X } from 'lucide-react'
import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react'
import type { FindingStatus, Severity } from '../../api/types'
import { STATUS_LABEL } from '../../api/types'

/* ---------- Buttons ---------- */
type BtnVariant = 'primary' | 'secondary' | 'ghost' | 'danger'
export function Button({
  variant = 'secondary',
  size = 'md',
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnVariant; size?: 'sm' | 'md' }) {
  return (
    <button
      {...props}
      className={clsx(
        'type-label inline-flex items-center justify-center gap-2 whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50',
        size === 'sm' ? 'h-8 px-3 text-[13px]' : 'h-10 px-4',
        variant === 'primary' && 'bg-primary text-primary-fg hover:opacity-90',
        variant === 'secondary' && 'border border-border-strong bg-surface text-fg hover:bg-surface-2',
        variant === 'ghost' && 'text-muted hover:bg-surface-2 hover:text-fg',
        variant === 'danger' && 'bg-fail text-white hover:opacity-90',
        className,
      )}
    />
  )
}

/* ---------- Layout bits ---------- */
export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="type-h2 text-fg">{title}</h1>
        {description && <p className="mt-1 text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

export function Card({ title, actions, children, className, bodyClassName }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section className={clsx('rounded-lg border border-border bg-surface', className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-2 border-b border-border px-5 py-3.5">
          <h2 className="type-h4 text-fg">{title}</h2>
          {actions}
        </header>
      )}
      <div className={clsx('p-5', bodyClassName)}>{children}</div>
    </section>
  )
}

/* ---------- Severity & status ---------- */
export const SEV_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
const SEV_CLASS: Record<Severity, string> = {
  critical: 'bg-critical-soft text-critical',
  high: 'bg-high-soft text-high',
  medium: 'bg-medium-soft text-medium',
  low: 'bg-low-soft text-low',
  info: 'bg-info-soft text-muted',
}
export const SEV_BAR: Record<Severity, string> = { critical: 'bg-critical', high: 'bg-high', medium: 'bg-medium-mark', low: 'bg-low', info: 'bg-info' }

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={clsx('inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 text-xs font-semibold', SEV_CLASS[severity], className)}>
      <span className={clsx('h-1.5 w-1.5', SEV_BAR[severity])} aria-hidden />
      {SEV_LABEL[severity]}
    </span>
  )
}

export function StatusPill({ status }: { status: FindingStatus }) {
  return (
    <span
      className={clsx(
        'inline-flex px-2 py-0.5 text-xs font-medium',
        status === 'open' && 'bg-surface-2 text-fg ring-1 ring-border ring-inset',
        status === 'fixed' && 'bg-ok-soft text-ok',
        (status === 'accepted' || status === 'false_positive') && 'bg-info-soft text-info',
      )}
    >
      {STATUS_LABEL[status]}
    </span>
  )
}

export function ResultBadge({ result }: { result: 'pass' | 'fail' | 'na' }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-semibold',
        result === 'pass' && 'bg-ok-soft text-ok',
        result === 'fail' && 'bg-fail-soft text-fail',
        result === 'na' && 'bg-info-soft text-info',
      )}
    >
      {result === 'pass' ? <Check size={12} aria-hidden /> : result === 'fail' ? <X size={12} aria-hidden /> : null}
      {result === 'pass' ? 'Pass' : result === 'fail' ? 'Fail' : 'N/A'}
    </span>
  )
}

/** One bar split by severity. Always paired with labels, never colour alone. */
export function SeverityStack({ counts, className }: { counts: Record<Severity, number>; className?: string }) {
  const total = Object.values(counts).reduce((a, b) => a + b, 0)
  if (!total) return <div className={clsx('h-2 bg-surface-2', className)} />
  return (
    <div className={clsx('flex h-2 gap-px overflow-hidden', className)} role="img" aria-label={(Object.keys(counts) as Severity[]).filter((k) => counts[k]).map((k) => `${counts[k]} ${k}`).join(', ')}>
      {(Object.keys(counts) as Severity[]).map((k) => (counts[k] ? <div key={k} className={SEV_BAR[k]} style={{ width: `${(counts[k] / total) * 100}%` }} /> : null))}
    </div>
  )
}

/* ---------- States ---------- */
export function Skeleton({ className }: { className?: string }) {
  return <div className={clsx('skeleton', className)} aria-hidden />
}

export function LoadingRows({ rows = 6 }: { rows?: number }) {
  return (
    <div className="space-y-2 p-4" role="status" aria-label="Loading">
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className="h-9 w-full" />
      ))}
    </div>
  )
}

export function EmptyState({ icon, title, body, action }: { icon?: ReactNode; title: string; body?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      {icon && <div className="mb-3 bg-surface-2 p-3 text-muted">{icon}</div>}
      <h3 className="type-h4 text-fg">{title}</h3>
      {body && <p className="mt-1 max-w-sm text-sm text-muted">{body}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function ErrorState({ error, onRetry }: { error: Error; onRetry: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center justify-center px-6 py-14 text-center">
      <div className="mb-3 bg-fail-soft p-3 text-fail">
        <AlertTriangle size={20} aria-hidden />
      </div>
      <h3 className="text-sm font-semibold text-fg">Couldn't load this data</h3>
      <p className="mt-1 max-w-sm text-sm text-muted">{error.message}</p>
      <Button className="mt-4" onClick={onRetry}>
        <RotateCw size={14} aria-hidden /> Try again
      </Button>
    </div>
  )
}

/* ---------- Form controls ---------- */
export function Select({ label, value, onChange, options, className }: { label: string; value: string; onChange: (v: string) => void; options: { value: string; label: string }[]; className?: string }) {
  return (
    <label className={clsx('flex flex-col gap-1 text-xs font-medium text-muted', className)}>
      {label}
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-9 rounded-md border border-border-strong bg-surface px-2 text-sm text-fg"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  )
}

/* ---------- Tabs ---------- */
export function Tabs<T extends string>({ tabs, value, onChange, label }: { tabs: { id: T; label: string; count?: number }[]; value: T; onChange: (t: T) => void; label: string }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  return (
    <div role="tablist" aria-label={label} className="-mb-px flex gap-1 overflow-x-auto border-b border-border">
      {tabs.map((t, i) => (
        <button
          key={t.id}
          ref={(el) => {
            refs.current[i] = el
          }}
          role="tab"
          aria-selected={value === t.id}
          tabIndex={value === t.id ? 0 : -1}
          onClick={() => onChange(t.id)}
          onKeyDown={(e) => {
            const dir = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
            if (!dir) return
            const next = (i + dir + tabs.length) % tabs.length
            onChange(tabs[next].id)
            refs.current[next]?.focus()
          }}
          className={clsx(
            'shrink-0 border-b-2 px-3 py-2 text-sm font-medium whitespace-nowrap',
            value === t.id ? 'border-fg text-fg' : 'border-transparent text-muted hover:text-fg',
          )}
        >
          {t.label}
          {t.count !== undefined && <span className="num ml-1.5 rounded bg-surface-2 px-1.5 text-xs text-muted">{t.count}</span>}
        </button>
      ))}
    </div>
  )
}

/* ---------- Side panel (drawer) ---------- */
export function Drawer({ open, onClose, title, children, footer }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; footer?: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const prev = document.activeElement as HTMLElement | null
    ref.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
      if (e.key === 'Tab' && ref.current) {
        const f = ref.current.querySelectorAll<HTMLElement>('button, [href], select, input, textarea, [tabindex]:not([tabindex="-1"])')
        if (!f.length) return
        const first = f[0]
        const last = f[f.length - 1]
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault()
          last.focus()
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault()
          first.focus()
        }
      }
    }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      prev?.focus()
    }
  }, [open, onClose])
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="absolute inset-0 bg-black/40" onClick={onClose} aria-hidden />
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'Details'} className="relative flex h-full w-full max-w-2xl flex-col border-l border-border bg-surface outline-none">
        <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
          <div className="min-w-0 flex-1">{title}</div>
          <button onClick={onClose} className="rounded p-1 text-muted hover:bg-surface-2 hover:text-fg" aria-label="Close panel">
            <X size={18} />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer && <div className="border-t border-border px-5 py-3">{footer}</div>}
      </div>
    </div>
  )
}

/* ---------- Code ---------- */
export function CodeBlock({ code, label, lineNumbers }: { code: string | { line: number; text: string }[]; label: string; lineNumbers?: boolean }) {
  const [copied, setCopied] = useState(false)
  const text = typeof code === 'string' ? code : code.map((l) => l.text).join('\n')
  const lines = typeof code === 'string' ? code.split('\n').map((t, i) => ({ line: i + 1, text: t })) : code
  return (
    <div className="overflow-hidden rounded-md border border-border bg-surface-2">
      <div className="flex items-center justify-between border-b border-border px-3 py-1.5">
        <span className="text-xs font-medium text-muted">{label}</span>
        <button
          onClick={() => {
            navigator.clipboard?.writeText(text).catch(() => undefined)
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          }}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs text-muted hover:bg-surface hover:text-fg"
        >
          {copied ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre tabIndex={0} aria-label={label} className="overflow-x-auto p-3 font-mono text-[12.5px] leading-relaxed text-fg">
        {lines.map((l) => (
          <div key={l.line} className="flex">
            {lineNumbers && <span className="num mr-4 inline-block w-10 shrink-0 text-right text-muted select-none">{l.line}</span>}
            <span className="whitespace-pre">{l.text}</span>
          </div>
        ))}
      </pre>
    </div>
  )
}

/* ---------- Table helpers ---------- */
export const th = 'px-3 py-2.5 text-left text-xs font-semibold text-muted whitespace-nowrap'
export const td = 'px-3 py-2.5 align-middle'

export function TableBox({ children, label }: { children: ReactNode; label: string }) {
  return (
    <div className="relative overflow-x-auto" role="region" aria-label={label} tabIndex={0}>
      <table className="w-full min-w-[720px] border-collapse text-sm">{children}</table>
    </div>
  )
}

export function Truncate({ text, className }: { text: string; className?: string }) {
  return (
    <span className={clsx('block truncate', className)} title={text}>
      {text}
    </span>
  )
}
