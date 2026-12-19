/* Small form helpers shared by the admin screens. Styled to match Settings. */
import clsx from 'clsx'
import { Check, Copy, Info } from 'lucide-react'
import { useState, type InputHTMLAttributes, type ReactNode } from 'react'

export const inputCls = 'h-9 min-w-0 border border-border-strong bg-surface px-2.5 text-sm text-fg disabled:opacity-60'
export const labelCls = 'flex flex-col gap-1 text-xs font-medium text-muted'

export function Field({ label, hint, className, mono, ...props }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: ReactNode; mono?: boolean }) {
  return (
    <label className={clsx(labelCls, className)}>
      {label}
      <input {...props} className={clsx(inputCls, mono && 'font-mono')} />
      {hint && <span className="font-normal">{hint}</span>}
    </label>
  )
}

export function Toggle({ label, hint, checked, onChange }: { label: string; hint?: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-start gap-2.5 text-sm text-fg">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--fg)]" />
      <span>
        {label}
        {hint && <span className="block text-xs text-muted">{hint}</span>}
      </span>
    </label>
  )
}

/** Neutral explanatory note. */
export function Note({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <p role="note" className={clsx('flex items-start gap-2 border-l-4 border-[var(--note)] bg-surface-2 px-3 py-2 text-sm text-fg', className)}>
      <Info size={15} className="mt-0.5 shrink-0 text-note" aria-hidden />
      <span>{children}</span>
    </p>
  )
}

/** Status line shown after a preview action (nothing is sent anywhere). */
export function LocalNotice({ text }: { text?: string }) {
  if (!text) return null
  return (
    <span role="status" className="text-xs text-ok">
      {text}
    </span>
  )
}

/** Read-only value with a copy button. */
export function CopyField({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className={labelCls}>
      <span>{label}</span>
      <span className="flex gap-2">
        <input readOnly value={value} aria-label={label} className={clsx(inputCls, 'flex-1 bg-surface-2 font-mono text-xs')} />
        <button
          type="button"
          onClick={() => {
            navigator.clipboard?.writeText(value).catch(() => undefined)
            setCopied(true)
            setTimeout(() => setCopied(false), 1500)
          }}
          className="inline-flex h-9 items-center gap-1.5 border border-border-strong bg-surface px-3 text-xs font-medium text-fg hover:bg-surface-2"
        >
          {copied ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </span>
    </div>
  )
}

export function StatusTag({ tone, children }: { tone: 'ok' | 'fail' | 'warn' | 'muted'; children: ReactNode }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        tone === 'ok' && 'bg-ok-soft text-ok',
        tone === 'fail' && 'bg-fail-soft text-fail',
        tone === 'warn' && 'bg-warn-soft text-warn',
        tone === 'muted' && 'bg-surface-2 text-muted',
      )}
    >
      {children}
    </span>
  )
}
