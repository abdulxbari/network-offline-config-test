import { FlaskConical } from 'lucide-react'

/**
 * Marks a screen built ahead of its backend. Everything on it is sample data,
 * and actions only change what is on screen.
 */
export function PreviewBanner({ feature }: { feature?: string }) {
  return (
    <div role="note" className="mb-6 flex items-start gap-3 border border-note/30 bg-info-soft px-4 py-3 text-sm text-fg">
      <FlaskConical size={18} className="mt-0.5 shrink-0 text-note" aria-hidden />
      <p>
        <span className="font-semibold">Preview with sample data.</span>{' '}
        <span className="text-muted">
          {feature ? `${feature} isn't connected to the server yet. ` : "This screen isn't connected to the server yet. "}
          It shows how the feature will work; changes you make here aren't saved.
        </span>
      </p>
    </div>
  )
}
