import { ImageUp, Loader2, Trash2 } from 'lucide-react'
import { useRef, useState } from 'react'
import { logoUrl, removeLogo, uploadLogo } from '../api/client'
import { Button } from './ui'

/** Upload, show and remove a logo (organisation branding, or a client logo for one assessment). */
export function LogoField({ label, target, has, canEdit, onChange, hint }: { label: string; target: { assessmentId?: string }; has: boolean; canEdit: boolean; onChange: () => void; hint?: string }) {
  const input = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()
  const [bust, setBust] = useState(() => Date.now())
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setErr(undefined)
    try {
      await fn()
      setBust(Date.now())
      onChange()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
      if (input.current) input.current.value = ''
    }
  }
  return (
    <div>
      <div className="mb-1 text-xs font-semibold text-muted">{label}</div>
      <div className="flex flex-wrap items-center gap-3">
        <div className="grid h-14 w-36 place-items-center border border-border bg-white p-2">
          {has ? <img src={logoUrl(target, bust)} alt={`${label} preview`} className="max-h-10 max-w-full object-contain" /> : <span className="text-xs text-[#6b7079]">No logo</span>}
        </div>
        {canEdit && (
          <div className="flex gap-2">
            <Button size="sm" onClick={() => input.current?.click()} disabled={busy}>
              {busy ? <Loader2 size={14} className="animate-spin" aria-hidden /> : <ImageUp size={14} aria-hidden />} {has ? 'Replace' : 'Upload'}
            </Button>
            {has && (
              <Button size="sm" variant="ghost" onClick={() => run(() => removeLogo(target))} disabled={busy} aria-label={`Remove ${label.toLowerCase()}`}>
                <Trash2 size={14} aria-hidden />
              </Button>
            )}
            <input ref={input} type="file" accept="image/png,image/jpeg,image/svg+xml" className="sr-only" tabIndex={-1} aria-label={`Choose ${label.toLowerCase()}`} onChange={(e) => e.target.files?.[0] && run(() => uploadLogo(target, e.target.files![0]))} />
          </div>
        )}
      </div>
      <p className="mt-1 text-xs text-muted">{hint ?? 'PNG, JPEG or SVG, up to 512 KB. Word reports use PNG or JPEG only.'}</p>
      {err && <p role="alert" className="mt-1 text-xs text-fail">{err}</p>}
    </div>
  )
}
