import clsx from 'clsx'
import { Search, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { searchAssessment } from '../api/client'
import type { SearchResults } from '../api/types'
import { useAssessment } from '../lib/assessment'
import { fwShort } from '../lib/journey'
import { SeverityBadge } from './ui'

type Hit = { key: string; group: string; label: string; sub: string; to: string; sev?: SearchResults['findings'][number]['severity'] }

/** Search the current assessment's devices, findings and compliance controls. Press / to focus. */
export function GlobalSearch() {
  const { assessmentId } = useAssessment()
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [res, setRes] = useState<{ q: string; data: SearchResults }>()
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const input = useRef<HTMLInputElement>(null)
  const box = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement
      if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName)) {
        e.preventDefault()
        input.current?.focus()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])
  useEffect(() => {
    const term = q.trim()
    if (term.length < 2) return
    const t = window.setTimeout(() => {
      searchAssessment(assessmentId, term).then((data) => setRes({ q: term, data })).catch(() => undefined)
    }, 250)
    return () => window.clearTimeout(t)
  }, [q, assessmentId])
  useEffect(() => {
    const close = (e: MouseEvent) => !box.current?.contains(e.target as Node) && setOpen(false)
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [])

  const data = q.trim().length >= 2 && res ? res.data : undefined
  const hits: Hit[] = data
    ? [
        ...data.devices.map((d) => ({ key: `d${d.id}`, group: 'Devices', label: d.hostname, sub: `${d.os} · ${d.role}`, to: `/devices/${d.id}` })),
        ...data.findings.map((f) => ({ key: `f${f.id}`, group: 'Findings', label: f.title, sub: `${f.hostname} · ${f.detail || f.checkId}${f.status !== 'open' ? ` · ${f.status.replace('_', ' ')}` : ''}`, to: `/findings?status=all&finding=${f.id}`, sev: f.severity })),
        ...data.controls.map((c) => ({ key: `c${c.framework}${c.id}`, group: 'Controls', label: `${fwShort(c.framework)} ${c.id}`, sub: c.title, to: `/compliance?framework=${c.framework}&control=${encodeURIComponent(c.id)}` })),
      ]
    : []
  const go = (h: Hit) => {
    setOpen(false)
    setQ('')
    navigate(h.to)
  }

  return (
    <div ref={box} className="relative hidden w-64 shrink-0 md:block xl:w-80">
      <Search size={15} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden />
      <input
        ref={input}
        value={q}
        onChange={(e) => {
          setQ(e.target.value)
          setOpen(true)
          setActive(0)
        }}
        onFocus={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            setOpen(false)
            input.current?.blur()
            return
          }
          if (!hits.length) return
          if (e.key === 'ArrowDown') {
            e.preventDefault()
            setActive((a) => Math.min(hits.length - 1, a + 1))
          }
          if (e.key === 'ArrowUp') {
            e.preventDefault()
            setActive((a) => Math.max(0, a - 1))
          }
          if (e.key === 'Enter') go(hits[active])
        }}
        placeholder="Search devices, findings, controls  (/)"
        className="h-9 w-full border border-border-strong bg-surface pr-8 pl-8 text-sm text-fg placeholder:text-muted"
        role="combobox"
        aria-expanded={open && q.trim().length >= 2}
        aria-controls="search-results"
        aria-activedescendant={hits[active] ? `sr-${hits[active].key}` : undefined}
        aria-label="Search this assessment"
      />
      {q && (
        <button onClick={() => setQ('')} className="absolute top-1/2 right-2 -translate-y-1/2 p-0.5 text-muted hover:text-fg" aria-label="Clear search">
          <X size={14} />
        </button>
      )}
      {open && q.trim().length >= 2 && (
        <ul id="search-results" role="listbox" className="absolute top-full right-0 z-30 mt-1 max-h-[460px] w-[min(480px,90vw)] overflow-y-auto border border-border bg-surface py-1">
          {!data && <li className="px-3 py-2 text-sm text-muted">Searching…</li>}
          {data && hits.length === 0 && <li className="px-3 py-2 text-sm text-muted">Nothing matches “{q.trim()}”.</li>}
          {hits.map((h, i) => (
            <li key={h.key} id={`sr-${h.key}`} role="option" aria-selected={i === active}>
              {(i === 0 || hits[i - 1].group !== h.group) && <div className="type-caption px-3 pt-2 pb-1 text-muted">{h.group}</div>}
              <button onMouseEnter={() => setActive(i)} onClick={() => go(h)} className={clsx('flex w-full items-start gap-2 px-3 py-1.5 text-left', i === active && 'bg-surface-2')}>
                {h.sev && <SeverityBadge severity={h.sev} className="mt-0.5 shrink-0" />}
                <span className="min-w-0">
                  <span className="block truncate text-sm font-medium text-fg">{h.label}</span>
                  <span className="block truncate text-xs text-muted">{h.sub}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
