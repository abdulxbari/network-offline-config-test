import clsx from 'clsx'
import { AlertTriangle, MessagesSquare, SendHorizontal } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { CodeBlock, Drawer } from './ui'

/* ---------- Scripted sample replies ---------- */
type Inline = string | { finding: string; text: string } | { device: string } | { mono: string }
type Block = { p: Inline[] } | { ul: Inline[][] } | { code: string; label: string }

const SUGGESTED_PROMPTS = [
  'Explain the top finding on fw-hq-01',
  'Draft a change plan to fix the guest network access',
  'Which devices can be reached from Guest Wi-Fi?',
  'Summarise this assessment for management',
]

const REPLIES: Record<string, Block[]> = {
  [SUGGESTED_PROMPTS[0]]: [
    { p: ['The top finding on ', { device: 'fw-hq-01' }, ' is ', { finding: 'F-102', text: 'SSL-VPN on an affected FortiOS version' }, ' (priority score 97).'] },
    { p: ['The config shows FortiOS 7.2.5 with SSL-VPN switched on:'] },
    { code: 'config vpn ssl settings\n    set status enable\n    set port 10443', label: 'fw-hq-01 · lines 812–815' },
    { p: ['That version is affected by ', { mono: 'CVE-2024-21762' }, ', which is on the CISA list of known exploited vulnerabilities. Because the VPN listens on the internet-facing port, anyone on the internet could try it.'] },
    { p: ['Quickest safe step: turn off SSL-VPN until you can upgrade to 7.2.7 or later. The next finding on this device, ', { finding: 'F-103', text: 'guest network can reach internal servers' }, ', is also worth fixing this week.'] },
  ],
  [SUGGESTED_PROMPTS[1]]: [
    { p: ['Here is a draft change plan for ', { finding: 'F-103', text: 'guest network can reach internal servers' }, ' on ', { device: 'fw-hq-01' }, '.'] },
    { ul: [['1. Before: export the current config and note policy 14’s hit count.'], ['2. Change: limit policy 14 to the internet interface and web/DNS services.'], ['3. Test: from a guest device, browse the web; check that ', { mono: '10.30.0.10' }, ' does not answer.'], ['4. Back-out: restore the saved policy 14 settings.'], ['5. After: upload the new config and run the assessment to verify the finding is gone.']] },
    { code: 'config firewall policy\n    edit 14\n        set dstintf "wan1"\n        set dstaddr "all"\n        set service "HTTP" "HTTPS" "DNS"\n    next\nend', label: 'Proposed commands (FortiOS)' },
    { p: ['Low risk: guests lose access only to internal addresses, which they should not need.'] },
  ],
  [SUGGESTED_PROMPTS[2]]: [
    { p: ['From the firewall rules and routes in the uploaded configs, Guest Wi-Fi (', { mono: '10.40.0.0/24' }, ') can reach:'] },
    { ul: [[{ device: 'fw-hq-01' }, ': the internet and, through policy 14, every internal address on any service.'], [{ device: 'dc-fw-01' }, ': the Servers network, because rule ', { mono: 'temp-any' }, ' allows any source from head office.'], ['The Management network is not reachable from guests (blocked by policy 3).']] },
    { p: ['Fixing ', { finding: 'F-103', text: 'the guest policy' }, ' closes two of the four attack paths.'] },
  ],
  [SUGGESTED_PROMPTS[3]]: [
    { p: ['Summary for management (8 devices, run 19 Dec 2026):'] },
    { ul: [['Overall: 4 issues need action this week. Two are known to be used by attackers in the wild.'], ['Biggest risk: the internet router and head office firewall run software with known, actively exploited flaws.'], ['Guest Wi-Fi is not properly separated from the company servers.'], ['Progress: 2 fixes verified this month; 2 are overdue.']] },
    { p: ['Recommended decision: approve an emergency change window this weekend for ', { device: 'edge-rtr-01' }, ' and ', { device: 'fw-hq-01' }, '.'] },
  ],
}

const FALLBACK: Block[] = [
  { p: ['This is a preview, so I can only answer the suggested questions with sample replies. In the full product I would answer using the findings and configs in this assessment, and point to the exact lines I used.'] },
]

/* ---------- Rendering ---------- */
function InlineView({ part, onNavigate }: { part: Inline; onNavigate?: () => void }) {
  if (typeof part === 'string') return <>{part}</>
  if ('mono' in part) return <code className="bg-surface-2 px-1 font-mono text-[12.5px]">{part.mono}</code>
  if ('device' in part)
    return (
      <Link to="/network" onClick={onNavigate} className="font-mono text-[12.5px] text-fg underline underline-offset-2">
        {part.device}
      </Link>
    )
  return (
    <Link to={`/priorities?finding=${part.finding}`} onClick={onNavigate} className="text-fg underline underline-offset-2">
      {part.text}
    </Link>
  )
}

function Reply({ blocks, onNavigate }: { blocks: Block[]; onNavigate?: () => void }) {
  return (
    <div className="space-y-2">
      {blocks.map((b, i) =>
        'p' in b ? (
          <p key={i}>{b.p.map((x, j) => <InlineView key={j} part={x} onNavigate={onNavigate} />)}</p>
        ) : 'ul' in b ? (
          <ul key={i} className="space-y-1 pl-1">
            {b.ul.map((li, j) => (
              <li key={j}>{li.map((x, k) => <InlineView key={k} part={x} onNavigate={onNavigate} />)}</li>
            ))}
          </ul>
        ) : (
          <CodeBlock key={i} code={b.code} label={b.label} />
        ),
      )}
    </div>
  )
}

interface Msg {
  from: 'you' | 'assistant'
  text?: string
  blocks?: Block[]
}

/** Chat with the assistant. Used in the header panel and on the Assistant page. */
export function AssistantChat({ onNavigate, className }: { onNavigate?: () => void; className?: string }) {
  const [msgs, setMsgs] = useState<Msg[]>([])
  const [input, setInput] = useState('')
  const [thinking, setThinking] = useState(false)
  const end = useRef<HTMLDivElement>(null)

  useEffect(() => {
    end.current?.scrollIntoView({ block: 'nearest' })
  }, [msgs, thinking])

  const ask = (q: string) => {
    const text = q.trim()
    if (!text || thinking) return
    setMsgs((m) => [...m, { from: 'you', text }])
    setInput('')
    setThinking(true)
    const match = Object.keys(REPLIES).find((k) => k.toLowerCase() === text.toLowerCase())
    setTimeout(() => {
      setMsgs((m) => [...m, { from: 'assistant', blocks: match ? REPLIES[match] : FALLBACK }])
      setThinking(false)
    }, 500)
  }

  return (
    <div className={clsx('flex min-h-0 flex-col', className)}>
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto" aria-live="polite" aria-label="Conversation" role="log">
        {msgs.length === 0 && (
          <div className="text-sm text-muted">
            <p>Ask about the findings and configs in this assessment. I can explain a finding, draft a fix or change plan, or summarise the results.</p>
          </div>
        )}
        {msgs.map((m, i) => (
          <div key={i} className={clsx('text-sm', m.from === 'you' ? 'ml-8 border border-border bg-surface-2 px-3 py-2 text-fg' : 'mr-4 text-fg')}>
            <div className="mb-1 text-[11px] font-semibold tracking-wide text-muted uppercase">{m.from === 'you' ? 'You' : 'Assistant'}</div>
            {m.text ?? (m.blocks && <Reply blocks={m.blocks} onNavigate={onNavigate} />)}
          </div>
        ))}
        {thinking && (
          <p className="text-sm text-muted" role="status">
            Assistant is writing…
          </p>
        )}
        <div ref={end} />
      </div>

      <div className="mt-4 space-y-3 border-t border-border pt-4">
        <div className="flex flex-wrap gap-2" aria-label="Suggested questions" role="group">
          {SUGGESTED_PROMPTS.map((p) => (
            <button key={p} type="button" onClick={() => ask(p)} disabled={thinking} className="border border-border px-2.5 py-1 text-left text-xs text-fg hover:bg-surface-2 disabled:opacity-50">
              {p}
            </button>
          ))}
        </div>
        <form
          className="flex items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            ask(input)
          }}
        >
          <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs font-medium text-muted">
            Your question
            <input value={input} onChange={(e) => setInput(e.target.value)} placeholder="e.g. Why is fw-hq-01 ranked first?" className="h-10 border border-border-strong bg-surface px-3 text-sm text-fg" />
          </label>
          <button type="submit" disabled={!input.trim() || thinking} className="inline-flex h-10 items-center gap-2 bg-primary px-4 text-sm font-medium text-primary-fg hover:opacity-90 disabled:opacity-50">
            <SendHorizontal size={16} aria-hidden /> Send
          </button>
        </form>
        <p className="flex items-start gap-1.5 text-xs text-muted">
          <AlertTriangle size={14} className="mt-px shrink-0 text-warn" aria-hidden />
          Check before you apply: the assistant can be wrong.
        </p>
      </div>
    </div>
  )
}

export function AssistantTitle({ children }: { children?: ReactNode }) {
  return (
    <div>
      <h2 className="type-h4 text-fg">Assistant</h2>
      <p className="text-xs text-muted">{children ?? 'Runs on a local model. Nothing leaves your network.'}</p>
    </div>
  )
}

/** Header button that opens the assistant panel. */
export function AssistantButton() {
  const [open, setOpen] = useState(false)
  const close = () => setOpen(false)
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Open the assistant"
        className="inline-flex items-center gap-1.5 p-2 text-sm font-medium text-muted hover:bg-surface-2 hover:text-fg"
      >
        <MessagesSquare size={18} aria-hidden />
        <span className="hidden md:inline">Ask</span>
      </button>
      <Drawer open={open} onClose={close} title={<AssistantTitle />}>
        <AssistantChat onNavigate={close} className="h-full" />
      </Drawer>
    </>
  )
}
