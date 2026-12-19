import clsx from 'clsx'
import { Check, Cpu, X } from 'lucide-react'
import { useState } from 'react'
import { AssistantChat } from '../components/Assistant'
import { Card, PageHeader } from '../components/ui'
import { PreviewBanner } from '../preview/PreviewBanner'

const CAN = [
  'Explain a finding in plain English, with the config lines behind it',
  'Draft fix commands and a change plan with test and back-out steps',
  'Answer questions about reachability, devices and results',
  'Summarise an assessment for management',
]
const CANT = [
  'Connect to devices or change their configuration',
  'Send anything outside your network',
  'Mark a finding fixed: only a new run of the updated config can',
]

export default function AssistantPage() {
  const [readConfigs, setReadConfigs] = useState(true)
  const [history, setHistory] = useState(false)
  return (
    <>
      <PageHeader title="Assistant" description="Ask questions about your results. It explains findings, drafts fixes and change plans, and summarises assessments." />
      <PreviewBanner feature="The AI assistant" />
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Card bodyClassName="p-5">
          <AssistantChat className="h-[min(640px,70vh)]" />
        </Card>

        <div className="space-y-4">
          <Card title="Model">
            <div className="flex items-start gap-3">
              <Cpu size={20} className="mt-0.5 shrink-0 text-ok" aria-hidden />
              <div className="text-sm">
                <p className="font-medium text-fg">
                  <span className="inline-flex bg-ok-soft px-1.5 py-0.5 text-xs font-semibold text-ok">Ready</span>
                </p>
                <p className="mt-1 text-muted">Runs on a local model on this server. Nothing leaves your network.</p>
                <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                  <dt className="text-muted">Model</dt>
                  <dd className="font-mono text-fg">local-model-placeholder</dd>
                  <dt className="text-muted">Runs on</dt>
                  <dd className="text-fg">This server</dd>
                </dl>
              </div>
            </div>
          </Card>

          <Card title="Settings">
            <div className="space-y-4">
              <Switch on={readConfigs} onChange={setReadConfigs} label="Allow the assistant to read configs" hint="Lets it quote exact config lines. Off: it sees findings only." />
              <Switch on={history} onChange={setHistory} label="Keep conversation history" hint="Off: conversations are cleared when you close them." />
            </div>
          </Card>

          <Card title="What it can and can’t do">
            <h3 className="text-xs font-semibold text-muted">It can</h3>
            <ul className="mt-1 space-y-1.5 text-sm">
              {CAN.map((c) => (
                <li key={c} className="flex gap-2 text-fg">
                  <Check size={16} className="mt-0.5 shrink-0 text-ok" aria-hidden /> {c}
                </li>
              ))}
            </ul>
            <h3 className="mt-4 text-xs font-semibold text-muted">It can’t</h3>
            <ul className="mt-1 space-y-1.5 text-sm">
              {CANT.map((c) => (
                <li key={c} className="flex gap-2 text-fg">
                  <X size={16} className="mt-0.5 shrink-0 text-fail" aria-hidden /> {c}
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </>
  )
}

function Switch({ on, onChange, label, hint }: { on: boolean; onChange: (v: boolean) => void; label: string; hint: string }) {
  return (
    <div className="flex items-start gap-3">
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-label={label}
        onClick={() => onChange(!on)}
        className={clsx('relative mt-0.5 inline-flex h-6 w-11 shrink-0 items-center border', on ? 'border-fg bg-fg' : 'border-border-strong bg-surface-2')}
      >
        <span className={clsx('h-4 w-4 transition-transform', on ? 'translate-x-6 bg-surface' : 'translate-x-1 bg-muted')} />
      </button>
      <div className="text-sm">
        <div className="font-medium text-fg">
          {label} <span className="text-xs font-normal text-muted">({on ? 'on' : 'off'})</span>
        </div>
        <div className="text-xs text-muted">{hint}</div>
      </div>
    </div>
  )
}
