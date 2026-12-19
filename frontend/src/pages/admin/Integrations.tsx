import clsx from 'clsx'
import { PlugZap, RefreshCw } from 'lucide-react'
import { useState, type FormEvent, type ReactNode } from 'react'
import { getIntegrations, saveIntegrations, syncTickets, testIntegration } from '../../api/client'
import type { IntegrationSettings, Severity } from '../../api/types'
import { Button, Card, ErrorState, LoadingRows, PageHeader, SeverityBadge } from '../../components/ui'
import { Field, Note, Toggle, inputCls, labelCls } from '../../components/formParts'
import { useAsync } from '../../lib/useAsync'

const SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
type System = 'jira' | 'servicenow' | 'siem'

export default function Integrations() {
  const { data, error, loading, reload } = useAsync(() => getIntegrations(), [])
  if (loading && !data)
    return (
      <>
        <Header />
        <LoadingRows rows={8} />
      </>
    )
  if (error || !data)
    return (
      <>
        <Header />
        <ErrorState error={error ?? new Error('Not available')} onRetry={reload} />
      </>
    )
  return (
    <>
      <Header />
      <Form key={JSON.stringify(data)} initial={data} onSaved={reload} />
    </>
  )
}

function Header() {
  return (
    <PageHeader
      title="Integrations"
      description="Send findings to Jira or ServiceNow as tickets and follow their status back, and forward events to your SIEM. Only systems inside your network that you name here are contacted."
    />
  )
}

function Form({ initial, onSaved }: { initial: IntegrationSettings; onSaved: () => void }) {
  const [cfg, setCfg] = useState(initial)
  const [jiraToken, setJiraToken] = useState('')
  const [snowPassword, setSnowPassword] = useState('')
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  const [busy, setBusy] = useState(false)
  const set = <K extends keyof IntegrationSettings>(k: K, v: Partial<IntegrationSettings[K]>) => setCfg((c) => ({ ...c, [k]: { ...c[k], ...v } }))

  const save = async (e?: FormEvent) => {
    e?.preventDefault()
    setBusy(true)
    setMsg(undefined)
    try {
      await saveIntegrations({ ...cfg, jiraToken: jiraToken || null, servicenowPassword: snowPassword || null })
      setMsg({ ok: true, text: 'Saved. Secrets are stored encrypted and are never shown again.' })
      onSaved()
      return true
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : String(err) })
      return false
    } finally {
      setBusy(false)
    }
  }
  const test = async (system: System) => {
    if (!(await save())) return
    const r = await testIntegration(system)
    setMsg({ ok: r.ok, text: r.message })
  }

  return (
    <form onSubmit={save} className="space-y-6">
      <Note>
        Calls go only to the addresses below, from the ABH2 server. HTTPS is required unless you allow plain HTTP; paste your internal certificate authority under TLS if these systems use one.
      </Note>
      {msg && (
        <div role="status" className={clsx('border px-4 py-3 text-sm', msg.ok ? 'border-ok/40 bg-ok-soft text-fg' : 'border-fail/40 bg-fail-soft text-fail')}>
          {msg.text}
        </div>
      )}

      <div className="grid gap-6 xl:grid-cols-2">
        <System title="Jira" enabled={cfg.jira.enabled} onToggle={(v) => set('jira', { enabled: v })} onTest={() => void test('jira')} busy={busy}>
          <Field label="Jira address" mono value={cfg.jira.url} onChange={(e) => set('jira', { url: e.target.value })} placeholder="https://jira.example.internal" />
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Project key" mono value={cfg.jira.project} onChange={(e) => set('jira', { project: e.target.value.toUpperCase() })} placeholder="NET" />
            <Field label="Issue type" value={cfg.jira.issueType} onChange={(e) => set('jira', { issueType: e.target.value })} />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className={labelCls}>
              Sign-in
              <select className={inputCls} value={cfg.jira.authType} onChange={(e) => set('jira', { authType: e.target.value as 'basic' | 'bearer' })}>
                <option value="basic">User and API token (Cloud, or Server with basic)</option>
                <option value="bearer">Personal access token (Data Center / Server)</option>
              </select>
            </label>
            {cfg.jira.authType === 'basic' && <Field label="User (email)" value={cfg.jira.user} onChange={(e) => set('jira', { user: e.target.value })} />}
          </div>
          <Field
            label={cfg.jira.authType === 'basic' ? 'API token' : 'Personal access token'}
            type="password"
            autoComplete="new-password"
            value={jiraToken}
            onChange={(e) => setJiraToken(e.target.value)}
            placeholder={cfg.jira.tokenSet ? 'Saved (leave blank to keep)' : ''}
          />
          <SeverityMap label="Priority for each severity" value={cfg.jira.priorities} onChange={(p) => set('jira', { priorities: p as Record<Severity, string> })} />
          <AutoRow auto={cfg.jira.auto} min={cfg.jira.minSeverity} onAuto={(v) => set('jira', { auto: v })} onMin={(v) => set('jira', { minSeverity: v })} />
        </System>

        <System title="ServiceNow" enabled={cfg.servicenow.enabled} onToggle={(v) => set('servicenow', { enabled: v })} onTest={() => void test('servicenow')} busy={busy}>
          <Field label="Instance address" mono value={cfg.servicenow.url} onChange={(e) => set('servicenow', { url: e.target.value })} placeholder="https://acme.service-now.example" />
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Table" mono value={cfg.servicenow.table} onChange={(e) => set('servicenow', { table: e.target.value })} />
            <Field label="Assignment group (sys_id or name)" value={cfg.servicenow.assignmentGroup} onChange={(e) => set('servicenow', { assignmentGroup: e.target.value })} />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="User" value={cfg.servicenow.user} onChange={(e) => set('servicenow', { user: e.target.value })} />
            <Field label="Password" type="password" autoComplete="new-password" value={snowPassword} onChange={(e) => setSnowPassword(e.target.value)} placeholder={cfg.servicenow.passwordSet ? 'Saved (leave blank to keep)' : ''} />
          </div>
          <SeverityMap label="Urgency and impact for each severity (1 high – 3 low)" value={cfg.servicenow.urgency} numeric onChange={(p) => set('servicenow', { urgency: p as Record<Severity, number> })} />
          <Field
            label="States that mean resolved"
            mono
            value={cfg.servicenow.resolvedStates.join(', ')}
            onChange={(e) => set('servicenow', { resolvedStates: e.target.value.split(/[,\s]+/).filter(Boolean) })}
            hint="Incident defaults: 6 Resolved, 7 Closed."
          />
          <AutoRow auto={cfg.servicenow.auto} min={cfg.servicenow.minSeverity} onAuto={(v) => set('servicenow', { auto: v })} onMin={(v) => set('servicenow', { minSeverity: v })} />
        </System>

        <System title="SIEM (syslog)" enabled={cfg.siem.enabled} onToggle={(v) => set('siem', { enabled: v })} onTest={() => void test('siem')} busy={busy}>
          <p className="text-sm text-muted">Works with Splunk, Microsoft Sentinel (through your log collector), QRadar or any syslog receiver. Forwarding starts from when you turn it on.</p>
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_110px]">
            <Field label="Host" mono value={cfg.siem.host} onChange={(e) => set('siem', { host: e.target.value })} placeholder="siem-collector.example.internal" />
            <Field label="Port" type="number" value={cfg.siem.port} onChange={(e) => set('siem', { port: Number(e.target.value) })} />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className={labelCls}>
              Transport
              <select className={inputCls} value={cfg.siem.protocol} onChange={(e) => set('siem', { protocol: e.target.value as 'tls' | 'tcp' | 'udp' })}>
                <option value="tls">TLS (recommended)</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
            <label className={labelCls}>
              Format
              <select className={inputCls} value={cfg.siem.format} onChange={(e) => set('siem', { format: e.target.value as 'cef' | 'json' })}>
                <option value="cef">CEF</option>
                <option value="json">JSON</option>
              </select>
            </label>
          </div>
          <fieldset className="space-y-1.5">
            <legend className="text-xs font-medium text-muted">Send</legend>
            <Toggle label="Audit log (sign-ins, changes, exports)" checked={cfg.siem.events.audit} onChange={(v) => set('siem', { events: { ...cfg.siem.events, audit: v } })} />
            <Toggle label="New findings" checked={cfg.siem.events.findings} onChange={(v) => set('siem', { events: { ...cfg.siem.events, findings: v } })} />
            <Toggle label="Assessment run results" checked={cfg.siem.events.runs} onChange={(v) => set('siem', { events: { ...cfg.siem.events, runs: v } })} />
          </fieldset>
          {cfg.siem.protocol !== 'tls' && cfg.siem.enabled && <p className="text-xs text-warn">Without TLS, events cross the network unencrypted.</p>}
        </System>

        <Card title="TLS">
          <div className="space-y-3">
            <label className={labelCls}>
              Internal certificate authority (PEM, optional)
              <textarea className={clsx(inputCls, 'h-28 py-2 font-mono text-xs')} value={cfg.tls.caPem} onChange={(e) => set('tls', { caPem: e.target.value })} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} />
            </label>
            <Toggle label="Allow plain HTTP addresses" hint="Not recommended: tokens and finding details would cross the network unencrypted." checked={cfg.tls.allowInsecureHttp} onChange={(v) => set('tls', { allowInsecureHttp: v })} />
          </div>
        </Card>
      </div>

      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? 'Saving…' : 'Save integrations'}
        </Button>
        <Button
          type="button"
          onClick={async () => {
            const r = await syncTickets()
            setMsg({ ok: !r.failed, text: `Checked ${r.checked} ticket${r.checked === 1 ? '' : 's'}: ${r.closed} closed${r.failed ? `, ${r.failed} couldn't be read` : ''}. Ticket status is also synced every 30 minutes.` })
          }}
        >
          <RefreshCw size={16} aria-hidden /> Sync ticket status now
        </Button>
      </div>
    </form>
  )
}

function System({ title, enabled, onToggle, onTest, busy, children }: { title: string; enabled: boolean; onToggle: (v: boolean) => void; onTest: () => void; busy: boolean; children: ReactNode }) {
  return (
    <Card
      title={title}
      actions={
        <label className="flex items-center gap-2 text-sm text-fg">
          <input type="checkbox" checked={enabled} onChange={(e) => onToggle(e.target.checked)} className="h-4 w-4 accent-[var(--fg)]" /> On
        </label>
      }
    >
      <fieldset disabled={!enabled} className={clsx('space-y-3', !enabled && 'opacity-60')}>
        {children}
        <Button type="button" size="sm" disabled={busy || !enabled} onClick={onTest}>
          <PlugZap size={14} aria-hidden /> Save and test connection
        </Button>
      </fieldset>
    </Card>
  )
}

function SeverityMap({ label, value, onChange, numeric }: { label: string; value: Record<string, string | number>; onChange: (v: Record<string, string | number>) => void; numeric?: boolean }) {
  return (
    <fieldset>
      <legend className="text-xs font-medium text-muted">{label}</legend>
      <div className="mt-1 grid gap-1.5 sm:grid-cols-2">
        {SEVS.map((s) => (
          <label key={s} className="flex items-center justify-between gap-2 text-sm">
            <SeverityBadge severity={s} />
            <input
              aria-label={`${label}: ${s}`}
              className={clsx(inputCls, numeric ? 'w-16 text-right' : 'w-32')}
              type={numeric ? 'number' : 'text'}
              min={1}
              max={3}
              value={value[s] ?? ''}
              onChange={(e) => onChange({ ...value, [s]: numeric ? Number(e.target.value) : e.target.value })}
            />
          </label>
        ))}
      </div>
    </fieldset>
  )
}

function AutoRow({ auto, min, onAuto, onMin }: { auto: boolean; min: Severity; onAuto: (v: boolean) => void; onMin: (v: Severity) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-3 border-t border-border pt-3">
      <Toggle label="Create tickets automatically after each run" hint="For open findings without a ticket, up to 50 per run." checked={auto} onChange={onAuto} />
      <label className="flex items-center gap-2 text-xs text-muted">
        For
        <select className={inputCls} value={min} onChange={(e) => onMin(e.target.value as Severity)} aria-label="Lowest severity for automatic tickets">
          {SEVS.map((s) => (
            <option key={s} value={s}>
              {s} and above
            </option>
          ))}
        </select>
      </label>
    </div>
  )
}
