import clsx from 'clsx'
import { CalendarClock, Plus, Send } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  createSchedule,
  deleteSchedule,
  getAlerts,
  getDrift,
  listAlertMessages,
  listAssessments,
  listDrift,
  listSchedules,
  saveAlerts,
  testAlert,
  updateSchedule,
} from '../api/client'
import type { AlertChannel, AlertSettings, DriftItem, ScheduleInfo, ScheduleInput } from '../api/types'
import { Button, Card, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, TableBox, Tabs, td, th } from '../components/ui'
import { Field, Toggle, inputCls, labelCls } from '../components/formParts'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

type Tab = 'schedules' | 'drift' | 'alerts' | 'log'
const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—')

export default function Schedules() {
  const { can } = useAuth()
  const [tab, setTab] = useState<Tab>('schedules')
  const tabs: { id: Tab; label: string }[] = [
    { id: 'schedules', label: 'Scheduled runs' },
    { id: 'drift', label: 'Config changes' },
    ...(can('admin') ? ([{ id: 'alerts', label: 'Alerts' }, { id: 'log', label: 'Alert log' }] as const) : []),
  ]
  return (
    <>
      <PageHeader title="Schedules and alerts" description="Re-assess on a schedule, see what changed in each device's configuration, and get told when it matters." />
      <div className="mb-5">
        <Tabs<Tab> label="Automation views" value={tab} onChange={setTab} tabs={tabs} />
      </div>
      {tab === 'schedules' && <SchedulesTab canEdit={can('auditor')} />}
      {tab === 'drift' && <DriftTab />}
      {tab === 'alerts' && <AlertsTab />}
      {tab === 'log' && <LogTab />}
    </>
  )
}

/* ---------- scheduled runs ---------- */
function SchedulesTab({ canEdit }: { canEdit: boolean }) {
  const { data, error, loading, reload } = useAsync(() => listSchedules(), [])
  const [editing, setEditing] = useState<ScheduleInfo | 'new'>()
  if (loading && !data) return <LoadingRows rows={4} />
  if (error) return <ErrorState error={error} onRetry={reload} />
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted">
          A scheduled run analyses the assessment's current configurations again, picks up new checks and advisories, and makes fresh reports. To bring in new exports
          automatically, use <Link to="/collectors" className="underline">collectors</Link>.
        </p>
        {canEdit && (
          <Button variant="primary" onClick={() => setEditing('new')}>
            <Plus size={16} aria-hidden /> New schedule
          </Button>
        )}
      </div>
      <Card bodyClassName="p-0">
        {!data?.length ? (
          <EmptyState icon={<CalendarClock size={20} aria-hidden />} title="No schedules" body="Add one to re-run an assessment daily, weekly or monthly." />
        ) : (
          <TableBox label="Scheduled runs">
            <thead className="bg-surface-2">
              <tr>
                <th scope="col" className={th}>Assessment</th>
                <th scope="col" className={th}>When</th>
                <th scope="col" className={th}>Next run</th>
                <th scope="col" className={th}>Last run</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {data.map((s) => (
                <tr key={s.id} className={clsx(!s.enabled && 'opacity-60')}>
                  <td className={td}>
                    <button className="text-left font-medium text-fg hover:underline" onClick={() => setEditing(s)}>
                      {s.assessmentName}
                    </button>
                  </td>
                  <td className={clsx(td, 'text-sm')}>
                    {s.description}
                    <span className="block text-xs text-muted">{s.enabled ? `Server time (${s.timezone})` : 'Turned off'}</span>
                  </td>
                  <td className={clsx(td, 'text-xs text-muted')}>{s.enabled ? when(s.nextRunAt) : '—'}</td>
                  <td className={clsx(td, 'text-xs text-muted')}>
                    {when(s.lastRunAt)}
                    {s.lastMessage && <span className="block">{s.lastMessage}</span>}
                    {s.lastJobId && (
                      <Link to={wizardPath(s.assessmentId, 'run')} className="underline">
                        View run
                      </Link>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </TableBox>
        )}
      </Card>
      <Drawer open={!!editing} onClose={() => setEditing(undefined)} title={<h2 className="type-h4 text-fg">{editing === 'new' ? 'New schedule' : 'Schedule'}</h2>}>
        {editing && (
          <ScheduleForm
            key={editing === 'new' ? 'new' : editing.id}
            s={editing === 'new' ? undefined : editing}
            canEdit={canEdit}
            onDone={() => {
              setEditing(undefined)
              reload()
            }}
          />
        )}
      </Drawer>
    </div>
  )
}

function ScheduleForm({ s, canEdit, onDone }: { s?: ScheduleInfo; canEdit: boolean; onDone: () => void }) {
  const { assessmentId } = useAssessment()
  const assessments = useAsync(() => listAssessments(), [])
  const [form, setForm] = useState<ScheduleInput>(s ?? { assessmentId, frequency: 'weekly', hour: 2, minute: 0, weekday: 6, dayOfMonth: 1, enabled: true })
  const [err, setErr] = useState<string>()
  const save = async (e: FormEvent) => {
    e.preventDefault()
    setErr(undefined)
    try {
      if (s) await updateSchedule(s.id, form)
      else await createSchedule(form)
      onDone()
    } catch (x) {
      setErr(x instanceof Error ? x.message : String(x))
    }
  }
  return (
    <form onSubmit={save} className="space-y-4">
      <fieldset disabled={!canEdit} className="space-y-4">
        <label className={labelCls}>
          Assessment
          <select className={inputCls} value={form.assessmentId} onChange={(e) => setForm({ ...form, assessmentId: e.target.value })}>
            {(assessments.data ?? []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.client} · {a.name}
              </option>
            ))}
          </select>
        </label>
        <div className="grid gap-3 sm:grid-cols-3">
          <label className={labelCls}>
            How often
            <select className={inputCls} value={form.frequency} onChange={(e) => setForm({ ...form, frequency: e.target.value as ScheduleInput['frequency'] })}>
              <option value="daily">Every day</option>
              <option value="weekly">Every week</option>
              <option value="monthly">Every month</option>
            </select>
          </label>
          {form.frequency === 'weekly' && (
            <label className={labelCls}>
              On
              <select className={inputCls} value={form.weekday} onChange={(e) => setForm({ ...form, weekday: Number(e.target.value) })}>
                {DAYS.map((d, i) => (
                  <option key={d} value={i}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
          )}
          {form.frequency === 'monthly' && (
            <Field label="Day of the month (1–28)" type="number" min={1} max={28} value={form.dayOfMonth} onChange={(e) => setForm({ ...form, dayOfMonth: Number(e.target.value) })} />
          )}
          <label className={labelCls}>
            At (server time)
            <input
              type="time"
              className={inputCls}
              value={`${String(form.hour).padStart(2, '0')}:${String(form.minute).padStart(2, '0')}`}
              onChange={(e) => {
                const [h, m] = e.target.value.split(':').map(Number)
                setForm({ ...form, hour: h || 0, minute: m || 0 })
              }}
            />
          </label>
        </div>
        <Toggle label="Schedule is on" checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} />
        <p className="text-xs text-muted">The run uses the permissions of the person who saves the schedule.</p>
      </fieldset>
      {err && (
        <p role="alert" className="text-sm text-fail">
          {err}
        </p>
      )}
      {canEdit && (
        <div className="flex gap-2 border-t border-border pt-4">
          <Button type="submit" variant="primary">
            {s ? 'Save' : 'Add schedule'}
          </Button>
          {s && (
            <Button
              type="button"
              variant="ghost"
              className="ml-auto text-fail"
              onClick={async () => {
                if (!window.confirm('Delete this schedule?')) return
                await deleteSchedule(s.id)
                onDone()
              }}
            >
              Delete
            </Button>
          )}
        </div>
      )}
    </form>
  )
}

/* ---------- config drift ---------- */
function DriftTab() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => listDrift(assessmentId), [assessmentId])
  const [open, setOpen] = useState<DriftItem>()
  if (loading && !data) return <LoadingRows rows={4} />
  if (error) return <ErrorState error={error} onRetry={reload} />
  if (!data?.length)
    return (
      <Card>
        <EmptyState title="No configuration changes yet" body="When a newer export of a device is uploaded or collected, what changed is recorded here, with the findings it added or fixed." />
      </Card>
    )
  return (
    <>
      <Card bodyClassName="p-0">
        <TableBox label="Configuration changes">
          <thead className="bg-surface-2">
            <tr>
              <th scope="col" className={th}>When</th>
              <th scope="col" className={th}>Device</th>
              <th scope="col" className={clsx(th, 'text-right')}>Lines</th>
              <th scope="col" className={clsx(th, 'text-right')}>New findings</th>
              <th scope="col" className={clsx(th, 'text-right')}>Fixed</th>
              <th scope="col" className={th}>From</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {data.map((d) => (
              <tr key={d.id}>
                <td className={clsx(td, 'text-xs whitespace-nowrap text-muted')}>{when(d.at)}</td>
                <td className={td}>
                  <button className="font-mono text-sm text-fg hover:underline" onClick={() => setOpen(d)}>
                    {d.hostname}
                  </button>
                </td>
                <td className={clsx(td, 'num text-right text-xs')}>
                  <span className="text-ok">+{d.added}</span> <span className="text-fail">−{d.removed}</span>
                </td>
                <td className={clsx(td, 'num text-right', d.newFindings ? 'font-semibold text-fail' : 'text-muted')}>{d.newFindings}</td>
                <td className={clsx(td, 'num text-right', d.fixedFindings ? 'text-ok' : 'text-muted')}>{d.fixedFindings}</td>
                <td className={clsx(td, 'text-xs text-muted')}>{d.source === 'collector' ? 'Collector' : 'Upload'}</td>
              </tr>
            ))}
          </tbody>
        </TableBox>
      </Card>
      <Drawer open={!!open} onClose={() => setOpen(undefined)} title={open && <h2 className="type-h4 text-fg">{open.hostname}: what changed</h2>}>
        {open && <DriftDiff id={open.id} />}
      </Drawer>
    </>
  )
}

function DriftDiff({ id }: { id: number }) {
  const { data, error, loading, reload } = useAsync(() => getDrift(id), [id])
  if (loading && !data) return <LoadingRows rows={6} />
  if (error || !data) return <ErrorState error={error ?? new Error('Not found')} onRetry={reload} />
  return (
    <div className="border border-border bg-surface-2">
      <div className="border-b border-border px-3 py-1.5 text-xs text-muted">
        +{data.added} added, −{data.removed} removed · secrets are masked{data.truncated && ' · long changes are cut short'}
      </div>
      <div className="max-h-[70vh] overflow-auto" role="region" aria-label="Configuration changes" tabIndex={0}>
        <table className="w-full border-collapse font-mono text-[12.5px] leading-relaxed">
          <tbody>
            {data.diff.map((r, i) => (
              <tr key={i} className={clsx(r.kind === 'add' && 'bg-ok-soft', r.kind === 'del' && 'bg-fail-soft', r.kind === 'hunk' && 'bg-surface')}>
                <td className="w-6 px-2 text-center text-muted select-none">
                  <span aria-hidden>{r.kind === 'add' ? '+' : r.kind === 'del' ? '−' : ''}</span>
                  <span className="sr-only">{r.kind === 'add' ? 'Added' : r.kind === 'del' ? 'Removed' : ''}</span>
                </td>
                <td className={clsx('pr-3 whitespace-pre', r.kind === 'hunk' ? 'font-sans text-xs text-muted' : 'text-fg')}>{r.text}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/* ---------- alerts ---------- */
function AlertsTab() {
  const { data, error, loading, reload } = useAsync(() => getAlerts(), [])
  if (loading && !data) return <LoadingRows rows={6} />
  if (error || !data) return <ErrorState error={error ?? new Error('Not available')} onRetry={reload} />
  return <AlertsForm key={JSON.stringify(data)} initial={data} onSaved={reload} />
}

function AlertsForm({ initial, onSaved }: { initial: AlertSettings; onSaved: () => void }) {
  const [cfg, setCfg] = useState(initial)
  const [secrets, setSecrets] = useState({ emailPassword: '', teamsUrl: '', slackUrl: '', webhookUrl: '' })
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  const save = async () => {
    setMsg(undefined)
    try {
      const { ruleLabels: _labels, ...rest } = cfg
      await saveAlerts({
        ...rest,
        emailPassword: secrets.emailPassword || null,
        teamsUrl: secrets.teamsUrl || null,
        slackUrl: secrets.slackUrl || null,
        webhookUrl: secrets.webhookUrl || null,
      })
      setMsg({ ok: true, text: 'Saved.' })
      onSaved()
      return true
    } catch (e) {
      setMsg({ ok: false, text: e instanceof Error ? e.message : String(e) })
      return false
    }
  }
  const test = async (ch: AlertChannel) => {
    if (!(await save())) return
    const r = await testAlert(ch)
    setMsg({ ok: r.ok, text: r.message })
  }
  const hook = (ch: 'teams' | 'slack' | 'webhook', label: string, key: 'teamsUrl' | 'slackUrl' | 'webhookUrl') => (
    <ChannelCard title={label} on={cfg[ch].enabled} onToggle={(v) => setCfg({ ...cfg, [ch]: { ...cfg[ch], enabled: v } })} onTest={() => void test(ch)}>
      <Field
        label="Webhook address"
        mono
        type="password"
        autoComplete="off"
        value={secrets[key]}
        onChange={(e) => setSecrets({ ...secrets, [key]: e.target.value })}
        placeholder={cfg[ch].urlSet ? `Saved (${cfg[ch].host}); leave blank to keep` : 'https://…'}
        hint="The address contains a secret token, so it's stored encrypted and not shown again."
      />
    </ChannelCard>
  )
  return (
    <div className="space-y-6">
      {msg && (
        <div role="status" className={clsx('border px-4 py-3 text-sm', msg.ok ? 'border-ok/40 bg-ok-soft text-fg' : 'border-fail/40 bg-fail-soft text-fail')}>
          {msg.text}
        </div>
      )}
      <Card title="When to alert">
        <div className="space-y-2">
          {Object.entries(cfg.ruleLabels).map(([k, label]) => (
            <Toggle key={k} label={label} checked={!!cfg.rules[k]} onChange={(v) => setCfg({ ...cfg, rules: { ...cfg.rules, [k]: v } })} />
          ))}
        </div>
      </Card>
      <p className="text-sm text-muted">Alerts go only to the addresses below, from the ABH2 server; in an offline installation, only systems inside your network can be reached.</p>
      <div className="grid gap-6 xl:grid-cols-2">
        <ChannelCard title="Email (your mail relay)" on={cfg.email.enabled} onToggle={(v) => setCfg({ ...cfg, email: { ...cfg.email, enabled: v } })} onTest={() => void test('email')}>
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_90px]">
            <Field label="Mail relay (SMTP host)" mono value={cfg.email.host} onChange={(e) => setCfg({ ...cfg, email: { ...cfg.email, host: e.target.value } })} />
            <Field label="Port" type="number" value={cfg.email.port} onChange={(e) => setCfg({ ...cfg, email: { ...cfg.email, port: Number(e.target.value) } })} />
          </div>
          <label className={labelCls}>
            Security
            <select className={inputCls} value={cfg.email.security} onChange={(e) => setCfg({ ...cfg, email: { ...cfg.email, security: e.target.value as AlertSettings['email']['security'] } })}>
              <option value="starttls">STARTTLS (port 587)</option>
              <option value="tls">TLS (port 465)</option>
              <option value="none">None (internal relay only)</option>
            </select>
          </label>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="User (optional)" value={cfg.email.user} onChange={(e) => setCfg({ ...cfg, email: { ...cfg.email, user: e.target.value } })} />
            <Field label="Password" type="password" autoComplete="new-password" value={secrets.emailPassword} onChange={(e) => setSecrets({ ...secrets, emailPassword: e.target.value })} placeholder={cfg.email.passwordSet ? 'Saved (leave blank to keep)' : ''} />
          </div>
          <Field label="From" value={cfg.email.from} onChange={(e) => setCfg({ ...cfg, email: { ...cfg.email, from: e.target.value } })} placeholder="abh2@example.internal" />
          <Field label="To (comma-separated)" value={cfg.email.to.join(', ')} onChange={(e) => setCfg({ ...cfg, email: { ...cfg.email, to: e.target.value.split(',').map((x) => x.trim()) } })} />
        </ChannelCard>
        {hook('teams', 'Microsoft Teams', 'teamsUrl')}
        {hook('slack', 'Slack', 'slackUrl')}
        {hook('webhook', 'Other webhook (JSON)', 'webhookUrl')}
      </div>
      <Button variant="primary" onClick={() => void save()}>
        Save alerts
      </Button>
    </div>
  )
}

function ChannelCard({ title, on, onToggle, onTest, children }: { title: string; on: boolean; onToggle: (v: boolean) => void; onTest: () => void; children: React.ReactNode }) {
  return (
    <Card
      title={title}
      actions={
        <label className="flex items-center gap-2 text-sm text-fg">
          <input type="checkbox" checked={on} onChange={(e) => onToggle(e.target.checked)} className="h-4 w-4 accent-[var(--fg)]" /> On
        </label>
      }
    >
      <fieldset disabled={!on} className={clsx('space-y-3', !on && 'opacity-60')}>
        {children}
        <Button type="button" size="sm" onClick={onTest}>
          <Send size={14} aria-hidden /> Save and send a test
        </Button>
      </fieldset>
    </Card>
  )
}

function LogTab() {
  const { data, error, loading, reload } = useAsync(() => listAlertMessages(), [])
  if (loading && !data) return <LoadingRows rows={4} />
  if (error) return <ErrorState error={error} onRetry={reload} />
  if (!data?.length)
    return (
      <Card>
        <EmptyState title="No alerts yet" body="Alerts appear here when a rule fires, with whether each channel received them." />
      </Card>
    )
  return (
    <Card bodyClassName="p-0">
      <TableBox label="Alert log">
        <thead className="bg-surface-2">
          <tr>
            <th scope="col" className={th}>When</th>
            <th scope="col" className={th}>Alert</th>
            <th scope="col" className={th}>Delivery</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {data.map((m) => (
            <tr key={m.id}>
              <td className={clsx(td, 'text-xs whitespace-nowrap text-muted')}>{when(m.at)}</td>
              <td className={td}>
                <span className="font-medium text-fg">{m.title}</span>
                <span className="block text-xs text-muted">{m.body}</span>
              </td>
              <td className={clsx(td, 'text-xs')}>
                <span className={clsx('font-semibold', m.status === 'sent' ? 'text-ok' : m.status === 'failed' ? 'text-fail' : 'text-muted')}>
                  {m.status === 'sent' ? 'Sent' : m.status === 'failed' ? 'Failed' : 'Waiting'}
                </span>
                {Object.entries(m.results).map(([ch, r]) => (
                  <span key={ch} className="block text-muted">
                    {ch}: {r === 'ok' ? 'delivered' : r}
                  </span>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </TableBox>
    </Card>
  )
}
