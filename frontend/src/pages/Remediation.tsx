import clsx from 'clsx'
import { Download, Wrench } from 'lucide-react'
import { useMemo, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { bulkRemediation, bulkTickets, createTicket, getIntegrationStatus, getRemediation, getTimeline, remediationEvidenceUrl, setDueRules, updateRemediation } from '../api/client'
import type { DueRules, RemChange, RemediationModel, RemItem, RemState, Severity, WorkState } from '../api/types'
import { Button, Card, CodeBlock, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityBadge, TableBox, Tabs, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

const STATE_LABEL: Record<RemState, string> = { todo: 'Open', in_progress: 'In progress', ready: 'Ready to verify', verified: 'Verified fixed', accepted: 'Risk accepted' }
const WORK_OPTIONS: { value: WorkState; label: string }[] = [
  { value: 'todo', label: 'Open' },
  { value: 'in_progress', label: 'In progress' },
  { value: 'ready', label: 'Ready to verify' },
]
const ACTIVE: RemState[] = ['todo', 'in_progress', 'ready']
const PAGE = 50
const inputCls = 'h-9 border border-border-strong bg-surface px-2.5 text-sm text-fg'
const fmt = (iso: string) => new Date(iso.length === 10 ? `${iso}T00:00:00` : iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })

type View = 'active' | 'verified' | 'accepted' | 'all'
type TicketSystem = 'jira' | 'servicenow'
const SYSTEM_NAME: Record<TicketSystem, string> = { jira: 'Jira', servicenow: 'ServiceNow' }

export default function Remediation() {
  const { assessmentId } = useAssessment()
  const { can } = useAuth()
  const { data, error, loading, reload, setData } = useAsync(() => getRemediation(assessmentId), [assessmentId])
  const [params, setParams] = useSearchParams()
  const [view, setView] = useState<View>('active')
  const [owner, setOwner] = useState('all')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [notice, setNotice] = useState<string>()
  const openId = params.get('finding') ?? undefined
  const setOpen = (id?: string) => {
    const next = new URLSearchParams(params)
    if (id) next.set('finding', id)
    else next.delete('finding')
    setParams(next, { replace: true })
  }
  const editable = can('auditor')
  const systems = useAsync(() => getIntegrationStatus(), [])
  const ticketSystems = (['jira', 'servicenow'] as const).filter((x) => systems.data?.[x])

  const replaceItem = (item: RemItem) => setData((d) => d && { ...d, items: d.items.map((i) => (i.id === item.id ? item : i)) })

  const header = (
    <PageHeader
      title="Remediation"
      description="Assign fixes, track them to a due date, and prove they worked: a fix is verified when a run of the updated configuration no longer finds it."
      actions={
        <a href={remediationEvidenceUrl(assessmentId)} className="type-label inline-flex h-10 items-center gap-2 bg-primary px-4 text-primary-fg hover:opacity-90" download>
          <Download size={16} aria-hidden /> Export evidence (CSV)
        </a>
      }
    />
  )
  if (loading && !data)
    return (
      <>
        {header}
        <LoadingRows rows={8} />
      </>
    )
  if (error)
    return (
      <>
        {header}
        <ErrorState error={error} onRetry={reload} />
      </>
    )
  if (!data || !data.items.length)
    return (
      <>
        {header}
        <Card>
          <EmptyState
            icon={<Wrench size={20} aria-hidden />}
            title="Nothing to fix yet"
            body="Run the assessment to find issues. Every open finding then appears here to assign and track."
            action={
              <Link to={wizardPath(assessmentId)} className="type-label inline-flex h-10 items-center bg-primary px-4 text-primary-fg">
                Go to the assessment
              </Link>
            }
          />
        </Card>
      </>
    )

  const s = data.summary
  const inView = (i: RemItem) =>
    (view === 'all' || (view === 'active' ? ACTIVE.includes(i.state) : i.state === view)) && (owner === 'all' || (owner === 'none' ? !i.owner : i.owner?.id === owner))
  const items = data.items.filter(inView)
  const open = data.items.find((i) => i.id === openId)

  const bulk = async (change: RemChange) => {
    try {
      const r = await bulkRemediation(assessmentId, [...selected], change)
      setNotice(`${r.changed} finding${r.changed === 1 ? '' : 's'} updated.`)
      setSelected(new Set())
      reload()
    } catch (e) {
      setNotice(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <>
      {header}
      {notice && (
        <div role="status" className="mb-6 flex items-start justify-between gap-3 border border-border bg-surface-2 px-4 py-3 text-sm text-fg">
          <p>{notice}</p>
          <button className="text-xs text-muted underline" onClick={() => setNotice(undefined)}>
            Dismiss
          </button>
        </div>
      )}

      <dl className="mb-6 grid grid-cols-2 gap-px border border-border bg-border lg:grid-cols-5">
        <Stat label="Overdue" value={s.overdue} tone={s.overdue ? 'fail' : undefined} />
        <Stat label="Due in the next 7 days" value={s.dueSoon} />
        <Stat label="On track" value={s.onTrack} />
        <Stat label="Ready to verify" value={s.readyToVerify} hint="Fixed, waiting for a re-run" />
        <Stat label="Verified fixed" value={s.verified} tone={s.verified ? 'ok' : undefined} />
      </dl>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-4">
          <Card bodyClassName="p-0">
            <div className="flex flex-wrap items-end justify-between gap-3 border-b border-border px-4 pt-2 pb-3">
              <Tabs<View>
                label="Which fixes"
                value={view}
                onChange={(v) => {
                  setView(v)
                  setSelected(new Set())
                }}
                tabs={[
                  { id: 'active', label: 'To do', count: data.items.filter((i) => ACTIVE.includes(i.state)).length },
                  { id: 'verified', label: 'Verified fixed', count: s.verified },
                  { id: 'accepted', label: 'Risk accepted', count: s.accepted },
                  { id: 'all', label: 'All', count: data.items.length },
                ]}
              />
              <Select
                label="Owner"
                value={owner}
                onChange={setOwner}
                options={[{ value: 'all', label: 'Everyone' }, { value: 'none', label: `Unassigned (${s.unassigned})` }, ...data.users.map((u) => ({ value: u.id, label: u.name }))]}
                className="w-48"
              />
            </div>
            {editable && selected.size > 0 && (
              <BulkBar
                count={selected.size}
                users={data.users}
                onApply={bulk}
                onClear={() => setSelected(new Set())}
                systems={ticketSystems}
                onTickets={async (system) => {
                  const r = await bulkTickets(assessmentId, [...selected], system)
                  setNotice(`${r.created.length} ticket${r.created.length === 1 ? '' : 's'} in ${SYSTEM_NAME[system]}${r.error ? `; stopped: ${r.error}` : '.'}`)
                  setSelected(new Set())
                  reload()
                }}
              />
            )}
            <RemTable items={items} selected={selected} setSelected={editable ? setSelected : undefined} onOpen={setOpen} />
          </Card>
        </div>
        <div className="space-y-4">
          <OwnerCard data={data} />
          <DueRulesCard rules={data.rules} canEdit={can('admin')} onSaved={reload} />
        </div>
      </div>

      <ItemDrawer item={open} users={data.users} editable={editable} systems={ticketSystems} onClose={() => setOpen()} onSaved={replaceItem} onTicket={reload} />
    </>
  )
}

function Stat({ label, value, tone, hint }: { label: string; value: number; tone?: 'fail' | 'ok'; hint?: string }) {
  return (
    <div className="bg-surface px-4 py-4">
      <dt className="text-xs font-medium text-muted">{label}</dt>
      <dd className={clsx('num mt-1 text-3xl font-semibold', tone === 'fail' ? 'text-fail' : tone === 'ok' ? 'text-ok' : 'text-fg')}>{value}</dd>
      {hint && <dd className="mt-1 text-xs text-muted">{hint}</dd>}
    </div>
  )
}

function StateTag({ s }: { s: RemState }) {
  return (
    <span
      className={clsx(
        'inline-flex px-1.5 py-0.5 text-xs font-medium whitespace-nowrap',
        s === 'verified' && 'bg-ok-soft text-ok',
        s === 'accepted' && 'bg-info-soft text-muted',
        s === 'ready' && 'bg-warn-soft text-warn',
        (s === 'todo' || s === 'in_progress') && 'bg-surface-2 text-fg ring-1 ring-border ring-inset',
      )}
    >
      {STATE_LABEL[s]}
    </span>
  )
}

function DueText({ item }: { item: RemItem }) {
  if (item.state === 'verified') return <span className="text-xs text-ok">Fixed {item.verifiedAt ? fmt(item.verifiedAt) : ''}</span>
  if (item.state === 'accepted') return <span className="text-xs text-muted">—</span>
  const d = item.daysLeft ?? 0
  return (
    <span className="text-sm whitespace-nowrap text-fg">
      {fmt(item.dueDate)}
      <span className={clsx('block text-xs', item.overdue ? 'font-semibold text-fail' : 'text-muted')}>
        {item.overdue ? `Overdue by ${-d} day${d === -1 ? '' : 's'}` : d === 0 ? 'Due today' : `${d} day${d === 1 ? '' : 's'} left`}
        {item.dueSource === 'rule' && ' · by rule'}
      </span>
    </span>
  )
}

function RemTable({ items, selected, setSelected, onOpen }: { items: RemItem[]; selected: Set<string>; setSelected?: (s: Set<string>) => void; onOpen: (id: string) => void }) {
  const [shown, setShown] = useState(PAGE)
  const visible = items.slice(0, shown)
  const selectable = visible.filter((i) => ACTIVE.includes(i.state))
  const all = selectable.length > 0 && selectable.every((i) => selected.has(i.id))
  if (!items.length) return <EmptyState title="Nothing here" body="No findings match this view and owner." />
  return (
    <>
      <TableBox label="Fixes to track">
        <thead className="bg-surface-2">
          <tr>
            {setSelected && (
              <th scope="col" className={clsx(th, 'w-10')}>
                <input
                  type="checkbox"
                  aria-label="Select all shown"
                  checked={all}
                  onChange={() => setSelected(all ? new Set() : new Set(selectable.map((i) => i.id)))}
                />
              </th>
            )}
            <th scope="col" className={th}>Finding</th>
            <th scope="col" className={th}>Device</th>
            <th scope="col" className={th}>Severity</th>
            <th scope="col" className={th}>Owner</th>
            <th scope="col" className={th}>Due</th>
            <th scope="col" className={th}>State</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {visible.map((i) => (
            <tr key={i.id} className={clsx('hover:bg-surface-2/60', selected.has(i.id) && 'bg-surface-2')}>
              {setSelected && (
                <td className={td}>
                  {ACTIVE.includes(i.state) && (
                    <input
                      type="checkbox"
                      aria-label={`Select ${i.title} on ${i.hostname}`}
                      checked={selected.has(i.id)}
                      onChange={() => {
                        const n = new Set(selected)
                        if (n.has(i.id)) n.delete(i.id)
                        else n.add(i.id)
                        setSelected(n)
                      }}
                    />
                  )}
                </td>
              )}
              <td className={clsx(td, 'min-w-60')}>
                <button onClick={() => onOpen(i.id)} className="text-left font-medium text-fg underline-offset-2 hover:underline">
                  {i.title}
                </button>
                <div className="font-mono text-xs text-muted">{i.checkId}</div>
              </td>
              <td className={clsx(td, 'font-mono text-xs')}>{i.hostname}</td>
              <td className={td}>
                <SeverityBadge severity={i.severity} />
              </td>
              <td className={clsx(td, 'text-sm', i.owner ? 'text-fg' : 'text-muted')}>{i.owner?.name ?? 'Unassigned'}</td>
              <td className={td}>
                <DueText item={i} />
              </td>
              <td className={td}>
                <StateTag s={i.state} />
              </td>
            </tr>
          ))}
        </tbody>
      </TableBox>
      {items.length > shown && (
        <div className="border-t border-border px-4 py-3">
          <Button size="sm" onClick={() => setShown((n) => n + PAGE)}>
            Show {Math.min(PAGE, items.length - shown)} more of {items.length - shown}
          </Button>
        </div>
      )}
    </>
  )
}

function BulkBar({ count, users, onApply, onClear, systems, onTickets }: { count: number; users: { id: string; name: string }[]; onApply: (c: RemChange) => void; onClear: () => void; systems: TicketSystem[]; onTickets: (s: TicketSystem) => void }) {
  const [ownerId, setOwnerId] = useState('')
  const [due, setDue] = useState('')
  const [work, setWork] = useState('')
  const submit = (e: FormEvent) => {
    e.preventDefault()
    const change: RemChange = {}
    if (ownerId) change.ownerId = ownerId === 'none' ? null : ownerId
    if (due) change.dueDate = due
    if (work) change.workState = work as WorkState
    if (Object.keys(change).length) onApply(change)
  }
  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-3 border-b border-border bg-surface-2 px-4 py-3" aria-label="Change selected fixes">
      <p className="self-center text-sm font-semibold text-fg">{count} selected</p>
      <label className="flex flex-col gap-1 text-xs font-medium text-muted">
        Owner
        <select className={inputCls} value={ownerId} onChange={(e) => setOwnerId(e.target.value)}>
          <option value="">Keep</option>
          <option value="none">Unassigned</option>
          {users.map((u) => (
            <option key={u.id} value={u.id}>
              {u.name}
            </option>
          ))}
        </select>
      </label>
      <label className="flex flex-col gap-1 text-xs font-medium text-muted">
        Due date
        <input type="date" className={inputCls} value={due} onChange={(e) => setDue(e.target.value)} />
      </label>
      <label className="flex flex-col gap-1 text-xs font-medium text-muted">
        Progress
        <select className={inputCls} value={work} onChange={(e) => setWork(e.target.value)}>
          <option value="">Keep</option>
          {WORK_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </label>
      <Button type="submit" size="sm" variant="primary" disabled={!ownerId && !due && !work}>
        Apply
      </Button>
      {systems.map((sys) => (
        <Button key={sys} type="button" size="sm" onClick={() => onTickets(sys)}>
          Create {SYSTEM_NAME[sys]} tickets
        </Button>
      ))}
      <Button type="button" size="sm" variant="ghost" onClick={onClear}>
        Clear selection
      </Button>
    </form>
  )
}

function OwnerCard({ data }: { data: RemediationModel }) {
  return (
    <Card title="By owner" bodyClassName="p-0">
      {data.owners.length === 0 ? (
        <p className="px-5 py-4 text-sm text-muted">Nothing left to fix.</p>
      ) : (
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border">
              <th scope="col" className={th}>Owner</th>
              <th scope="col" className={clsx(th, 'text-right')}>Open</th>
              <th scope="col" className={clsx(th, 'text-right')}>Overdue</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {data.owners.map((o) => (
              <tr key={o.id ?? 'none'}>
                <td className={clsx(td, o.id ? 'text-fg' : 'text-muted')}>{o.name}</td>
                <td className={clsx(td, 'num text-right')}>{o.open}</td>
                <td className={clsx(td, 'num text-right', o.overdue ? 'font-semibold text-fail' : 'text-muted')}>{o.overdue}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  )
}

const RULE_SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

function DueRulesCard({ rules, canEdit, onSaved }: { rules: DueRules; canEdit: boolean; onSaved: () => void }) {
  const [draft, setDraft] = useState<DueRules>(rules)
  const [msg, setMsg] = useState<string>()
  const dirty = useMemo(() => RULE_SEVS.some((k) => draft[k] !== rules[k]), [draft, rules])
  const save = async (e: FormEvent) => {
    e.preventDefault()
    try {
      await setDueRules(draft)
      setMsg('Saved. Due dates not set by hand now follow these rules.')
      onSaved()
    } catch (err) {
      setMsg(err instanceof Error ? err.message : String(err))
    }
  }
  return (
    <Card title="Due-date rules">
      <p className="mb-3 text-sm text-muted">Days from when a finding was first found. A due date set by hand overrides the rule.</p>
      <form onSubmit={save} className="space-y-2">
        {RULE_SEVS.map((k) => (
          <label key={k} className="flex items-center justify-between gap-3 text-sm">
            <SeverityBadge severity={k} />
            <span className="flex items-center gap-2">
              <input
                type="number"
                min={1}
                max={3650}
                disabled={!canEdit}
                className={clsx(inputCls, 'num w-20 text-right disabled:opacity-60')}
                value={draft[k]}
                onChange={(e) => setDraft({ ...draft, [k]: Number(e.target.value) })}
                aria-label={`Days to fix ${k} findings`}
              />
              <span className="text-xs text-muted">days</span>
            </span>
          </label>
        ))}
        {canEdit ? (
          <Button type="submit" size="sm" disabled={!dirty}>
            Save rules
          </Button>
        ) : (
          <p className="text-xs text-muted">Only admins can change these.</p>
        )}
        {msg && (
          <p className="text-xs text-muted" role="status">
            {msg}
          </p>
        )}
      </form>
    </Card>
  )
}

const EVENT_LABEL: Record<string, string> = {
  found: 'Found',
  assigned: 'Owner',
  due: 'Due date',
  progress: 'Progress',
  note: 'Note',
  verified: 'Verified fixed',
  reopened: 'Reopened',
  status: 'Status',
}

function ItemDrawer({ item, users, editable, systems, onClose, onSaved, onTicket }: { item?: RemItem; users: { id: string; name: string }[]; editable: boolean; systems: TicketSystem[]; onClose: () => void; onSaved: (i: RemItem) => void; onTicket: () => void }) {
  return (
    <Drawer
      open={!!item}
      onClose={onClose}
      title={
        item && (
          <div>
            <div className="text-xs text-muted">
              <span className="font-mono">{item.hostname}</span> · {item.checkId}
            </div>
            <h2 className="type-h4 text-fg">{item.title}</h2>
          </div>
        )
      }
      footer={
        <div className="flex flex-wrap justify-end gap-2">
          {item && (
            <Link to={`/findings?finding=${item.id}&status=all`} className="type-label inline-flex h-10 items-center border border-border-strong px-4 text-fg hover:bg-surface-2">
              Open in Findings
            </Link>
          )}
          <Button onClick={onClose}>Close</Button>
        </div>
      }
    >
      {item && <DrawerBody key={item.id} item={item} users={users} editable={editable} systems={systems} onSaved={onSaved} onTicket={onTicket} />}
    </Drawer>
  )
}

function DrawerBody({ item, users, editable, systems, onSaved, onTicket }: { item: RemItem; users: { id: string; name: string }[]; editable: boolean; systems: TicketSystem[]; onSaved: (i: RemItem) => void; onTicket: () => void }) {
  const timeline = useAsync(() => getTimeline(item.id), [item.id, item.owner?.id, item.dueDate, item.workState])
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string>()
  const active = ACTIVE.includes(item.state)
  const save = async (change: RemChange) => {
    setErr(undefined)
    try {
      onSaved(await updateRemediation(item.id, change))
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }
  return (
    <div className="space-y-6">
      <section className="grid gap-3 sm:grid-cols-3">
        <div>
          <p className="text-xs text-muted">State</p>
          <div className="mt-1">
            <StateTag s={item.state} />
          </div>
        </div>
        <div>
          <p className="text-xs text-muted">Severity</p>
          <div className="mt-1">
            <SeverityBadge severity={item.severity} />
          </div>
        </div>
        <div>
          <p className="text-xs text-muted">Due</p>
          <div className="mt-1">
            <DueText item={item} />
          </div>
        </div>
      </section>

      {editable && active && (
        <section className="grid gap-3 border border-border p-4 sm:grid-cols-3">
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            Owner
            <select className={inputCls} value={item.owner?.id ?? ''} onChange={(e) => void save({ ownerId: e.target.value || null })}>
              <option value="">Unassigned</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.name}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            Due date
            <input type="date" className={inputCls} value={item.dueDate} onChange={(e) => void save({ dueDate: e.target.value || null })} />
          </label>
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            Progress
            <select className={inputCls} value={item.workState} onChange={(e) => void save({ workState: e.target.value as WorkState })}>
              {WORK_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </label>
          {item.dueSource === 'set' && (
            <button className="text-left text-xs text-muted underline sm:col-span-3" onClick={() => void save({ dueDate: null })}>
              Use the due-date rule for its severity instead
            </button>
          )}
          {err && (
            <p role="alert" className="text-sm text-fail sm:col-span-3">
              {err}
            </p>
          )}
        </section>
      )}

      {(item.tickets.length > 0 || (editable && active && systems.length > 0)) && (
        <section>
          <h3 className="mb-1 text-sm font-semibold text-fg">Tickets</h3>
          <ul className="space-y-1 text-sm">
            {item.tickets.map((t) => (
              <li key={t.system}>
                <a href={t.url} target="_blank" rel="noreferrer noopener" className="font-mono text-fg underline">
                  {t.key}
                </a>{' '}
                <span className="text-xs text-muted">
                  {SYSTEM_NAME[t.system]} · {t.status || 'status not synced yet'}
                  {t.done && ' · closed'}
                </span>
              </li>
            ))}
          </ul>
          {editable && active && (
            <div className="mt-2 flex flex-wrap gap-2">
              {systems
                .filter((sys) => !item.tickets.some((t) => t.system === sys))
                .map((sys) => (
                  <Button
                    key={sys}
                    size="sm"
                    onClick={async () => {
                      setErr(undefined)
                      try {
                        await createTicket(item.id, sys)
                        onTicket()
                        timeline.reload()
                      } catch (e) {
                        setErr(e instanceof Error ? e.message : String(e))
                      }
                    }}
                  >
                    Create {SYSTEM_NAME[sys]} ticket
                  </Button>
                ))}
            </div>
          )}
          {err && !active && (
            <p role="alert" className="mt-1 text-sm text-fail">
              {err}
            </p>
          )}
        </section>
      )}

      <section>
        <h3 className="mb-1 text-sm font-semibold text-fg">Proof of fix</h3>
        {item.state === 'verified' ? (
          <p className="text-sm text-fg">
            Verified on {item.verifiedAt ? fmt(item.verifiedAt) : '—'}: a run of the updated configuration no longer finds it. The evidence below is what it looked like when it was last seen.
          </p>
        ) : (
          <p className="text-sm text-muted">
            A fix is verified automatically when an updated configuration is uploaded and analysed and the issue is gone. If it comes back in a later export, it reopens here with its history.
          </p>
        )}
        {item.evidence.length > 0 && <CodeBlock code={item.evidence} lineNumbers label={item.state === 'verified' ? 'Last seen' : 'Found at'} />}
      </section>

      {active && (
        <section>
          <h3 className="mb-1 text-sm font-semibold text-fg">Fix: {item.fix}</h3>
          {item.cli && <CodeBlock code={item.cli} label="Commands" />}
        </section>
      )}

      <section>
        <h3 className="mb-2 text-sm font-semibold text-fg">Timeline</h3>
        {timeline.loading && !timeline.data ? (
          <LoadingRows rows={3} />
        ) : (
          <ol className="space-y-2 border-l border-border pl-4">
            {(timeline.data ?? []).map((e, i) => (
              <li key={i} className="text-sm">
                <span className="text-xs text-muted">
                  {new Date(e.at).toLocaleString()} · {EVENT_LABEL[e.kind] ?? e.kind}
                  {e.user && ` · ${e.user}`}
                </span>
                <span className={clsx('block', e.kind === 'verified' ? 'text-ok' : e.kind === 'reopened' ? 'text-fail' : 'text-fg')}>{e.detail}</span>
              </li>
            ))}
          </ol>
        )}
        {editable && (
          <form
            className="mt-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (!note.trim()) return
              void save({ note }).then(() => {
                setNote('')
                timeline.reload()
              })
            }}
          >
            <label className="sr-only" htmlFor={`note-${item.id}`}>
              Add a note
            </label>
            <input id={`note-${item.id}`} className={clsx(inputCls, 'flex-1')} placeholder="Add a note, e.g. a change reference" value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
            <Button type="submit" size="sm" disabled={!note.trim()}>
              Add
            </Button>
          </form>
        )}
      </section>
    </div>
  )
}
