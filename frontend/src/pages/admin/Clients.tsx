import clsx from 'clsx'
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { Button, Card, Drawer, PageHeader, Select, TableBox, td, th } from '../../components/ui'
import { SAMPLE_CLIENTS, SAMPLE_STAFF, fmtDay, type ClientStatus, type SampleClient } from '../../preview/admin'
import { Field, LocalNotice, Note, StatusTag } from '../../components/formParts'
import { PreviewBanner } from '../../preview/PreviewBanner'

const STATUS: Record<ClientStatus, { label: string; tone: 'ok' | 'warn' | 'muted' }> = {
  active: { label: 'Active', tone: 'ok' },
  onboarding: { label: 'Onboarding', tone: 'warn' },
  archived: { label: 'Archived', tone: 'muted' },
}

export default function Clients() {
  const [rows, setRows] = useState<SampleClient[]>(SAMPLE_CLIENTS)
  const [editing, setEditing] = useState<SampleClient | 'new'>()

  return (
    <>
      <PageHeader
        title="Clients"
        description="Run assessments for several organisations from one installation, with each client's data kept separate."
        actions={
          <Button variant="primary" onClick={() => setEditing('new')}>
            <Plus size={15} aria-hidden /> New client
          </Button>
        }
      />
      <PreviewBanner feature="Multi-client mode" />
      <div className="grid gap-4">
        <Card bodyClassName="p-0">
          <TableBox label="Clients">
            <thead className="bg-surface-2/60">
              <tr>
                <th scope="col" className={th}>Client</th>
                <th scope="col" className={clsx(th, 'text-right')}>Assessments</th>
                <th scope="col" className={clsx(th, 'text-right')}>Devices</th>
                <th scope="col" className={th}>Last assessment</th>
                <th scope="col" className={th}>Staff with access</th>
                <th scope="col" className={clsx(th, 'text-right')}>Portal users</th>
                <th scope="col" className={th}>Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((c) => (
                <tr key={c.id} className={clsx(c.status === 'archived' && 'text-muted')}>
                  <td className={td}>
                    <button className="link text-left font-medium" onClick={() => setEditing(c)}>
                      {c.name}
                    </button>
                    <div className="font-mono text-xs text-muted">{c.code}</div>
                  </td>
                  <td className={clsx(td, 'num text-right')}>{c.assessments}</td>
                  <td className={clsx(td, 'num text-right')}>{c.devices}</td>
                  <td className={clsx(td, 'whitespace-nowrap')}>{c.lastAssessment ? fmtDay(c.lastAssessment) : <span className="text-muted">Not yet</span>}</td>
                  <td className={clsx(td, 'text-xs')}>{c.staff.join(', ')}</td>
                  <td className={clsx(td, 'num text-right')}>{c.portalUsers}</td>
                  <td className={td}>
                    <StatusTag tone={STATUS[c.status].tone}>{STATUS[c.status].label}</StatusTag>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableBox>
        </Card>
        <PortalCard clients={rows} />
      </div>
      <ClientDrawer
        key={editing === 'new' ? 'new' : editing?.id}
        client={editing}
        onClose={() => setEditing(undefined)}
        onSave={(c) => {
          setRows((rs) => (rs.some((r) => r.id === c.id) ? rs.map((r) => (r.id === c.id ? c : r)) : [...rs, c]))
          setEditing(undefined)
        }}
      />
    </>
  )
}


function ClientDrawer({ client, onClose, onSave }: { client?: SampleClient | 'new'; onClose: () => void; onSave: (c: SampleClient) => void }) {
  const base: SampleClient =
    client && client !== 'new' ? client : { id: '', name: '', code: '', assessments: 0, devices: 0, lastAssessment: null, staff: [], portalUsers: 0, status: 'onboarding' }
  const [c, setC] = useState<SampleClient>(base)
  const isNew = client === 'new'
  return (
    <Drawer open={!!client} onClose={onClose} title={<h2 className="text-lg font-semibold text-fg">{isNew ? 'New client' : `Edit ${base.name}`}</h2>}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault()
          onSave(c.id ? c : { ...c, id: `c-${Date.now()}` })
        }}
      >
        <div className="grid gap-4 sm:grid-cols-[1fr_140px]">
          <Field label="Client name" required value={c.name} onChange={(e) => setC({ ...c, name: e.target.value })} />
          <Field label="Short code" required mono maxLength={6} value={c.code} onChange={(e) => setC({ ...c, code: e.target.value.toUpperCase() })} hint="Used in report and file names." />
        </div>
        <p className="text-xs text-muted">Client logo: upload it per assessment on the Reports page. Reports for this client use it on the cover.</p>
        {!isNew && (
          <Select label="Status" value={c.status} onChange={(v) => setC({ ...c, status: v as ClientStatus })} options={Object.entries(STATUS).map(([value, s]) => ({ value, label: s.label }))} />
        )}
        <fieldset>
          <legend className="mb-2 text-xs font-medium text-muted">Assigned staff</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {SAMPLE_STAFF.map((s) => (
              <label key={s} className="flex items-center gap-2 text-sm text-fg">
                <input
                  type="checkbox"
                  className="accent-[var(--fg)]"
                  checked={c.staff.includes(s)}
                  onChange={(e) => setC({ ...c, staff: e.target.checked ? [...c.staff, s] : c.staff.filter((x) => x !== s) })}
                />
                {s}
              </label>
            ))}
          </div>
        </fieldset>
        <Note>
          <b>Data isolation.</b> Each client's configs, findings, reports and evidence are stored separately. Staff only see the clients they are assigned to; admins see all clients.
        </Note>
        <div className="flex gap-2">
          <Button type="submit" variant="primary">
            {isNew ? 'Create client' : 'Save changes'}
          </Button>
          <Button type="button" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Drawer>
  )
}

function PortalCard({ clients }: { clients: SampleClient[] }) {
  const active = clients.filter((c) => c.status !== 'archived')
  const [clientId, setClientId] = useState(active[0]?.id ?? '')
  const [email, setEmail] = useState('')
  const [notice, setNotice] = useState<string>()
  const client = clients.find((c) => c.id === clientId)
  return (
    <Card title="Client portal">
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4">
          <p className="text-sm text-fg">
            Give a client's own people read-only access to their results. Portal users can view reports you have approved and track remediation progress. They can't see other clients, raw configs or
            draft findings, and they can't change anything.
          </p>
          <form
            className="grid gap-4 sm:grid-cols-2"
            onSubmit={(e) => {
              e.preventDefault()
              setNotice(`Invitation prepared for ${email} (preview, nothing sent).`)
              setEmail('')
            }}
          >
            <Select label="Client" value={clientId} onChange={setClientId} options={active.map((c) => ({ value: c.id, label: c.name }))} />
            <Field label="Portal user email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="it.lead@client.example" />
            <div className="flex flex-wrap items-center gap-3 sm:col-span-2">
              <Button type="submit" size="sm" variant="primary">
                Invite portal user
              </Button>
              <LocalNotice text={notice} />
            </div>
          </form>
        </div>
        <figure>
          <figcaption className="mb-2 text-xs font-medium text-muted">What {client?.name ?? 'the client'} sees</figcaption>
          <div className="border border-border-strong bg-surface-2 p-3" aria-label="Preview of the client portal">
            <div className="flex items-center justify-between border-b border-border pb-2 text-xs">
              <span className="font-semibold text-fg">{client?.name} · Security portal</span>
              <span className="text-muted">Read only</span>
            </div>
            <div className="mt-3 grid grid-cols-3 gap-2 text-center">
              {[
                ['Approved reports', '2'],
                ['Open actions', '14'],
                ['Fixed this quarter', '31'],
              ].map(([l, v]) => (
                <div key={l} className="border border-border bg-surface p-2">
                  <div className="num text-lg font-semibold text-fg">{v}</div>
                  <div className="text-[11px] text-muted">{l}</div>
                </div>
              ))}
            </div>
            <ul className="mt-3 divide-y divide-border border border-border bg-surface text-xs">
              <li className="flex justify-between px-2 py-1.5">
                <span className="text-fg">Q4 2026 perimeter review.pdf</span>
                <span className="text-muted">Approved</span>
              </li>
              <li className="flex justify-between px-2 py-1.5">
                <span className="text-fg">Remediation tracker</span>
                <span className="text-muted">69% done</span>
              </li>
            </ul>
          </div>
        </figure>
      </div>
    </Card>
  )
}
