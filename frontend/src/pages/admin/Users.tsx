import clsx from 'clsx'
import { KeyRound, Plus, RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { createUser, listUsers, resetUserMfa, resetUserPassword, updateUser } from '../../api/client'
import type { Role, User } from '../../api/types'
import { Button, Card, ErrorState, LoadingRows, PageHeader, Select, TableBox, td, th } from '../../components/ui'
import { useAuth } from '../../lib/auth'
import { fmtDate } from '../../lib/format'
import { generatePassword } from '../../lib/password'
import { useAsync } from '../../lib/useAsync'

const ROLES: { value: Role; label: string; desc: string }[] = [
  { value: 'viewer', label: 'Viewer', desc: 'Read everything, generate reports' },
  { value: 'auditor', label: 'Auditor', desc: 'Also import configs, change finding status' },
  { value: 'admin', label: 'Admin', desc: 'Also manage users, scoring and deletion' },
]

function TempPassword({ value }: { value: string }) {
  return (
    <p className="mt-2 border-l-4 border-[var(--note)] bg-surface-2 px-3 py-2 text-sm text-fg">
      Temporary password: <span className="font-mono font-semibold select-all">{value}</span>
      <span className="block text-xs text-muted">Give it to the person directly. It is not shown again. Ask them to change it from Settings after signing in.</span>
    </p>
  )
}

function NewUser({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ name: '', email: '', role: 'auditor' as Role, password: generatePassword() })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()
  const [created, setCreated] = useState<string>()
  return (
    <Card title="New user" className="mb-4">
      {created ? (
        <>
          <p className="text-sm text-fg">User created.</p>
          <TempPassword value={created} />
          <Button className="mt-3" onClick={onDone}>
            Done
          </Button>
        </>
      ) : (
        <form
          className="grid gap-4 sm:grid-cols-2"
          onSubmit={async (e) => {
            e.preventDefault()
            setBusy(true)
            setErr(undefined)
            try {
              await createUser(form)
              setCreated(form.password)
            } catch (x) {
              setErr((x as Error).message)
            } finally {
              setBusy(false)
            }
          }}
        >
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            Name
            <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="h-9 border border-border-strong bg-surface px-2.5 text-sm text-fg" />
          </label>
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            Email
            <input required type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} className="h-9 border border-border-strong bg-surface px-2.5 text-sm text-fg" />
          </label>
          <Select label="Role" value={form.role} onChange={(v) => setForm({ ...form, role: v as Role })} options={ROLES.map((r) => ({ value: r.value, label: `${r.label}: ${r.desc}` }))} />
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            Temporary password
            <span className="flex gap-2">
              <input required minLength={12} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} className="h-9 min-w-0 flex-1 border border-border-strong bg-surface px-2.5 font-mono text-sm text-fg" />
              <Button type="button" size="sm" className="h-9" onClick={() => setForm({ ...form, password: generatePassword() })} aria-label="Generate another password">
                <RefreshCw size={14} />
              </Button>
            </span>
          </label>
          {err && (
            <p role="alert" className="text-sm text-fail sm:col-span-2">
              {err}
            </p>
          )}
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Creating…' : 'Create user'}
            </Button>
            <Button type="button" onClick={onDone}>
              Cancel
            </Button>
          </div>
        </form>
      )}
    </Card>
  )
}

export default function Users() {
  const { user: me, can } = useAuth()
  const { data, error, loading, reload, setData } = useAsync(() => listUsers(), [])
  const [creating, setCreating] = useState(false)
  const [msg, setMsg] = useState<{ id: string; text: string; password?: string }>()

  if (!can('admin')) return <Card><p className="text-sm text-muted">Only admins can manage users.</p></Card>

  const change = async (u: User, changes: { role?: Role; isActive?: boolean }) => {
    try {
      const updated = await updateUser(u.id, changes)
      setData((rows) => rows?.map((r) => (r.id === u.id ? updated : r)))
      setMsg({ id: u.id, text: changes.isActive === false ? `${u.name} is deactivated and signed out.` : 'Saved. Their open sessions were signed out.' })
    } catch (e) {
      setMsg({ id: u.id, text: (e as Error).message })
    }
  }

  return (
    <>
      <PageHeader
        title="Users"
        description="Who can sign in, and what they can do. Changes sign the person out so they take effect straight away."
        actions={
          !creating && (
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus size={15} aria-hidden /> New user
            </Button>
          )
        }
      />
      {creating && (
        <NewUser
          onDone={() => {
            setCreating(false)
            reload()
          }}
        />
      )}
      <Card bodyClassName="p-0">
        {loading && !data ? (
          <LoadingRows rows={3} />
        ) : error ? (
          <ErrorState error={error} onRetry={reload} />
        ) : (
          <TableBox label="Users">
            <thead className="bg-surface-2/60">
              <tr>
                <th className={th}>Person</th>
                <th className={th}>Role</th>
                <th className={th}>Status</th>
                <th className={th}>Last sign-in</th>
                <th className={th}>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {data?.map((u) => {
                const self = u.id === me?.id
                return (
                  <tr key={u.id} className={clsx(!u.isActive && 'text-muted')}>
                    <td className={td}>
                      <div className="font-medium text-fg">
                        {u.name} {self && <span className="text-xs font-normal text-muted">(you)</span>}
                      </div>
                      <div className="text-xs text-muted">
                        {u.email}
                        {u.authSource === 'ldap' && ' · directory account'}
                        {u.totpEnabled && ' · two-factor on'}
                      </div>
                      {msg?.id === u.id && (
                        <>
                          <div role="status" className="mt-1 text-xs text-fg">
                            {msg.text}
                          </div>
                          {msg.password && <TempPassword value={msg.password} />}
                        </>
                      )}
                    </td>
                    <td className={td}>
                      <select
                        aria-label={`Role for ${u.name}`}
                        value={u.role}
                        disabled={self}
                        onChange={(e) => change(u, { role: e.target.value as Role })}
                        className="h-8 border border-border-strong bg-surface px-2 text-sm text-fg disabled:opacity-60"
                      >
                        {ROLES.map((r) => (
                          <option key={r.value} value={r.value}>
                            {r.label}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className={td}>
                      <span className={clsx('px-2 py-0.5 text-xs font-medium', u.isActive ? 'bg-ok-soft text-ok' : 'bg-info-soft text-info')}>{u.isActive ? 'Active' : 'Deactivated'}</span>
                    </td>
                    <td className={clsx(td, 'whitespace-nowrap text-muted')}>{u.lastLoginAt ? fmtDate(u.lastLoginAt) : 'Never'}</td>
                    <td className={clsx(td, 'text-right whitespace-nowrap')}>
                      {!self && (
                        <span className="inline-flex gap-2">
                          {u.totpEnabled && (
                            <Button
                              size="sm"
                              onClick={async () => {
                                if (!window.confirm(`Turn off two-factor sign-in for ${u.name}? They will set it up again at their next sign-in. Use this only if they lost their phone and recovery codes.`)) return
                                try {
                                  await resetUserMfa(u.id)
                                  setMsg({ id: u.id, text: 'Two-factor sign-in reset and sessions signed out.' })
                                  reload()
                                } catch (e) {
                                  setMsg({ id: u.id, text: (e as Error).message })
                                }
                              }}
                            >
                              Reset two-factor
                            </Button>
                          )}
                          {u.authSource !== 'ldap' && (
                          <Button
                            size="sm"
                            onClick={async () => {
                              const pw = generatePassword()
                              try {
                                await resetUserPassword(u.id, pw)
                                setMsg({ id: u.id, text: 'Password reset and sessions signed out.', password: pw })
                              } catch (e) {
                                setMsg({ id: u.id, text: (e as Error).message })
                              }
                            }}
                          >
                            <KeyRound size={14} aria-hidden /> Reset password
                          </Button>
                          )}
                          <Button size="sm" onClick={() => change(u, { isActive: !u.isActive })}>
                            {u.isActive ? 'Deactivate' : 'Reactivate'}
                          </Button>
                        </span>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableBox>
        )}
      </Card>
      <p className="mt-3 text-xs text-muted">Users are kept for the audit trail and can't be deleted; deactivate them instead.</p>
    </>
  )
}
