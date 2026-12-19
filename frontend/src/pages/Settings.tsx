import clsx from 'clsx'
import { useRef, useState } from 'react'
import { applyRetention, changePassword, createToken, getDirectory, getSecurityPolicy, listTokens, revokeToken, saveDirectory, saveSecurityPolicy, type ApiTokenInfo, type DirectoryConfig, getAdvisories, importAdvisories, revertAdvisories, getBranding, getRetention, getScoring, saveBranding, saveRetention, saveScoring, type RetentionPolicy } from '../api/client'
import { LogoField } from '../components/LogoField'
import { TwoFactor } from '../components/TwoFactor'
import { SEVERITIES, type ScoringOverride, type Severity } from '../api/types'
import { Button, Card, ErrorState, LoadingRows, PageHeader, SEV_LABEL, SeverityBadge, TableBox, td, th } from '../components/ui'
import { useAuth } from '../lib/auth'
import { fmtDate } from '../lib/format'
import { useAsync } from '../lib/useAsync'

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Your account, report branding, data retention and severity scoring. Organisation settings apply to everyone." />
      <div className="grid gap-4">
        <div className="grid gap-4 lg:grid-cols-2">
          <AccountCard />
          <BrandingCard />
        </div>
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Two-factor sign-in">
            <TwoFactor />
          </Card>
          <TokensCard />
        </div>
        <SecurityCard />
        <RetentionCard />
        <AdvisoriesCard />
        <ScoringCard />
      </div>
    </>
  )
}

function ScoringCard() {
  const { data, error, loading, reload, setData } = useAsync(() => getScoring(), [])
  const { can } = useAuth()
  const isAdmin = can('admin')
  const [saved, setSaved] = useState<string>()
  const [busy, setBusy] = useState(false)
  const changed = data?.filter((r) => r.severity !== r.defaultSeverity).length ?? 0

  const update = (id: string, s: Severity) => {
    setSaved(undefined)
    setData((rows) => rows?.map((r) => (r.checkId === id ? { ...r, severity: s } : r)))
  }

  return (
    <Card
      title="Severity scoring"
      actions={
        data && isAdmin && (
          <div className="flex items-center gap-2">
            {saved && <span role="status" className="text-xs text-ok">{saved}</span>}
            <Button size="sm" onClick={() => setData((rows) => rows?.map((r) => ({ ...r, severity: r.defaultSeverity })))} disabled={!changed}>
              Reset all
            </Button>
            <Button
              size="sm"
              variant="primary"
              disabled={busy}
              onClick={async () => {
                setBusy(true)
                try {
                  const rows = await saveScoring(data as ScoringOverride[])
                  setData(() => rows)
                  setSaved('Saved. Findings use the new severities straight away.')
                } catch (e) {
                  setSaved((e as Error).message)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Save
            </Button>
          </div>
        )
      }
      bodyClassName="p-0"
    >
      <p className="border-b border-border px-4 py-3 text-sm text-muted">
        Override the default severity of a check to match your organisation's risk appetite. Applies to every assessment.{' '}
        {changed > 0 && <b className="text-fg">{changed} override(s).</b>} {!isAdmin && 'Only admins can change these.'}
      </p>
      {loading && !data ? (
        <LoadingRows />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <div className="max-h-[420px] overflow-y-auto">
          <TableBox label="Check severity overrides">
            <thead className="sticky top-0 bg-surface-2">
              <tr>
                <th className={th}>Check</th>
                <th className={th}>Default</th>
                <th className={th}>Severity used</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {data?.map((r) => (
                <tr key={r.checkId} className={clsx(r.severity !== r.defaultSeverity && 'bg-warn-soft/40')}>
                  <td className={td}>
                    <div className="font-medium text-fg">{r.title}</div>
                    <div className="font-mono text-[11px] text-muted">
                      {r.checkId}
                      {r.category && <span className="font-sans"> · {r.category}</span>}
                    </div>
                  </td>
                  <td className={td}>
                    <SeverityBadge severity={r.defaultSeverity} />
                  </td>
                  <td className={td}>
                    <select disabled={!isAdmin} aria-label={`Severity for ${r.title}`} value={r.severity} onChange={(e) => update(r.checkId, e.target.value as Severity)} className="h-8 rounded-md border border-border-strong bg-surface px-2 text-sm text-fg">
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>
                          {SEV_LABEL[s]}
                        </option>
                      ))}
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableBox>
        </div>
      )}
    </Card>
  )
}

function BrandingCard() {
  const { can } = useAuth()
  const b = useAsync(() => getBranding(), [])
  const [org, setOrg] = useState<string>()
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  const value = org ?? b.data?.organisation ?? ''
  const admin = can('admin')
  return (
    <Card title="Report branding">
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault()
          try {
            await saveBranding(value)
            setMsg({ ok: true, text: 'Saved. New reports use this name.' })
            b.reload()
          } catch (x) {
            setMsg({ ok: false, text: (x as Error).message })
          }
        }}
      >
        <label className="flex flex-col gap-1 text-xs font-semibold text-muted">
          Assessing organisation (report covers and “prepared by”)
          <input value={value} disabled={!admin} onChange={(e) => (setOrg(e.target.value), setMsg(undefined))} className="h-9 border border-border-strong bg-surface px-2.5 text-sm text-fg disabled:opacity-60" />
        </label>
        {b.data && <LogoField label="Organisation logo" target={{}} has={b.data.hasLogo} canEdit={admin} onChange={b.reload} />}
        {admin ? (
          <div className="flex items-center gap-3">
            <Button type="submit" size="sm" variant="primary">
              Save name
            </Button>
            {msg && <span role="status" className={msg.ok ? 'text-xs text-ok' : 'text-xs text-fail'}>{msg.text}</span>}
          </div>
        ) : (
          <p className="text-xs text-muted">Only admins can change branding.</p>
        )}
        <p className="text-xs text-muted">Client logos are set per assessment, on the Reports page.</p>
      </form>
    </Card>
  )
}


function AccountCard() {
  const { user } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  if (!user) return null
  return (
    <Card title="Your account">
      <p className="text-sm text-fg">
        {user.name} · <span className="text-muted">{user.email}</span> · <span className="capitalize">{user.role}</span>
      </p>
      <form
        className="mt-4 space-y-3"
        onSubmit={async (e) => {
          e.preventDefault()
          if (next !== confirm) return setMsg({ ok: false, text: 'The new passwords don’t match.' })
          setBusy(true)
          setMsg(undefined)
          try {
            await changePassword(current, next)
            setCurrent('')
            setNext('')
            setConfirm('')
            setMsg({ ok: true, text: 'Password changed. Your other browsers were signed out.' })
          } catch (x) {
            setMsg({ ok: false, text: (x as Error).message })
          } finally {
            setBusy(false)
          }
        }}
      >
        {[
          ['Current password', current, setCurrent, 'current-password'],
          ['New password (12+ characters)', next, setNext, 'new-password'],
          ['Repeat new password', confirm, setConfirm, 'new-password'],
        ].map(([label, value, set, ac]) => (
          <label key={label as string} className="flex flex-col gap-1 text-xs font-medium text-muted">
            {label as string}
            <input type="password" required autoComplete={ac as string} value={value as string} onChange={(e) => (set as (v: string) => void)(e.target.value)} className="h-9 border border-border-strong bg-surface px-2.5 text-sm text-fg" />
          </label>
        ))}
        <div className="flex items-center gap-3">
          <Button type="submit" size="sm" variant="primary" disabled={busy}>
            {busy ? 'Changing…' : 'Change password'}
          </Button>
          {msg && (
            <span role={msg.ok ? 'status' : 'alert'} className={clsx('text-xs', msg.ok ? 'text-ok' : 'text-fail')}>
              {msg.text}
            </span>
          )}
        </div>
      </form>
    </Card>
  )
}

function RetentionCard() {
  const { can } = useAuth()
  const p = useAsync(() => (can('admin') ? getRetention() : Promise.resolve(undefined)), [])
  const [edit, setEdit] = useState<RetentionPolicy>()
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  if (!can('admin')) return null
  const v = edit ?? p.data
  const set = (k: keyof RetentionPolicy, n: string) => v && setEdit({ ...v, [k]: Math.max(0, Math.min(3650, Number(n) || 0)) })
  const field = (k: keyof RetentionPolicy, label: string, hint: string) => (
    <label className="flex flex-col gap-1 text-xs font-semibold text-muted">
      {label}
      <span className="flex items-center gap-2">
        <input type="number" min={0} max={3650} value={v?.[k] ?? 0} onChange={(e) => set(k, e.target.value)} className="h-9 w-24 border border-border-strong bg-surface px-2.5 text-sm text-fg" />
        <span className="font-normal">days</span>
      </span>
      <span className="font-normal">{hint}</span>
    </label>
  )
  return (
    <Card title="Data retention">
      {p.error ? (
        <ErrorState error={p.error} onRetry={p.reload} />
      ) : !v ? (
        <LoadingRows rows={2} />
      ) : (
        <div className="space-y-4">
          <p className="text-sm text-muted">Remove data automatically after a period (0 keeps it for ever). Checked every six hours. Approved reports are never removed automatically.</p>
          <div className="grid gap-4 sm:grid-cols-3">
            {field('reportsDays', 'Generated reports', 'Draft and reviewed report files.')}
            {field('runLogsDays', 'Run activity logs', 'Run results and summaries are kept.')}
            {field('archivedDays', 'Archived assessments', 'Deleted with their configs and findings.')}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button
              size="sm"
              variant="primary"
              onClick={async () => {
                try {
                  await saveRetention(v)
                  setMsg({ ok: true, text: 'Saved.' })
                  p.reload()
                } catch (e) {
                  setMsg({ ok: false, text: (e as Error).message })
                }
              }}
            >
              Save
            </Button>
            <Button
              size="sm"
              onClick={async () => {
                if (!window.confirm('Apply the saved policy now? Data older than these periods is deleted permanently.')) return
                try {
                  const r = await applyRetention()
                  setMsg({ ok: true, text: `Removed ${r.reports} report(s), ${r.runLogs} log line(s) and ${r.assessments} archived assessment(s).` })
                } catch (e) {
                  setMsg({ ok: false, text: (e as Error).message })
                }
              }}
            >
              Apply now
            </Button>
            {msg && <span role="status" className={clsx('text-xs', msg.ok ? 'text-ok' : 'text-fail')}>{msg.text}</span>}
          </div>
        </div>
      )}
    </Card>
  )
}

function AdvisoriesCard() {
  const { can } = useAuth()
  const a = useAsync(() => getAdvisories(), [])
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  const input = useRef<HTMLInputElement>(null)
  const run = async (fn: () => Promise<unknown>, ok: string) => {
    try {
      await fn()
      setMsg({ ok: true, text: ok })
      a.reload()
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message })
    }
  }
  return (
    <Card title="Known-vulnerability advisories">
      {a.error ? (
        <ErrorState error={a.error} onRetry={a.reload} />
      ) : !a.data ? (
        <LoadingRows rows={2} />
      ) : (
        <div className="space-y-3">
          <p className="text-sm text-muted">
            Each device's software version is checked against {a.data.count} vendor advisories ({a.data.source === 'bundled' ? 'the set shipped with this release' : `imported ${fmtDate(a.data.importedAt!)}`}). Every entry was verified against the vendor's security advisory and NVD. Findings appear under “Software vulnerabilities” after the next run.
          </p>
          <details className="text-sm">
            <summary className="cursor-pointer font-semibold text-fg">Show the advisories</summary>
            <ul className="mt-2 max-h-64 divide-y divide-border overflow-y-auto border border-border">
              {a.data.advisories.map((x) => (
                <li key={x.cve} className="flex flex-wrap items-baseline gap-x-3 px-3 py-1.5">
                  <a href={x.source} target="_blank" rel="noopener noreferrer" className="link font-mono text-xs">{x.cve}</a>
                  <span className="text-xs text-muted">{x.os} · CVSS {x.cvss}{x.kev && ' · known exploited'}</span>
                  <span className="w-full truncate text-xs text-fg">{x.title}</span>
                </li>
              ))}
            </ul>
          </details>
          {can('admin') && (
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" onClick={() => input.current?.click()}>Import newer advisories (.json)</Button>
              {a.data.source === 'imported' && (
                <Button size="sm" variant="ghost" onClick={() => run(revertAdvisories, 'Reverted to the bundled advisories.')}>Use the bundled set</Button>
              )}
              <input ref={input} type="file" accept="application/json,.json" className="sr-only" tabIndex={-1} aria-label="Choose an advisory file"
                onChange={(e) => e.target.files?.[0] && run(() => importAdvisories(e.target.files![0]), 'Advisories imported. Run assessments again to apply them.')} />
              {msg && <span role="status" className={clsx('text-xs', msg.ok ? 'text-ok' : 'text-fail')}>{msg.text}</span>}
            </div>
          )}
        </div>
      )}
    </Card>
  )
}

function TokensCard() {
  const t = useAsync(() => listTokens(), [])
  const [name, setName] = useState('')
  const [readOnly, setReadOnly] = useState(true)
  const [days, setDays] = useState(90)
  const [made, setMade] = useState<ApiTokenInfo>()
  const [err, setErr] = useState<string>()
  const active = (t.data ?? []).filter((x) => !x.revoked)
  return (
    <Card title="API tokens">
      <p className="text-sm text-muted">For scripts and CI pipelines: send <span className="font-mono text-fg">Authorization: Bearer &lt;token&gt;</span>. A token acts as you, or read-only.</p>
      <form
        className="mt-3 flex flex-wrap items-end gap-2"
        onSubmit={async (e) => {
          e.preventDefault()
          setErr(undefined)
          try {
            setMade(await createToken(name.trim(), readOnly, days || null))
            setName('')
            t.reload()
          } catch (x) {
            setErr((x as Error).message)
          }
        }}
      >
        <label className="flex flex-col gap-1 text-xs font-semibold text-muted">
          Name
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. GitLab pipeline" className="h-9 w-48 border border-border-strong bg-surface px-2.5 text-sm text-fg" />
        </label>
        <label className="flex flex-col gap-1 text-xs font-semibold text-muted">
          Expires after
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} className="h-9 border border-border-strong bg-surface px-2 text-sm text-fg">
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
            <option value={365}>1 year</option>
          </select>
        </label>
        <label className="flex h-9 items-center gap-2 text-sm">
          <input type="checkbox" className="accent-[var(--fg)]" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} /> Read-only
        </label>
        <Button type="submit" size="sm" variant="primary">Create token</Button>
      </form>
      {err && <p role="alert" className="mt-2 text-sm text-fail">{err}</p>}
      {made?.token && (
        <div role="status" className="mt-3 border border-border border-l-4 border-l-[var(--note)] bg-surface-2 p-3 text-sm">
          <p className="font-semibold text-fg">Copy this token now. It won't be shown again.</p>
          <p className="mt-1 font-mono text-xs break-all text-fg select-all">{made.token}</p>
        </div>
      )}
      <ul className="mt-3 divide-y divide-border border-t border-border">
        {active.map((x) => (
          <li key={x.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-sm">
            <span className="font-semibold text-fg">{x.name}</span>
            <span className="font-mono text-xs text-muted">{x.prefix}…</span>
            <span className="text-xs text-muted">
              {x.readOnly ? 'Read-only' : 'Full access'} · {x.expiresAt ? `expires ${fmtDate(x.expiresAt)}` : 'no expiry'} · {x.lastUsedAt ? `last used ${fmtDate(x.lastUsedAt)}` : 'never used'}
            </span>
            <button className="ml-auto text-xs font-semibold text-fail underline" onClick={async () => (await revokeToken(x.id), t.reload())}>Revoke</button>
          </li>
        ))}
        {active.length === 0 && <li className="py-2 text-sm text-muted">No tokens.</li>}
      </ul>
    </Card>
  )
}

function SecurityCard() {
  const { can, user } = useAuth()
  const policy = useAsync(() => (can('admin') ? getSecurityPolicy() : Promise.resolve(undefined)), [])
  const dir = useAsync(() => (can('admin') ? getDirectory() : Promise.resolve(undefined)), [])
  const [edit, setEdit] = useState<DirectoryConfig & { bindPassword?: string }>()
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>()
  if (!can('admin')) return null
  const d: (DirectoryConfig & { bindPassword?: string }) | undefined = edit ?? dir.data
  const up = (k: keyof (DirectoryConfig & { bindPassword?: string }), v: string | boolean) => d && setEdit({ ...d, [k]: v })
  const text = (k: keyof DirectoryConfig | 'bindPassword', label: string, placeholder = '', type = 'text') => (
    <label className="flex min-w-0 flex-col gap-1 text-xs font-semibold text-muted">
      {label}
      <input type={type} value={(d?.[k as keyof typeof d] as string) ?? ''} placeholder={placeholder} onChange={(e) => up(k, e.target.value)} className="h-9 w-full min-w-0 border border-border-strong bg-surface px-2.5 text-sm text-fg" autoComplete="off" />
    </label>
  )
  return (
    <Card title="Sign-in security">
      <div className="space-y-6">
        <label className="flex items-start gap-3 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 accent-[var(--fg)]"
            checked={!!policy.data?.requireMfaForAdmins}
            onChange={async (e) => {
              try {
                await saveSecurityPolicy(e.target.checked)
                setMsg({ ok: true, text: 'Policy saved.' })
                policy.reload()
              } catch (x) {
                setMsg({ ok: false, text: (x as Error).message })
              }
            }}
          />
          <span>
            <span className="font-semibold text-fg">Require two-factor sign-in for admins</span>
            <span className="block text-muted">Admins without it must set it up before they can do anything else.{!user?.totpEnabled && ' Turn it on for your own account first.'}</span>
          </span>
        </label>
        {d && (
          <form
            className="space-y-3 border-t border-border pt-4"
            onSubmit={async (e) => {
              e.preventDefault()
              try {
                await saveDirectory({ ...d, bindPassword: d.bindPassword || undefined })
                setEdit(undefined)
                setMsg({ ok: true, text: 'Directory settings saved.' })
                dir.reload()
              } catch (x) {
                setMsg({ ok: false, text: (x as Error).message })
              }
            }}
          >
            <label className="flex items-center gap-2 text-sm font-semibold text-fg">
              <input type="checkbox" className="accent-[var(--fg)]" checked={d.enabled} onChange={(e) => up('enabled', e.target.checked)} /> Directory sign-in (LDAP / Active Directory)
            </label>
            <p className="text-xs text-muted">People sign in with their directory account; their role follows group membership at every sign-in. Local accounts keep working.</p>
            <div className="grid gap-3 sm:grid-cols-2">
              {text('url', 'Server', 'ldaps://dc01.example.local')}
              <label className="flex items-end gap-2 pb-2 text-sm">
                <input type="checkbox" className="accent-[var(--fg)]" checked={d.startTls} onChange={(e) => up('startTls', e.target.checked)} /> StartTLS (for ldap://)
              </label>
              {text('bindDn', 'Service account DN', 'CN=svc-abh2,OU=Service,DC=example,DC=local')}
              {text('bindPassword', d.hasBindPassword ? 'Service account password (stored; leave empty to keep)' : 'Service account password', '', 'password')}
              {text('baseDn', 'Search base', 'DC=example,DC=local')}
              {text('userFilter', 'User filter', '(sAMAccountName={username})')}
              {text('adminGroup', 'Admin group DN', 'CN=ABH2-Admins,OU=Groups,DC=example,DC=local')}
              {text('auditorGroup', 'Auditor group DN')}
              {text('viewerGroup', 'Viewer group DN')}
            </div>
            <Button type="submit" size="sm" variant="primary">Save directory settings</Button>
          </form>
        )}
        {msg && <p role="status" className={clsx('text-sm', msg.ok ? 'text-ok' : 'text-fail')}>{msg.text}</p>}
      </div>
    </Card>
  )
}
