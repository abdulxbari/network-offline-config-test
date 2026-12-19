import clsx from 'clsx'
import { Download } from 'lucide-react'
import { useEffect, useState } from 'react'
import { listAudit, listAuditActions } from '../../api/client'
import type { AuditEntry } from '../../api/types'
import { Button, Card, EmptyState, ErrorState, LoadingRows, PageHeader, Select, TableBox, td, th } from '../../components/ui'
import { useAuth } from '../../lib/auth'
import { useAsync } from '../../lib/useAsync'

const LABEL: Record<string, string> = {
  login: 'Signed in', login_failed: 'Sign-in failed', login_throttled: 'Sign-in blocked (too many failures)', password_changed: 'Changed own password',
  password_reset: 'Reset a password', user_created: 'Created a user', user_updated: 'Changed a user', assessment_created: 'Created an assessment',
  assessment_updated: 'Changed an assessment', assessment_deleted: 'Deleted an assessment', config_imported: 'Imported a config',
  config_deleted: 'Removed a config', config_viewed: 'Viewed a raw config', finding_status_changed: 'Changed a finding status',
  assessment_reanalysed: 'Re-ran checks', scoring_updated: 'Changed severity scoring', report_generated: 'Generated a report',
  report_downloaded: 'Downloaded a report', report_deleted: 'Deleted a report', audit_exported: 'Exported the audit log',
}

function summary(e: AuditEntry): string {
  const d = e.detail ?? {}
  const parts = Object.entries(d)
    .filter(([k]) => !['sha256'].includes(k))
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
  return parts.join(' · ')
}

export default function Audit() {
  const { can } = useAuth()
  const [action, setAction] = useState('')
  const [since, setSince] = useState('')
  const [rows, setRows] = useState<AuditEntry[]>([])
  const [next, setNext] = useState<number | null>(null)
  const actions = useAsync(() => listAuditActions(), [])
  const first = useAsync(() => listAudit({ action, since: since ? `${since}T00:00:00Z` : undefined, limit: 100 }), [action, since])

  useEffect(() => {
    if (first.data) {
      setRows(first.data.items)
      setNext(first.data.nextBefore)
    }
  }, [first.data])

  if (!can('admin')) return <Card><p className="text-sm text-muted">Only admins can read the audit log.</p></Card>

  const exportUrl = `/api/audit/export?${new URLSearchParams({ ...(action ? { action } : {}), ...(since ? { since: `${since}T00:00:00Z` } : {}) })}`
  return (
    <>
      <PageHeader
        title="Audit log"
        description="Every sign-in, change, import, raw-config view and report, with who did it and from where. Entries can't be edited or deleted."
        actions={
          <a href={exportUrl} download className="inline-flex h-10 items-center gap-2 border border-border-strong bg-surface px-4 type-label text-fg hover:bg-surface-2">
            <Download size={15} aria-hidden /> Export CSV
          </a>
        }
      />
      <Card bodyClassName="p-0">
        <div className="flex flex-wrap items-end gap-3 border-b border-border p-4">
          <Select label="Action" value={action} onChange={setAction} options={[{ value: '', label: 'All actions' }, ...(actions.data ?? []).map((a) => ({ value: a, label: LABEL[a] ?? a }))]} />
          <label className="flex flex-col gap-1 text-xs font-medium text-muted">
            From date
            <input type="date" value={since} onChange={(e) => setSince(e.target.value)} className="h-9 border border-border-strong bg-surface px-2 text-sm text-fg" />
          </label>
          {(action || since) && (
            <button className="link h-9 text-xs" onClick={() => (setAction(''), setSince(''))}>
              Clear filters
            </button>
          )}
        </div>
        {first.loading && !first.data ? (
          <LoadingRows />
        ) : first.error ? (
          <ErrorState error={first.error} onRetry={first.reload} />
        ) : rows.length === 0 ? (
          <EmptyState title="No entries match these filters" />
        ) : (
          <>
            <TableBox label="Audit log">
              <thead className="bg-surface-2/60">
                <tr>
                  <th className={th}>Time</th>
                  <th className={th}>Who</th>
                  <th className={th}>What</th>
                  <th className={th}>Details</th>
                  <th className={th}>From</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {rows.map((e) => (
                  <tr key={e.id}>
                    <td className={clsx(td, 'num whitespace-nowrap text-xs')}>{new Date(e.at).toLocaleString()}</td>
                    <td className={td}>
                      <div className="text-fg">{e.userName ?? <span className="text-muted">No signed-in user</span>}</div>
                      {e.userEmail && <div className="text-xs text-muted">{e.userEmail}</div>}
                    </td>
                    <td className={clsx(td, e.action.includes('failed') || e.action.includes('throttled') ? 'text-fail' : 'text-fg')}>{LABEL[e.action] ?? e.action}</td>
                    <td className={clsx(td, 'max-w-[420px] text-xs break-words text-muted')}>
                      {e.targetType && (
                        <span className="text-fg">
                          {e.targetType} {e.targetId && <span className="font-mono">{e.targetId.slice(0, 18)}</span>}
                          {summary(e) && ' · '}
                        </span>
                      )}
                      {summary(e)}
                    </td>
                    <td className={clsx(td, 'font-mono text-xs')}>{e.ip ?? '–'}</td>
                  </tr>
                ))}
              </tbody>
            </TableBox>
            {next && (
              <div className="border-t border-border p-3 text-center">
                <Button
                  size="sm"
                  onClick={async () => {
                    const page = await listAudit({ action, since: since ? `${since}T00:00:00Z` : undefined, before: next, limit: 100 })
                    setRows((r) => [...r, ...page.items])
                    setNext(page.nextBefore)
                  }}
                >
                  Load older entries
                </Button>
              </div>
            )}
          </>
        )}
      </Card>
    </>
  )
}
