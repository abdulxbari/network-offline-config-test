import clsx from 'clsx'
import { Search, ShieldCheck } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { bulkUpdateFindings, frameworkCatalog, getFindingHistory, listFindings, updateFindingStatus } from '../api/client'
import { SEVERITIES, STATUS_LABEL, VENDOR_LABEL, type Finding, type FindingStatus, type Severity } from '../api/types'
import { Button, Card, CodeBlock, Drawer, EmptyState, ErrorState, LoadingRows, PageHeader, SEV_LABEL, Select, SeverityBadge, StatusPill, TableBox, td, th, Truncate } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { fmtDate } from '../lib/format'
import { useAsync } from '../lib/useAsync'

const PAGE = 50
const CATEGORIES = ['Software vulnerabilities', 'Weak protocols', 'Permissive rules', 'Rule hygiene', 'Management plane', 'Authentication', 'Logging & monitoring', 'SNMP', 'Cryptography', 'Segmentation']

export default function Findings() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload, setData } = useAsync(() => listFindings(assessmentId), [assessmentId])
  const [params, setParams] = useSearchParams()

  const sevParam = params.get('severity')
  const severities = new Set<Severity>(sevParam ? (sevParam.split(',') as Severity[]) : [])
  const category = params.get('category') ?? 'all'
  const device = params.get('device') ?? 'all'
  const status = params.get('status') ?? 'open'
  const q = params.get('q') ?? ''
  const selectedId = params.get('finding')

  const set = (k: string, v: string | null) => {
    const p = new URLSearchParams(params)
    if (v === null || v === '' || (k !== 'status' && v === 'all')) p.delete(k)
    else p.set(k, v)
    setParams(p, { replace: true })
  }
  const toggleSev = (s: Severity) => {
    const n = new Set(severities)
    if (n.has(s)) n.delete(s)
    else n.add(s)
    set('severity', [...n].join(',') || null)
  }

  const devices = useMemo(() => {
    const m = new Map<string, string>()
    data?.forEach((f) => m.set(f.deviceId, f.hostname))
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]))
  }, [data])

  const rows = useMemo(
    () =>
      (data ?? [])
        .filter(
          (f) =>
            (severities.size === 0 || severities.has(f.severity)) &&
            (category === 'all' || f.category === category) &&
            (device === 'all' || f.deviceId === device) &&
            (status === 'all' || f.status === status) &&
            (!q || `${f.title} ${f.detail ?? ''} ${f.hostname} ${f.checkId} ${f.id}`.toLowerCase().includes(q.toLowerCase())),
        )
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.cvss - a.cvss || a.hostname.localeCompare(b.hostname)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [data, sevParam, category, device, status, q],
  )

  // Back to page 1 whenever the filters change (derived, not an effect).
  const filterKey = [sevParam, category, device, status, q].join('|')
  const [pg, setPg] = useState({ key: filterKey, page: 0 })
  const page = pg.key === filterKey ? pg.page : 0
  const setPage = (fn: (p: number) => number) => setPg({ key: filterKey, page: fn(page) })
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const togglePick = (id: string) =>
    setPicked((s) => {
      const n = new Set(s)
      if (n.has(id)) n.delete(id)
      else n.add(id)
      return n
    })

  const sevCounts = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    ;(data ?? []).filter((f) => status === 'all' || f.status === status).forEach((f) => c[f.severity]++)
    return c
  }, [data, status])

  const filtersActive = severities.size > 0 || category !== 'all' || device !== 'all' || status !== 'open' || q !== ''
  const clear = () => setParams(new URLSearchParams(), { replace: true })
  const selected = data?.find((f) => f.id === selectedId) ?? null
  const pageRows = rows.slice(page * PAGE, page * PAGE + PAGE)
  const pages = Math.ceil(rows.length / PAGE)

  const { can } = useAuth()
  const [historyKey, setHistoryKey] = useState(0)
  const onSaved = (updated: Finding) => {
    setData((prev) => prev?.map((x) => (x.id === updated.id ? updated : x)))
    setHistoryKey((k) => k + 1)
  }

  return (
    <>
      <PageHeader
        title="Findings"
        description="Issues found in the imported configs, most severe first."
      />
      <Card bodyClassName="p-0">
        {loading && !data ? (
          <LoadingRows rows={8} />
        ) : error ? (
          <ErrorState error={error} onRetry={reload} />
        ) : !data?.length ? (
          <EmptyState icon={<ShieldCheck size={20} />} title="No findings" body="Either no configs have been imported yet, or every check passed." action={<Link to="/import" className="text-sm font-medium link">Upload configs</Link>} />
        ) : (
          <>
            <div className="space-y-3 border-b border-border p-4">
              <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by severity">
                {SEVERITIES.map((s) => (
                  <button
                    key={s}
                    aria-pressed={severities.has(s)}
                    onClick={() => toggleSev(s)}
                    className={clsx(
                      'inline-flex h-8 items-center gap-2 border px-3 text-[13px] font-medium',
                      severities.has(s) ? 'border-primary bg-primary text-primary-fg' : 'border-border-strong bg-surface text-fg hover:bg-surface-2',
                    )}
                  >
                    {SEV_LABEL[s]} <span className="num text-muted">{sevCounts[s]}</span>
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-end gap-3">
                <label className="relative min-w-[200px] flex-1">
                  <span className="sr-only">Search findings</span>
                  <Search size={15} className="absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden />
                  <input value={q} onChange={(e) => set('q', e.target.value)} placeholder="Search title, device, check ID" className="h-9 w-full rounded-md border border-border-strong bg-surface pr-3 pl-8 text-sm text-fg" />
                </label>
                <Select label="Category" value={category} onChange={(v) => set('category', v)} options={[{ value: 'all', label: 'All categories' }, ...CATEGORIES.map((c) => ({ value: c, label: c }))]} />
                <Select label="Device" value={device} onChange={(v) => set('device', v)} className="max-w-[220px]" options={[{ value: 'all', label: 'All devices' }, ...devices.map(([id, h]) => ({ value: id, label: h }))]} />
                <Select label="Status" value={status} onChange={(v) => set('status', v)} options={[{ value: 'all', label: 'All statuses' }, ...(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => ({ value: s, label: STATUS_LABEL[s] }))]} />
              </div>
            </div>
            {can('auditor') && picked.size > 0 && (
              <BulkBar
                count={picked.size}
                onClear={() => setPicked(new Set())}
                onApply={async (st, comment) => {
                  const r = await bulkUpdateFindings(assessmentId, [...picked], st, comment)
                  setPicked(new Set())
                  reload()
                  return r.changed
                }}
              />
            )}
            <div className="flex items-center justify-between px-4 py-2.5 text-xs text-muted">
              <span className="num">
                {rows.length} of {data.length} findings
              </span>
              {filtersActive && (
                <button onClick={clear} className="font-medium link">
                  Reset filters
                </button>
              )}
            </div>
            {rows.length === 0 ? (
              <EmptyState title="No findings match these filters" body="Try a different severity, status or device." action={<Button onClick={clear}>Reset filters</Button>} />
            ) : (
              <>
                <ul className="divide-y divide-border border-t border-border sm:hidden">
                  {pageRows.map((f) => (
                    <li key={f.id}>
                      <button onClick={() => set('finding', f.id)} className="block w-full px-4 py-3 text-left hover:bg-surface-2/60">
                        <div className="flex items-center justify-between gap-2">
                          <SeverityBadge severity={f.severity} />
                          <StatusPill status={f.status} />
                        </div>
                        <div className="mt-1.5 text-sm font-medium text-fg">{f.title}</div>
                        <div className="mt-0.5 truncate text-xs text-muted">
                          {f.detail || f.category} · {f.hostname}
                        </div>
                      </button>
                    </li>
                  ))}
                </ul>
                <div className="hidden sm:block">
                <TableBox label="Findings">
                  <thead className="border-t border-border bg-surface-2/60">
                    <tr>
                      {can('auditor') && (
                        <th className={clsx(th, 'w-8')}>
                          <input
                            type="checkbox"
                            className="accent-[var(--fg)]"
                            aria-label={`Select all ${rows.length} findings matching the filters`}
                            title={`Select all ${rows.length} matching`}
                            checked={rows.length > 0 && rows.every((f) => picked.has(f.id))}
                            onChange={(e) => setPicked(e.target.checked ? new Set(rows.map((f) => f.id)) : new Set())}
                          />
                        </th>
                      )}
                      <th className={th}>Severity</th>
                      <th className={th}>Finding</th>
                      <th className={th}>Device</th>
                      <th className={th}>Category</th>
                      <th className={clsx(th, 'text-right')}>CVSS</th>
                      <th className={th}>Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {pageRows.map((f) => (
                      <tr key={f.id} className={clsx('cursor-pointer hover:bg-surface-2/60', f.id === selectedId && 'bg-accent-soft/50', picked.has(f.id) && 'bg-surface-2')} onClick={() => set('finding', f.id)}>
                        {can('auditor') && (
                          <td className={td} onClick={(e) => e.stopPropagation()}>
                            <input type="checkbox" className="accent-[var(--fg)]" aria-label={`Select ${f.title} on ${f.hostname}`} checked={picked.has(f.id)} onChange={() => togglePick(f.id)} />
                          </td>
                        )}
                        <td className={td}>
                          <SeverityBadge severity={f.severity} />
                        </td>
                        <td className={clsx(td, 'max-w-[360px]')}>
                          <button
                            className="block w-full text-left font-medium text-fg hover:link"
                            onClick={(e) => {
                              e.stopPropagation()
                              set('finding', f.id)
                            }}
                          >
                            <Truncate text={f.title} />
                          </button>
                          {f.detail && <Truncate text={f.detail} className="text-xs text-muted" />}
                          <div className="font-mono text-[11px] text-muted">{f.checkId}</div>
                        </td>
                        <td className={clsx(td, 'max-w-[220px]')}>
                          <Truncate text={f.hostname} className="text-fg" />
                          <div className="text-xs text-muted">{VENDOR_LABEL[f.vendor]}</div>
                        </td>
                        <td className={clsx(td, 'whitespace-nowrap text-muted')}>{f.category}</td>
                        <td className={clsx(td, 'num text-right')}>{f.cvss.toFixed(1)}</td>
                        <td className={td}>
                          <StatusPill status={f.status} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </TableBox>
                </div>
                {pages > 1 && (
                  <nav className="flex items-center justify-between border-t border-border px-4 py-3 text-sm" aria-label="Pagination">
                    <span className="num text-muted">
                      {page * PAGE + 1}–{Math.min(rows.length, (page + 1) * PAGE)} of {rows.length}
                    </span>
                    <div className="flex gap-2">
                      <Button size="sm" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
                        Previous
                      </Button>
                      <Button size="sm" disabled={page >= pages - 1} onClick={() => setPage((p) => p + 1)}>
                        Next
                      </Button>
                    </div>
                  </nav>
                )}
              </>
            )}
          </>
        )}
      </Card>

      <Drawer
        open={!!selected}
        onClose={() => set('finding', null)}
        title={
          selected && (
            <>
              <div className="mb-1.5 flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selected.severity} />
                <span className="num text-xs text-muted" title={selected.cvssVector}>
                  CVSS {selected.cvss.toFixed(1)}
                  {selected.envScore != null && selected.criticality !== 'medium' && ` · ${selected.envScore.toFixed(1)} for this ${selected.criticality}-criticality device`}
                </span>
                <span className="font-mono text-xs text-muted">{selected.checkId}</span>
              </div>
              <h2 className="text-lg font-semibold text-fg">{selected.title}</h2>
              <p className="text-sm text-muted">
                <Link to={`/devices/${selected.deviceId}`} className="link">
                  {selected.hostname}
                </Link>{' '}
                · {VENDOR_LABEL[selected.vendor]} · {selected.category}
              </p>
            </>
          )
        }
        footer={selected && (can('auditor') ? <StatusForm key={selected.id + selected.status} f={selected} onSaved={onSaved} /> : <span className="text-xs text-muted">Status: {STATUS_LABEL[selected.status]}. You have view-only access.</span>)}
      >
        {selected && <FindingDetail f={selected} historyKey={historyKey} />}
      </Drawer>
    </>
  )
}

const NEEDS_REASON: FindingStatus[] = ['accepted', 'false_positive']

function StatusForm({ f, onSaved }: { f: Finding; onSaved: (f: Finding) => void }) {
  const [status, setStatus] = useState<FindingStatus>(f.status)
  const [comment, setComment] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()
  const needsReason = NEEDS_REASON.includes(status)
  const changed = status !== f.status
  return (
    <form
      className="space-y-3"
      onSubmit={async (e) => {
        e.preventDefault()
        if (needsReason && comment.trim().length < 3) return setErr('Give a reason for this decision. It goes into the audit trail and the report.')
        setBusy(true)
        setErr(undefined)
        try {
          onSaved(await updateFindingStatus(f.id, status, comment.trim()))
        } catch (x) {
          setErr((x as Error).message)
        } finally {
          setBusy(false)
        }
      }}
    >
      <div className="flex flex-wrap items-end gap-3">
        <Select label="Status" value={status} onChange={(v) => setStatus(v as FindingStatus)} options={(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => ({ value: s, label: STATUS_LABEL[s] }))} />
        {changed && (
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? 'Saving…' : 'Save status'}
          </Button>
        )}
      </div>
      {changed && (
        <label className="flex flex-col gap-1 text-xs font-medium text-muted">
          {needsReason ? 'Reason (required)' : 'Comment (optional)'}
          <textarea value={comment} onChange={(e) => setComment(e.target.value)} rows={2} maxLength={2000} className="border border-border-strong bg-surface px-2.5 py-2 text-sm text-fg" placeholder={status === 'accepted' ? 'e.g. Compensating control: jump host only; review by 30 Jun 2027' : status === 'false_positive' ? 'Why this does not apply' : ''} />
        </label>
      )}
      {err && (
        <p role="alert" className="text-sm text-fail">
          {err}
        </p>
      )}
    </form>
  )
}

function History({ id, refresh }: { id: string; refresh: number }) {
  const { data } = useAsync(() => getFindingHistory(id), [id, refresh])
  if (!data?.length) return null
  return (
    <section>
      <h3 className="mb-2 text-xs font-semibold text-muted">Status history</h3>
      <ol className="space-y-2">
        {data.map((h, i) => (
          <li key={i} className="border-l-2 border-border pl-3">
            <div className="text-fg">
              {STATUS_LABEL[h.fromStatus]} → <b>{STATUS_LABEL[h.toStatus]}</b>
            </div>
            {h.comment && <div className="text-fg">“{h.comment}”</div>}
            <div className="text-xs text-muted">
              {h.userName ?? 'Unknown user'} · {fmtDate(h.at)}
            </div>
          </li>
        ))}
      </ol>
    </section>
  )
}

function FindingDetail({ f, historyKey }: { f: Finding; historyKey: number }) {
  const fw = frameworkCatalog()
  return (
    <div className="space-y-6 text-sm">
      {f.detail && <p className="border-l-4 border-fg bg-surface-2 px-3 py-2 font-medium text-fg">{f.detail}</p>}
      {f.defaultSeverity && f.defaultSeverity !== f.severity && (
        <p className="text-xs text-muted">
          Severity set to {SEV_LABEL[f.severity]} by your organisation (default {SEV_LABEL[f.defaultSeverity]}).
        </p>
      )}
      <section>
        <h3 className="mb-1 text-xs font-semibold text-muted">What we found</h3>
        <p className="text-fg">{f.description}</p>
      </section>
      <section>
        <h3 className="mb-1 text-xs font-semibold text-muted">Why it matters</h3>
        <p className="text-fg">{f.impact}</p>
      </section>
      <section>
        <h3 className="mb-2 text-xs font-semibold text-muted">Evidence</h3>
        {f.evidence.length ? (
          <>
            <CodeBlock label="Config lines" code={f.evidence} lineNumbers />
            <Link to={`/devices/${f.deviceId}?line=${f.evidence[0].line}`} className="link mt-2 inline-block text-xs">
              Show in the full configuration →
            </Link>
          </>
        ) : (
          <p className="text-muted">The setting is missing from the configuration, so there is no line to quote.</p>
        )}
      </section>
      <section>
        <h3 className="mb-1 text-xs font-semibold text-muted">How to fix</h3>
        <p className="mb-2 text-fg">{f.remediation.summary}</p>
        <CodeBlock label={`${VENDOR_LABEL[f.vendor]}${f.os ? ` ${f.os}` : ''} commands`} code={f.remediation.cli} />
        <p className="mt-2 text-xs text-muted">Review commands in a change window. Values in &lt;angle brackets&gt; must be replaced.</p>
      </section>
      <section>
        <h3 className="mb-2 text-xs font-semibold text-muted">Compliance controls affected</h3>
        <ul className="flex flex-wrap gap-2">
          {f.compliance.map((c) => (
            <li key={c.framework + c.control}>
              <Link to={`/compliance?framework=${c.framework}&control=${encodeURIComponent(c.control)}`} className="inline-flex rounded border border-border bg-surface-2 px-2 py-1 text-xs text-fg hover:border-border-strong">
                <span className="mr-1 text-muted">{fw.find((x) => x.id === c.framework)?.name.split(' (')[0]}</span>
                <span className="font-medium">{c.control}</span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
      <History id={f.id} refresh={historyKey} />
    </div>
  )
}

function BulkBar({ count, onClear, onApply }: { count: number; onClear: () => void; onApply: (status: FindingStatus, comment: string) => Promise<number> }) {
  const [st, setSt] = useState<FindingStatus>('accepted')
  const [comment, setComment] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()
  const needs = st === 'accepted' || st === 'false_positive'
  const apply = async () => {
    if (needs && comment.trim().length < 3) return setErr('Give a reason for accepting a risk or marking a false positive.')
    setBusy(true)
    setErr(undefined)
    try {
      await onApply(st, comment.trim())
      setComment('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex flex-wrap items-end gap-3 border-b border-border bg-surface-2 px-4 py-3" role="region" aria-label="Change selected findings">
      <span className="self-center text-sm font-semibold text-fg">{count} selected</span>
      <Select label="Set status to" value={st} onChange={(v) => setSt(v as FindingStatus)} options={(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => ({ value: s, label: STATUS_LABEL[s] }))} />
      <label className="flex min-w-[220px] flex-1 flex-col gap-1 text-xs font-medium text-muted">
        Reason {needs ? '(required)' : '(optional)'}
        <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Recorded in each finding's history" className="h-9 border border-border-strong bg-surface px-2.5 text-sm text-fg" />
      </label>
      <Button variant="primary" size="sm" onClick={apply} disabled={busy}>
        {busy ? 'Applying…' : `Apply to ${count}`}
      </Button>
      <Button size="sm" variant="ghost" onClick={onClear}>
        Clear selection
      </Button>
      {err && <p role="alert" className="w-full text-sm text-fail">{err}</p>}
    </div>
  )
}
