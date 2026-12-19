import clsx from 'clsx'
import { AlertTriangle, ArrowLeft, CheckCircle2, Search, Trash2, XCircle } from 'lucide-react'
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { deleteConfig, getDevice, getDeviceSource, updateDevice } from '../api/client'
import { SEVERITIES, VENDOR_LABEL, type Device, type DeviceModel, type KeyValue, type RuleEntry } from '../api/types'
import { Button, Card, EmptyState, ErrorState, LoadingRows, SeverityBadge, Skeleton, StatusPill, Tabs, TableBox, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAuth } from '../lib/auth'
import { fmtDate, fmtNumber } from '../lib/format'
import { useAsync } from '../lib/useAsync'
import { ParseBadge } from './Devices'

type Tab = 'findings' | 'interfaces' | 'zones' | 'rules' | 'nat' | 'routes' | 'management' | 'aaa' | 'logging' | 'snmp' | 'crypto' | 'source'

/** Lets any table open the Source tab at a given line. */
const GoToLine = createContext<(line: number) => void>(() => undefined)

function LineLink({ line }: { line?: number | null }) {
  const go = useContext(GoToLine)
  if (!line) return null
  return (
    <button onClick={() => go(line)} className="font-mono text-[11px] text-muted underline decoration-border-strong underline-offset-2 hover:text-fg" aria-label={`Show line ${line} in the source`} title="Show in source">
      L{line}
    </button>
  )
}

const FLAG_LABEL: Record<RuleEntry['flags'][number], string> = { 'any-any': 'Any/any', shadowed: 'Shadowed', redundant: 'Redundant', 'no-log': 'No logging', disabled: 'Disabled' }

function Simple({ label, head, rows, empty = 'Nothing configured.' }: { label: string; head: string[]; rows: ReactNode[][]; empty?: string }) {
  if (!rows.length) return <p className="p-4 text-sm text-muted">{empty}</p>
  return (
    <TableBox label={label}>
      <thead className="bg-surface-2/60">
        <tr>
          {head.map((h) => (
            <th key={h} className={th}>
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className="divide-y divide-border">
        {rows.map((r, i) => (
          <tr key={i}>
            {r.map((c, j) => (
              <td key={j} className={td}>
                {c}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </TableBox>
  )
}

function KvList({ items }: { items: KeyValue[] }) {
  return (
    <dl className="divide-y divide-border">
      {items.map((i) => (
        <div key={i.key} className="grid gap-1 px-4 py-3 sm:grid-cols-[220px_1fr_auto] sm:items-center sm:gap-4">
          <dt className="text-sm font-medium text-fg">{i.key}</dt>
          <dd className={clsx('font-mono text-[13px] break-words', i.value === 'Not configured' ? 'text-muted' : 'text-fg')}>{i.value}</dd>
          <dd className="flex items-center gap-3">
            {i.ok !== undefined && (
              <span className={clsx('inline-flex items-center gap-1 text-xs font-medium', i.ok ? 'text-ok' : 'text-fail')}>
                {i.ok ? <CheckCircle2 size={13} aria-hidden /> : <XCircle size={13} aria-hidden />}
                {i.ok ? 'OK' : 'Issue'}
              </span>
            )}
            <LineLink line={i.line} />
          </dd>
        </div>
      ))}
    </dl>
  )
}

function SourceView({ assessmentId, deviceId, focusLine }: { assessmentId: string; deviceId: string; focusLine: number | null }) {
  const { can } = useAuth()
  const [reveal, setReveal] = useState(false)
  const { data, error, loading, reload } = useAsync(() => getDeviceSource(assessmentId, deviceId, reveal), [assessmentId, deviceId, reveal])
  const [q, setQ] = useState('')
  const box = useRef<HTMLDivElement>(null)
  const lines = useMemo(() => (data ?? '').split(/\r?\n/), [data])
  const matches = useMemo(() => (q.length < 2 ? null : new Set(lines.flatMap((l, i) => (l.toLowerCase().includes(q.toLowerCase()) ? [i + 1] : [])))), [lines, q])

  useEffect(() => {
    if (!data || !focusLine) return
    const el = box.current?.querySelector<HTMLElement>(`[data-line="${focusLine}"]`)
    el?.scrollIntoView({ block: 'center' })
  }, [data, focusLine])

  if (loading && !data) return <LoadingRows />
  if (error) return <ErrorState error={error} onRetry={reload} />
  return (
    <div>
      <div className="flex flex-wrap items-center gap-3 border-b border-border p-3">
        <label className="relative min-w-[200px] flex-1">
          <span className="sr-only">Search the configuration</span>
          <Search size={15} className="absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search the configuration" className="h-9 w-full border border-border-strong bg-surface pr-3 pl-8 text-sm text-fg" />
        </label>
        <span className="num text-xs text-muted">{matches ? `${matches.size} matching lines` : `${lines.length} lines`}</span>
        <span className="text-xs text-muted">{reveal ? 'Secrets shown (recorded in the audit log)' : 'Passwords, keys and communities are shown as <removed>'}</span>
        {can('admin') && (
          <button
            className="text-xs font-semibold text-fg underline"
            onClick={() => (reveal || window.confirm('Show passwords, hashes and keys in this configuration? This is recorded in the audit log.')) && setReveal((r) => !r)}
          >
            {reveal ? 'Hide secrets' : 'Show secrets'}
          </button>
        )}
      </div>
      <div ref={box} className="max-h-[70vh] overflow-auto bg-surface-2 py-2 font-mono text-[12.5px] leading-relaxed" role="region" aria-label="Original configuration" tabIndex={0}>
        {lines.map((t, i) => {
          const n = i + 1
          if (matches && !matches.has(n)) return null
          return (
            <div key={n} data-line={n} className={clsx('flex px-3', n === focusLine && 'bg-accent-soft')}>
              <span className="num mr-4 inline-block w-12 shrink-0 text-right text-muted select-none">{n}</span>
              <span className="whitespace-pre text-fg">{t || ' '}</span>
            </div>
          )
        })}
      </div>
      <p className="border-t border-border px-3 py-2 text-xs text-muted">The original file as imported. Viewing it is recorded in the audit log.</p>
    </div>
  )
}

const ABBR: Record<string, string> = { ospf: 'OSPF', bgp: 'BGP', pat: 'PAT' }
const label = (v: string) => ABBR[v] ?? v.charAt(0).toUpperCase() + v.slice(1)
const mono = (s: string) => <span className="font-mono text-[12.5px]">{s}</span>

function ModelTab({ tab, m }: { tab: Exclude<Tab, 'findings'>; m: DeviceModel }) {
  switch (tab) {
    case 'interfaces':
      return <Simple label="Interfaces" head={['Interface', 'Description', 'IP address', 'Zone / VLAN', 'Status', '']} rows={m.interfaces.map((i) => [mono(i.name), i.description, mono(i.ip), [i.zone, i.vlan ? `VLAN ${i.vlan}` : ''].filter(Boolean).join(' · '), <span className={clsx('text-xs font-medium', i.status === 'enabled' ? 'text-fg' : 'text-muted')}>{i.status === 'enabled' ? 'Enabled' : 'Shut down'}</span>, <LineLink line={i.line} />])} />
    case 'zones':
      return <Simple label="Zones" head={['Zone', 'Trust level', 'Interfaces']} rows={m.zones.map((z) => [<span className="font-medium">{z.name}</span>, <span className={clsx('text-xs font-medium', z.trust === 'untrusted' ? 'text-fail' : z.trust === 'semi' ? 'text-warn' : 'text-ok')}>{z.trust === 'semi' ? 'Partly trusted' : z.trust === 'untrusted' ? 'Untrusted' : 'Trusted'}{z.securityLevel != null && <span className="ml-1 font-normal text-muted">(security level {z.securityLevel})</span>}</span>, mono(z.interfaces.join(', '))])} empty="This device has no security zones (not a zone-based firewall)." />
    case 'rules':
      return (
        <Simple
          label="Policies"
          head={['#', 'Name', 'Applied to', 'Source', 'Destination', 'Service', 'Action', 'Log', 'Analysis', '']}
          rows={m.rules.map((r) => [
            <span className="num text-muted">{r.id}</span>,
            <span className="font-medium whitespace-nowrap">{r.name}</span>,
            <span className="whitespace-nowrap">{r.to && r.to !== 'any' ? `${r.from} → ${r.to}` : r.from}</span>,
            mono(r.source),
            mono(r.destination),
            mono(r.service),
            <span className={clsx('text-xs font-semibold', r.action === 'permit' ? 'text-ok' : 'text-fail')}>{label(r.action)}</span>,
            r.hits !== undefined ? <span className="num">{fmtNumber(r.hits)}</span> : <span className={clsx('text-xs', r.log ? 'text-fg' : 'text-muted')}>{r.log ? 'Yes' : 'No'}</span>,
            r.flags.length ? (
              <div className="flex flex-wrap gap-1">
                {r.flags.map((f) => (
                  <span key={f} className={clsx('rounded px-1.5 py-0.5 text-[11px] font-semibold whitespace-nowrap', f === 'any-any' ? 'bg-critical-soft text-critical' : f === 'shadowed' ? 'bg-medium-soft text-medium' : 'bg-info-soft text-info')}>
                    {FLAG_LABEL[f]}
                  </span>
                ))}
              </div>
            ) : (
              <span className="text-xs text-muted">–</span>
            ),
            <LineLink line={r.line} />,
          ])}
        />
      )
    case 'nat':
      return <Simple label="NAT" head={['#', 'Type', 'Original', 'Translated', 'Interface', '']} rows={m.nat.map((n) => [n.id, <span className="text-xs font-medium">{label(n.type)}</span>, mono(n.original), mono(n.translated), mono(n.interface), <LineLink line={n.line} />])} empty="No NAT rules configured." />
    case 'routes':
      return <Simple label="Routes" head={['Prefix', 'Next hop', 'Protocol', 'Metric', '']} rows={m.routes.map((r) => [mono(r.prefix), mono(r.nextHop), <span className="text-xs font-medium">{label(r.protocol)}</span>, <span className="num">{r.metric}</span>, <LineLink line={r.line} />])} />
    case 'management':
      return (
        <Simple
          label="Management services"
          head={['Service', 'Enabled', 'Allowed from', 'Encrypted', '']}
          rows={m.management.map((s) => [
            <span className="font-medium">{s.service}</span>,
            s.enabled ? 'Yes' : <span className="text-muted">No</span>,
            s.enabled ? <span className={clsx('font-mono text-[12.5px]', s.restrictedTo.startsWith('any') && 'font-semibold text-fail')}>{s.restrictedTo}</span> : '–',
            s.secure ? <span className="text-ok">Yes</span> : <span className={clsx(s.enabled && 'font-semibold text-fail')}>No</span>,
            <LineLink line={s.line} />,
          ])}
        />
      )
    case 'aaa':
      return <KvList items={m.aaa} />
    case 'logging':
      return <KvList items={m.logging} />
    case 'snmp':
      return <KvList items={m.snmp} />
    case 'crypto':
      return <KvList items={m.crypto} />
  }
}

function RemoveDevice({ configFileId, hostname }: { configFileId: string; hostname: string }) {
  const navigate = useNavigate()
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string>()
  if (!confirming)
    return (
      <Button size="sm" onClick={() => setConfirming(true)}>
        <Trash2 size={14} aria-hidden /> Remove device
      </Button>
    )
  return (
    <div role="alertdialog" aria-label="Confirm removal" className="flex flex-wrap items-center gap-2 border border-border bg-surface px-3 py-2 text-sm">
      <span>Remove {hostname} and its findings from this assessment?</span>
      <Button
        size="sm"
        variant="danger"
        disabled={busy}
        autoFocus
        onClick={async () => {
          setBusy(true)
          try {
            await deleteConfig(configFileId)
            navigate('/devices')
          } catch (e) {
            setErr((e as Error).message)
            setBusy(false)
          }
        }}
      >
        {busy ? 'Removing…' : 'Remove'}
      </Button>
      <Button size="sm" onClick={() => setConfirming(false)}>
        Cancel
      </Button>
      {err && <span className="w-full text-fail">{err}</span>}
    </div>
  )
}

export default function DeviceDetail() {
  const { deviceId = '' } = useParams()
  const { assessmentId } = useAssessment()
  const { can } = useAuth()
  const { data, error, loading, reload } = useAsync(() => getDevice(assessmentId, deviceId), [assessmentId, deviceId])
  // ?line=N (from a finding's evidence) opens the Source tab at that line.
  const [params] = useSearchParams()
  const lineParam = Number(params.get('line')) || null
  const [tab, setTab] = useState<Tab>(lineParam ? 'source' : 'findings')
  const [focusLine, setFocusLine] = useState<number | null>(lineParam)
  const goToLine = (line: number) => {
    setFocusLine(line)
    setTab('source')
  }

  const back = (
    <Link to="/devices" className="mb-4 inline-flex items-center gap-1 text-sm text-muted hover:text-fg">
      <ArrowLeft size={15} aria-hidden /> Devices
    </Link>
  )

  if (loading && !data)
    return (
      <>
        {back}
        <Skeleton className="mb-2 h-8 w-80 max-w-full" />
        <Skeleton className="mb-6 h-4 w-60" />
        <Card bodyClassName="p-0">
          <LoadingRows />
        </Card>
      </>
    )
  if (error)
    return (
      <>
        {back}
        <Card>
          <ErrorState error={error} onRetry={reload} />
        </Card>
      </>
    )
  if (!data) return null
  const { device: d, model, findings } = data
  const open = findings.filter((f) => f.status === 'open')
  const m = model

  const tabs: { id: Tab; label: string; count?: number }[] = [
    { id: 'findings', label: 'Findings', count: open.length },
    ...(m
      ? ([
          { id: 'interfaces', label: 'Interfaces', count: m.interfaces.length },
          ...(m.zones.length ? [{ id: 'zones' as Tab, label: 'Zones', count: m.zones.length }] : []),
          { id: 'rules', label: d.role === 'firewall' ? 'Policies' : 'ACLs', count: m.rules.length },
          ...(m.nat.length ? [{ id: 'nat' as Tab, label: 'NAT', count: m.nat.length }] : []),
          { id: 'routes', label: 'Routes', count: m.routes.length },
          { id: 'management', label: 'Management' },
          { id: 'aaa', label: 'AAA' },
          { id: 'logging', label: 'Logging' },
          { id: 'snmp', label: 'SNMP' },
          { id: 'crypto', label: 'Crypto' },
        ] as { id: Tab; label: string; count?: number }[])
      : []),
    { id: 'source', label: 'Source' },
  ]
  const analysed = !!d.analysedAt

  return (
    <>
      {back}
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="type-h2 break-all text-fg">{d.hostname}</h1>
          <p className="mt-1 text-sm text-muted">
            {VENDOR_LABEL[d.vendor]} {d.os} {d.version} · <span className="capitalize">{d.role}</span>
            {d.site && <> · {d.site}</>}
          </p>
          <p className="mt-0.5 text-xs text-muted">
            Source file <span className="font-mono">{d.fileName}</span> · imported {fmtDate(d.importedAt)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-xs font-semibold text-muted" title="Used for CVSS environmental scores in findings and reports">
            Business criticality
            <select
              value={d.criticality}
              disabled={!can('auditor')}
              onChange={async (e) => {
                await updateDevice(assessmentId, d.id, { criticality: e.target.value as Device['criticality'] })
                reload()
              }}
              className="h-8 border border-border-strong bg-surface px-2 text-[13px] text-fg"
            >
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>
          <ParseBadge status={d.parseStatus} />
          {can('auditor') && <RemoveDevice configFileId={d.configFileId} hostname={d.hostname} />}
        </div>
      </div>

      {d.parseWarnings.length > 0 && (
        <div role="status" className={clsx('mb-6 rounded-lg border p-4 text-sm', d.parseStatus === 'failed' ? 'border-fail/40 bg-fail-soft' : 'border-warn/40 bg-warn-soft')}>
          <div className={clsx('mb-1 flex items-center gap-2 font-semibold', d.parseStatus === 'failed' ? 'text-fail' : 'text-warn')}>
            <AlertTriangle size={15} aria-hidden /> {d.parseStatus === 'failed' ? 'This config could not be parsed' : 'Parsed with warnings: some settings were skipped'}
          </div>
          <ul className="list-disc space-y-0.5 pl-6 text-fg">
            {d.parseWarnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {d.parseStatus !== 'failed' && (
        <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            ['Risk score', analysed ? `${d.riskScore}` : '–', analysed ? '/ 100' : ''],
            ['Open findings', analysed ? `${open.length}` : '–', ''],
            ['Critical + high', analysed ? `${d.findings.critical + d.findings.high}` : '–', ''],
            ['Compliance', analysed ? `${d.compliancePct}` : '–', analysed ? '%' : ''],
          ].map(([l, v, u]) => (
            <div key={l} className="rounded-lg border border-border bg-surface p-3">
              <div className="text-xs text-muted">{l}</div>
              <div className="num mt-0.5 text-xl font-semibold text-fg">
                {v}
                <span className="ml-0.5 text-sm font-normal text-muted">{u}</span>
              </div>
            </div>
          ))}
        </div>
      )}

      <Card bodyClassName="p-0">
        <div className="px-2 pt-1">
          <Tabs label="Device sections" tabs={tabs} value={tab} onChange={setTab} />
        </div>
        <div role="tabpanel">
          {tab === 'findings' ? (
            findings.length === 0 ? (
              <EmptyState
                title={!analysed ? 'Not analysed yet' : 'No findings for this device'}
                body={!analysed ? 'The configuration has been read; see the other tabs. Security checks will list their findings here.' : undefined}
              />
            ) : (
              <ul className="divide-y divide-border">
                {[...findings]
                  .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
                  .map((f) => (
                    <li key={f.id}>
                      <Link to={`/findings?status=all&finding=${f.id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 hover:bg-surface-2/60">
                        <SeverityBadge severity={f.severity} className="mr-auto w-20 justify-start sm:mr-0" />
                        <span className="order-last w-full text-sm font-medium text-fg sm:order-none sm:w-auto sm:min-w-0 sm:flex-1">{f.title}</span>
                        <span className="hidden text-xs text-muted sm:inline">{f.category}</span>
                        <StatusPill status={f.status} />
                      </Link>
                    </li>
                  ))}
              </ul>
            )
          ) : tab === 'source' ? (
            <SourceView assessmentId={assessmentId} deviceId={d.id} focusLine={focusLine} />
          ) : m ? (
            <GoToLine.Provider value={goToLine}>
              <ModelTab tab={tab} m={m} />
            </GoToLine.Provider>
          ) : null}
        </div>
      </Card>
    </>
  )
}
