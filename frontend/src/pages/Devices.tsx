import clsx from 'clsx'
import { ArrowDown, ArrowUp, Search, Server, Upload } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { listDevices } from '../api/client'
import { SEVERITIES, VENDOR_LABEL, type Device, type Vendor } from '../api/types'
import { Button, Card, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityStack, TableBox, td, th, Truncate } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAsync } from '../lib/useAsync'

type SortKey = 'hostname' | 'risk' | 'open' | 'compliance'

export function ParseBadge({ status }: { status: Device['parseStatus'] }) {
  return (
    <span
      className={clsx(
        ' px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        status === 'parsed' && 'bg-ok-soft text-ok',
        status === 'warnings' && 'bg-warn-soft text-warn',
        status === 'failed' && 'bg-fail-soft text-fail',
      )}
    >
      {status === 'parsed' ? 'Parsed' : status === 'warnings' ? 'Warnings' : 'Parse failed'}
    </span>
  )
}

type Sort = { key: SortKey; dir: 1 | -1 }

function SortTh({ k, children, right, sort, onSort }: { k: SortKey; children: string; right?: boolean; sort: Sort; onSort: (s: Sort) => void }) {
  return (
    <th className={clsx(th, right && 'text-right')} aria-sort={sort.key === k ? (sort.dir === 1 ? 'ascending' : 'descending') : 'none'}>
      <button className="inline-flex items-center gap-1 hover:text-fg" onClick={() => onSort({ key: k, dir: sort.key === k ? (sort.dir === 1 ? -1 : 1) : k === 'hostname' ? 1 : -1 })}>
        {children}
        {sort.key === k && (sort.dir === 1 ? <ArrowUp size={12} aria-hidden /> : <ArrowDown size={12} aria-hidden />)}
      </button>
    </th>
  )
}

export default function Devices() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => listDevices(assessmentId), [assessmentId])
  const [q, setQ] = useState('')
  const [vendor, setVendor] = useState('all')
  const [role, setRole] = useState('all')
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: 'risk', dir: -1 })

  const rows = useMemo(() => {
    const open = (d: Device) => SEVERITIES.reduce((n, s) => n + d.findings[s], 0)
    const list = (data ?? []).filter(
      (d) =>
        (vendor === 'all' || d.vendor === vendor) &&
        (role === 'all' || d.role === role) &&
        (!q || `${d.hostname} ${d.site} ${d.os} ${d.fileName}`.toLowerCase().includes(q.toLowerCase())),
    )
    const val = (d: Device): number | string =>
      sort.key === 'hostname' ? d.hostname : sort.key === 'risk' ? d.riskScore : sort.key === 'open' ? open(d) : d.compliancePct
    return list.sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * sort.dir)
  }, [data, q, vendor, role, sort])

  const filtered = q || vendor !== 'all' || role !== 'all'
  const clear = () => {
    setQ('')
    setVendor('all')
    setRole('all')
  }



  return (
    <>
      <PageHeader title="Devices" description="Every imported config, its parse result and its open findings." />
      <Card bodyClassName="p-0">
        {loading && !data ? (
          <LoadingRows />
        ) : error ? (
          <ErrorState error={error} onRetry={reload} />
        ) : !data?.length ? (
          <EmptyState icon={<Server size={20} />} title="No devices yet" body="Upload device configs to see them here." action={<Link to="/import" className="inline-flex h-9 items-center gap-1.5 rounded-md bg-primary px-3.5 text-sm font-medium text-primary-fg"><Upload size={15} aria-hidden /> Upload configs</Link>} />
        ) : (
          <>
            <div className="flex flex-wrap items-end gap-3 border-b border-border p-4">
              <label className="relative min-w-[200px] flex-1">
                <span className="sr-only">Search devices</span>
                <Search size={15} className="absolute top-1/2 left-2.5 -translate-y-1/2 text-muted" aria-hidden />
                <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search hostname, site, OS or file" className="h-9 w-full rounded-md border border-border-strong bg-surface pr-3 pl-8 text-sm text-fg" />
              </label>
              <Select label="Vendor" value={vendor} onChange={setVendor} options={[{ value: 'all', label: 'All vendors' }, ...(Object.keys(VENDOR_LABEL) as Vendor[]).map((v) => ({ value: v, label: VENDOR_LABEL[v] }))]} />
              <Select label="Role" value={role} onChange={setRole} options={[{ value: 'all', label: 'All roles' }, { value: 'firewall', label: 'Firewall' }, { value: 'router', label: 'Router' }, { value: 'switch', label: 'Switch' }, { value: 'wireless', label: 'Wireless' }]} />
            </div>
            <div className="flex items-center justify-between px-4 py-2.5 text-xs text-muted">
              <span className="num">
                {rows.length} of {data.length} devices
              </span>
              {filtered && (
                <button onClick={clear} className="font-medium link">
                  Clear filters
                </button>
              )}
            </div>
            {rows.length === 0 ? (
              <EmptyState title="No devices match these filters" action={<Button onClick={clear}>Clear filters</Button>} />
            ) : (
              <TableBox label="Devices">
                <thead className="border-t border-border bg-surface-2/60">
                  <tr>
                    <SortTh k="hostname" sort={sort} onSort={setSort}>Device</SortTh>
                    <th className={th}>Vendor / OS</th>
                    <th className={th}>Role</th>
                    <th className={th}>Parse</th>
                    <SortTh k="open" sort={sort} onSort={setSort}>Open findings</SortTh>
                    <SortTh k="risk" right sort={sort} onSort={setSort}>
                      Risk
                    </SortTh>
                    <SortTh k="compliance" right sort={sort} onSort={setSort}>
                      Compliance
                    </SortTh>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {rows.map((d) => {
                    const open = SEVERITIES.reduce((n, s) => n + d.findings[s], 0)
                    return (
                      <tr key={d.id} className="hover:bg-surface-2/60">
                        <td className={clsx(td, 'max-w-[280px]')}>
                          <Link to={`/devices/${d.id}`} className="block font-medium text-fg hover:link">
                            <Truncate text={d.hostname} />
                          </Link>
                          <div className="text-xs text-muted">{d.site || d.fileName}</div>
                        </td>
                        <td className={clsx(td, 'whitespace-nowrap')}>
                          <div className="text-fg">{VENDOR_LABEL[d.vendor]}</div>
                          <div className="text-xs text-muted">
                            {d.os} {d.version}
                          </div>
                        </td>
                        <td className={clsx(td, 'capitalize')}>{d.role}</td>
                        <td className={td}>
                          <ParseBadge status={d.parseStatus} />
                        </td>
                        <td className={clsx(td, 'min-w-[170px]')}>
                          {d.parseStatus === 'failed' || !d.analysedAt ? (
                            <span className="text-xs text-muted">Not analysed yet</span>
                          ) : (
                            <>
                              <SeverityStack counts={d.findings} />
                              <div className="num mt-1 text-xs text-muted">
                                {open} open · {d.findings.critical} crit · {d.findings.high} high
                              </div>
                            </>
                          )}
                        </td>
                        <td className={clsx(td, 'num text-right font-semibold', d.riskScore >= 70 ? 'text-critical' : d.riskScore >= 40 ? 'text-high' : 'text-fg')}>{d.parseStatus === 'failed' || !d.analysedAt ? '–' : d.riskScore}</td>
                        <td className={clsx(td, 'num text-right')}>{d.parseStatus === 'failed' || !d.analysedAt ? '–' : `${d.compliancePct}%`}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </TableBox>
            )}
          </>
        )}
      </Card>
    </>
  )
}
