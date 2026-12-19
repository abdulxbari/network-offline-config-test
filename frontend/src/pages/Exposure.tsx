import clsx from 'clsx'
import { Info, Network } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { getExposure } from '../api/client'
import type { ExposureDevice, ExposureZone, ZoneAccess } from '../api/types'
import { Card, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityBadge, TableBox, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { useAsync } from '../lib/useAsync'

const ACCESS: Record<Exclude<ZoneAccess, 'self'>, { label: string; cls: string; desc: string }> = {
  allowed: { label: 'Open', cls: 'bg-surface-2 text-fg ring-1 ring-inset ring-border-strong', desc: 'All traffic is allowed (normal towards less-trusted zones)' },
  restricted: { label: 'Limited', cls: 'bg-warn-soft text-warn', desc: 'Only specific services or hosts are allowed' },
  blocked: { label: 'Blocked', cls: 'bg-ok-soft text-ok', desc: 'No traffic is allowed' },
}

const RISKY = 'bg-fail-soft text-fail ring-1 ring-inset ring-fail/30'

function trustLabel(z: ExposureZone) {
  if (z.level === 0) return z.default ? 'Untrusted · internet' : 'Untrusted'
  if (z.level >= 100) return 'Trusted'
  return `Partly trusted (${z.level})`
}

function Matrix({ dev }: { dev: ExposureDevice }) {
  const [cell, setCell] = useState<{ from: string; to: string } | null>(null)
  const zones = dev.zones
  const selected = cell ? dev.matrix[cell.from]?.[cell.to] : null
  const fromZone = zones.find((z) => z.name === cell?.from)
  const toZone = zones.find((z) => z.name === cell?.to)

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
      <Card title="Zone-to-zone access" bodyClassName="p-0">
        <ul className="flex flex-wrap gap-x-4 gap-y-2 border-b border-border px-4 py-3 text-xs" aria-label="Legend">
          <li className="flex items-center gap-1.5">
            <span className={clsx('px-1.5 py-0.5 font-semibold', RISKY)}>Open</span>
            <span className="text-muted">All traffic into a more-trusted zone</span>
          </li>
          {(Object.keys(ACCESS) as (keyof typeof ACCESS)[]).map((k) => (
            <li key={k} className="flex items-center gap-1.5">
              <span className={clsx('px-1.5 py-0.5 font-semibold', ACCESS[k].cls)}>{ACCESS[k].label}</span>
              <span className="text-muted">{ACCESS[k].desc}</span>
            </li>
          ))}
        </ul>
        <div className="overflow-x-auto p-4" role="region" aria-label="Zone access matrix" tabIndex={0}>
          <table className="w-full border-separate border-spacing-1 text-xs" style={{ minWidth: 160 + zones.length * 110 }}>
            <caption className="mb-2 text-left text-xs text-muted">Rows are the source zone; columns are the destination. Select a cell for details.</caption>
            <thead>
              <tr>
                <th className="p-1 text-left font-medium text-muted" scope="col">
                  From ↓ / To →
                </th>
                {zones.map((z) => (
                  <th key={z.name} scope="col" className="p-1 text-center align-bottom font-semibold text-fg">
                    {z.name}
                    <div className="font-normal text-muted">{trustLabel(z)}</div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {zones.map((from) => (
                <tr key={from.name}>
                  <th scope="row" className="p-1 pr-3 text-left font-semibold whitespace-nowrap text-fg">
                    {from.name}
                    <div className="font-normal text-muted">{trustLabel(from)}</div>
                  </th>
                  {zones.map((to) => {
                    const c = dev.matrix[from.name]?.[to.name]
                    if (!c || c.access === 'self') return <td key={to.name} className="bg-surface-2" aria-label="Same zone" />
                    const a = ACCESS[c.access]
                    const risky = c.access === 'allowed' && from.level < to.level
                    const active = cell?.from === from.name && cell?.to === to.name
                    return (
                      <td key={to.name} className="p-0">
                        <button
                          onClick={() => setCell({ from: from.name, to: to.name })}
                          aria-pressed={active}
                          className={clsx('flex h-12 w-full flex-col items-center justify-center font-semibold', risky ? RISKY : a.cls, active && 'outline-2 outline-offset-1 outline-fg')}
                        >
                          {a.label}
                          {c.rules > 0 && <span className="num text-[10px] font-medium"> {c.rules} rule{c.rules > 1 ? 's' : ''}</span>}
                          <span className="sr-only">, {from.name} to {to.name}{risky ? ', into a more-trusted zone' : ''}</span>
                        </button>
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title={cell ? `${cell.from} → ${cell.to}` : 'Details'}>
        {!cell || !selected || selected.access === 'self' ? (
          <p className="text-sm text-muted">Select a cell to see which services are allowed and which rules decide it.</p>
        ) : (
          <div className="space-y-4 text-sm">
            <div>
              <span className={clsx('px-2 py-1 text-xs font-semibold', ACCESS[selected.access].cls)}>{ACCESS[selected.access].label}</span>
              <p className="mt-2 text-muted">{ACCESS[selected.access].desc}.</p>
            </div>
            <div>
              <div className="text-xs font-semibold text-muted">Decided by</div>
              <p className="mt-1 font-mono text-[12.5px] text-fg">{selected.acl || '–'}</p>
            </div>
            <div>
              <div className="text-xs font-semibold text-muted">Allowed services</div>
              {selected.services.length ? (
                <ul className="mt-1.5 flex flex-wrap gap-1.5">
                  {selected.services.map((s) => (
                    <li key={s} className="bg-surface-2 px-2 py-0.5 font-mono text-xs">
                      {s}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-muted">None</p>
              )}
            </div>
            {fromZone && toZone && selected.access === 'allowed' && fromZone.level < toZone.level && (
              <p className="border-l-4 border-fail bg-fail-soft px-3 py-2 text-fg">A less-trusted zone has open access to a more-trusted one.</p>
            )}
            <Link to={`/devices/${dev.deviceId}`} className="link inline-block text-sm">
              See the rules on {dev.hostname} →
            </Link>
          </div>
        )}
      </Card>
    </div>
  )
}

export default function Exposure() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => getExposure(assessmentId), [assessmentId])
  const [deviceId, setDeviceId] = useState<string>()

  const dev = data?.devices.find((d) => d.deviceId === deviceId) ?? data?.devices[0]

  return (
    <>
      <PageHeader title="Exposure" description="What the firewall and router rules actually allow between zones, modelled from the imported configs." />
      {loading && !data ? (
        <Card bodyClassName="p-0">
          <LoadingRows rows={8} />
        </Card>
      ) : error ? (
        <Card>
          <ErrorState error={error} onRetry={reload} />
        </Card>
      ) : !data || (data.devices.length === 0 && data.exposedServices.length === 0) ? (
        <Card>
          <EmptyState
            icon={<Network size={20} />}
            title="Nothing to model yet"
            body="Import a firewall, or a router with an internet-facing interface, to see zone-to-zone access."
            action={
              <Link to="/import" className="link text-sm font-medium">
                Upload configs
              </Link>
            }
          />
        </Card>
      ) : (
        <div className="space-y-4">
          {data.devices.length > 1 && dev && (
            <Select label="Device" className="max-w-xs" value={dev.deviceId} onChange={setDeviceId} options={data.devices.map((d) => ({ value: d.deviceId, label: d.hostname }))} />
          )}
          {dev && <Matrix key={dev.deviceId} dev={dev} />}

          <Card title={`Reachable from untrusted zones (${data.exposedServices.length})`} bodyClassName="p-0">
            {data.exposedServices.length === 0 ? (
              <EmptyState title="Nothing is reachable from an untrusted zone" />
            ) : (
              <TableBox label="Services reachable from untrusted zones">
                <thead className="bg-surface-2/60">
                  <tr>
                    <th className={th}>Severity</th>
                    <th className={th}>Target</th>
                    <th className={th}>Service</th>
                    <th className={th}>Into zones</th>
                    <th className={th}>Allowed by</th>
                    <th className={th}>Device</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {data.exposedServices.map((e) => (
                    <tr key={e.id}>
                      <td className={td}>
                        <SeverityBadge severity={e.severity} />
                      </td>
                      <td className={clsx(td, 'max-w-[280px] text-fg')}>{e.target}</td>
                      <td className={clsx(td, 'font-mono text-xs whitespace-nowrap')}>{e.service}</td>
                      <td className={clsx(td, 'text-xs')}>{e.reaches.length ? e.reaches.join(', ') : '–'}</td>
                      <td className={clsx(td, 'max-w-[280px] text-xs')}>
                        {e.line ? (
                          <Link to={`/devices/${e.deviceId}?line=${e.line}`} className="link">
                            {e.rule}
                          </Link>
                        ) : (
                          e.rule
                        )}
                      </td>
                      <td className={clsx(td, 'whitespace-nowrap')}>
                        <Link to={`/devices/${e.deviceId}`} className="link">
                          {e.hostname}
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </TableBox>
            )}
          </Card>

          <details className="border border-border bg-surface px-4 py-3 text-sm">
            <summary className="flex cursor-pointer items-center gap-2 font-medium text-fg">
              <Info size={15} aria-hidden /> How this is modelled
            </summary>
            <ul className="mt-2 list-disc space-y-1 pl-6 text-muted">
              {data.notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </details>
        </div>
      )}
    </>
  )
}
