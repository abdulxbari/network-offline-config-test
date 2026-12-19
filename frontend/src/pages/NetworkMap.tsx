import clsx from 'clsx'
import { ArrowRight, CircleCheck, CircleX, Info, Route as RouteIcon, ShieldAlert, TriangleAlert, Waypoints } from 'lucide-react'
import { createContext, useContext, useId, useMemo, useState, useSyncExternalStore, type FormEvent, type KeyboardEvent } from 'react'
import { Link } from 'react-router-dom'
import { getNetworkMap, getRouting, traceNetwork } from '../api/client'
import { SEVERITIES, type MapDevice, type MapNetwork, type NetworkMapModel, type Severity, type TraceRequest, type TraceResult, type Trust } from '../api/types'
import { Button, Card, EmptyState, ErrorState, LoadingRows, PageHeader, Select, SeverityBadge, SeverityStack, TableBox, Tabs, td, th } from '../components/ui'
import { useAssessment } from '../lib/assessment'
import { wizardPath } from '../lib/journey'
import { useAsync } from '../lib/useAsync'

type Tab = 'map' | 'trace' | 'routing' | 'list'
type Role = MapDevice['role']
type FlowMode = 'risky' | 'all' | 'none'

/* ---------- shared model ---------- */
interface Model {
  m: NetworkMapModel
  dev: Map<string, MapDevice>
  net: Map<string, MapNetwork>
}
const ModelCtx = createContext<Model | null>(null)
const useModel = () => {
  const c = useContext(ModelCtx)
  if (!c) throw new Error('no network model')
  return c
}
function makeModel(m: NetworkMapModel): Model {
  return { m, dev: new Map(m.devices.map((d) => [d.id, d])), net: new Map(m.networks.map((n) => [n.id, n])) }
}

const ROLE_LABEL: Record<Role, string> = { router: 'Router', switch: 'Switch', firewall: 'Firewall', wireless: 'Wireless controller' }
const SEV_LETTER: Record<Severity, string> = { critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I' }
const SEV_FILL: Record<Severity, string> = { critical: 'fill-critical-soft stroke-critical', high: 'fill-high-soft stroke-high', medium: 'fill-medium-soft stroke-medium-mark', low: 'fill-low-soft stroke-low', info: 'fill-info-soft stroke-info' }
const SEV_TEXT: Record<Severity, string> = { critical: 'fill-critical', high: 'fill-high', medium: 'fill-medium', low: 'fill-low', info: 'fill-info' }
const TONE = { fail: { stroke: 'stroke-fail', fill: 'fill-fail' }, ok: { stroke: 'stroke-ok', fill: 'fill-ok' }, fg: { stroke: 'stroke-fg', fill: 'fill-fg' } } as const
const TRUST_LABEL: Record<Trust, string> = { untrusted: 'Untrusted', partly: 'Partly trusted', trusted: 'Trusted' }

const topSeverity = (d: MapDevice): Severity | undefined => SEVERITIES.find((s) => d.issues[s] > 0)
const issueText = (d: MapDevice) => {
  const parts = SEVERITIES.filter((s) => d.issues[s]).map((s) => `${d.issues[s]} ${s}`)
  return parts.length ? parts.join(', ') : 'no open issues'
}
const short = (s: string, n = 22) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

function subscribeMotion(cb: () => void) {
  const mq = window.matchMedia('(prefers-reduced-motion: reduce)')
  mq.addEventListener('change', cb)
  return () => mq.removeEventListener('change', cb)
}
function useReducedMotion() {
  return useSyncExternalStore(subscribeMotion, () => window.matchMedia('(prefers-reduced-motion: reduce)').matches, () => true)
}

function usePos() {
  const { dev, net } = useModel()
  return (id: string) => dev.get(id) ?? net.get(id) ?? { x: 0, y: 0 }
}

/** Arrowheads at the middle of each segment, so direction is visible without animation. */
function Arrows({ nodes, offset = 0, className }: { nodes: string[]; offset?: number; className: string }) {
  const pos = usePos()
  return (
    <>
      {nodes.slice(1).map((n, i) => {
        const a = pos(nodes[i])
        const b = pos(n)
        const angle = (Math.atan2(b.y - a.y, b.x - a.x) * 180) / Math.PI
        return <path key={n + i} d="M -6 -5 L 5 0 L -6 5 z" className={className} transform={`translate(${(a.x + b.x) / 2 + offset} ${(a.y + b.y) / 2 + offset}) rotate(${angle})`} />
      })}
    </>
  )
}

/* ---------- device glyphs ---------- */
function Glyph({ role }: { role: Role }) {
  const line = 'fill-none stroke-fg stroke-[1.75]'
  if (role === 'router' || role === 'wireless')
    return (
      <>
        <circle r={22} className="fill-surface stroke-fg stroke-2" />
        <path className={line} d="M -13 0 H 13 M 9 -4 L 13 0 L 9 4 M -9 -4 L -13 0 L -9 4 M 0 -13 V 13 M -4 9 L 0 13 L 4 9 M -4 -9 L 0 -13 L 4 -9" />
      </>
    )
  if (role === 'switch')
    return (
      <>
        <rect x={-28} y={-16} width={56} height={32} className="fill-surface stroke-fg stroke-2" />
        <path className={line} d="M -16 -8 H 16 M 12 -11 L 16 -8 L 12 -5 M 16 -1 H -16 M -12 -4 L -16 -1 L -12 2" />
        {Array.from({ length: 6 }).map((_, i) => (
          <rect key={i} x={-21 + i * 7.5} y={6} width={5} height={5} className="fill-fg" />
        ))}
      </>
    )
  return (
    <>
      <rect x={-24} y={-18} width={48} height={36} className="fill-surface stroke-fg stroke-2" />
      <path className={line} d="M -24 -6 H 24 M -24 6 H 24 M -8 -18 V -6 M 8 -18 V -6 M -16 -6 V 6 M 0 -6 V 6 M 16 -6 V 6 M -8 6 V 18 M 8 6 V 18" />
    </>
  )
}

/* ---------- the map ---------- */
interface Highlight {
  nodes: string[]
  blockedAt?: string
  tone: 'fail' | 'ok' | 'fg'
}

function MapCanvas({
  label,
  selected,
  onSelect,
  showIssues = true,
  showFlows = 'none',
  site = 'all',
  highlight,
}: {
  label: string
  selected?: string
  onSelect?: (id: string) => void
  showIssues?: boolean
  showFlows?: FlowMode
  site?: string
  highlight?: Highlight
}) {
  const { m, dev, net } = useModel()
  const pos = usePos()
  const reduced = useReducedMotion()
  const descId = useId()
  const siteOf = (id: string) => dev.get(id)?.site ?? dev.get(net.get(id)?.devices[0] ?? '')?.site ?? ''
  const inSite = (id: string) => site === 'all' || net.get(id)?.kind === 'internet' || siteOf(id) === site
  const onPath = (id: string) => !highlight || highlight.nodes.includes(id)
  const dim = (id: string) => !inSite(id) || !onPath(id)
  const pathD = (nodes: string[], offset = 0) => nodes.map((n, i) => `${i ? 'L' : 'M'} ${pos(n).x + offset} ${pos(n).y + offset}`).join(' ')

  const key = (id: string) => (e: KeyboardEvent<SVGGElement>) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      onSelect?.(id)
    }
  }
  const flows = showFlows !== 'none' && !highlight ? m.flows.filter((f) => showFlows === 'all' || f.risky).map((f) => ({ ...f, nodes: [f.from, ...f.path, f.to].filter((n) => dev.has(n) || net.has(n)) })).filter((f) => f.nodes.every(inSite)) : []

  // A traced path is shown cropped to the devices and networks it passes.
  const box = (() => {
    if (!highlight?.nodes.length) return { x: -20, y: -10, w: m.width + 40, h: m.height + 20 }
    const ps = highlight.nodes.map(pos)
    const x0 = Math.min(...ps.map((p) => p.x)) - 110
    const y0 = Math.min(...ps.map((p) => p.y)) - 70
    const x1 = Math.max(...ps.map((p) => p.x)) + 110
    const y1 = Math.max(...ps.map((p) => p.y)) + 70
    return { x: x0, y: y0, w: Math.max(x1 - x0, 400), h: Math.max(y1 - y0, 200) }
  })()
  return (
    <svg
      viewBox={`${box.x} ${box.y} ${box.w} ${box.h}`}
      role="group"
      aria-label={label}
      aria-describedby={descId}
      className="h-auto w-full"
      style={{ minWidth: Math.min(Math.max(box.w * 0.55, 480), 1500), maxHeight: highlight ? 520 : undefined }}
    >
      <desc id={descId}>Drawn from the uploaded configuration files. The Device list tab shows the same information as a table.</desc>

      {m.networks.map((n) =>
        n.devices.map((d) => {
          const a = pos(d)
          return <line key={`att-${n.id}-${d}`} x1={n.x} y1={n.y} x2={a.x} y2={a.y} strokeDasharray="3 4" className={clsx('stroke-border-strong stroke-[1.5]', (dim(n.id) || dim(d)) && 'opacity-25')} />
        }),
      )}

      {m.links.map((l) => {
        const a = pos(l.from)
        const b = pos(l.to)
        return (
          <g key={`${l.from}-${l.to}-${l.subnet}`} className={clsx((dim(l.from) || dim(l.to)) && 'opacity-25')}>
            <title>{`${dev.get(l.from)?.hostname} ${l.fromIf} ↔ ${dev.get(l.to)?.hostname} ${l.toIf} · ${l.subnet}`}</title>
            <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="stroke-muted stroke-2" />
            {!highlight && (
              <text x={(a.x + b.x) / 2 + 6} y={(a.y + b.y) / 2 - 4} fontSize={11} className="fill-muted stroke-surface stroke-[3px] font-mono" style={{ paintOrder: 'stroke' }}>
                {l.subnet}
              </text>
            )}
          </g>
        )
      })}

      {flows.map((f, i) => {
        const off = ((i % 5) - 2) * 4
        const d = pathD(f.nodes, off)
        const cls = f.risky ? 'fill-fail' : 'fill-note'
        return (
          <g key={`${f.from}-${f.to}`} aria-hidden>
            <path d={d} className={clsx('fill-none stroke-[1.5] opacity-70', f.risky ? 'stroke-fail' : 'stroke-note')} strokeDasharray={f.risky ? '6 4' : undefined} />
            <Arrows nodes={f.nodes} offset={off} className={cls} />
            {!reduced &&
              [0, 1].map((k) => (
                <rect key={k} x={-4} y={-4} width={8} height={8} className={cls}>
                  <animateMotion dur={`${2 + f.nodes.length}s`} begin={`-${k * ((2 + f.nodes.length) / 2)}s`} repeatCount="indefinite" path={d} />
                </rect>
              ))}
          </g>
        )
      })}

      {highlight && highlight.nodes.length > 1 && (
        <g aria-hidden>
          <path d={pathD(highlight.nodes)} className={clsx('fill-none stroke-[5]', TONE[highlight.tone].stroke)} />
          <Arrows nodes={highlight.nodes} className={TONE[highlight.tone].fill} />
        </g>
      )}

      {m.networks.map((n) => (
        <g key={n.id} transform={`translate(${n.x} ${n.y})`} className={clsx(dim(n.id) && 'opacity-25')}>
          <title>{`${n.name} · ${n.cidr} · ${TRUST_LABEL[n.trust]}`}</title>
          <rect x={-68} y={-25} width={136} height={50} strokeDasharray={n.trust === 'untrusted' ? '5 3' : undefined} className="fill-surface-2 stroke-border-strong stroke-[1.5]" />
          <text y={-7} textAnchor="middle" fontSize={12} fontWeight={600} className="fill-fg">
            {short(n.name)}
          </text>
          <text y={8} textAnchor="middle" fontSize={11} className="fill-muted font-mono">
            {n.kind === 'internet' ? 'any public address' : n.cidr}
          </text>
          <text y={20} textAnchor="middle" fontSize={10} className="fill-muted">
            {n.kind === 'remote' ? `Remote · ${TRUST_LABEL[n.trust].toLowerCase()}` : n.kind === 'segment' ? 'Shared segment' : TRUST_LABEL[n.trust]}
          </text>
        </g>
      ))}

      {m.devices.map((d) => {
        const sev = topSeverity(d)
        const interactive = !!onSelect && inSite(d.id)
        const isSel = selected === d.id
        return (
          <g
            key={d.id}
            transform={`translate(${d.x} ${d.y})`}
            role={interactive ? 'button' : undefined}
            tabIndex={interactive ? 0 : undefined}
            aria-pressed={interactive ? isSel : undefined}
            aria-label={interactive ? `${d.hostname}, ${ROLE_LABEL[d.role].toLowerCase()}${d.site ? `, ${d.site}` : ''}. Issues: ${issueText(d)}.` : undefined}
            aria-hidden={interactive ? undefined : true}
            onClick={interactive ? () => onSelect(d.id) : undefined}
            onKeyDown={interactive ? key(d.id) : undefined}
            className={clsx('group outline-none', interactive && 'cursor-pointer', dim(d.id) && 'opacity-25')}
          >
            <rect x={-38} y={-30} width={76} height={80} className="fill-transparent" />
            <rect x={-36} y={-28} width={72} height={76} strokeDasharray="4 3" className="fill-none stroke-fg stroke-2 opacity-0 group-focus-visible:opacity-100" />
            {isSel && <rect x={-33} y={-25} width={66} height={70} className="fill-none stroke-accent stroke-[2.5]" />}
            <Glyph role={d.role} />
            <text y={40} textAnchor="middle" fontSize={13} fontWeight={600} className="fill-fg stroke-surface stroke-[3px]" style={{ paintOrder: 'stroke' }}>
              {short(d.hostname, 24)}
            </text>
            {showIssues && sev && (
              <g transform="translate(16 -40)">
                <rect width={40} height={18} className={clsx('stroke-[1.5]', SEV_FILL[sev])} />
                <text x={20} y={13} textAnchor="middle" fontSize={11} fontWeight={700} className={SEV_TEXT[sev]}>
                  {SEV_LETTER[sev]} {d.issues[sev]}
                </text>
              </g>
            )}
            {highlight?.blockedAt === d.id && (
              <g transform="translate(-34 -40)">
                <rect width={30} height={22} className="fill-surface stroke-fg stroke-2" />
                <path d="M 9 5 L 21 17 M 21 5 L 9 17" className="stroke-fg stroke-[2.5]" />
              </g>
            )}
          </g>
        )
      })}
    </svg>
  )
}

function Legend({ flows }: { flows: boolean }) {
  const item = 'flex items-center gap-2'
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-2 border-t border-border px-4 py-3 text-xs text-muted" aria-label="Map legend">
      {(['router', 'switch', 'firewall'] as const).map((r) => (
        <li key={r} className={item}>
          <svg viewBox="-30 -24 60 48" className="h-5 w-6" aria-hidden>
            <Glyph role={r} />
          </svg>
          {ROLE_LABEL[r]}
        </li>
      ))}
      <li className={item}>
        <span className="border border-critical bg-critical-soft px-1 font-bold text-critical">C 2</span>
        Highest severity of open issues and their count (C critical, H high, M medium, L low)
      </li>
      {flows && (
        <>
          <li className={item}>
            <span className="h-0.5 w-6 bg-note" aria-hidden /> Allowed flow
          </li>
          <li className={item}>
            <span className="h-0 w-6 border-t-2 border-dashed border-fail" aria-hidden /> Risky flow (less-trusted into more-trusted, broad or risky services)
          </li>
        </>
      )}
    </ul>
  )
}

/* ---------- Map tab ---------- */
function DevicePanel({ d, onClose }: { d: MapDevice; onClose: () => void }) {
  const { m, dev } = useModel()
  const links = m.links.filter((l) => l.from === d.id || l.to === d.id)
  const nets = m.networks.filter((n) => n.devices.includes(d.id))
  return (
    <Card
      title={d.hostname}
      actions={
        <Button size="sm" variant="ghost" onClick={onClose}>
          Clear
        </Button>
      }
    >
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        <dt className="text-muted">Role</dt>
        <dd className="text-fg">{ROLE_LABEL[d.role]}</dd>
        <dt className="text-muted">Platform</dt>
        <dd className="text-fg">
          {d.platform} {d.version}
        </dd>
        {d.site && (
          <>
            <dt className="text-muted">Site</dt>
            <dd className="text-fg">{d.site}</dd>
          </>
        )}
        {d.mgmtIp && (
          <>
            <dt className="text-muted">Address</dt>
            <dd className="font-mono text-fg">{d.mgmtIp}</dd>
          </>
        )}
        <dt className="text-muted">Criticality</dt>
        <dd className="text-fg capitalize">{d.criticality}</dd>
      </dl>

      <h3 className="mt-5 mb-2 text-xs font-semibold text-muted">Open issues</h3>
      <SeverityStack counts={d.issues} />
      <ul className="mt-2 flex flex-wrap gap-2">
        {SEVERITIES.filter((s) => d.issues[s]).map((s) => (
          <li key={s} className="flex items-center gap-1 text-sm">
            <SeverityBadge severity={s} /> <span className="num text-fg">{d.issues[s]}</span>
          </li>
        ))}
        {!SEVERITIES.some((s) => d.issues[s]) && <li className="text-sm text-muted">None open</li>}
      </ul>
      {d.topIssue && (
        <p className="mt-3 text-sm text-fg">
          <span className="text-muted">Top issue: </span>
          <Link to={`/findings?finding=${d.topIssue.findingId}&status=all`} className="underline">
            {d.topIssue.title}
          </Link>
        </p>
      )}

      <h3 className="mt-5 mb-2 text-xs font-semibold text-muted">Interfaces</h3>
      <ul className="space-y-1 text-sm">
        {d.interfaces.map((i) => (
          <li key={i.name + i.address} className="text-fg">
            <span className="font-mono">{i.name}</span> <span className="font-mono text-muted">{i.address}</span>
            <span className="block text-xs text-muted">
              Zone {i.zone}
              {i.aclIn && ` · inbound ACL ${i.aclIn}`}
              {i.aclOut && ` · outbound ACL ${i.aclOut}`}
            </span>
          </li>
        ))}
        {!d.interfaces.length && <li className="text-muted">No addressed interfaces in the config.</li>}
      </ul>

      {(links.length > 0 || nets.length > 0) && (
        <>
          <h3 className="mt-5 mb-2 text-xs font-semibold text-muted">Connections</h3>
          <ul className="space-y-1.5 text-sm">
            {links.map((l) => {
              const mine = l.from === d.id
              return (
                <li key={`${l.from}-${l.to}-${l.subnet}`} className="text-fg">
                  <span className="font-mono">{mine ? l.fromIf : l.toIf}</span> → {dev.get(mine ? l.to : l.from)?.hostname} <span className="font-mono text-muted">{mine ? l.toIf : l.fromIf}</span>
                  <span className="block font-mono text-xs text-muted">{l.subnet}</span>
                </li>
              )
            })}
            {nets.map((n) => (
              <li key={n.id} className="text-fg">
                {n.name} <span className="font-mono text-muted">{n.kind === 'internet' ? '' : n.cidr}</span>
                <span className="block text-xs text-muted">via {n.via[d.id]}</span>
              </li>
            ))}
          </ul>
        </>
      )}

      <div className="mt-5 flex flex-wrap gap-2">
        <Link to={`/findings?device=${d.id}`} className="type-label inline-flex h-8 items-center gap-1 border border-border-strong px-3 text-[13px] text-fg hover:bg-surface-2">
          View findings <ArrowRight size={14} aria-hidden />
        </Link>
        <Link to={`/devices/${d.id}`} className="type-label inline-flex h-8 items-center gap-1 px-3 text-[13px] text-muted hover:bg-surface-2 hover:text-fg">
          Device details
        </Link>
      </div>
    </Card>
  )
}

function Notes() {
  const { m } = useModel()
  return (
    <Card title="How the map is worked out">
      <ul className="space-y-1.5 text-sm text-muted">
        {m.notes.map((n) => (
          <li key={n} className="flex gap-2">
            <Info size={14} className="mt-0.5 shrink-0" aria-hidden /> {n}
          </li>
        ))}
      </ul>
    </Card>
  )
}

function MapTab({ selected, setSelected }: { selected?: string; setSelected: (id?: string) => void }) {
  const { m, dev, net } = useModel()
  const [showIssues, setShowIssues] = useState(true)
  const [showFlows, setShowFlows] = useState<FlowMode>('risky')
  const [site, setSite] = useState('all')
  const sites = [...new Set(m.devices.map((d) => d.site).filter(Boolean))].sort()
  const d = selected ? dev.get(selected) : undefined
  const check = 'flex items-center gap-2 text-sm text-fg'
  const name = (id: string) => dev.get(id)?.hostname ?? net.get(id)?.name ?? id
  const flows = [...m.flows].sort((a, b) => Number(b.risky) - Number(a.risky))

  return (
    <div className="grid gap-4 2xl:grid-cols-[minmax(0,1fr)_340px]">
      <div className="min-w-0 space-y-4">
        <Card bodyClassName="p-0">
          <div className="flex flex-wrap items-end gap-x-5 gap-y-3 border-b border-border px-4 py-3">
            <label className={check}>
              <input type="checkbox" checked={showIssues} onChange={(e) => setShowIssues(e.target.checked)} /> Show issues
            </label>
            <Select
              label="Flows on the map"
              value={showFlows}
              onChange={(v) => setShowFlows(v as FlowMode)}
              options={[
                { value: 'risky', label: 'Risky flows only' },
                { value: 'all', label: 'All allowed flows' },
                { value: 'none', label: 'No flows' },
              ]}
              className="w-48"
            />
            {sites.length > 1 && (
              <Select label="Site" value={site} onChange={setSite} options={[{ value: 'all', label: 'All sites' }, ...sites.map((s) => ({ value: s, label: s }))]} className="ml-auto w-44" />
            )}
          </div>
          <div className="overflow-x-auto p-2" role="region" aria-label="Network map, scrolls sideways" tabIndex={0}>
            <MapCanvas label="Network map. Select a device for details." selected={selected} onSelect={(id) => setSelected(selected === id ? undefined : id)} showIssues={showIssues} showFlows={showFlows} site={site} />
          </div>
          <Legend flows={showFlows !== 'none'} />
        </Card>

        {(
          <Card title={`Allowed flows (${m.flows.length})`}>
            <p className="mb-3 text-sm text-muted">
              Worked out from the routes and rules in the configuration files: from less-trusted networks inwards, and from inside out to the internet. This is not captured or live traffic.
            </p>
            {flows.length ? (
              <ul className="divide-y divide-border">
                {flows.map((f) => (
                  <li key={`${f.from}-${f.to}`} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                    <span className="min-w-0 text-fg">
                      <span className="font-semibold">
                        {f.fromName} → {f.toName}
                      </span>{' '}
                      · <span className="font-mono">{f.services.join(', ')}</span>
                      <span className="block text-xs text-muted">{[f.from, ...f.path, f.to].map(name).join(' → ')}</span>
                    </span>
                    <span className={clsx('px-1.5 py-0.5 text-xs font-semibold', f.risky ? 'bg-fail-soft text-fail' : 'bg-surface-2 text-fg ring-1 ring-inset ring-border')}>{f.risky ? 'Risky' : 'Allowed'}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted">No traffic from less-trusted networks inwards is allowed by these configs.</p>
            )}
          </Card>
        )}
      </div>

      <div className="space-y-4">
        {d ? (
          <DevicePanel d={d} onClose={() => setSelected(undefined)} />
        ) : (
          <Card>
            <EmptyState icon={<Waypoints size={20} aria-hidden />} title="Select a device" body="Choose a router, switch or firewall on the map (or press Tab to move between them) to see its details and issues." />
          </Card>
        )}
        <Notes />
      </div>
    </div>
  )
}

/* ---------- Path trace tab ---------- */
const VERDICT: Record<TraceResult['verdict'], { label: string; cls: string; Icon: typeof CircleCheck }> = {
  allowed: { label: 'Allowed', cls: 'border-border-strong bg-surface-2', Icon: CircleCheck },
  blocked: { label: 'Blocked', cls: 'border-ok/40 bg-ok-soft', Icon: CircleX },
  'no-route': { label: 'No route', cls: 'border-warn/40 bg-warn-soft', Icon: TriangleAlert },
  unknown: { label: "Can't tell", cls: 'border-warn/40 bg-warn-soft', Icon: TriangleAlert },
  loop: { label: 'Routing loop', cls: 'border-warn/40 bg-warn-soft', Icon: TriangleAlert },
}

function TraceResultView({ r, risky }: { r: TraceResult; risky: boolean }) {
  const { net } = useModel()
  const v = VERDICT[r.verdict]
  const nodes = [r.sourceNetwork, ...r.hops.map((h) => h.deviceId), r.verdict === 'allowed' ? r.destinationNetwork : null].filter((x): x is string => !!x)
  const deciding = r.decidingRule
  const decidingHop = r.hops.find((h) => h.deviceId === r.decidedAt) ?? r.hops.find((h) => h.hostname === deciding?.hostname)
  const service = r.protocol === 'any' ? 'any service' : r.protocol === 'icmp' ? 'ICMP' : `${r.protocol.toUpperCase()} ${r.port}`
  return (
    <div className="space-y-4" aria-live="polite">
      <div className={clsx('flex items-start gap-3 border px-4 py-3', risky ? 'border-fail/40 bg-fail-soft' : v.cls)}>
        {risky ? <ShieldAlert size={20} className="mt-0.5 shrink-0 text-fail" aria-hidden /> : <v.Icon size={20} className="mt-0.5 shrink-0 text-fg" aria-hidden />}
        <div>
          <p className={clsx('font-semibold', risky ? 'text-fail' : 'text-fg')}>{risky ? 'Allowed · check this is intended' : v.label}</p>
          <p className="text-sm text-fg">{r.reason}</p>
          {(r.source.includes('/') || r.destination.includes('/')) && (
            <p className="mt-1 text-xs text-muted">A network counts as reachable when any address in it is allowed.</p>
          )}
          <p className="mt-1 font-mono text-xs text-muted">
            {service} from {r.source}
            {r.sourceNetwork && net.get(r.sourceNetwork) ? ` (${net.get(r.sourceNetwork)?.name})` : ''} to {r.destination}
            {r.destinationNetwork && net.get(r.destinationNetwork) ? ` (${net.get(r.destinationNetwork)?.name})` : ''}
          </p>
        </div>
      </div>

      {deciding && decidingHop && (
        <Card title="The rule that decides">
          <p className="text-sm text-fg">
            On <Link className="underline" to={`/devices/${decidingHop.deviceId}`}>{decidingHop.hostname}</Link>: {deciding.reason}.
          </p>
          {deciding.text && <pre className="mt-2 overflow-x-auto border border-border bg-surface-2 p-3 font-mono text-[12.5px] text-fg">{deciding.text}</pre>}
          {deciding.line && (
            <Link to={`/devices/${decidingHop.deviceId}?line=${deciding.line}`} className="mt-2 inline-flex items-center gap-1 text-sm text-fg underline">
              Open line {deciding.line} in the configuration <ArrowRight size={14} aria-hidden />
            </Link>
          )}
        </Card>
      )}

      {nodes.length > 1 && (
        <Card title="Path on the map" bodyClassName="p-2">
          <div className="overflow-x-auto" role="region" aria-label="Path on the map, scrolls sideways" tabIndex={0}>
            <MapCanvas
              label={`Path: ${r.hops.map((h) => h.hostname).join(', ')}${r.verdict === 'blocked' ? `, blocked at ${decidingHop?.hostname ?? ''}` : ''}`}
              showIssues={false}
              highlight={{ nodes, blockedAt: r.verdict === 'blocked' ? r.decidedAt : undefined, tone: risky ? 'fail' : r.verdict === 'allowed' ? 'fg' : 'ok' }}
            />
          </div>
        </Card>
      )}

      {r.hops.length > 0 && (
        <Card title="Hop by hop" bodyClassName="p-0">
          <TableBox label="Hops of the traced path">
            <thead className="bg-surface-2/60">
              <tr>
                <th scope="col" className={th}>#</th>
                <th scope="col" className={th}>Device</th>
                <th scope="col" className={th}>In → out</th>
                <th scope="col" className={th}>Route used</th>
                <th scope="col" className={th}>Rules checked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {r.hops.map((h, i) => (
                <tr key={h.deviceId + i} className="align-top">
                  <td className={clsx(td, 'num text-muted')}>{i + 1}</td>
                  <td className={clsx(td, 'font-medium text-fg')}>
                    <Link to={`/devices/${h.deviceId}`} className="hover:underline">
                      {h.hostname}
                    </Link>
                  </td>
                  <td className={clsx(td, 'font-mono text-xs whitespace-nowrap text-fg')}>
                    {h.in ?? '—'} → {h.out ?? '—'}
                  </td>
                  <td className={clsx(td, 'text-xs text-muted')}>{h.lookup}</td>
                  <td className={clsx(td, 'text-xs')}>
                    {h.decisions.length ? (
                      <ul className="space-y-1">
                        {h.decisions.map((dcs, k) => (
                          <li key={k}>
                            <span className={clsx('mr-1 px-1 font-semibold', dcs.action === 'deny' ? 'bg-ok-soft text-ok' : 'bg-surface-2 text-fg ring-1 ring-inset ring-border')}>{dcs.action === 'deny' ? 'Deny' : 'Permit'}</span>
                            <span className="text-fg">{dcs.reason}</span>
                            {dcs.text && <span className="block font-mono text-muted">{dcs.text}</span>}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <span className="text-muted">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </TableBox>
        </Card>
      )}

      {r.unresolved.length > 0 && (
        <div className="border border-warn/40 bg-warn-soft px-4 py-3 text-sm text-fg" role="note">
          <p className="font-semibold">Some rules couldn't be checked</p>
          <ul className="mt-1 list-disc pl-5 text-muted">
            {[...new Set(r.unresolved)].map((u) => (
              <li key={u}>{u}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

const TRUST_RANK: Record<Trust, number> = { untrusted: 0, partly: 1, trusted: 2 }

function TraceTab() {
  const { assessmentId } = useAssessment()
  const { m, net } = useModel()
  const [form, setForm] = useState<TraceRequest>({ source: '', destination: '', protocol: 'tcp', port: 443 })
  const [result, setResult] = useState<TraceResult>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const listId = useId()
  const valueOf = (n: MapNetwork) => (n.kind === 'internet' ? 'internet' : n.cidr)
  const presets = [...m.flows].sort((a, b) => Number(b.risky) - Number(a.risky)).slice(0, 4)

  const run = async (req: TraceRequest) => {
    setBusy(true)
    setError(undefined)
    try {
      setResult(await traceNetwork(assessmentId, req))
    } catch (e) {
      setResult(undefined)
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void run(form)
  }
  const risky = (() => {
    if (!result || result.verdict !== 'allowed') return false
    const a = result.sourceNetwork ? net.get(result.sourceNetwork) : undefined
    const b = result.destinationNetwork ? net.get(result.destinationNetwork) : undefined
    return !!a && !!b && TRUST_RANK[a.trust] < TRUST_RANK[b.trust]
  })()
  const field = 'h-10 w-full border border-border-strong bg-surface px-3 text-sm text-fg'

  return (
    <div className="space-y-4">
      <Card title="Can traffic get there?">
        <p className="mb-4 text-sm text-muted">Ask whether traffic could get from one place to another. ABH2 works it out from the routes and rules in the configuration files; nothing is sent on your network.</p>
        <form onSubmit={submit} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-[1fr_1fr_120px_110px_auto] lg:items-end">
          <label className="text-sm">
            <span className="mb-1 block font-medium text-fg">Source (address or network)</span>
            <input className={field} list={listId} required value={form.source} placeholder="e.g. 10.20.0.15 or internet" onChange={(e) => setForm({ ...form, source: e.target.value })} />
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium text-fg">Destination (address or network)</span>
            <input className={field} list={listId} required value={form.destination} placeholder="e.g. 10.30.0.10" onChange={(e) => setForm({ ...form, destination: e.target.value })} />
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium text-fg">Protocol</span>
            <select className={field} value={form.protocol} onChange={(e) => setForm({ ...form, protocol: e.target.value as TraceRequest['protocol'] })}>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
              <option value="any">Any</option>
            </select>
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium text-fg">Port</span>
            <input
              className={field}
              type="number"
              min={0}
              max={65535}
              required={form.protocol === 'tcp' || form.protocol === 'udp'}
              disabled={form.protocol === 'icmp' || form.protocol === 'any'}
              value={form.port ?? ''}
              onChange={(e) => setForm({ ...form, port: e.target.value === '' ? null : Number(e.target.value) })}
            />
          </label>
          <Button type="submit" variant="primary" disabled={busy}>
            <RouteIcon size={16} aria-hidden /> {busy ? 'Tracing…' : 'Trace'}
          </Button>
          <datalist id={listId}>
            {m.networks.filter((n, i, all) => n.kind !== 'internet' || all.findIndex((x) => x.kind === 'internet') === i).map((n) => (
              <option key={n.id} value={valueOf(n)}>
                {n.name}
              </option>
            ))}
          </datalist>
        </form>
        {presets.length > 0 && (
          <div className="mt-4">
            <p className="mb-2 text-xs font-semibold text-muted">Allowed flows to check</p>
            <div className="flex flex-wrap gap-2">
              {presets.map((f) => {
                const a = net.get(f.from)
                const b = net.get(f.to)
                if (!a || !b) return null
                const req: TraceRequest = { source: valueOf(a), destination: valueOf(b), protocol: 'any', port: null }
                return (
                  <Button
                    key={`${f.from}-${f.to}`}
                    size="sm"
                    onClick={() => {
                      setForm(req)
                      void run(req)
                    }}
                  >
                    {short(f.fromName, 26)} → {short(f.toName, 26)}
                    {f.risky && <span className="text-fail">· risky</span>}
                  </Button>
                )
              })}
            </div>
          </div>
        )}
      </Card>

      {error && (
        <div role="alert" className="border border-fail/40 bg-fail-soft px-4 py-3 text-sm text-fail">
          {error}
        </div>
      )}
      {result && <TraceResultView r={result} risky={risky} />}
    </div>
  )
}

/* ---------- Routing tab ---------- */
const PROTO: Record<string, string> = { static: 'Static', connected: 'Connected', bgp: 'BGP', ospf: 'OSPF', eigrp: 'EIGRP', rip: 'RIP', isis: 'IS-IS' }
const protoLabel = (p: string) => PROTO[p] ?? p
function RoutingTab() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => getRouting(assessmentId), [assessmentId])
  const [picked, setPicked] = useState<string>()
  if (loading) return <LoadingRows rows={4} />
  if (error) return <ErrorState error={error} onRetry={reload} />
  if (!data?.length) return <EmptyState title="No routing information" body="None of the uploaded configs describe routes." />
  const current = data.find((d) => d.deviceId === picked) ?? data.find((d) => d.peers.length) ?? data[0]
  const unauth = data.flatMap((d) => d.peers.filter((p) => !p.authenticated).map((p) => ({ ...p, hostname: d.hostname, deviceId: d.deviceId })))
  return (
    <div className="space-y-4">
      <Card title="Summary" bodyClassName="p-0">
        <TableBox label="Routing summary by device">
          <thead className="bg-surface-2/60">
            <tr>
              <th scope="col" className={th}>Device</th>
              <th scope="col" className={th}>Protocols</th>
              <th scope="col" className={clsx(th, 'text-right')}>Routes</th>
              <th scope="col" className={clsx(th, 'text-right')}>BGP neighbours</th>
              <th scope="col" className={th}>Without authentication</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {data.map((d) => {
              const bad = d.peers.filter((p) => !p.authenticated).length
              return (
                <tr key={d.deviceId}>
                  <td className={td}>
                    <button className="text-left font-medium text-fg hover:underline" onClick={() => setPicked(d.deviceId)}>
                      {d.hostname}
                    </button>
                  </td>
                  <td className={clsx(td, 'text-muted')}>{d.protocols.filter((p) => p !== 'connected').map(protoLabel).join(', ') || 'Connected networks only'}</td>
                  <td className={clsx(td, 'num text-right')}>{d.routes.length}</td>
                  <td className={clsx(td, 'num text-right')}>{d.peers.length}</td>
                  <td className={clsx(td, bad ? 'font-semibold text-fail' : 'text-muted')}>{d.peers.length ? (bad ? `${bad} of ${d.peers.length}` : 'None') : '—'}</td>
                </tr>
              )
            })}
          </tbody>
        </TableBox>
      </Card>

      {unauth.length > 0 && (
        <div className="flex items-start gap-3 border border-fail/40 bg-fail-soft px-4 py-3 text-sm" role="note">
          <ShieldAlert size={18} className="mt-0.5 shrink-0 text-fail" aria-hidden />
          <p className="text-fg">
            {unauth.length} BGP {unauth.length === 1 ? 'neighbour has' : 'neighbours have'} no password or key set, so a spoofed peer could inject routes:{' '}
            {unauth.map((p) => `${p.hostname} → ${p.address} (AS ${p.remoteAs || '?'})`).join('; ')}.
          </p>
        </div>
      )}

      <Card
        title={`Routes on ${current.hostname}`}
        actions={<Select label="Device" value={current.deviceId} onChange={setPicked} options={data.map((d) => ({ value: d.deviceId, label: d.hostname }))} className="w-56" />}
        bodyClassName="p-0"
      >
        {current.peers.length > 0 && (
          <div className="border-b border-border px-5 py-4">
            <h3 className="mb-2 text-xs font-semibold text-muted">BGP neighbours</h3>
            <ul className="space-y-1 text-sm">
              {current.peers.map((p) => (
                <li key={p.address} className="flex flex-wrap items-center gap-2 text-fg">
                  <span className="font-mono">{p.address}</span>
                  <span className="text-muted">AS {p.remoteAs || 'not set'}</span>
                  <span className={clsx('px-1.5 py-0.5 text-xs font-semibold', p.authenticated ? 'bg-ok-soft text-ok' : 'bg-fail-soft text-fail')}>{p.authenticated ? 'Authenticated' : 'No authentication'}</span>
                  {p.line && (
                    <Link to={`/devices/${current.deviceId}?line=${p.line}`} className="text-xs text-muted underline">
                      line {p.line}
                    </Link>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
        <TableBox label={`Routes on ${current.hostname}`}>
          <thead className="bg-surface-2/60">
            <tr>
              <th scope="col" className={th}>Source</th>
              <th scope="col" className={th}>Network</th>
              <th scope="col" className={th}>Next hop or interface</th>
              <th scope="col" className={th}>Config line</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {current.routes.map((r, i) => (
              <tr key={i}>
                <td className={clsx(td, 'text-muted')}>{['bgp', 'ospf', 'eigrp', 'rip', 'isis'].includes(r.protocol) ? `${protoLabel(r.protocol)} (advertised)` : protoLabel(r.protocol)}</td>
                <td className={clsx(td, 'font-mono text-fg')}>{r.prefix}</td>
                <td className={clsx(td, 'font-mono text-fg')}>{r.nextHop}</td>
                <td className={td}>
                  {r.line ? (
                    <Link to={`/devices/${current.deviceId}?line=${r.line}`} className="text-muted underline">
                      {r.line}
                    </Link>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </TableBox>
      </Card>
    </div>
  )
}

/* ---------- Device list tab ---------- */
function ListTab({ onOpen }: { onOpen: (id: string) => void }) {
  const { m } = useModel()
  return (
    <Card bodyClassName="p-0">
      <TableBox label="Devices on the map">
        <thead className="bg-surface-2/60">
          <tr>
            <th scope="col" className={th}>Device</th>
            <th scope="col" className={th}>Role</th>
            <th scope="col" className={th}>Platform</th>
            <th scope="col" className={th}>Connected to</th>
            <th scope="col" className={th}>Open issues</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {m.devices.map((d) => {
            const peers = m.links.filter((l) => l.from === d.id || l.to === d.id).map((l) => (l.from === d.id ? l.to : l.from))
            const nets = m.networks.filter((n) => n.devices.includes(d.id))
            return (
              <tr key={d.id}>
                <td className={td}>
                  <button className="text-left font-medium text-fg hover:underline" onClick={() => onOpen(d.id)}>
                    {d.hostname}
                  </button>
                </td>
                <td className={clsx(td, 'text-muted')}>{ROLE_LABEL[d.role]}</td>
                <td className={clsx(td, 'text-muted')}>
                  {d.platform} {d.version}
                </td>
                <td className={clsx(td, 'text-xs text-muted')}>
                  {[...peers.map((p) => m.devices.find((x) => x.id === p)?.hostname), ...nets.map((n) => n.name)].filter(Boolean).join(', ') || 'Nothing else uploaded'}
                </td>
                <td className={clsx(td, 'w-48')}>
                  <SeverityStack counts={d.issues} />
                  <span className="mt-1 block text-xs text-muted">{issueText(d)}</span>
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableBox>
    </Card>
  )
}

export default function NetworkMap() {
  const { assessmentId } = useAssessment()
  const { data, error, loading, reload } = useAsync(() => getNetworkMap(assessmentId), [assessmentId])
  const model = useMemo(() => (data ? makeModel(data) : null), [data])
  const [tab, setTab] = useState<Tab>('map')
  const [selected, setSelected] = useState<string>()

  const header = <PageHeader title="Network map" description="Routers, switches and firewalls drawn from your uploaded configurations, with their issues, the traffic they allow and paths between networks." />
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
  if (!model || !model.m.devices.length)
    return (
      <>
        {header}
        <Card>
          <EmptyState
            icon={<Waypoints size={20} aria-hidden />}
            title="No devices to draw yet"
            body="Upload the configuration files of this assessment's routers, switches and firewalls. Devices whose interfaces share a subnet are linked on the map."
            action={
              <Link to={wizardPath(assessmentId, 'upload')} className="type-label inline-flex h-10 items-center bg-primary px-4 text-primary-fg">
                Upload configurations
              </Link>
            }
          />
        </Card>
      </>
    )

  const m = model.m
  return (
    <ModelCtx.Provider value={model}>
      {header}
      <p className="-mt-5 mb-6 text-sm text-muted">
        {m.devices.length} device{m.devices.length === 1 ? '' : 's'} · {m.links.length} link{m.links.length === 1 ? '' : 's'} between them · {m.networks.length} network{m.networks.length === 1 ? '' : 's'} ·{' '}
        {m.flows.filter((f) => f.risky).length} risky flow{m.flows.filter((f) => f.risky).length === 1 ? '' : 's'}
      </p>
      <div className="mb-5">
        <Tabs
          label="Network views"
          value={tab}
          onChange={setTab}
          tabs={[
            { id: 'map', label: 'Map' },
            { id: 'trace', label: 'Path trace' },
            { id: 'routing', label: 'Routing' },
            { id: 'list', label: 'Device list', count: m.devices.length },
          ]}
        />
      </div>
      {tab === 'map' && <MapTab selected={selected} setSelected={setSelected} />}
      {tab === 'trace' && <TraceTab />}
      {tab === 'routing' && <RoutingTab />}
      {tab === 'list' && (
        <ListTab
          onOpen={(id) => {
            setSelected(id)
            setTab('map')
          }}
        />
      )}
    </ModelCtx.Provider>
  )
}
