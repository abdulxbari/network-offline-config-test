import clsx from 'clsx'
import { Check, Minus, Search } from 'lucide-react'
import { useState } from 'react'
import { Button, Card, CodeBlock, Drawer, EmptyState, PageHeader, Select, TableBox, td, th } from '../components/ui'
import { PreviewBanner } from '../preview/PreviewBanner'

type Role = 'router' | 'switch' | 'firewall' | 'cloud'
type Status = 'Supported' | 'Preview' | 'Planned'
type Area = 'interfaces' | 'acl' | 'nat' | 'routing' | 'aaa' | 'mgmt' | 'vpn'

const AREAS: { id: Area; label: string }[] = [
  { id: 'interfaces', label: 'Interfaces' },
  { id: 'acl', label: 'ACLs / policies' },
  { id: 'nat', label: 'NAT' },
  { id: 'routing', label: 'Routing' },
  { id: 'aaa', label: 'AAA' },
  { id: 'mgmt', label: 'Management services' },
  { id: 'vpn', label: 'VPN' },
]
const ROLE_LABEL: Record<Role, string> = { router: 'Router', switch: 'Switch', firewall: 'Firewall', cloud: 'Cloud' }

interface Platform {
  id: string
  name: string
  vendor: string
  roles: Role[]
  status: Status
  reads: Area[]
  /** Only commands we are sure of. Omit to show generic advice. */
  commands?: string
  /** For GUI-only exports. */
  steps?: string[]
  files: string
  notes: string[]
}

const ALL: Area[] = ['interfaces', 'acl', 'nat', 'routing', 'aaa', 'mgmt', 'vpn']

const PLATFORMS: Platform[] = [
  { id: 'ios', name: 'Cisco IOS', vendor: 'Cisco', roles: ['router', 'switch'], status: 'Supported', reads: ALL, commands: 'terminal length 0\nshow running-config', files: '.txt, .cfg, .conf, .log', notes: ['Save the terminal output to a text file. Paging must be off so the file is complete.', 'Passwords and keys in the file are hidden in reports.'] },
  { id: 'iosxe', name: 'Cisco IOS XE', vendor: 'Cisco', roles: ['router', 'switch'], status: 'Supported', reads: ALL, commands: 'terminal length 0\nshow running-config', files: '.txt, .cfg, .conf, .log', notes: ['Same export as classic IOS.'] },
  { id: 'nxos', name: 'Cisco NX-OS', vendor: 'Cisco', roles: ['switch'], status: 'Supported', reads: ['interfaces', 'acl', 'routing', 'aaa', 'mgmt'], commands: 'terminal length 0\nshow running-config', files: '.txt, .cfg, .conf, .log', notes: ['Features that are turned off (for example "feature telnet") are read from the same file.'] },
  { id: 'asa', name: 'Cisco ASA', vendor: 'Cisco', roles: ['firewall'], status: 'Supported', reads: ALL, commands: 'terminal pager 0\nshow running-config', files: '.txt, .cfg, .conf, .log', notes: ['For multiple-context mode, export each context separately and upload them as separate devices.'] },
  { id: 'fortigate', name: 'Fortinet FortiGate (FortiOS)', vendor: 'Fortinet', roles: ['firewall'], status: 'Supported', reads: ALL, commands: 'show full-configuration', files: '.conf, .txt', notes: ['A configuration backup file from the web interface works too.', 'With VDOMs, export the whole device (global plus every VDOM) in one file. Each VDOM is assessed separately.'] },
  { id: 'junos', name: 'Juniper SRX / EX (Junos)', vendor: 'Juniper', roles: ['firewall', 'switch', 'router'], status: 'Supported', reads: ALL, commands: 'show configuration | display set | no-more', files: '.txt, .conf, .set', notes: ['The "set" format is preferred. The bracketed (curly-brace) format is also accepted.', 'apply-groups are expanded for you, so export the configuration as it is.'] },
  { id: 'panos', name: 'Palo Alto PAN-OS', vendor: 'Palo Alto Networks', roles: ['firewall'], status: 'Supported', reads: ALL, steps: ['In the web interface, go to Device > Setup > Operations.', 'Choose "Export named configuration snapshot".', 'Select running-config.xml and save the file.'], files: '.xml', notes: ['Each vsys in the file is assessed separately.'] },
  { id: 'checkpoint', name: 'Check Point Gaia', vendor: 'Check Point', roles: ['firewall'], status: 'Preview', reads: ['interfaces', 'routing', 'aaa', 'mgmt'], files: '.txt', notes: ['Preview covers the gateway operating system settings. Security policy lives on the management server and is planned for a later release.'] },
  { id: 'sophos', name: 'Sophos Firewall (SFOS)', vendor: 'Sophos', roles: ['firewall'], status: 'Planned', reads: [], files: 'To be confirmed', notes: [] },
  { id: 'sonicwall', name: 'SonicWall SonicOS', vendor: 'SonicWall', roles: ['firewall'], status: 'Planned', reads: [], files: 'To be confirmed', notes: [] },
  { id: 'huawei', name: 'Huawei VRP', vendor: 'Huawei', roles: ['router', 'switch'], status: 'Planned', reads: [], commands: 'screen-length 0 temporary\ndisplay current-configuration', files: '.txt, .cfg', notes: [] },
  { id: 'aoscx', name: 'Aruba AOS-CX', vendor: 'HPE Aruba Networking', roles: ['switch'], status: 'Planned', reads: [], commands: 'show running-config', files: '.txt, .cfg', notes: [] },
  { id: 'comware', name: 'HPE Comware', vendor: 'HPE', roles: ['switch', 'router'], status: 'Planned', reads: [], commands: 'screen-length disable\ndisplay current-configuration', files: '.txt, .cfg', notes: [] },
  { id: 'mikrotik', name: 'MikroTik RouterOS', vendor: 'MikroTik', roles: ['router'], status: 'Planned', reads: [], commands: '/export', files: '.rsc, .txt', notes: [] },
  { id: 'aws-sg', name: 'AWS security groups', vendor: 'Amazon Web Services', roles: ['cloud'], status: 'Planned', reads: [], commands: 'aws ec2 describe-security-groups --output json', files: '.json', notes: ['You run the export with your own account and upload the file. The tool never connects to your cloud account.'] },
  { id: 'azure-nsg', name: 'Azure network security groups', vendor: 'Microsoft', roles: ['cloud'], status: 'Planned', reads: [], commands: 'az network nsg list --output json', files: '.json', notes: ['You run the export with your own account and upload the file. The tool never connects to your cloud account.'] },
]

export default function Platforms() {
  const [q, setQ] = useState('')
  const [role, setRole] = useState('all')
  const [status, setStatus] = useState('all')
  const [selected, setSelected] = useState<Platform>()

  const rows = PLATFORMS.filter((p) => {
    if (role !== 'all' && !p.roles.includes(role as Role)) return false
    if (status !== 'all' && p.status !== status) return false
    const n = q.trim().toLowerCase()
    return !n || `${p.name} ${p.vendor}`.toLowerCase().includes(n)
  })
  const count = (s: Status) => PLATFORMS.filter((p) => p.status === s).length

  return (
    <>
      <PageHeader title="Supported platforms" description="What the tool can audit, what it reads from each configuration, and how to export the file from the device." />
      <PreviewBanner feature="The platform list" />

      <p className="mb-4 text-sm text-muted">
        You export the configuration yourself and upload the file. The tool never logs in to devices, scans them or sends traffic. <span className="num text-fg">{count('Supported')}</span> supported ·{' '}
        <span className="num text-fg">{count('Preview')}</span> in preview · <span className="num text-fg">{count('Planned')}</span> planned.
      </p>

      <Card bodyClassName="p-0">
        <div className="flex flex-wrap items-end gap-3 border-b border-border p-4">
          <label className="relative min-w-0 flex-1 basis-56">
            <span className="mb-1 block text-xs font-medium text-muted">Search</span>
            <Search size={14} className="absolute bottom-2.5 left-2.5 text-muted" aria-hidden />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Platform or vendor" className="h-9 w-full border border-border-strong bg-surface pr-3 pl-8 text-sm text-fg" />
          </label>
          <Select label="Role" value={role} onChange={setRole} options={[{ value: 'all', label: 'All roles' }, ...(Object.keys(ROLE_LABEL) as Role[]).map((r) => ({ value: r, label: ROLE_LABEL[r] }))]} />
          <Select label="Status" value={status} onChange={setStatus} options={['all', 'Supported', 'Preview', 'Planned'].map((s) => ({ value: s, label: s === 'all' ? 'All' : s }))} />
        </div>
        {rows.length === 0 ? (
          <EmptyState title="No platforms match" body="Clear the search or filters, or request the platform below." />
        ) : (
          <TableBox label="Platforms">
            <thead className="bg-surface-2">
              <tr>
                <th scope="col" className={th}>Platform</th>
                <th scope="col" className={th}>Role</th>
                <th scope="col" className={th}>Status</th>
                {AREAS.map((a) => (
                  <th key={a.id} scope="col" className={clsx(th, 'text-center')}>{a.label}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((p) => (
                <tr key={p.id}>
                  <td className={td}>
                    <button onClick={() => setSelected(p)} className="text-left font-medium text-fg underline-offset-2 hover:underline">
                      {p.name}
                    </button>
                    <div className="text-xs text-muted">How to export</div>
                  </td>
                  <td className={clsx(td, 'text-xs text-muted')}>{p.roles.map((r) => ROLE_LABEL[r]).join(', ')}</td>
                  <td className={td}><StatusTag status={p.status} /></td>
                  {AREAS.map((a) => (
                    <td key={a.id} className={clsx(td, 'text-center')}>
                      {p.reads.includes(a.id) ? (
                        <Check size={16} className="inline text-ok" aria-label="Read" />
                      ) : (
                        <Minus size={16} className="inline text-muted" aria-label={p.status === 'Planned' ? 'Not yet' : 'Not read'} />
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </TableBox>
        )}
      </Card>

      <div className="mt-4">
        <RequestPlatform />
      </div>

      <ExportDrawer platform={selected} onClose={() => setSelected(undefined)} />
    </>
  )
}

function StatusTag({ status }: { status: Status }) {
  return (
    <span className={clsx('inline-flex px-2 py-0.5 text-xs font-medium', status === 'Supported' ? 'bg-ok-soft text-ok' : status === 'Preview' ? 'bg-warn-soft text-warn' : 'bg-surface-2 text-muted ring-1 ring-border ring-inset')}>
      {status}
    </span>
  )
}

function ExportDrawer({ platform: p, onClose }: { platform?: Platform; onClose: () => void }) {
  return (
    <Drawer
      open={!!p}
      onClose={onClose}
      title={
        p && (
          <div>
            <h2 className="type-h4 text-fg">{p.name}</h2>
            <div className="mt-1 flex items-center gap-2 text-xs text-muted">
              <StatusTag status={p.status} /> {p.vendor} · {p.roles.map((r) => ROLE_LABEL[r]).join(', ')}
            </div>
          </div>
        )
      }
    >
      {p && (
        <div className="grid gap-5">
          {p.status === 'Planned' && <p className="border border-border bg-surface-2 px-3 py-2 text-sm text-fg">Not supported yet. You can't upload this platform today; the steps below show what we expect when support arrives.</p>}
          <section>
            <h3 className="text-sm font-semibold text-fg">How to export the configuration</h3>
            <div className="mt-2">
              {p.commands ? (
                <CodeBlock label="Run on the device, then save the output" code={p.commands} />
              ) : p.steps ? (
                <ol className="list-decimal space-y-1 pl-5 text-sm text-fg">
                  {p.steps.map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ol>
              ) : (
                <p className="text-sm text-fg">Export the running configuration as text.</p>
              )}
            </div>
          </section>
          <dl className="grid gap-1 text-sm">
            <dt className="text-xs font-semibold text-muted">Accepted file types</dt>
            <dd className="font-mono text-fg">{p.files}</dd>
          </dl>
          {p.reads.length > 0 && (
            <section>
              <h3 className="text-sm font-semibold text-fg">What we read</h3>
              <ul className="mt-1 flex flex-wrap gap-1.5">
                {AREAS.filter((a) => p.reads.includes(a.id)).map((a) => (
                  <li key={a.id} className="bg-surface-2 px-2 py-0.5 text-xs text-fg">{a.label}</li>
                ))}
              </ul>
            </section>
          )}
          {p.notes.length > 0 && (
            <section>
              <h3 className="text-sm font-semibold text-fg">Notes</h3>
              <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-muted">
                {p.notes.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
            </section>
          )}
          <p className="text-xs text-muted">Never upload device passwords separately. If your policy requires it, remove secrets from the file before upload; checks that need them will show as not tested.</p>
        </div>
      )}
    </Drawer>
  )
}

function RequestPlatform() {
  const [name, setName] = useState('')
  const [version, setVersion] = useState('')
  const [count, setCount] = useState('')
  const [sent, setSent] = useState(false)
  const [error, setError] = useState('')
  return (
    <Card title="Request a platform">
      {sent ? (
        <div role="status" className="text-sm text-fg">
          <p>
            Thank you. We've noted your request for <b>{name}</b>. In this preview the request stays on this screen.
          </p>
          <Button size="sm" className="mt-3" onClick={() => (setSent(false), setName(''), setVersion(''), setCount(''))}>
            Request another
          </Button>
        </div>
      ) : (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            if (!name.trim()) return setError('Enter the platform name.')
            setError('')
            setSent(true)
          }}
        >
          <label className="flex min-w-0 flex-1 basis-48 flex-col gap-1 text-xs font-semibold text-muted">
            Platform or vendor
            <input value={name} onChange={(e) => setName(e.target.value)} className="h-9 w-full border border-border-strong bg-surface px-2.5 text-sm text-fg" placeholder="e.g. Extreme EXOS" />
          </label>
          <label className="flex w-40 flex-col gap-1 text-xs font-semibold text-muted">
            Software version
            <input value={version} onChange={(e) => setVersion(e.target.value)} className="h-9 w-full border border-border-strong bg-surface px-2.5 text-sm text-fg" />
          </label>
          <label className="flex w-32 flex-col gap-1 text-xs font-semibold text-muted">
            Number of devices
            <input type="number" min={1} value={count} onChange={(e) => setCount(e.target.value)} className="h-9 w-full border border-border-strong bg-surface px-2.5 text-sm text-fg" />
          </label>
          <Button type="submit" variant="primary">Send request</Button>
          {error && <p role="alert" className="w-full text-sm text-fail">{error}</p>}
        </form>
      )}
    </Card>
  )
}
