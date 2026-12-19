import { Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Button, Card, CodeBlock, PageHeader, TableBox, td, th } from '../../components/ui'
import { CopyField, Field, LocalNotice, Note, Toggle, inputCls, labelCls } from '../../components/formParts'
import { PreviewBanner } from '../../preview/PreviewBanner'

type Provider = 'entra' | 'okta' | 'adfs' | 'keycloak' | 'saml' | 'oidc'
const PROVIDERS: { id: Provider; label: string; protocol: 'saml' | 'oidc' }[] = [
  { id: 'entra', label: 'Microsoft Entra ID', protocol: 'oidc' },
  { id: 'okta', label: 'Okta', protocol: 'saml' },
  { id: 'adfs', label: 'AD FS', protocol: 'saml' },
  { id: 'keycloak', label: 'Keycloak', protocol: 'oidc' },
  { id: 'saml', label: 'Other SAML 2.0', protocol: 'saml' },
  { id: 'oidc', label: 'Other OpenID Connect', protocol: 'oidc' },
]

const BASE = 'https://abh2.example.internal'
type Role = 'admin' | 'auditor' | 'viewer'

const SP_METADATA = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${BASE}/saml/metadata">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" AuthnRequestsSigned="true" WantAssertionsSigned="true">
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${BASE}/saml/acs" index="0"/>
  </SPSSODescriptor>
</EntityDescriptor>`

export default function SignIn() {
  const [provider, setProvider] = useState<Provider>('entra')
  const p = PROVIDERS.find((x) => x.id === provider) ?? PROVIDERS[0]
  const [protocol, setProtocol] = useState<'saml' | 'oidc'>(p.protocol)
  const [showMeta, setShowMeta] = useState(false)
  const [idpMode, setIdpMode] = useState<'file' | 'manual'>('file')
  const [idpFile, setIdpFile] = useState('')
  const [groups, setGroups] = useState<{ group: string; role: Role }[]>([
    { group: 'SG-NetSec-Admins', role: 'admin' },
    { group: 'SG-NetSec-Auditors', role: 'auditor' },
    { group: 'SG-IT-Readonly', role: 'viewer' },
  ])
  const [jit, setJit] = useState(true)
  const [requireSso, setRequireSso] = useState(false)
  const [notice, setNotice] = useState<string>()

  return (
    <>
      <PageHeader title="Single sign-on" description="Let people sign in with your organisation's identity provider using SAML 2.0 or OpenID Connect." />
      <PreviewBanner feature="Single sign-on" />
      <div className="grid gap-4">
        <Card title="Identity provider">
          <div className="space-y-5">
            <fieldset>
              <legend className="mb-2 text-xs font-medium text-muted">Provider</legend>
              <div className="grid gap-2 sm:grid-cols-3">
                {PROVIDERS.map((x) => (
                  <label key={x.id} className={`flex cursor-pointer items-center gap-2 border p-2.5 text-sm ${provider === x.id ? 'border-fg bg-surface-2' : 'border-border'}`}>
                    <input type="radio" name="idp" checked={provider === x.id} onChange={() => (setProvider(x.id), setProtocol(x.protocol))} className="accent-[var(--fg)]" />
                    {x.label}
                  </label>
                ))}
              </div>
            </fieldset>
            {(provider === 'entra' || provider === 'keycloak' || provider === 'okta') && (
              <fieldset className="flex flex-wrap items-center gap-4 text-sm text-fg">
                <legend className="mb-1 w-full text-xs font-medium text-muted">Protocol</legend>
                {(['oidc', 'saml'] as const).map((pr) => (
                  <label key={pr} className="flex items-center gap-2">
                    <input type="radio" name="proto" checked={protocol === pr} onChange={() => setProtocol(pr)} className="accent-[var(--fg)]" />
                    {pr === 'oidc' ? 'OpenID Connect' : 'SAML 2.0'}
                  </label>
                ))}
              </fieldset>
            )}

            {protocol === 'saml' ? (
              <div className="grid gap-6 lg:grid-cols-2">
                <section className="space-y-3">
                  <h3 className="type-h4 text-fg">Give these to your identity provider</h3>
                  <CopyField label="Entity ID (audience)" value={`${BASE}/saml/metadata`} />
                  <CopyField label="Assertion consumer service (ACS) URL" value={`${BASE}/saml/acs`} />
                  <Button size="sm" onClick={() => setShowMeta((v) => !v)} aria-expanded={showMeta}>
                    {showMeta ? 'Hide' : 'Show'} our SP metadata
                  </Button>
                  {showMeta && <CodeBlock label="abh2-sp-metadata.xml (preview)" code={SP_METADATA} />}
                </section>
                <section className="space-y-3">
                  <h3 className="type-h4 text-fg">Details from your identity provider</h3>
                  <div className="flex gap-4 text-sm text-fg" role="radiogroup" aria-label="How to enter identity provider details">
                    <label className="flex items-center gap-2">
                      <input type="radio" name="idpmode" checked={idpMode === 'file'} onChange={() => setIdpMode('file')} className="accent-[var(--fg)]" /> Upload metadata XML
                    </label>
                    <label className="flex items-center gap-2">
                      <input type="radio" name="idpmode" checked={idpMode === 'manual'} onChange={() => setIdpMode('manual')} className="accent-[var(--fg)]" /> Enter manually
                    </label>
                  </div>
                  {idpMode === 'file' ? (
                    <label className={labelCls}>
                      Identity provider metadata (.xml)
                      <input type="file" accept=".xml" onChange={(e) => setIdpFile(e.target.files?.[0]?.name ?? '')} className="text-sm text-fg file:mr-3 file:border file:border-border-strong file:bg-surface file:px-3 file:py-1.5 file:text-sm file:text-fg" />
                      {idpFile && <span className="font-normal text-ok">Read {idpFile}: sign-on URL and signing certificate found (preview).</span>}
                    </label>
                  ) : (
                    <>
                      <Field label="Single sign-on URL" mono placeholder="https://idp.example.internal/saml/sso" />
                      <label className={labelCls}>
                        Signing certificate (PEM)
                        <textarea rows={4} placeholder="-----BEGIN CERTIFICATE-----" className={`${inputCls} h-auto py-2 font-mono text-xs`} />
                      </label>
                    </>
                  )}
                </section>
              </div>
            ) : (
              <div className="grid gap-6 lg:grid-cols-2">
                <section className="space-y-3">
                  <h3 className="type-h4 text-fg">Details from your identity provider</h3>
                  <Field label="Issuer URL" mono placeholder={provider === 'entra' ? 'https://login.microsoftonline.com/<tenant-id>/v2.0' : 'https://sso.example.internal/realms/netsec'} />
                  <Field label="Client ID" mono />
                  <Field label="Client secret" type="password" autoComplete="off" hint="Stored encrypted and never shown again." />
                </section>
                <section className="space-y-3">
                  <h3 className="type-h4 text-fg">Give this to your identity provider</h3>
                  <CopyField label="Redirect URI" value={`${BASE}/oidc/callback`} />
                  <p className="text-xs text-muted">Scopes requested: openid, profile, email, and groups (to map roles).</p>
                </section>
              </div>
            )}
          </div>
        </Card>

        <Card title="Group to role mapping" bodyClassName="p-0">
          <p className="border-b border-border px-4 py-3 text-sm text-muted">
            People get the highest role of any group they belong to. People in none of these groups can't sign in.
          </p>
          <TableBox label="Group to role mapping">
            <thead className="bg-surface-2/60">
              <tr>
                <th scope="col" className={th}>Group name or ID from the identity provider</th>
                <th scope="col" className={th}>Role</th>
                <th scope="col" className={th}>
                  <span className="sr-only">Remove</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {groups.map((g, i) => (
                <tr key={i}>
                  <td className={td}>
                    <input aria-label="Group" value={g.group} onChange={(e) => setGroups(groups.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)))} className={`${inputCls} w-full font-mono`} />
                  </td>
                  <td className={td}>
                    <select aria-label={`Role for ${g.group || 'group'}`} value={g.role} onChange={(e) => setGroups(groups.map((x, j) => (j === i ? { ...x, role: e.target.value as Role } : x)))} className="h-9 border border-border-strong bg-surface px-2 text-sm text-fg">
                      <option value="admin">Admin</option>
                      <option value="auditor">Auditor</option>
                      <option value="viewer">Viewer</option>
                    </select>
                  </td>
                  <td className={`${td} text-right`}>
                    <Button size="sm" variant="ghost" aria-label={`Remove ${g.group || 'group'}`} onClick={() => setGroups(groups.filter((_, j) => j !== i))}>
                      <Trash2 size={14} aria-hidden />
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableBox>
          <div className="border-t border-border p-3">
            <Button size="sm" onClick={() => setGroups([...groups, { group: '', role: 'viewer' }])}>
              <Plus size={14} aria-hidden /> Add group
            </Button>
          </div>
        </Card>

        <Card title="Options">
          <div className="space-y-4">
            <Toggle label="Create users on first sign-in" hint="A matching account is created with the mapped role. Otherwise an admin must add each user first." checked={jit} onChange={setJit} />
            <Toggle
              label="Require single sign-on for everyone"
              hint="Password sign-in is turned off except for one local break-glass admin, kept for when the identity provider is unavailable."
              checked={requireSso}
              onChange={setRequireSso}
            />
            {requireSso && <Note>Keep the break-glass admin's password and two-factor recovery codes somewhere safe, such as a sealed envelope or password vault.</Note>}
            <p className="text-xs text-muted">
              Directory (LDAP) sign-in and two-factor settings stay in{' '}
              <Link to="/settings" className="link">
                Settings
              </Link>
              .
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <Button size="sm" onClick={() => setNotice(`Test sign-in with ${p.label} succeeded (preview). Groups received: SG-NetSec-Auditors → Auditor.`)}>
                Test sign-in
              </Button>
              <Button size="sm" variant="primary" onClick={() => setNotice('Saved (preview only).')}>
                Save
              </Button>
              <LocalNotice text={notice} />
            </div>
          </div>
        </Card>
      </div>
    </>
  )
}
