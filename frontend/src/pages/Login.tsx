import { AlertTriangle } from 'lucide-react'
import { useState } from 'react'
import { Button } from '../components/ui'
import { useAuth } from '../lib/auth'

export default function Login({ notice }: { notice?: string }) {
  const { login, completeMfa } = useAuth()
  const [ticket, setTicket] = useState<string>()
  const [code, setCode] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  return (
    <div className="grid min-h-full lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
      <aside className="hidden flex-col justify-between bg-nav p-12 text-white lg:flex">
        <img src="/brand/ABH2-Stack-white.svg" alt="ABH2 Technologies" width={180} height={61} className="h-auto w-[180px]" />
        <div>
          <p className="type-h2 max-w-md">See threats. Control access.</p>
          <p className="mt-4 max-w-md text-base leading-relaxed text-nav-fg">Audit router, switch, firewall and wireless configurations offline. Nothing leaves this network.</p>
          <div className="mt-8 flex max-w-md gap-1" aria-hidden>
            <span className="h-1 flex-1 bg-white" />
            <span className="h-1 w-12 bg-nav-accent" />
          </div>
        </div>
      </aside>

      <main className="flex items-center justify-center bg-surface px-5 py-12 sm:px-8">
        <div className="w-full max-w-sm">
          <img src="/brand/ABH2-Stack-full-colour.svg" alt="ABH2 Technologies" width={140} height={47} className="mb-10 h-auto w-[140px] dark:hidden lg:hidden" />
          <img src="/brand/ABH2-Stack-white.svg" alt="ABH2 Technologies" width={140} height={47} className="mb-10 hidden h-auto w-[140px] dark:block lg:hidden dark:lg:hidden" />
          <h1 className="type-h2 text-fg">Sign in</h1>
          <p className="mt-2 text-sm text-muted">Offline Network Test Tool</p>

          {(error || notice) && (
            <div role="alert" className="mt-6 flex gap-2 border border-fail/40 bg-fail-soft px-3 py-2.5 text-sm text-fg">
              <AlertTriangle size={16} className="mt-0.5 shrink-0 text-fail" aria-hidden />
              {error ?? notice}
            </div>
          )}

          {ticket ? (
            <form
              className="mt-6 space-y-4"
              onSubmit={async (e) => {
                e.preventDefault()
                setBusy(true)
                setError(undefined)
                try {
                  await completeMfa(ticket, code)
                } catch (x) {
                  setError((x as Error).message)
                  setCode('')
                  if ((x as Error).message.includes('expired')) setTicket(undefined)
                } finally {
                  setBusy(false)
                }
              }}
            >
              <p className="text-sm text-fg">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
              <label className="type-label flex flex-col gap-1.5 text-fg">
                Code
                <input inputMode="numeric" autoComplete="one-time-code" required autoFocus value={code} onChange={(e) => setCode(e.target.value)} className="h-10 border border-border-strong bg-surface px-3 font-mono text-base tracking-widest text-fg" />
              </label>
              <Button type="submit" variant="primary" className="w-full" disabled={busy}>
                {busy ? 'Checking…' : 'Verify and sign in'}
              </Button>
              <button type="button" className="text-sm text-muted underline" onClick={() => (setTicket(undefined), setPassword(''), setCode(''))}>
                Use a different account
              </button>
            </form>
          ) : (
          <form
            className="mt-6 space-y-4"
            onSubmit={async (e) => {
              e.preventDefault()
              setBusy(true)
              setError(undefined)
              try {
                const t = await login(email, password)
                if (t) setTicket(t)
              } catch (x) {
                setError((x as Error).message)
                setPassword('')
              } finally {
                setBusy(false)
              }
            }}
          >
            <label className="type-label flex flex-col gap-1.5 text-fg">
              Email or directory username
              <input type="text" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} className="h-10 border border-border-strong bg-surface px-3 text-sm font-normal text-fg" />
            </label>
            <label className="type-label flex flex-col gap-1.5 text-fg">
              Password
              <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} className="h-10 border border-border-strong bg-surface px-3 text-sm font-normal text-fg" />
            </label>
            <Button type="submit" variant="primary" className="w-full" disabled={busy}>
              {busy ? 'Signing in…' : 'Sign in'}
            </Button>
          </form>
          )}
          <p className="mt-8 text-xs text-muted">Accounts are managed by your ABH2 administrator.</p>
        </div>
      </main>
    </div>
  )
}
