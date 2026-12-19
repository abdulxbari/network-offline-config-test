import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { ApiError, getMe, login as apiLogin, logout as apiLogout, UNAUTHORIZED_EVENT, verifyMfa } from '../api/client'
import type { Role, User } from '../api/types'

type State = { status: 'loading' } | { status: 'signed_out'; reason?: string } | { status: 'signed_in'; user: User } | { status: 'unreachable'; message: string }

interface Ctx {
  state: State
  user: User | null
  /** Resolves to a ticket when a second factor is needed. */
  login: (email: string, password: string) => Promise<string | undefined>
  completeMfa: (ticket: string, code: string) => Promise<void>
  refresh: () => Promise<void>
  logout: () => Promise<void>
  retry: () => void
  can: (minimum: Role) => boolean
}

const AuthContext = createContext<Ctx | null>(null)
const RANK: Record<Role, number> = { viewer: 0, auditor: 1, admin: 2 }

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<State>({ status: 'loading' })

  const check = useCallback(() => {
    setState({ status: 'loading' })
    getMe()
      .then((user) => setState({ status: 'signed_in', user }))
      .catch((e: ApiError) => setState(e.status === 401 ? { status: 'signed_out' } : { status: 'unreachable', message: e.message }))
  }, [])

  useEffect(check, [check])
  useEffect(() => {
    const onExpired = () => setState((s) => (s.status === 'signed_in' ? { status: 'signed_out', reason: 'Your session has ended. Sign in again.' } : s))
    window.addEventListener(UNAUTHORIZED_EVENT, onExpired)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onExpired)
  }, [])

  const user = state.status === 'signed_in' ? state.user : null
  const value: Ctx = {
    state,
    user,
    login: async (email, password) => {
      const r = await apiLogin(email, password)
      if ('mfaRequired' in r) return r.ticket
      // The policy check (two-factor required) comes from /me.
      setState({ status: 'signed_in', user: await getMe() })
      return undefined
    },
    completeMfa: async (ticket, code) => {
      await verifyMfa(ticket, code)
      setState({ status: 'signed_in', user: await getMe() })
    },
    refresh: async () => setState({ status: 'signed_in', user: await getMe() }),
    logout: async () => {
      await apiLogout().catch(() => undefined)
      setState({ status: 'signed_out' })
    },
    retry: check,
    can: (minimum) => !!user && RANK[user.role] >= RANK[minimum],
  }
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const c = useContext(AuthContext)
  if (!c) throw new Error('useAuth must be inside AuthProvider')
  return c
}
