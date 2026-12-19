import clsx from 'clsx'
import { ChevronsLeft, ChevronsRight, LogOut, Moon, Plus, Sun, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { listAssessments } from '../../api/client'
import type { Assessment } from '../../api/types'
import { useAssessment } from '../../lib/assessment'
import { useAuth } from '../../lib/auth'
import { wizardPath } from '../../lib/journey'
import { useTheme } from '../../lib/theme'
import { BrandIcon, type BrandIconName } from '../icons'
import { AssistantButton } from '../Assistant'
import { ClientSwitcher } from '../ClientSwitcher'
import { GlobalSearch } from '../GlobalSearch'
import { JourneyBanner } from '../JourneyBanner'
import { RunWatcher } from '../RunWatcher'

const RESULT_PAGES = ['/findings', '/devices', '/exposure', '/compliance', '/reports']

type NavEntry = { to: string; label: string; icon: BrandIconName; match?: (path: string) => boolean }
// Assess: start or continue the guided journey. Results: explore and deliver what a run produced.
const nav = (assessmentId: string): { group: string; items: NavEntry[] }[] => [
  {
    group: 'Assess',
    items: [
      { to: '/', label: 'Dashboard', icon: 'chart' },
      { to: '/assessments', label: 'Assessments', icon: 'record' },
      { to: wizardPath(assessmentId), label: 'Assessment steps', icon: 'download', match: (p) => p.startsWith('/assess/') && p !== '/assess/new' },
      { to: '/changes', label: 'Change validation', icon: 'diff' },
    ],
  },
  {
    group: 'Results',
    items: [
      { to: '/findings', label: 'Findings', icon: 'warning' },
      { to: '/priorities', label: 'Priorities', icon: 'target' },
      { to: '/devices', label: 'Devices', icon: 'server' },
      { to: '/network', label: 'Network map', icon: 'map' },
      { to: '/exposure', label: 'Exposure', icon: 'network' },
      { to: '/compliance', label: 'Compliance', icon: 'verify' },
      { to: '/remediation', label: 'Remediation', icon: 'wrench' },
      { to: '/reports', label: 'Reports', icon: 'document' },
    ],
  },
  {
    group: 'Standards',
    items: [
      { to: '/baselines', label: 'Baselines', icon: 'layers' },
      { to: '/checks', label: 'Check builder', icon: 'code' },
      { to: '/frameworks', label: 'Frameworks', icon: 'book' },
      { to: '/platforms', label: 'Platforms', icon: 'chip' },
    ],
  },
  {
    group: 'Automation',
    items: [
      { to: '/collectors', label: 'Collectors', icon: 'plug' },
      { to: '/schedules', label: 'Schedules and alerts', icon: 'clock' },
    ],
  },
]

function Logo({ compact }: { compact?: boolean }) {
  return (
    <Link to="/" className="block py-1" aria-label="ABH2 Offline Network Test Tool, home">
      {compact ? (
        <img src="/brand/ABH2-Compact-white.svg" alt="" width={40} height={10} className="h-auto w-10" />
      ) : (
        <span className="block">
          <img src="/brand/ABH2-Solid-white.svg" alt="" width={140} height={14} className="h-auto w-[140px]" />
          <span className="type-caption mt-2 block text-nav-fg">Offline Network Test</span>
        </span>
      )}
    </Link>
  )
}

function NewAssessment({ compact, onNavigate }: { compact: boolean; onNavigate?: () => void }) {
  const { can } = useAuth()
  const navigate = useNavigate()
  if (!can('auditor')) return null
  return (
    <div className="px-3 pt-4">
      <button
        onClick={() => {
          onNavigate?.()
          navigate('/assess/new')
        }}
        title={compact ? 'New assessment' : undefined}
        className={clsx('type-label flex h-10 w-full items-center gap-2 bg-white text-[#0e0f12] hover:bg-white/90', compact ? 'justify-center' : 'px-3')}
      >
        <Plus size={18} strokeWidth={2.25} aria-hidden />
        {compact ? <span className="sr-only">New assessment</span> : 'New assessment'}
      </button>
    </div>
  )
}

function NavItems({ compact, onNavigate }: { compact: boolean; onNavigate?: () => void }) {
  const { assessmentId } = useAssessment()
  const { pathname } = useLocation()
  const { can } = useAuth()
  const groups = nav(assessmentId)
  if (can('admin'))
    groups.push({
      group: 'Administration',
      items: [
        { to: '/admin/clients', label: 'Clients', icon: 'building' },
        { to: '/admin/users', label: 'Users', icon: 'people' },
        { to: '/admin/sign-in', label: 'Single sign-on', icon: 'key' },
        { to: '/admin/integrations', label: 'Integrations', icon: 'plug' },
        { to: '/admin/updates', label: 'Content updates', icon: 'refresh' },
        { to: '/admin/licence', label: 'Licence', icon: 'verify' },
        { to: '/admin/audit', label: 'Audit log', icon: 'record' },
      ],
    })
  return (
    <nav aria-label="Main" className="flex flex-1 flex-col gap-5 overflow-y-auto px-3 py-4">
      {groups.map((g) => (
        <div key={g.group}>
          {!compact && <div className="type-caption mb-1.5 px-2 text-nav-fg">{g.group}</div>}
          <ul className="space-y-0.5">
            {g.items.map((it) => (
              <li key={it.to}>
                <NavLink
                  to={it.to}
                  end={it.to === '/'}
                  onClick={onNavigate}
                  title={compact ? it.label : undefined}
                  className={({ isActive }) =>
                    clsx(
                      'type-label flex items-center gap-2 px-2 py-2',
                      compact && 'justify-center',
                      (it.match ? it.match(pathname) : isActive) ? 'bg-nav-active text-white shadow-[inset_3px_0_0_var(--nav-accent)]' : 'text-nav-fg hover:bg-nav-active/60 hover:text-white',
                    )
                  }
                >
                  <BrandIcon name={it.icon} size={24} />
                  {compact ? <span className="sr-only">{it.label}</span> : it.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  )
}

function SettingsLink({ compact, onNavigate }: { compact: boolean; onNavigate?: () => void }) {
  const links: { to: string; label: string; icon: BrandIconName }[] = [{ to: '/settings', label: 'Settings', icon: 'settings' }]
  return (
    <div className="space-y-0.5 border-t border-white/10 px-3 py-3">
      {links.map((l) => (
        <NavLink
          key={l.to}
          to={l.to}
          onClick={onNavigate}
          title={compact ? l.label : undefined}
          className={({ isActive }) =>
            clsx('type-label flex items-center gap-2 px-2 py-2', compact && 'justify-center', isActive ? 'bg-nav-active text-white shadow-[inset_3px_0_0_var(--nav-accent)]' : 'text-nav-fg hover:bg-nav-active/60 hover:text-white')
          }
        >
          <BrandIcon name={l.icon} size={24} />
          {compact ? <span className="sr-only">{l.label}</span> : l.label}
        </NavLink>
      ))}
    </div>
  )
}

const ROLE_LABEL = { admin: 'Admin', auditor: 'Auditor', viewer: 'Viewer' } as const

function UserMenu() {
  const { user, logout } = useAuth()
  if (!user) return null
  return (
    <div className="flex items-center gap-1 border-l border-border pl-3">
      <div className="hidden text-right leading-tight md:block">
        <div className="max-w-[160px] truncate text-[13px] font-semibold text-fg" title={user.email}>
          {user.name}
        </div>
        <div className="text-xs text-muted">{ROLE_LABEL[user.role]}</div>
      </div>
      <button onClick={logout} className="p-2 text-muted hover:bg-surface-2 hover:text-fg" aria-label="Sign out" title="Sign out">
        <LogOut size={18} />
      </button>
    </div>
  )
}

function AssessmentSwitcher() {
  const { assessmentId, setAssessmentId } = useAssessment()
  // Reload when the assessment changes, so a newly created one is in the list.
  const [list, setList] = useState<{ loadedFor: string; items: Assessment[] }>()
  const [error, setError] = useState<Error>()
  // Also refresh on page changes, so device counts follow imports and removals.
  const { pathname } = useLocation()
  const navigate = useNavigate()
  useEffect(() => {
    let live = true
    listAssessments()
      .then((items) => live && (setList({ loadedFor: assessmentId, items }), setError(undefined)))
      .catch((e: Error) => live && setError(e))
    return () => {
      live = false
    }
  }, [assessmentId, pathname])
  const data = list?.items
  const current = data?.find((a) => a.id === assessmentId)
  // The saved assessment may have been deleted: fall back to the newest one, using a list fetched for this ID only.
  useEffect(() => {
    if (list && list.loadedFor === assessmentId && list.items.length && !current) setAssessmentId(list.items[0].id)
  }, [list, assessmentId, current, setAssessmentId])
  return (
    <label className="flex min-w-0 items-center gap-2">
      <span className="hidden text-xs font-medium text-muted md:inline">Assessment</span>
      <select
        // Re-created when the list changes, so a just-created assessment shows as selected.
        key={data?.map((x) => x.id).join() ?? 'loading'}
        value={assessmentId}
        onChange={(e) => {
          setAssessmentId(e.target.value)
          // In the wizard, switching assessment opens that assessment's current step.
          if (pathname.startsWith('/assess/')) navigate(wizardPath(e.target.value))
        }}
        className="h-9 max-w-[min(420px,60vw)] min-w-[140px] truncate rounded-md border border-border-strong bg-surface px-2 text-sm font-medium text-fg"
        aria-label="Current assessment"
      >
        {!data && <option value={assessmentId}>{error ? 'Assessments unavailable' : 'Loading…'}</option>}
        {data?.map((a) => (
          <option key={a.id} value={a.id}>
            {a.client} · {a.name}
          </option>
        ))}
      </select>
      {current && (
        <span className="hidden text-xs whitespace-nowrap text-muted lg:inline">
          {current.deviceCount} device{current.deviceCount === 1 ? '' : 's'}
        </span>
      )}
    </label>
  )
}

export function AppShell() {
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('abh2.nav') === 'collapsed')
  const [mobileOpen, setMobileOpen] = useState(false)
  const { dark, toggle } = useTheme()
  const location = useLocation()

  useEffect(() => localStorage.setItem('abh2.nav', collapsed ? 'collapsed' : 'open'), [collapsed])
  useEffect(() => setMobileOpen(false), [location.pathname])
  // Each page starts at the top (the main area scrolls, not the window).
  useEffect(() => {
    // (scrollTo returns a promise in newer browsers, so it must not be the effect's return value)
    document.getElementById('main')?.scrollTo(0, 0)
  }, [location.pathname])
  useEffect(() => {
    if (!mobileOpen) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMobileOpen(false)
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [mobileOpen])

  return (
    <div className="flex h-full">
      <a href="#main" className="sr-only z-50 bg-primary px-3 py-2 text-primary-fg focus:not-sr-only focus:fixed focus:top-2 focus:left-2">
        Skip to content
      </a>

      {/* Desktop sidebar */}
      <aside aria-label="Navigation" className={clsx('hidden shrink-0 flex-col border-r border-white/10 bg-nav lg:flex', collapsed ? 'w-16' : 'w-60')}>
        <div className={clsx('flex h-[72px] items-center border-b border-white/10', collapsed ? 'justify-center' : 'px-5')}>
          <Logo compact={collapsed} />
        </div>
        <NewAssessment compact={collapsed} />
        <NavItems compact={collapsed} />
        <SettingsLink compact={collapsed} />
        <button
          onClick={() => setCollapsed((c) => !c)}
          className="flex items-center justify-center gap-2 border-t border-white/10 py-2.5 text-xs text-nav-fg hover:text-white"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronsRight size={16} /> : <><ChevronsLeft size={16} /> Collapse</>}
        </button>
      </aside>

      {/* Mobile sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/50" onClick={() => setMobileOpen(false)} aria-hidden />
          <aside className="relative flex h-full w-64 flex-col bg-nav" aria-label="Navigation">
            <div className="flex h-[72px] items-center justify-between border-b border-white/10 px-5">
              <Logo />
              <button onClick={() => setMobileOpen(false)} className="rounded p-1 text-nav-fg hover:text-white" aria-label="Close menu" autoFocus>
                <X size={18} />
              </button>
            </div>
            <NewAssessment compact={false} onNavigate={() => setMobileOpen(false)} />
            <NavItems compact={false} onNavigate={() => setMobileOpen(false)} />
            <SettingsLink compact={false} onNavigate={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-border bg-surface px-3 sm:px-5">
          <button onClick={() => setMobileOpen(true)} className="rounded p-1.5 text-muted hover:bg-surface-2 lg:hidden" aria-label="Open menu">
            <BrandIcon name="menu" size={24} />
          </button>
          <div className="flex min-w-0 flex-1 items-center gap-3">
            <ClientSwitcher />
            <AssessmentSwitcher />
          </div>
          <GlobalSearch />
          <AssistantButton />
          <button onClick={toggle} className="rounded-md p-2 text-muted hover:bg-surface-2 hover:text-fg" aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}>
            {dark ? <Sun size={18} /> : <Moon size={18} />}
          </button>
          <UserMenu />
        </header>
        <RunWatcher />
        <main id="main" className="relative flex-1 overflow-y-auto" tabIndex={-1}>
          <div className="mx-auto w-full max-w-[1440px] px-5 py-6 sm:px-8 lg:py-8">
            {RESULT_PAGES.some((p) => location.pathname === p || location.pathname.startsWith(p + '/')) && <JourneyBanner compact />}
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  )
}
