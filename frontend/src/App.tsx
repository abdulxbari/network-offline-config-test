import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AppShell } from './components/layout/AppShell'
import { Button, EmptyState } from './components/ui'
import { AssessmentProvider } from './lib/assessment'
import { AuthProvider, useAuth } from './lib/auth'
import Audit from './pages/admin/Audit'
import UsersPage from './pages/admin/Users'
import Assessments from './pages/Assessments'
import Compliance from './pages/Compliance'
import Dashboard from './pages/Dashboard'
import DeviceDetail from './pages/DeviceDetail'
import Devices from './pages/Devices'
import Exposure from './pages/Exposure'
import Findings from './pages/Findings'
import Login from './pages/Login'
import NotFound from './pages/NotFound'
import Reports from './pages/Reports'
import SettingsPage from './pages/Settings'
import NetworkMap from './pages/NetworkMap'
import ChangeValidation from './pages/ChangeValidation'
import Baselines from './pages/Baselines'
import CheckBuilder from './pages/CheckBuilder'
import Frameworks from './pages/Frameworks'
import Platforms from './pages/Platforms'
import Priorities from './pages/Priorities'
import Remediation from './pages/Remediation'
import Schedules from './pages/Schedules'
import AssistantPage from './pages/Assistant'
import Collectors from './pages/Collectors'
import Clients from './pages/admin/Clients'
import Integrations from './pages/admin/Integrations'
import SignIn from './pages/admin/SignIn'
import Updates from './pages/admin/Updates'
import Licence from './pages/admin/Licence'
import { TwoFactor } from './components/TwoFactor'
import Wizard from './pages/wizard/Wizard'
import { useAssessment } from './lib/assessment'
import { wizardPath } from './lib/journey'

function Gate() {
  const { state, retry } = useAuth()
  if (state.status === 'loading') return <div className="h-full bg-bg" role="status" aria-label="Loading" />
  if (state.status === 'unreachable')
    return (
      <div className="grid h-full place-items-center bg-bg">
        <EmptyState title="Can't reach the ABH2 server" body={state.message} action={<Button onClick={retry}>Try again</Button>} />
      </div>
    )
  if (state.status === 'signed_out') return <Login notice={state.reason} />
  if (state.user.mfaSetupRequired) return <MfaRequired />
  return (
    <AssessmentProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<AppShell />}>
            <Route index element={<Dashboard />} />
            <Route path="assessments" element={<Assessments />} />
            <Route path="assess/new" element={<Wizard />} />
            <Route path="assess/:assessmentId" element={<Wizard />} />
            <Route path="assess/:assessmentId/:step" element={<Wizard />} />
            <Route path="import" element={<ToUpload />} />
            <Route path="devices" element={<Devices />} />
            <Route path="devices/:deviceId" element={<DeviceDetail />} />
            <Route path="findings" element={<Findings />} />
            <Route path="exposure" element={<Exposure />} />
            <Route path="compliance" element={<Compliance />} />
            <Route path="reports" element={<Reports />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="admin/users" element={<UsersPage />} />
            <Route path="admin/audit" element={<Audit />} />
            <Route path="network" element={<NetworkMap />} />
            <Route path="changes" element={<ChangeValidation />} />
            <Route path="baselines" element={<Baselines />} />
            <Route path="checks" element={<CheckBuilder />} />
            <Route path="frameworks" element={<Frameworks />} />
            <Route path="platforms" element={<Platforms />} />
            <Route path="priorities" element={<Priorities />} />
            <Route path="remediation" element={<Remediation />} />
            <Route path="schedules" element={<Schedules />} />
            <Route path="assistant" element={<AssistantPage />} />
            <Route path="collectors" element={<Collectors />} />
            <Route path="admin/clients" element={<Clients />} />
            <Route path="admin/integrations" element={<Integrations />} />
            <Route path="admin/sign-in" element={<SignIn />} />
            <Route path="admin/updates" element={<Updates />} />
            <Route path="admin/licence" element={<Licence />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AssessmentProvider>
  )
}

/** The old Import page is now the wizard's upload step. */
function ToUpload() {
  const { assessmentId } = useAssessment()
  return <Navigate to={wizardPath(assessmentId, 'upload')} replace />
}

/** Organisation policy: an admin sets up two-factor sign-in before anything else. */
function MfaRequired() {
  const { logout } = useAuth()
  return (
    <div className="grid min-h-full place-items-center bg-bg px-5 py-12">
      <div className="w-full max-w-md border border-border bg-surface p-6">
        <h1 className="type-h2 text-fg">Set up two-factor sign-in</h1>
        <p className="mt-2 mb-5 text-sm text-muted">Your organisation requires two-factor sign-in for administrators. Set it up to continue.</p>
        <TwoFactor />
        <button className="mt-6 text-sm text-muted underline" onClick={logout}>Sign out</button>
      </div>
    </div>
  )
}

export default function App() {
  return (
    <AuthProvider>
      <Gate />
    </AuthProvider>
  )
}
