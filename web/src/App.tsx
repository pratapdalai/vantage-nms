import { useCallback, useEffect, useState } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { api, ApiError, REPAIR_ONLY, type User } from './lib/api'
import { Shell } from './components/Shell'
import { Spinner } from './components/Primitives'
import { LoginPage } from './pages/Login'
import { DashboardPage } from './pages/Dashboard'
import { DevicesPage } from './pages/Devices'
import { DeviceDetailPage } from './pages/DeviceDetail'
import { TopologyPage } from './pages/Topology'
import { AlertsPage } from './pages/Alerts'
import { IncidentsPage } from './pages/Incidents'
import { IncidentDetailPage } from './pages/IncidentDetail'
import { RulesPage } from './pages/Rules'
import { MaintenancePage } from './pages/Maintenance'
import { DiscoveryPage } from './pages/Discovery'
import { EventsPage } from './pages/Events'
import { ConfigurationPage } from './pages/Configuration'
import { ChangesPage } from './pages/Changes'
import { ChangeJobPage } from './pages/ChangeJob'
import { CompliancePage } from './pages/Compliance'
import { CompliancePolicyPage } from './pages/CompliancePolicy'
import { NotificationsPage } from './pages/Notifications'
import { TrafficPage } from './pages/Traffic'
import { PathTracePage } from './pages/PathTrace'
import { SettingsPage } from './pages/Settings'
import { ReportsPage } from './pages/Reports'
import { ReportRunPage } from './pages/ReportRun'
import { SLAPage } from './pages/SLA'
import { SLAObjectivePage } from './pages/SLAObjective'
import { AuditPage } from './pages/Audit'
import { UsersPage } from './pages/Users'
import { ServersPage } from './pages/Servers'
import { SignOnPage } from './pages/SignOn'

type Theme = 'dark' | 'light'

export function App() {
  const [user, setUser] = useState<User | null>(null)
  const [checking, setChecking] = useState(true)
  const [openAlerts, setOpenAlerts] = useState(0)
  const [criticalAlerts, setCriticalAlerts] = useState(0)
  const [openIncidents, setOpenIncidents] = useState(0)
  const [trouble, setTrouble] = useState<string[]>([])
  const [theme, setTheme] = useState<Theme>(
    () => (localStorage.getItem('vantage-theme') as Theme) ?? 'dark',
  )

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('vantage-theme', theme)
  }, [theme])

  useEffect(() => {
    api.me()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setChecking(false))
  }, [])

  useEffect(() => {
    const again = () => { api.me().then(setUser).catch(() => setUser(null)) }
    window.addEventListener(REPAIR_ONLY, again)
    return () => window.removeEventListener(REPAIR_ONLY, again)
  }, [])
  // Everything but the one page is refused to such a session, so nothing else is asked for.
  const limited = Boolean(user?.repair)

  // The sidebar alert count is the one number that must stay live everywhere, so it
  // is polled at the shell level rather than by each page.
  //
  // It counts unsuppressed alerts only. A badge that said "9" while the product was
  // busy explaining that only one device is broken would undo the whole point of
  // suppression — the number next to the word "Alerts" has to mean "things asking
  // for you".
  const refreshAlertCount = useCallback(() => {
    if (!user || limited) return
    api.alerts({ state: 'open', suppressed: false, limit: 200 })
      .then((r) => {
        setOpenAlerts(r.total)
        setCriticalAlerts(r.alerts.filter((a) => a.severity === 'critical').length)
      })
      .catch((e) => {
        if (e instanceof ApiError && e.status === 401) setUser(null)
      })
  }, [user, limited])

  useEffect(() => {
    if (!user || limited) return
    refreshAlertCount()
    const t = setInterval(refreshAlertCount, 20_000)
    return () => clearInterval(t)
  }, [user, limited, refreshAlertCount])

  // The companion to the alert badge, and the reason it is safe for that badge to stay
  // low. Suppression moves work off the Alerts count; if nothing moved it onto a count
  // of its own, a quiet sidebar would be indistinguishable from a quiet network.
  useEffect(() => {
    if (!user || limited) return
    const poll = () => api.incidents('open')
      .then((r) => setOpenIncidents(r.total))
      .catch(() => {})
    poll()
    const t = setInterval(poll, 20_000)
    return () => clearInterval(t)
  }, [user, limited])

  // What is wrong with the servers themselves has to be seen on whatever page is open: a
  // monitoring product that is limping looks like one that has nothing to report.
  useEffect(() => {
    if (!user || limited) return
    const poll = () => api.nodes()
      .then((r) => setTrouble(r.problems.filter((p) => p.level === 'error').map((p) => p.text)))
      .catch(() => {})
    poll()
    const t = setInterval(poll, 20_000)
    return () => clearInterval(t)
  }, [user, limited])

  const logout = async () => {
    try {
      await api.logout()
    } finally {
      setUser(null)
    }
  }

  if (checking) {
    return <div style={{ display: 'grid', placeItems: 'center', minHeight: '100vh' }}><Spinner /></div>
  }

  if (!user) {
    return <LoginPage onAuthenticated={setUser} />
  }

  if (limited) {
    return (
      <div className="main">
        <header className="topbar">
          <h1>Vantage</h1>
          <div className="topbar-actions">
            <span style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{user.email}</span>
            <button className="btn btn-sm" onClick={logout}>Sign out</button>
          </div>
        </header>
        <main className="content"><SignOnPage me={user} /></main>
      </div>
    )
  }

  return (
    <Shell
      user={user}
      openAlerts={openAlerts}
      criticalAlerts={criticalAlerts}
      openIncidents={openIncidents}
      trouble={trouble}
      onLogout={logout}
      onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
      theme={theme}
    >
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/alerts" element={<AlertsPage onChange={refreshAlertCount} />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:id" element={<IncidentDetailPage />} />
        <Route path="/topology" element={<TopologyPage />} />
        <Route path="/devices" element={<DevicesPage />} />
        <Route path="/devices/:id" element={<DeviceDetailPage user={user} />} />
        <Route path="/events" element={<EventsPage />} />
        <Route path="/traffic" element={<TrafficPage user={user} />} />
        <Route path="/path-trace" element={<PathTracePage />} />
        <Route path="/discovery" element={<DiscoveryPage />} />
        <Route path="/configuration" element={<ConfigurationPage user={user} />} />
        <Route path="/changes" element={<ChangesPage user={user} />} />
        <Route path="/changes/:id" element={<ChangeJobPage user={user} />} />
        <Route path="/compliance" element={<CompliancePage user={user} />} />
        <Route path="/compliance/:id" element={<CompliancePolicyPage user={user} />} />
        <Route path="/notifications" element={<NotificationsPage user={user} />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/maintenance" element={<MaintenancePage />} />
        <Route path="/reports" element={<ReportsPage user={user} />} />
        <Route path="/reports/runs/:id" element={<ReportRunPage user={user} />} />
        <Route path="/sla" element={<SLAPage user={user} />} />
        <Route path="/sla/:id" element={<SLAObjectivePage user={user} />} />
        <Route path="/accounts" element={<UsersPage me={user} />} />
        <Route path="/sign-on" element={<SignOnPage me={user} />} />
        <Route path="/audit" element={<AuditPage user={user} />} />
        <Route path="/servers" element={<ServersPage />} />
        <Route path="/settings" element={<SettingsPage user={user} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Shell>
  )
}
