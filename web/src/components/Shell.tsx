import { Link, NavLink, useLocation } from 'react-router-dom'
import { useEffect, useState, type ReactNode } from 'react'
import type { User } from '../lib/api'
import { Banner } from './Primitives'

type NavItem = {
  to: string
  label: string
  glyph: string
  end?: boolean
  adminOnly?: boolean
}

const nav: { group: string; items: NavItem[] }[] = [
  { group: 'Monitor', items: [
    { to: '/', label: 'Dashboard', glyph: '▦', end: true },
    { to: '/incidents', label: 'Incidents', glyph: '◉' },
    { to: '/alerts', label: 'Alerts', glyph: '⚠' },
    { to: '/topology', label: 'Topology', glyph: '◈' },
    { to: '/devices', label: 'Devices', glyph: '▤' },
  ]},
  { group: 'Diagnose', items: [
    // First, because "what is filling this link" is the question that follows most often
    // on "this link is full".
    { to: '/traffic', label: 'Traffic', glyph: '⇄' },
    { to: '/events', label: 'Events', glyph: '⚡' },
    { to: '/path-trace', label: 'Path trace', glyph: '↝' },
    // Under Diagnose rather than Configure, because the question a report answers --
    // "how did last month actually go" -- is asked in the same sitting as "what is
    // broken now", by the same person, and usually because somebody upstairs asked.
    { to: '/reports', label: 'Reports', glyph: '▥' },
    // Beside Reports, because they are built from the same measurement -- but its own
    // entry, because they answer different questions. A report says what last month was;
    // an objective says whether this month is going wrong while there is still time to
    // act on the answer, and burying that under a reporting tab would make the one
    // forward-looking page in the product the hardest to find.
    { to: '/sla', label: 'Service levels', glyph: '◫' },
  ]},
  { group: 'Configure', items: [
    { to: '/discovery', label: 'Discovery', glyph: '◎' },
    { to: '/configuration', label: 'Configuration', glyph: '❏' },
    // Directly under Configuration, because it is the same subject read the other way
    // round: that page says what a device holds, this one changes it. Kept as its own
    // entry rather than a tab there, since everything else in this product reads and
    // this is the one place that writes.
    { to: '/changes', label: 'Change', glyph: '✎' },
    // Third of the same three: what a device holds, changing it, and whether what it
    // holds is what somebody decided it should.
    { to: '/compliance', label: 'Compliance', glyph: '§' },
    { to: '/rules', label: 'Alert rules', glyph: '☰' },
    // Beside the alert rules rather than under Settings: a route is the same kind of
    // judgement as a rule -- what is worth telling somebody about -- and the two are
    // tuned in the same sitting.
    { to: '/notifications', label: 'Notifications', glyph: '✉' },
    { to: '/maintenance', label: 'Maintenance', glyph: '⚒' },
    // The trail names who signed in and who stopped the product reporting, so it is
    // admin-only -- and hidden here as well as refused by the API, because a nav entry
    // that always answers 403 teaches people the product is broken.
    { to: '/accounts', label: 'Accounts', glyph: '⚇', adminOnly: true },
    { to: '/sign-on', label: 'Single sign-on', glyph: '⚿', adminOnly: true },
    { to: '/audit', label: 'Audit log', glyph: '◷', adminOnly: true },
    { to: '/servers', label: 'Servers', glyph: '▤' },
    { to: '/settings', label: 'Settings', glyph: '⚙' },
  ]},
]

export function Shell({
  user, openAlerts, criticalAlerts, openIncidents, trouble, onLogout, onToggleTheme, theme, children,
}: {
  user: User
  openAlerts: number
  criticalAlerts: number
  openIncidents: number
  trouble: string[]
  onLogout: () => void
  onToggleTheme: () => void
  theme: 'dark' | 'light'
  children: ReactNode
}) {
  const loc = useLocation()
  // Only a narrow window has a button for this. A page that was chosen closes the menu, or it
  // would lie on top of what was asked for.
  const [menuOpen, setMenuOpen] = useState(false)
  useEffect(() => setMenuOpen(false), [loc.pathname])
  const title =
    nav.flatMap((g) => g.items).find((i) =>
      i.end ? loc.pathname === i.to : loc.pathname.startsWith(i.to),
    )?.label ?? 'Vantage'

  return (
    <div className="shell">
      <aside className={`sidebar${menuOpen ? ' open' : ''}`} id="menu">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">V</div>
          <div>
            <div className="brand-name">Vantage</div>
            <div className="brand-sub">Network operations</div>
          </div>
        </div>

        <nav className="nav">
          {nav.map((group) => (
            <div key={group.group}>
              <div className="nav-group-label">{group.group}</div>
              {group.items
                .filter((item) => !item.adminOnly || user.role === 'admin')
                .map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
                >
                  <span aria-hidden="true" style={{ width: 15, display: 'inline-block' }}>{item.glyph}</span>
                  {item.label}
                  {item.to === '/alerts' && openAlerts > 0 && (
                    <span className={`count${criticalAlerts > 0 ? ' critical' : ''}`}>{openAlerts}</span>
                  )}
                  {item.to === '/incidents' && openIncidents > 0 && (
                    <span className="count critical">{openIncidents}</span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div style={{ color: 'var(--text-secondary)', fontWeight: 600 }}>{user.email}</div>
          <div style={{ marginTop: 2, textTransform: 'capitalize' }}>{user.role}</div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button
            className="btn btn-sm menu-btn" aria-label="Menu" aria-expanded={menuOpen} aria-controls="menu"
            onClick={() => setMenuOpen((o) => !o)}
          >
            ☰
          </button>
          <h1>{title}</h1>
          <div className="topbar-actions">
            <button
              className="btn btn-sm"
              onClick={onToggleTheme}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            >
              {theme === 'dark' ? '☀' : '☾'}
            </button>
            <button className="btn btn-sm" onClick={onLogout}>Sign out</button>
          </div>
        </header>
        <main className="content">
          {trouble.length > 0 && !loc.pathname.startsWith('/servers') && (
            <div style={{ marginBottom: 16 }}>
              <Banner tone="error">
                {trouble[0]}{trouble.length > 1 && ` And ${trouble.length - 1} more.`}{' '}
                <Link to="/servers">See the servers</Link>
              </Banner>
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  )
}
