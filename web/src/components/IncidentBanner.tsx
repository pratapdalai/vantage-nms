import { Link } from 'react-router-dom'
import { COLLECTOR_SCOPE_TITLE, type Incident } from '../lib/api'
import { SeverityBadge } from './Status'
import { formatRelative } from '../lib/format'

// IncidentBanner is the one place an estate-wide failure is visible. The alerts it
// collapsed are deliberately absent from "Needs attention", and on the dashboard a
// device that pings but cannot be polled still counts as up — so without this, the
// screen an operator lands on during a total loss of visibility reads "nothing is
// failing". It always offers the way through to the withheld alerts, because a
// correlation claim nobody can inspect is indistinguishable from a bug.
export function IncidentBanner({
  incident, onSeeWithheld,
}: {
  incident: Incident
  /** Omit on pages that are not the alert list; the banner links there instead. */
  onSeeWithheld?: () => void
}) {
  const collectorScope = incident.title === COLLECTOR_SCOPE_TITLE
  const unseen = incident.enrichment?.unseen_devices
  const monitored = incident.enrichment?.monitored_devices
  return (
    <div className="incident-banner" role="alert">
      <div className="incident-head">
        <SeverityBadge severity={incident.severity} />
        <strong>{incident.title}</strong>
        <span className="incident-since">started {formatRelative(incident.starts_at)}</span>
      </div>

      <p className="incident-body">
        {collectorScope ? (
          <>
            Many devices stopped answering this collector at once, and no single device
            failure upstream of them explains it. The more likely cause is on this side:
            the collector&apos;s own path, its credentials, or a management ACL. The
            alternative — that the estate really did fail all at once — is possible, so
            this is raised as one critical incident rather than silently dropped.
          </>
        ) : (
          <>One fault, with the alerts it caused collapsed into it.</>
        )}
      </p>

      <div className="incident-foot">
        <span>
          <strong>{incident.suppressed_count}</strong> alert
          {incident.suppressed_count === 1 ? '' : 's'} withheld
          {unseen !== undefined && monitored !== undefined && (
            <> · <strong>{unseen}</strong> of {monitored} devices unseen</>
          )}
        </span>
        <Link className="btn btn-sm btn-primary" to={`/incidents/${incident.id}`}>
          See the evidence
        </Link>
        {onSeeWithheld ? (
          <button className="btn btn-sm" onClick={onSeeWithheld}>Show the withheld alerts</button>
        ) : (
          <Link className="btn btn-sm" to="/alerts">Show the withheld alerts</Link>
        )}
        {collectorScope && !incident.root_cause_device_id && (
          <span className="incident-note">No device is blamed — that is the claim.</span>
        )}
      </div>
    </div>
  )
}
