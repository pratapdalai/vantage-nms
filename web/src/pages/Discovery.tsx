import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type Credential, type DiscoveryJob } from '../lib/api'
import { Banner, Card, Empty, Field, Spinner } from '../components/Primitives'
import { formatDateTime, formatRelative } from '../lib/format'

const STATE_TONE: Record<DiscoveryJob['state'], string> = {
  pending: 'var(--text-secondary)',
  running: 'var(--accent)',
  completed: 'var(--good)',
  failed: 'var(--critical)',
  cancelled: 'var(--text-tertiary)',
}

export function DiscoveryPage() {
  const [jobs, setJobs] = useState<DiscoveryJob[]>([])
  const [credentials, setCredentials] = useState<Credential[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const [name, setName] = useState('')
  const [seeds, setSeeds] = useState('')
  const [selectedCreds, setSelectedCreds] = useState<number[]>([])
  const [maxDepth, setMaxDepth] = useState(3)

  const timer = useRef<number | null>(null)

  const load = () => {
    api.discoveryJobs()
      .then((r) => { setJobs(r.jobs ?? []); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
    api.credentials()
      .then((r) => {
        const creds = r.credentials ?? []
        setCredentials(creds)
        // Pre-select everything: discovery tries each credential in turn, so the
        // common case is "use whatever I have" rather than guessing per subnet.
        setSelectedCreds(creds.map((c) => c.id))
      })
      .catch(() => setCredentials([]))
  }, [])

  // Poll quickly while something is running, slowly otherwise. A discovery sweep is
  // the one operation where live progress genuinely matters — a silent ten-minute
  // spinner is how people conclude the product is broken.
  const anyRunning = jobs.some((j) => j.state === 'running' || j.state === 'pending')
  useEffect(() => {
    if (timer.current) window.clearInterval(timer.current)
    timer.current = window.setInterval(load, anyRunning ? 2000 : 20000)
    return () => { if (timer.current) window.clearInterval(timer.current) }
  }, [anyRunning])

  const start = async () => {
    setSubmitting(true)
    setError('')
    setNotice('')
    try {
      const list = seeds.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
      if (list.length === 0) throw new Error('give at least one seed address, CIDR block or range')
      const r = await api.createDiscovery({
        name: name || `Discovery ${new Date().toLocaleString()}`,
        seeds: list,
        credential_ids: selectedCreds,
        max_depth: maxDepth,
      })
      setNotice(`Job #${r.job.id} queued across ${list.length} seed${list.length === 1 ? '' : 's'}.`)
      setSeeds('')
      setName('')
      load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  if (loading) return <Spinner />

  return (
    <div className="stack">
      <div>
        <h1>Discovery</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
          Seeds are probed, then their LLDP and CDP neighbours, breadth-first, to the
          depth you set. Inventory goes into one place — there is no second copy to
          reconcile later.
        </div>
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {credentials.length === 0 && (
        <Banner tone="warn">
          No SNMP credentials are stored yet. Add one on the{' '}
          <Link to="/settings">Settings</Link> page — discovery cannot identify a device
          without one.
        </Banner>
      )}

      <Card title="New discovery job">
        <div className="rule-form">
          <div className="field-wide">
            <Field
              label="Seeds"
              hint="One per line or comma-separated. Accepts a single address (10.0.0.1), a CIDR block (10.0.0.0/24), or a range (10.0.0.10-10.0.0.50, or the shorthand 10.0.0.10-50). Oversized blocks are refused rather than silently turned into a port scan."
            >
              <textarea
                rows={4} value={seeds} onChange={(e) => setSeeds(e.target.value)}
                placeholder={'10.0.0.1\n192.168.10.0/24'}
                style={{ fontFamily: 'var(--mono)', fontSize: 12.5 }}
              />
            </Field>
          </div>

          <Field label="Job name (optional)">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Campus core sweep" />
          </Field>

          <Field
            label="Neighbour depth"
            hint="0 probes only the seeds. 3 is usually enough to walk a campus from its core."
          >
            <input
              type="number" min={0} max={10} value={maxDepth}
              onChange={(e) => setMaxDepth(Number(e.target.value))}
            />
          </Field>

          <div className="field-wide">
            <Field label="Credentials to try" hint="Tried in order until one answers. v2c is attempted before v3 because a wrong v3 attempt is the expensive one.">
              <div className="row row-wrap" style={{ gap: 12 }}>
                {credentials.map((c) => (
                  <label key={c.id} className="row" style={{ gap: 7, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={selectedCreds.includes(c.id)}
                      onChange={(e) =>
                        setSelectedCreds((cur) =>
                          e.target.checked ? [...cur, c.id] : cur.filter((x) => x !== c.id))
                      }
                    />
                    {c.name} <span className="tag">{c.kind}</span>
                  </label>
                ))}
                {credentials.length === 0 && (
                  <span style={{ color: 'var(--text-tertiary)', fontSize: 13 }}>None stored.</span>
                )}
              </div>
            </Field>
          </div>

          <div className="field-wide">
            <button
              className="btn btn-primary"
              onClick={start}
              disabled={submitting || !seeds.trim() || selectedCreds.length === 0}
            >
              {submitting ? 'Queueing…' : 'Start discovery'}
            </button>
          </div>
        </div>
      </Card>

      <Card title={`Jobs (${jobs.length})`} bodyless>
        {jobs.length === 0 ? (
          <Empty title="No discovery jobs yet">
            Nothing has been discovered. Enter a seed above to build the inventory.
          </Empty>
        ) : (
          <div className="stack-sm" style={{ padding: 14 }}>
            {jobs.map((j) => <JobRow key={j.id} job={j} />)}
          </div>
        )}
      </Card>
    </div>
  )
}

function JobRow({ job }: { job: DiscoveryJob }) {
  const p = job.progress ?? {
    phase: '', targets_total: 0, targets_probed: 0, responded: 0, identified: 0,
    devices_created: 0, devices_updated: 0, interfaces_seen: 0, neighbors_seen: 0,
    links_resolved: 0, current_depth: 0,
  }
  const pct = p.targets_total > 0 ? Math.min(100, (p.targets_probed / p.targets_total) * 100) : 0

  return (
    <div
      style={{
        border: '1px solid var(--border)', borderRadius: 'var(--radius)',
        padding: '12px 14px', background: 'var(--surface-2)',
      }}
    >
      <div className="row row-wrap" style={{ gap: 10 }}>
        <strong>#{job.id} {job.name}</strong>
        <span className="tag" style={{ color: STATE_TONE[job.state], borderColor: STATE_TONE[job.state] }}>
          {job.state}
        </span>
        {job.state === 'running' && p.phase && (
          <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
            {p.phase} · depth {p.current_depth} of {job.max_depth}
          </span>
        )}
        <div className="spacer" />
        <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
          {job.finished_at
            ? `finished ${formatRelative(job.finished_at)}`
            : job.started_at
              ? `started ${formatRelative(job.started_at)}`
              : `queued ${formatRelative(job.created_at)}`}
        </span>
      </div>

      <div className="mono" style={{ color: 'var(--text-tertiary)', fontSize: 11.5, margin: '5px 0 9px' }}>
        {job.seeds.join('  ')}
      </div>

      {(job.state === 'running' || job.state === 'pending') && (
        <div className="progress-track" style={{ marginBottom: 9 }}>
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
      )}

      <div className="row row-wrap" style={{ gap: 18, fontSize: 12.5, color: 'var(--text-secondary)' }}>
        <span>{p.targets_probed} / {p.targets_total} probed</span>
        <span>{p.responded} responded</span>
        <span>{p.identified} identified</span>
        <span>{p.devices_created} new</span>
        <span>{p.devices_updated} updated</span>
        <span>{p.interfaces_seen} interfaces</span>
        <span>{p.neighbors_seen} neighbours</span>
        <span>{p.links_resolved} links</span>
      </div>

      {p.message && (
        <div style={{ fontSize: 12, color: 'var(--text-tertiary)', marginTop: 6 }}>{p.message}</div>
      )}

      {job.error && (
        <div style={{ marginTop: 9 }}>
          <Banner tone="error">{job.error}</Banner>
        </div>
      )}

      {job.state === 'completed' && (
        <div className="row" style={{ gap: 8, marginTop: 10 }}>
          <Link className="btn btn-sm" to="/devices">View devices</Link>
          <Link className="btn btn-sm" to="/topology">View topology</Link>
          <span style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>
            Finished {formatDateTime(job.finished_at)}
          </span>
        </div>
      )}
    </div>
  )
}
