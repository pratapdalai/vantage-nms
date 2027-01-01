import { Fragment, useCallback, useEffect, useState } from 'react'
import {
  api, type Channel, type ChannelKind, type Delivery, type NotifyCycle,
  type NotifyRoute, type NotifySummary, type OutboxItem, type Severity, type User,
} from '../lib/api'
import { Banner, Card, Empty, Field, Spinner, Stat } from '../components/Primitives'
import { SeverityBadge } from '../components/Status'
import {
  ChannelHealthBadge, ChannelKindBadge, DeliveryRow, NotifyKindTag, OutboxStateBadge,
  SecretFingerprint, ago, channelKindLabel, windowLabel,
} from '../components/NotifyView'

/**
 * Notification channels: where alerts go, and proof that they got there.
 *
 * Three views, because an operator arrives with one of three questions and they want
 * different shapes of answer. "Can we be reached" is a list of channels with their
 * health. "Who hears about what" is a list of routes. "Did last night's alert actually
 * leave the building" is a log of attempts -- and that third one is the view that earns
 * the subsystem its trust, because every other screen in a monitoring product is the
 * product telling you about the network, and this is the only one where the product is
 * accountable for itself.
 *
 * The page is deliberately blunt about two things it would be easy to make look nicer.
 * A channel that has never delivered anything is labelled "never tested" rather than
 * being allowed to sit there looking configured, because the two are identical on every
 * other reading and the difference only surfaces during an incident. And a message the
 * product refused to send is shown as "blocked", in its own colour, apart from the
 * failures -- it is the one outcome that indicts the configuration rather than the
 * network, and an operator who reads it as a network fault goes and looks at a firewall
 * for an hour.
 */

type Tab = 'channels' | 'routes' | 'activity'

export function NotificationsPage({ user }: { user: User }) {
  const isAdmin = user.role === 'admin'
  const canWrite = user.role === 'admin' || user.role === 'operator'

  const [tab, setTab] = useState<Tab>('channels')
  const [summary, setSummary] = useState<NotifySummary | null>(null)
  const [cycle, setCycle] = useState<NotifyCycle | null>(null)
  const [running, setRunning] = useState(true)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reloadKey, setReloadKey] = useState(0)

  const refresh = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        const res = await api.notifySummary()
        if (cancelled) return
        setSummary(res.summary)
        setCycle(res.last_cycle ?? null)
        setRunning(res.dispatcher_running)
        setError('')
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e))
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    void load()
    const t = setInterval(load, 20_000)
    return () => { cancelled = true; clearInterval(t) }
  }, [reloadKey])

  return (
    <div className="stack">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'baseline' }}>
        <h1>Notifications</h1>
        {summary && (
          <span className="low-confidence">
            {summary.channels_enabled} of {summary.channels} channels on ·{' '}
            {summary.routes_enabled} of {summary.routes} routes on
          </span>
        )}
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      {!running && (
        <Banner tone="warn">
          <strong>No running server delivers notifications.</strong> Alerts are still being
          recorded and routed, so anything that matches a route is queued and will be sent
          when one does — nothing is being lost, and nothing is sent in the meantime. Set{' '}
          <code>notify.enabled</code> (or <code>VANTAGE_NOTIFY_ENABLED=true</code>) on at
          least one server and restart it. If one was set up for this, see whether it is
          running under Servers.
        </Banner>
      )}

      {summary && summary.channels_untested > 0 && (
        <Banner tone="warn">
          <strong>
            {summary.channels_untested} channel{summary.channels_untested === 1 ? ' has' : 's have'} never
            delivered anything.
          </strong>{' '}
          A channel that has never worked looks exactly like one that is working — the
          difference shows up during an incident. Send a test from the channels list
          below.
        </Banner>
      )}

      {summary && summary.blocked_24h > 0 && (
        <Banner tone="error">
          <strong>{summary.blocked_24h} message{summary.blocked_24h === 1 ? '' : 's'} refused in the
          last day.</strong>{' '}
          The product declined to make the request because the address resolves somewhere
          a monitoring server must not be made to reach — loopback, link-local or cloud
          metadata, or a private address while private targets are off. Check the
          channel's URL rather than the network; the exact reason is on each attempt in{' '}
          <button className="link-btn" onClick={() => setTab('activity')}>Activity</button>.
        </Banner>
      )}

      {loading && !summary ? <Spinner label="Loading notification state…" /> : null}

      {summary && <SummaryTiles summary={summary} cycle={cycle} running={running} />}

      <div className="seg" role="tablist" aria-label="Notification views">
        {([
          ['channels', 'Channels'],
          ['routes', 'Routes'],
          ['activity', 'Activity'],
        ] as [Tab, string][]).map(([v, label]) => (
          <button
            key={v}
            role="tab"
            aria-selected={tab === v}
            className={tab === v ? 'active' : undefined}
            onClick={() => setTab(v)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'channels' && (
        <ChannelsView isAdmin={isAdmin} canWrite={canWrite} onChanged={refresh} reloadKey={reloadKey} />
      )}
      {tab === 'routes' && (
        <RoutesView canWrite={canWrite} onChanged={refresh} reloadKey={reloadKey} />
      )}
      {tab === 'activity' && <ActivityView reloadKey={reloadKey} />}
    </div>
  )
}

function SummaryTiles({
  summary, cycle, running,
}: { summary: NotifySummary; cycle: NotifyCycle | null; running: boolean }) {
  // The collapse ratio: how many notifications left, against how many messages carried
  // them. It is the product's main argument for itself on this page, and without it the
  // grouping is a claim rather than a measurement.
  const collapse =
    summary.delivered_24h > 0 ? summary.batched_24h / summary.delivered_24h : 0

  return (
    <div className="grid grid-4">
      <Stat
        label="Channels"
        value={summary.channels_enabled}
        sub={summary.channels > summary.channels_enabled
          ? `${summary.channels - summary.channels_enabled} off`
          : 'all on'}
        glyph="⇥"
      />
      <Stat
        label="Never tested"
        value={summary.channels_untested}
        tone={summary.channels_untested > 0 ? 'warning' : 'good'}
        sub={summary.channels_untested > 0 ? 'nothing has proved these work' : 'every channel has delivered'}
        glyph={summary.channels_untested > 0 ? '?' : '✓'}
      />
      <Stat
        label="Failing"
        value={summary.channels_failing}
        tone={summary.channels_failing > 0 ? 'critical' : 'good'}
        sub={summary.channels_failing > 0 ? 'consecutive failures' : 'none'}
        glyph={summary.channels_failing > 0 ? '✕' : '✓'}
      />
      <Stat
        label="Queued"
        value={summary.pending}
        tone={summary.retrying > 0 ? 'warning' : 'neutral'}
        sub={summary.retrying > 0
          ? `${summary.retrying} retrying after a failure`
          : summary.pending > 0 ? 'waiting for a grouping window' : 'nothing owed'}
        glyph="◷"
      />

      <Stat
        label="Delivered, 24h"
        value={summary.sent_24h}
        sub={collapse > 1
          ? `${summary.batched_24h} notifications in ${summary.delivered_24h} messages`
          : 'messages that left'}
        glyph="✓"
      />
      <Stat
        label="Collapsed by grouping"
        value={collapse > 0 ? `${collapse.toFixed(1)}×` : '—'}
        tone={collapse > 1 ? 'good' : 'neutral'}
        sub={collapse > 1
          ? 'notifications per message sent'
          : 'no bursts to collapse yet'}
        glyph="⊟"
      />
      <Stat
        label="Failed, 24h"
        value={summary.failed_24h}
        tone={summary.failed_24h > 0 ? 'critical' : 'good'}
        sub={summary.failed_24h > 0 ? 'never delivered' : 'none'}
        glyph={summary.failed_24h > 0 ? '✕' : '✓'}
      />
      <Stat
        label="Refused, 24h"
        value={summary.blocked_24h}
        tone={summary.blocked_24h > 0 ? 'serious' : 'neutral'}
        sub={summary.blocked_24h > 0
          ? 'the address was not allowed'
          : running
            ? cycle ? `last cycle took ${Math.round(cycle.duration / 1e6)}ms` : 'dispatcher idle'
            : 'dispatcher off'}
        glyph="⛔"
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

function ChannelsView({
  isAdmin, canWrite, onChanged, reloadKey,
}: { isAdmin: boolean; canWrite: boolean; onChanged: () => void; reloadKey: number }) {
  const [channels, setChannels] = useState<Channel[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<Channel | 'new' | null>(null)
  const [notice, setNotice] = useState('')
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null)
  const [busy, setBusy] = useState<number | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await api.channels()
      setChannels(res.channels ?? [])
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void load() }, [load, reloadKey])

  const sendTest = async (ch: Channel) => {
    setBusy(ch.id)
    setNotice('')
    setError('')
    try {
      await api.testChannel(ch.id)
      // Said in the operator's words, with the wait named: they are about to watch the
      // attempt log, and need to know roughly how long before absence means failure.
      setNotice(
        `A test was queued for ${ch.name}. It goes through the same path as a real ` +
        `notification — the same dispatcher, the same stored credential, the same ` +
        `address checks — so if it arrives, the channel works. The result appears under ` +
        `Activity within a few seconds.`,
      )
      setTimeout(() => { void load(); onChanged() }, 3000)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(null)
    }
  }

  const remove = async (id: number) => {
    try {
      await api.deleteChannel(id)
      setConfirmDelete(null)
      await load()
      onChanged()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  if (loading) return <Spinner label="Loading channels…" />

  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {editing && isAdmin && (
        <ChannelEditor
          channel={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={async () => { setEditing(null); await load(); onChanged() }}
        />
      )}

      <Card
        title="Channels"
        note={
          <>
            Where notifications can go. A channel's target is its credential — a Slack
            webhook URL is not an address that needs a password, it <em>is</em> the
            password — so it is sealed with the same encryption as device credentials and
            never served back. What you see is the destination and a fingerprint of the
            secret, which is enough to confirm a rotation and not enough to post.
            {!isAdmin && ' Creating and editing channels is an administrator action.'}
          </>
        }
        actions={isAdmin && !editing
          ? <button className="btn btn-primary btn-sm" onClick={() => setEditing('new')}>Add a channel</button>
          : undefined}
        bodyless
      >
        {channels.length === 0 ? (
          <Empty title="No channels yet">
            Nothing can be notified until there is somewhere to send to. Add a channel,
            prove it works with a test, then add a route that decides which faults reach
            it.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>Destination</th>
                  <th>Credential</th>
                  <th>Health</th>
                  <th>Last delivered</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {channels.map((ch) => (
                  <Fragment key={ch.id}>
                    <tr>
                      <td>
                        <strong>{ch.name}</strong>
                        {!ch.enabled && <> <span className="tag">disabled</span></>}
                      </td>
                      <td><ChannelKindBadge kind={ch.kind} /></td>
                      <td className="mono notify-endpoint" title={ch.endpoint}>
                        {ch.endpoint || <span className="low-confidence">not configured</span>}
                      </td>
                      <td><SecretFingerprint channel={ch} /></td>
                      <td><ChannelHealthBadge channel={ch} /></td>
                      <td className="mono" title={ch.last_success_at
                        ? new Date(ch.last_success_at).toLocaleString()
                        : 'nothing has ever been delivered through this channel'}>
                        {ago(ch.last_success_at)}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                          {canWrite && (
                            <button
                              className="btn btn-sm"
                              disabled={busy === ch.id || !ch.enabled}
                              title={ch.enabled
                                ? 'Queue a clearly-labelled test through the real delivery path'
                                : 'A disabled channel would queue the test and then drop it'}
                              onClick={() => void sendTest(ch)}
                            >
                              {busy === ch.id ? 'Queueing…' : 'Test'}
                            </button>
                          )}
                          {isAdmin && (
                            <button className="btn btn-sm" onClick={() => setEditing(ch)}>Edit</button>
                          )}
                          {isAdmin && (
                            <button
                              className="btn btn-sm btn-danger"
                              onClick={() => setConfirmDelete(ch.id)}
                            >
                              Delete
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                    {ch.consec_failures > 0 && ch.last_error && (
                      <tr>
                        <td colSpan={7} className="notify-rowerror">
                          <span className="cfg-error">
                            {ch.consec_failures} consecutive failure
                            {ch.consec_failures === 1 ? '' : 's'}: {ch.last_error}
                          </span>
                        </td>
                      </tr>
                    )}
                    {confirmDelete === ch.id && (
                      <tr>
                        <td colSpan={7} className="row-confirm row-confirm-danger">
                          <div className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
                            <span>
                              Delete <strong>{ch.name}</strong>? This also deletes every
                              route that delivered to it, and anything still queued for
                              it. Alerts are not affected.
                            </span>
                            <button className="btn btn-sm btn-danger" onClick={() => void remove(ch.id)}>
                              Delete it
                            </button>
                            <button className="btn btn-sm" onClick={() => setConfirmDelete(null)}>
                              Keep it
                            </button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

const TLS_MODES: [string, string][] = [
  ['starttls', 'STARTTLS — upgrade, and fail if the server will not'],
  ['implicit', 'Implicit TLS — encrypted from the first byte (usually port 465)'],
  ['none', 'None — send in the clear, deliberately'],
]

function ChannelEditor({
  channel, onClose, onSaved,
}: { channel: Channel | null; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(channel?.name ?? '')
  const [kind, setKind] = useState<ChannelKind>(channel?.kind ?? 'slack')
  const [enabled, setEnabled] = useState(channel?.enabled ?? true)
  const [secret, setSecret] = useState('')
  const [url, setUrl] = useState(channel?.config.url ?? '')
  const [authHeader, setAuthHeader] = useState(channel?.config.auth_header ?? '')
  const [slackChannel, setSlackChannel] = useState(channel?.config.slack_channel ?? '')
  const [smtpHost, setSmtpHost] = useState(channel?.config.smtp_host ?? '')
  const [smtpPort, setSmtpPort] = useState(String(channel?.config.smtp_port ?? 587))
  const [smtpUser, setSmtpUser] = useState(channel?.config.smtp_user ?? '')
  const [from, setFrom] = useState(channel?.config.from ?? '')
  const [to, setTo] = useState((channel?.config.to ?? []).join(', '))
  const [tlsMode, setTlsMode] = useState(channel?.config.tls_mode ?? 'starttls')
  const [pdURL, setPdURL] = useState(channel?.config.pagerduty_url ?? '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const editingExisting = channel !== null

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      const config: Record<string, unknown> = {}
      if (kind === 'webhook') {
        config.url = url
        if (authHeader) config.auth_header = authHeader
      } else if (kind === 'slack') {
        if (slackChannel) config.slack_channel = slackChannel
      } else if (kind === 'email') {
        config.smtp_host = smtpHost
        config.smtp_port = Number(smtpPort) || 587
        if (smtpUser) config.smtp_user = smtpUser
        config.from = from
        config.to = to.split(',').map((s) => s.trim()).filter(Boolean)
        config.tls_mode = tlsMode
      } else if (kind === 'pagerduty') {
        if (pdURL) config.pagerduty_url = pdURL
      }
      await api.saveChannel({ name, kind, enabled, config, secret }, channel?.id)
      onSaved()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card
      title={editingExisting ? `Edit ${channel.name}` : 'New channel'}
      note={
        editingExisting
          ? 'Leave the credential blank to keep the one already stored. It cannot be read back — not by this form, not by the API, not by anyone — so a blank field means "unchanged", never "clear it".'
          : 'The credential is sealed with the same envelope encryption as device credentials. Nothing in this product will show it to you again.'
      }
    >
      <div className="stack">
        {error && <Banner tone="error">{error}</Banner>}

        <div className="rule-form">
          <Field label="Name" hint="What this destination is called on every other screen.">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Network team Slack" />
          </Field>

          <Field
            label="Kind"
            hint={
              kind === 'webhook'
                ? 'A JSON POST to a URL. This is also the Microsoft Teams path: the Office 365 connectors every product built its Teams integration on were retired in 2026, and the replacement is a Power Automate workflow that accepts a POST.'
                : kind === 'pagerduty'
                  ? 'Events API v2. This is the only kind that is not grouped: a digest reaching a paging vendor pages one person about one of its contents and silently loses the rest.'
                  : undefined
            }
          >
            <select value={kind} onChange={(e) => setKind(e.target.value as ChannelKind)} disabled={editingExisting}>
              {(['slack', 'email', 'webhook', 'pagerduty'] as ChannelKind[]).map((k) => (
                <option key={k} value={k}>{channelKindLabel(k)}</option>
              ))}
            </select>
          </Field>

          {kind === 'webhook' && (
            <>
              <Field label="URL" hint="Checked when you save, and again against the resolved address every time a message is sent.">
                <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://automation.example.com/hooks/vantage" />
              </Field>
              <Field
                label="Credential"
                hint="Sent as a header, sealed. An Authorization header typed into the configuration itself is refused, because that half is stored in the clear and returned by the API."
              >
                <input
                  type="password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={editingExisting ? 'unchanged' : 'Bearer …'}
                  autoComplete="new-password"
                />
              </Field>
              <Field label="Header name" hint="Defaults to Authorization.">
                <input value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} placeholder="Authorization" />
              </Field>
            </>
          )}

          {kind === 'slack' && (
            <>
              <Field
                label="Incoming webhook URL"
                hint="This URL is the credential: anyone holding it can post into that room as this product, indefinitely. It is sealed and never shown again."
              >
                <input
                  type="password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={editingExisting ? 'unchanged' : 'https://hooks.slack.com/services/…'}
                  autoComplete="new-password"
                />
              </Field>
              <Field label="Channel override" hint="Honoured only by older webhooks; newer ones ignore it and post to the room they were bound to.">
                <input value={slackChannel} onChange={(e) => setSlackChannel(e.target.value)} placeholder="#neteng-alerts" />
              </Field>
            </>
          )}

          {kind === 'email' && (
            <>
              <Field label="SMTP host">
                <input value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.example.com" />
              </Field>
              <Field label="Port">
                <input value={smtpPort} onChange={(e) => setSmtpPort(e.target.value)} inputMode="numeric" />
              </Field>
              <Field
                label="Encryption"
                hint="There is no opportunistic mode. STARTTLS fails if the server will not upgrade, rather than carrying on and putting the password on the wire."
              >
                <select value={tlsMode} onChange={(e) => setTlsMode(e.target.value)}>
                  {TLS_MODES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
                </select>
              </Field>
              <Field label="Username" hint="Leave blank for a relay that does not authenticate.">
                <input value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} autoComplete="off" />
              </Field>
              <Field label="Password">
                <input
                  type="password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={editingExisting ? 'unchanged' : ''}
                  autoComplete="new-password"
                />
              </Field>
              <Field label="From">
                <input value={from} onChange={(e) => setFrom(e.target.value)} placeholder="vantage@example.com" />
              </Field>
              <div className="field field-wide">
                <label>Recipients</label>
                <input value={to} onChange={(e) => setTo(e.target.value)} placeholder="neteng@example.com, oncall@example.com" />
                <div className="field-hint">
                  Comma separated. One address being refused does not stop the message
                  reaching the others — a distribution list with a departed colleague on
                  it is the normal case.
                </div>
              </div>
            </>
          )}

          {kind === 'pagerduty' && (
            <>
              <Field
                label="Integration routing key"
                hint="The 32-character Events API v2 key, not an API token. Rotating it while incidents are open strands them open: the vendor only honours a resolve that carries the key which triggered it."
              >
                <input
                  type="password"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={editingExisting ? 'unchanged' : ''}
                  autoComplete="new-password"
                />
              </Field>
              <Field label="Endpoint override" hint="Routing keys are region-bound. Leave blank for events.pagerduty.com.">
                <input value={pdURL} onChange={(e) => setPdURL(e.target.value)} placeholder="https://events.pagerduty.com/v2/enqueue" />
              </Field>
            </>
          )}

          <div className="field field-check">
            <label>
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              Enabled
            </label>
            <div className="field-hint">
              Nothing is sent while a channel is disabled. Messages about alerts and incidents
              that were waiting are discarded, and others are recorded as dropped. When it is
              enabled again, it is told of recent alerts that are still firing, and of those it
              had announced that ended recently (notify.reconcile_window, two hours unless
              changed). Incidents at a paging service that ended earlier have to be closed there.
            </div>
          </div>
        </div>

        <div className="row" style={{ gap: 8 }}>
          <button className="btn btn-primary" disabled={saving || !name} onClick={() => void save()}>
            {saving ? 'Saving…' : editingExisting ? 'Save changes' : 'Create channel'}
          </button>
          <button className="btn" onClick={onClose}>Cancel</button>
        </div>
      </div>
    </Card>
  )
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

function RoutesView({
  canWrite, onChanged, reloadKey,
}: { canWrite: boolean; onChanged: () => void; reloadKey: number }) {
  const [routes, setRoutes] = useState<NotifyRoute[]>([])
  const [channels, setChannels] = useState<Channel[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<NotifyRoute | 'new' | null>(null)
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null)

  const load = useCallback(async () => {
    try {
      const [r, c] = await Promise.all([api.notifyRoutes(), api.channels()])
      setRoutes(r.routes ?? [])
      setChannels(c.channels ?? [])
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void load() }, [load, reloadKey])

  const remove = async (id: number) => {
    try {
      await api.deleteNotifyRoute(id)
      setConfirmDelete(null)
      await load()
      onChanged()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  if (loading) return <Spinner label="Loading routes…" />

  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}

      {editing && canWrite && (
        <RouteEditor
          route={editing === 'new' ? null : editing}
          channels={channels}
          onClose={() => setEditing(null)}
          onSaved={async () => { setEditing(null); await load(); onChanged() }}
        />
      )}

      <Card
        title="Routes"
        note={
          <>
            Which faults reach which channel. Separate from the channel because the two
            change at different rates: a channel is "the network team's room", configured
            once; a route is "critical and major faults at the datacentre sites", re-tuned
            every time the team's idea of what is worth interrupting them for changes.
            Suppressed alerts are not delivered by any route unless one explicitly asks
            for them.
          </>
        }
        actions={canWrite && !editing
          ? (
            <button
              className="btn btn-primary btn-sm"
              disabled={channels.length === 0}
              title={channels.length === 0 ? 'Add a channel first: a route needs somewhere to deliver to' : undefined}
              onClick={() => setEditing('new')}
            >
              Add a route
            </button>
          )
          : undefined}
        bodyless
      >
        {routes.length === 0 ? (
          <Empty title="No routes yet">
            {channels.length === 0
              ? 'Add a channel first — a route needs somewhere to deliver to.'
              : 'Alerts are being recorded and nothing is being delivered. A route decides which of them reach a channel.'}
          </Empty>
        ) : (
          <div className="table-scroll">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Channel</th>
                  <th>From severity</th>
                  <th>Scope</th>
                  <th>Delivers</th>
                  <th>Grouping</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {routes.map((r) => (
                  <Fragment key={r.id}>
                    <tr>
                      <td>
                        <strong>{r.name}</strong>
                        {!r.enabled && <> <span className="tag">disabled</span></>}
                        {r.include_suppressed && (
                          <> <span
                            className="badge badge-warning"
                            title="This route delivers alerts the engine withheld. It can restore the whole volume the suppression removed."
                          >includes suppressed</span></>
                        )}
                      </td>
                      <td>
                        {r.channel_name}
                        {r.channel_kind && <> <ChannelKindBadge kind={r.channel_kind} /></>}
                      </td>
                      <td><SeverityBadge severity={r.min_severity} /></td>
                      <td>
                        {Object.keys(r.selector ?? {}).length === 0
                          ? <span className="low-confidence">the whole estate</span>
                          : <span className="tag">narrowed</span>}
                      </td>
                      <td className="notify-delivers">
                        {[
                          r.on_fire && 'fires',
                          r.on_resolve && 'resolves',
                          r.on_ack && 'acks',
                          r.on_incident && 'incidents',
                        ].filter(Boolean).join(', ')}
                      </td>
                      <td className="mono" title={`At most ${r.max_per_message} notifications per message`}>
                        {windowLabel(r.group_window)}
                        {r.group_window > 0 && <span className="low-confidence"> · ≤{r.max_per_message}</span>}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                          {canWrite && <button className="btn btn-sm" onClick={() => setEditing(r)}>Edit</button>}
                          {canWrite && (
                            <button className="btn btn-sm btn-danger" onClick={() => setConfirmDelete(r.id)}>
                              Delete
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                    {confirmDelete === r.id && (
                      <tr>
                        <td colSpan={7} className="row-confirm row-confirm-danger">
                          <div className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
                            <span>
                              Delete <strong>{r.name}</strong>? Nothing will be delivered
                              to {r.channel_name} through it afterwards. The channel stays.
                            </span>
                            <button className="btn btn-sm btn-danger" onClick={() => void remove(r.id)}>
                              Delete it
                            </button>
                            <button className="btn btn-sm" onClick={() => setConfirmDelete(null)}>Keep it</button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

const SEVERITIES: Severity[] = ['info', 'warning', 'minor', 'major', 'critical']

function RouteEditor({
  route, channels, onClose, onSaved,
}: {
  route: NotifyRoute | null
  channels: Channel[]
  onClose: () => void
  onSaved: () => void
}) {
  const [name, setName] = useState(route?.name ?? '')
  const [channelID, setChannelID] = useState(route?.channel_id ?? channels[0]?.id ?? 0)
  const [enabled, setEnabled] = useState(route?.enabled ?? true)
  const [minSeverity, setMinSeverity] = useState<Severity>(route?.min_severity ?? 'warning')
  const [onFire, setOnFire] = useState(route?.on_fire ?? true)
  const [onResolve, setOnResolve] = useState(route?.on_resolve ?? true)
  const [onAck, setOnAck] = useState(route?.on_ack ?? false)
  const [onIncident, setOnIncident] = useState(route?.on_incident ?? true)
  const [includeSuppressed, setIncludeSuppressed] = useState(route?.include_suppressed ?? false)
  const [groupWindow, setGroupWindow] = useState(String(Math.round((route?.group_window ?? 60e9) / 1e9)))
  const [maxPerMessage, setMaxPerMessage] = useState(String(route?.max_per_message ?? 20))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const chosen = channels.find((c) => c.id === channelID)
  const paging = chosen?.kind === 'pagerduty'

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      await api.saveNotifyRoute({
        channel_id: channelID,
        name,
        enabled,
        min_severity: minSeverity,
        selector: route?.selector ?? {},
        on_fire: onFire,
        on_resolve: onResolve,
        on_ack: onAck,
        on_incident: onIncident,
        include_suppressed: includeSuppressed,
        group_window_sec: Number(groupWindow) || 0,
        max_per_message: Number(maxPerMessage) || 20,
      }, route?.id)
      onSaved()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  const deliversNothing = !onFire && !onResolve && !onAck && !onIncident

  return (
    <Card title={route ? `Edit ${route.name}` : 'New route'}>
      <div className="stack">
        {error && <Banner tone="error">{error}</Banner>}

        {deliversNothing && (
          <Banner tone="warn">
            This route would deliver nothing. It would look enabled and send silence,
            which is the one misconfiguration the list cannot show you — choose at least
            one kind below, or disable the route instead.
          </Banner>
        )}

        {paging && (
          <Banner tone="info">
            A paging channel is not grouped. Each notification becomes its own incident,
            so it can be acknowledged and resolved on its own — a digest would page one
            person about one of its contents and silently lose the rest.
          </Banner>
        )}

        <div className="rule-form">
          <Field label="Name">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Critical faults to the network team" />
          </Field>

          <Field label="Channel">
            <select value={channelID} onChange={(e) => setChannelID(Number(e.target.value))}>
              {channels.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({channelKindLabel(c.kind)}){c.enabled ? '' : ' — disabled'}
                </option>
              ))}
            </select>
          </Field>

          <Field
            label="From severity"
            hint="Compared by rank, so a route set to major also delivers critical."
          >
            <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as Severity)}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>

          <Field
            label="Grouping window (seconds)"
            hint={paging
              ? 'Ignored for a paging channel.'
              : 'Anything arriving inside the window leaves as one digest. Zero sends immediately, which is right for paging and noisy for a chat room.'}
          >
            <input value={groupWindow} onChange={(e) => setGroupWindow(e.target.value)} inputMode="numeric" disabled={paging} />
          </Field>

          <Field
            label="Most per message"
            hint="Applies even when the window is zero — the case that needs it is two thousand ports going down at once."
          >
            <input value={maxPerMessage} onChange={(e) => setMaxPerMessage(e.target.value)} inputMode="numeric" disabled={paging} />
          </Field>

          <div className="field field-wide">
            <label>Deliver</label>
            <div className="check-list">
              <label>
                <input type="checkbox" checked={onFire} onChange={(e) => setOnFire(e.target.checked)} />
                Alerts when they fire
              </label>
              <label>
                <input type="checkbox" checked={onResolve} onChange={(e) => setOnResolve(e.target.checked)} />
                Alerts when they resolve
                <span className="field-hint">
                  Somebody told a link went down and never told it came back has to go and
                  look, which is the thing the product is for.
                </span>
              </label>
              <label>
                <input type="checkbox" checked={onAck} onChange={(e) => setOnAck(e.target.checked)} />
                Acknowledgements
                <span className="field-hint">
                  Most useful to a paging channel, which can stop escalating once it has
                  one. Usually noise in a chat room, where the person acknowledging is the
                  person reading.
                </span>
              </label>
              <label>
                <input type="checkbox" checked={onIncident} onChange={(e) => setOnIncident(e.target.checked)} />
                Incidents
                <span className="field-hint">
                  The collapsed, correlated thing. One core switch failing arrives as one
                  message naming the switch, not four hundred naming its victims.
                </span>
              </label>
            </div>
          </div>

          <div className="field field-wide">
            <label>Suppressed alerts</label>
            <div className="check-list">
              <label>
                <input
                  type="checkbox"
                  checked={includeSuppressed}
                  onChange={(e) => setIncludeSuppressed(e.target.checked)}
                />
                Also deliver alerts the engine withheld
                <span className="field-hint">
                  Off for a reason. A suppressed alert was withheld by a mechanism that
                  records why — a dependency being down, a maintenance window, a flapping
                  port. Turning this on is legitimate while you satisfy yourself the
                  suppression is right, and it brings back the volume the suppression
                  removed: on a paging channel, one page for every alert. Each message is
                  marked as withheld and says why, and an alert that fires after all is
                  sent again as a real one. The end is sent only if "Alerts when they resolve"
                  is ticked; without it, an incident at a paging vendor stays open until
                  somebody closes it there. It has no effect unless "Alerts when they fire"
                  is ticked too. It is recorded in the audit trail.
                </span>
              </label>
            </div>
          </div>

          <div className="field field-check">
            <label>
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              Enabled
            </label>
          </div>
        </div>

        <div className="row" style={{ gap: 8 }}>
          <button
            className="btn btn-primary"
            disabled={saving || !name || !channelID || deliversNothing}
            onClick={() => void save()}
          >
            {saving ? 'Saving…' : route ? 'Save changes' : 'Create route'}
          </button>
          <button className="btn" onClick={onClose}>Cancel</button>
        </div>
      </div>
    </Card>
  )
}

// ---------------------------------------------------------------------------
// Activity
// ---------------------------------------------------------------------------

const OUTCOME_FILTERS: [string, string][] = [
  ['', 'All'],
  ['sent', 'Sent'],
  ['retrying', 'Retrying'],
  ['failed', 'Failed'],
  ['blocked', 'Refused'],
  ['dropped', 'Dropped'],
]

function ActivityView({ reloadKey }: { reloadKey: number }) {
  const [deliveries, setDeliveries] = useState<Delivery[]>([])
  const [outbox, setOutbox] = useState<OutboxItem[]>([])
  const [outcome, setOutcome] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false
    const load = async () => {
      try {
        const [d, o] = await Promise.all([
          api.deliveries({ outcome: outcome || undefined, limit: 100 }),
          api.notifyOutbox({ state: 'pending', limit: 50 }),
        ])
        if (cancelled) return
        setDeliveries(d.deliveries ?? [])
        setOutbox(o.outbox ?? [])
        setError('')
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e))
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    void load()
    const t = setInterval(load, 15_000)
    return () => { cancelled = true; clearInterval(t) }
  }, [outcome, reloadKey])

  if (loading) return <Spinner label="Loading delivery history…" />

  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}

      {outbox.length > 0 && (
        <Card
          title={`Queued (${outbox.length})`}
          note="Still owed. A message here is waiting for its grouping window, or for its next attempt after a failure. Nothing in this list has been lost: the obligation survives a restart."
          bodyless
        >
          <div className="table-scroll">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>Queued</th>
                  <th>Channel</th>
                  <th>Route</th>
                  <th>Kind</th>
                  <th>Subject</th>
                  <th>Attempts</th>
                  <th>Next try</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {outbox.map((it) => (
                  <tr key={it.id}>
                    <td className="mono" title={new Date(it.created_at).toLocaleString()}>{ago(it.created_at)}</td>
                    <td>
                      {it.channel_name}
                      {it.channel_kind && <> <ChannelKindBadge kind={it.channel_kind} /></>}
                    </td>
                    <td>{it.route_name || <span className="low-confidence">—</span>}</td>
                    <td><NotifyKindTag kind={it.kind} /></td>
                    <td className="notify-detail">{it.payload?.title}</td>
                    <td className="num">{it.attempts || ''}</td>
                    <td className="mono">{ago(it.next_attempt_at)}</td>
                    <td><OutboxStateBadge state={it.state} reason={it.last_error} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Card
        title="Recent attempts"
        note={
          <>
            Every attempt, whether or not it changed anything. An endpoint that fails four
            times and succeeds on the fifth produces one delivered message and five rows
            here, and the four failures are the interesting ones — they are the evidence
            for "the webhook was down last night", which is the first thing asked after an
            outage nobody heard about. Messages that were not tried, because the endpoint
            had just turned out to be away, share a row. So do messages that were given up,
            except on a paging channel, where each has its own.
          </>
        }
        bodyless
      >
        <div className="chip-row" style={{ padding: '10px 14px 0' }}>
          {OUTCOME_FILTERS.map(([v, label]) => (
            <button
              key={v || 'all'}
              className={`chip${outcome === v ? ' chip-on' : ''}`}
              onClick={() => setOutcome(v)}
            >
              {label}
            </button>
          ))}
        </div>

        {deliveries.length === 0 ? (
          <Empty title="Nothing delivered yet">
            No attempt has been made. If you have a channel and a route, either nothing
            has matched yet or delivery is turned off.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table className="audit-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Channel</th>
                  <th>Outcome</th>
                  <th title="How many notifications the row is about. For a message that was sent, how many were collapsed into it">Batched</th>
                  <th>Attempt</th>
                  <th>Status</th>
                  <th>Took</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((d) => <DeliveryRow key={d.id} d={d} />)}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}
