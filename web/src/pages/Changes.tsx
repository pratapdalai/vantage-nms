import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'

import {
  api, type Device, type PushCapabilities, type PushJob, type PushKind,
  type PushOptions, type PushOverview, type PushScope, type PushTemplate, type Selector,
  type User,
} from '../lib/api'
import { Banner, Empty, Spinner, Stat } from '../components/Primitives'
import { RiskBadge, JobStateBadge, shortTime, since } from '../components/PlanView'

/**
 * Configuration change.
 *
 * The only page in this product that WRITES to the network, and it is built to feel
 * like it. There is no one-click apply anywhere on it: a change is prepared here, read
 * on its own page, and applied there by somebody who has looked at the commands.
 *
 * The banner at the top is the exception to every other rule about restraint in this
 * UI. A device sitting with an unconfirmed revert timer is minutes away from changing
 * underneath whoever is looking at it, and no other screen in the product would ever
 * mention it.
 */

type Tab = 'jobs' | 'templates'

export function ChangesPage({ user }: { user: User }) {
  const canWrite = user.role === 'admin' || user.role === 'operator'
  const [tab, setTab] = useState<Tab>('jobs')
  const [caps, setCaps] = useState<PushCapabilities | null>(null)
  const [overview, setOverview] = useState<PushOverview | null>(null)
  const [error, setError] = useState('')

  const loadOverview = useCallback(async () => {
    try {
      setOverview(await api.pushOverview())
    } catch (e) {
      setError(String(e))
    }
  }, [])

  useEffect(() => {
    void (async () => {
      try {
        setCaps(await api.pushCapabilities())
      } catch (e) {
        setError(String(e))
      }
    })()
    void loadOverview()
  }, [loadOverview])

  // Polled, because the thing most worth seeing here changes without anybody doing
  // anything: a job planning in the background, and a revert timer running down.
  useEffect(() => {
    const t = setInterval(() => void loadOverview(), 10_000)
    return () => clearInterval(t)
  }, [loadOverview])

  return (
    <div className="stack">
      <div className="card-head">
        <div>
          <h1>Configuration change</h1>
          <p className="field-hint">
            Prepare a change, read what it would send to every device, then apply it.
            Planning reads the devices and alters nothing; applying is a separate act.
          </p>
        </div>
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      <ArmedBanner overview={overview} />

      {caps && !caps.enabled && (
        <Banner tone="warn">
          No running server applies configuration changes, so one can be planned and
          reviewed but not applied. Set <code>push.enabled</code> on at least one.
        </Banner>
      )}

      {overview && <PushStats overview={overview} fourEyes={caps?.four_eyes ?? false} />}

      <div className="seg">
        <button className={tab === 'jobs' ? 'chip chip-on' : 'chip'} onClick={() => setTab('jobs')}>
          Changes
        </button>
        <button className={tab === 'templates' ? 'chip chip-on' : 'chip'} onClick={() => setTab('templates')}>
          Templates
        </button>
      </div>

      {tab === 'jobs'
        ? <JobsTab caps={caps} canWrite={canWrite} onChanged={loadOverview} />
        : <TemplatesTab caps={caps} canWrite={canWrite} onChanged={loadOverview} />}

      {caps && <Capabilities caps={caps} />}
    </div>
  )
}

/**
 * Devices holding an unconfirmed change.
 *
 * The loudest thing in the product, and the only banner that reports on the product
 * itself rather than on the network. A collector that stopped between arming a revert
 * timer and confirming it has left devices that will put their own configurations back
 * within minutes — the job still looks like it is applying, the devices still look
 * fine, and then they change.
 */
function ArmedBanner({ overview }: { overview: PushOverview | null }) {
  const armed = overview?.armed ?? []
  if (armed.length === 0) return null
  return (
    <Banner tone="error">
      <strong>
        {armed.length} device{armed.length === 1 ? ' is' : 's are'} holding an unconfirmed
        change.
      </strong>{' '}
      A revert timer is running on {armed.length === 1 ? 'it' : 'each of them'}, and
      unless it is confirmed {armed.length === 1 ? 'the device' : 'they'} will put{' '}
      {armed.length === 1 ? 'its' : 'their'} own configuration back.
      <ul className="armed-list">
        {armed.map(a => (
          <li key={a.task_id}>
            <Link to={`/changes/${a.job_id}`}>{a.hostname}</Link>
            {' — started '}{since(a.since)}{a.until ? `, runs out ${shortTime(a.until)}` : ''}
          </li>
        ))}
      </ul>
    </Banner>
  )
}

function PushStats({ overview, fourEyes }: { overview: PushOverview; fourEyes: boolean }) {
  const s = overview.summary
  return (
    <div className="grid grid-4">
      <Stat
        label="Waiting to be applied"
        value={s.pending}
        sub={fourEyes ? 'a second person must apply each one' : 'reviewed and ready'}
      />
      <Stat label="Running now" value={s.running} sub="planning or applying" />
      <Stat
        label="Changes in 24 hours"
        value={s.last_24h}
        tone={s.failed_24h > 0 ? 'warning' : undefined}
        sub={s.failed_24h > 0 ? `${s.failed_24h} failed or partly applied` : 'none failed'}
      />
      <Stat label="Templates" value={s.templates} sub="reusable bodies of configuration" />
    </div>
  )
}

// --- Changes ------------------------------------------------------------------

function JobsTab({ caps, canWrite, onChanged }: {
  caps: PushCapabilities | null
  canWrite: boolean
  onChanged: () => void
}) {
  const [jobs, setJobs] = useState<PushJob[] | null>(null)
  const [composing, setComposing] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await api.pushJobs({ limit: 100 })
      setJobs(r.jobs ?? [])
    } catch (e) {
      setError(String(e))
    }
  }, [])

  useEffect(() => { void load() }, [load])

  // Anything in flight is polled: planning reads every device over SSH, which on forty
  // devices is a minute or two, and a page that needed refreshing to show that would
  // read as a page that had hung.
  const live = (jobs ?? []).some(j => j.state === 'planning' || j.state === 'applying')
  useEffect(() => {
    if (!live) return
    const t = setInterval(() => void load(), 4000)
    return () => clearInterval(t)
  }, [live, load])

  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}

      <div className="card-head">
        <h2>Changes</h2>
        {canWrite && (
          <button className="btn btn-primary" onClick={() => setComposing(v => !v)}>
            {composing ? 'Cancel' : 'Prepare a change'}
          </button>
        )}
      </div>

      {composing && (
        <Composer
          caps={caps}
          onDone={() => { setComposing(false); void load(); onChanged() }}
        />
      )}

      {jobs === null ? <Spinner /> : jobs.length === 0 ? (
        <Empty title="No change has been prepared">
          Preparing one reads every device in scope and shows you the exact commands it
          would send. Nothing is sent to a device until somebody applies it.
        </Empty>
      ) : (
        <div className="table-scroll">
          <table className="report-table">
            <thead>
              <tr>
                <th>Change</th>
                <th>State</th>
                <th>Risk</th>
                <th className="num">Devices</th>
                <th>Outcome</th>
                <th>Asked for by</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map(j => (
                <tr key={j.id}>
                  <td>
                    <Link to={`/changes/${j.id}`}>{j.name}</Link>
                    <div className="field-hint">
                      {j.kind === 'restore' ? 'restore' : 'snippet'}
                      {j.template_name ? ` · ${j.template_name}` : ''}
                    </div>
                  </td>
                  <td><JobStateBadge state={j.state} waiting={j.waiting} /></td>
                  <td><RiskBadge risk={j.risk} /></td>
                  <td className="num">{j.devices_total}</td>
                  <td>{outcomeOf(j)}</td>
                  <td>{j.requested_by || '—'}</td>
                  <td>{shortTime(j.requested_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** The outcome in the words the model uses, so the list and the job page agree. */
function outcomeOf(j: PushJob): string {
  const unread = j.options.verify ? '' : ', not read back, as asked'
  switch (j.state) {
    case 'planning': return 'reading the devices'
    case 'planned': {
      const n = j.devices_total - j.devices_no_change - j.devices_blocked
      return `${n} of ${j.devices_total} device${j.devices_total === 1 ? '' : 's'} will be written to`
    }
    case 'applying':
      return j.waiting ? 'approved, and no server is working on it yet'
        : `in progress, ${j.devices_changed} changed so far`
    case 'paused': return `${j.devices_changed} done, paused for review`
    case 'applied':
      if (j.devices_changed === 0) return `every device already matched (${j.devices_no_change})`
      return j.devices_no_change > 0
        ? `${j.devices_changed} changed, ${j.devices_no_change} already matched${unread}`
        : `${j.devices_changed} changed${unread}`
    case 'partial': {
      const parts = [`${j.devices_changed} changed`]
      if (j.devices_failed > 0) parts.push(`${j.devices_failed} failed`)
      if (j.devices_skipped > 0) parts.push(`${j.devices_skipped} not attempted`)
      if (parts.length === 1) parts.push('not all as intended')
      return parts.join(', ')
    }
    case 'failed':
      return j.devices_blocked > 0 && j.devices_changed === 0
        ? `nothing sent: ${j.devices_blocked} blocked`
        : 'nothing was applied'
    case 'cancelled': return 'cancelled'
    default: return j.state
  }
}

// --- Preparing a change ---------------------------------------------------------

function Composer({ caps, onDone }: { caps: PushCapabilities | null; onDone: () => void }) {
  const [kind, setKind] = useState<PushKind>('snippet')
  const [name, setName] = useState('')
  const [body, setBody] = useState('')
  const [templateID, setTemplateID] = useState<number | ''>('')
  const [sourceVersion, setSourceVersion] = useState('')
  const [templates, setTemplates] = useState<PushTemplate[]>([])
  const [scope, setScope] = useState<PushScope | null>(null)
  const [selector, setSelector] = useState<Selector>({})
  const [variables, setVariables] = useState<Record<string, string>>({})
  const [options, setOptions] = useState<PushOptions>(
    caps?.defaults ?? {
      confirm: true, confirm_minutes: 5, save: true,
      stop_on_error: true, canary: 0, concurrency: 1, verify: true,
    })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    void (async () => {
      try {
        const t = await api.pushTemplates()
        setTemplates(t.templates ?? [])
      } catch (e) {
        setError(String(e))
      }
    })()
  }, [])

  const chosen = templates.find(t => t.id === templateID)
  const needed = useMemo(() => {
    const vars = kind === 'snippet'
      ? (chosen ? (chosen.variables ?? []) : variablesIn(body))
      : []
    return vars.filter(v => !(v in (caps?.variables ?? {})))
  }, [kind, chosen, body, caps])

  // What this comes to, asked of the server, so the operator sees the blast radius before the
  // product does any work. It is not counted here: a page is given no more than a thousand
  // devices at a time, and the change goes to all that match. While the answer to the last
  // choice is on its way there is no number, and nothing can be planned.
  const [asked, setAsked] = useState(0)
  useEffect(() => {
    let current = true
    setScope(s => (s ? { ...s, devices: -1 } : null))
    void (async () => {
      try {
        const s = await api.pushScope(selector)
        if (current) setScope(s)
      } catch (e) {
        if (current) setError(String(e))
      }
    })()
    return () => { current = false }
  }, [selector, asked])
  const inScope = scope && scope.devices >= 0 ? scope.devices : null
  const pushable = useMemo(
    () => new Set((caps?.platforms ?? []).filter(p => p.push).map(p => p.platform)),
    [caps])

  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      const payload: Record<string, unknown> = {
        kind, name: name.trim(), selector, options,
      }
      if (kind === 'restore') {
        payload.source_version_id = Number(sourceVersion)
      } else if (templateID !== '') {
        payload.template_id = templateID
        payload.variables = variables
      } else {
        payload.body = body
        payload.variables = variables
      }
      await api.createPushJob(payload)
      onDone()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const ready = kind === 'restore'
    ? sourceVersion.trim() !== '' && (inScope ?? 0) > 0
    : (templateID !== '' || body.trim() !== '') && (inScope ?? 0) > 0 &&
      needed.every(v => (variables[v] ?? '').trim() !== '')

  return (
    <div className="card push-composer">
      <div className="card-body stack">
        {error && <Banner tone="error">{error}</Banner>}

        <div className="field">
          <label>What kind of change</label>
          <div className="seg">
            <button
              className={kind === 'snippet' ? 'chip chip-on' : 'chip'}
              onClick={() => setKind('snippet')}
            >
              Apply configuration lines
            </button>
            <button
              className={kind === 'restore' ? 'chip chip-on' : 'chip'}
              onClick={() => setKind('restore')}
            >
              Restore a stored version
            </button>
          </div>
          <p className="field-hint">
            {kind === 'snippet'
              ? 'Lines you write or a saved template, sent as written.'
              : 'Make a device match a stored configuration again. This is not a paste: '
                + 'the product works out what has to be removed as well as what has to '
                + 'be put back, and says which platforms it can do that exactly on.'}
          </p>
        </div>

        <div className="field">
          <label htmlFor="change-name">Name</label>
          <input
            id="change-name"
            value={name}
            placeholder="what this change is for"
            onChange={e => setName(e.target.value)}
          />
          <p className="field-hint">
            Left empty, the product names it after the template and the device count.
          </p>
        </div>

        {kind === 'restore' ? (
          <div className="field">
            <label htmlFor="src-version">Stored configuration to restore from</label>
            <input
              id="src-version"
              value={sourceVersion}
              placeholder="configuration version id"
              onChange={e => setSourceVersion(e.target.value)}
            />
            <p className="field-hint">
              The version id, from a device's configuration history. One stored version
              can be restored onto several devices, which is how a golden configuration
              is rolled out.
            </p>
          </div>
        ) : (
          <>
            <div className="field">
              <label htmlFor="tmpl">Template</label>
              <select
                id="tmpl"
                value={templateID}
                onChange={e => setTemplateID(e.target.value === '' ? '' : Number(e.target.value))}
              >
                <option value="">— write the lines below instead —</option>
                {templates.map(t => (
                  <option key={t.id} value={t.id}>
                    {t.name}{t.platform ? ` (${t.platform})` : ''}
                  </option>
                ))}
              </select>
            </div>

            {templateID === '' && (
              <div className="field">
                <label htmlFor="body">Configuration lines</label>
                <textarea
                  id="body"
                  rows={8}
                  className="mono"
                  value={body}
                  placeholder={'interface GigabitEthernet1/0/3\n description uplink to core'}
                  onChange={e => setBody(e.target.value)}
                />
                <p className="field-hint">
                  Sent as written, inside configuration mode. Indent a line to put it
                  inside the block above it, exactly as you would at the console. Use{' '}
                  <code>{'{{name}}'}</code> for a value that differs per device.
                </p>
              </div>
            )}

            {chosen && (
              <div className="card-note-inset">
                <strong>{chosen.name}</strong>{' '}
                <RiskBadge risk={chosen.risk} title={`${chosen.lines} lines`} />
                <pre className="mono template-preview">{chosen.body}</pre>
              </div>
            )}

            {needed.length > 0 && (
              <div className="field">
                <label>Values</label>
                {needed.map(v => (
                  <div key={v} className="push-var">
                    <code>{`{{${v}}}`}</code>
                    <input
                      value={variables[v] ?? ''}
                      onChange={e => setVariables(s => ({ ...s, [v]: e.target.value }))}
                    />
                  </div>
                ))}
                <p className="field-hint">
                  Every placeholder needs a value. An empty one would be sent as a
                  shorter command the device may well accept — which is how a password
                  or a community string ends up being the next word on the line.
                </p>
              </div>
            )}
          </>
        )}

        <Scope
          selector={selector}
          setSelector={setSelector}
          scope={scope}
          inScope={inScope}
          pushable={pushable}
          onRetry={() => { setError(''); setAsked(n => n + 1) }}
        />

        <OptionsEditor options={options} setOptions={setOptions} />

        <div className="row">
          <button className="btn btn-primary" disabled={!ready || busy} onClick={() => void submit()}>
            {busy ? 'Reading the devices…' : inScope === null
              ? 'Counting the devices…'
              : `Plan this change on ${inScope} device${inScope === 1 ? '' : 's'}`}
          </button>
          <span className="field-hint">
            This reads every device in scope and shows you what it would send. Nothing is
            sent.
          </span>
        </div>
      </div>
    </div>
  )
}

function variablesIn(body: string): string[] {
  const out = new Set<string>()
  const re = /\{\{([a-zA-Z][a-zA-Z0-9_]*)\}\}/g
  let m: RegExpExecArray | null
  while ((m = re.exec(body)) !== null) out.add(m[1])
  return [...out].sort()
}

/**
 * Who this will be sent to.
 *
 * The count is the point of this control, not the chips. Every other selector in the
 * product picks what to look at; this one picks what to write to, and the number
 * underneath it is the blast radius. Devices on a platform this build cannot write to
 * are excluded from the count and named separately, because quietly blocking six of
 * forty at apply time is how a product loses an argument about what it did.
 */
function Scope({
  selector, setSelector, scope, inScope, pushable, onRetry,
}: {
  selector: Selector
  setSelector: (s: Selector) => void
  scope: PushScope | null
  inScope: number | null
  pushable: Set<string>
  onRetry: () => void
}) {
  const [picking, setPicking] = useState(false)
  // Kept here, and not in the picker: a choice has to have its name when that is opened again.
  const [known, setKnown] = useState<Record<number, Device>>({})
  const roles = scope?.roles ?? []
  const platforms = scope?.platforms ?? []

  const toggle = (key: 'roles' | 'platforms', value: string) => {
    const cur = (selector[key] ?? []) as string[]
    const next = cur.includes(value) ? cur.filter(v => v !== value) : [...cur, value]
    setSelector({ ...selector, [key]: next.length ? next : undefined })
  }
  const toggleDevice = (id: number) => {
    const cur = selector.device_ids ?? []
    const next = cur.includes(id) ? cur.filter(v => v !== id) : [...cur, id]
    setSelector({ ...selector, device_ids: next.length ? next : undefined })
  }

  const max = scope?.max_devices ?? 0
  const over = max > 0 && inScope !== null && inScope > max
  const leftOut = inScope === null ? 0 : scope?.left_out ?? 0
  const names = scope?.left_out_names ?? []

  return (
    <div className="field">
      <label>Which devices</label>

      {roles.length > 0 && (
        <div className="chip-row">
          <span className="chip-label">Role</span>
          {roles.map(r => (
            <button
              key={r}
              className={selector.roles?.includes(r) ? 'chip chip-on' : 'chip'}
              onClick={() => toggle('roles', r)}
            >{r}</button>
          ))}
        </div>
      )}

      {platforms.length > 1 && (
        <div className="chip-row">
          <span className="chip-label">Platform</span>
          {platforms.map(pf => (
            <button
              key={pf}
              className={selector.platforms?.includes(pf) ? 'chip chip-on' : 'chip'}
              onClick={() => toggle('platforms', pf)}
              title={pushable.has(pf) ? undefined : 'this build does not write to this platform'}
            >
              {pf}{pushable.has(pf) ? '' : ' ·'}
            </button>
          ))}
        </div>
      )}

      <div className="chip-row">
        <span className="chip-label">Devices</span>
        <button className="chip" onClick={() => setPicking(v => !v)}>
          {selector.device_ids?.length
            ? `${selector.device_ids.length} named`
            : 'name them one by one'}
        </button>
        {selector.device_ids?.length ? (
          <button
            className="chip"
            onClick={() => setSelector({ ...selector, device_ids: undefined })}
          >clear</button>
        ) : null}
      </div>

      {picking && (
        <DevicePicker
          chosen={selector.device_ids ?? []}
          pushable={pushable}
          known={known}
          onFound={list => setKnown(k => ({ ...k, ...Object.fromEntries(list.map(d => [d.id, d])) }))}
          onToggle={toggleDevice}
        />
      )}

      <p className={over ? 'banner banner-warn' : 'field-hint'}>
        {inScope === null
          ? 'Counting the devices this comes to…'
          : inScope === 0
            ? 'Nothing is in scope. Either no device matches, or none of the ones that do '
              + 'are on a platform this build writes to.'
            : `${inScope} device${inScope === 1 ? '' : 's'} will be written to`}
        {over && ` — the limit is ${max}, so the change will be refused.`}
        {inScope === null && (
          <> <button className="link-btn" onClick={onRetry}>Ask again</button></>
        )}
      </p>

      {leftOut > 0 && (
        <p className="field-hint low-confidence">
          {leftOut} matching device{leftOut === 1 ? ' is' : 's are'} on
          a platform this build does not write to and {leftOut === 1 ? 'is' : 'are'}{' '}
          left out: {names.join(', ')}
          {leftOut > names.length ? ` and ${leftOut - names.length} more` : ''}.
        </p>
      )}
    </div>
  )
}

const PICKER_PAGE = 100

/**
 * Naming devices one by one, out of an inventory of any size: found by the server, a page at
 * a time. What has been chosen stays on the list whatever is searched for next, because a
 * choice that cannot be seen cannot be taken back.
 */
function DevicePicker({ chosen, pushable, known, onFound, onToggle }: {
  chosen: number[]
  pushable: Set<string>
  known: Record<number, Device>
  onFound: (list: Device[]) => void
  onToggle: (id: number) => void
}) {
  const [query, setQuery] = useState('')
  const [found, setFound] = useState<Device[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [error, setError] = useState('')
  const report = useRef(onFound)
  report.current = onFound

  useEffect(() => {
    let current = true
    // A moment after the last key, not one search for each letter.
    const t = setTimeout(() => void (async () => {
      try {
        const r = await api.devices({ q: query.trim(), limit: PICKER_PAGE, offset })
        if (!current) return
        const list = r.devices ?? []
        setFound(list)
        setTotal(r.total)
        report.current(list)
        setError('')
      } catch (e) {
        if (current) setError(String(e))
      }
    })(), 250)
    return () => { current = false; clearTimeout(t) }
  }, [query, offset])

  const row = (id: number, d: Device | undefined) => (
    <label key={id} className="field-check">
      <input type="checkbox" checked={chosen.includes(id)} onChange={() => onToggle(id)} />
      {d ? d.hostname : `device ${id}`} <span className="muted">{d?.platform}</span>
    </label>
  )

  return (
    <>
      <input
        type="search"
        value={query}
        placeholder="search by name or address"
        aria-label="Search for a device"
        onChange={e => { setQuery(e.target.value); setOffset(0) }}
      />
      {error && <Banner tone="error">{error}</Banner>}
      <div className="device-picker">
        {chosen.map(id => row(id, known[id]))}
        {found.filter(d => pushable.has(d.platform) && !chosen.includes(d.id)).map(d => row(d.id, d))}
      </div>
      <div className="row">
        <span className="field-hint">
          {total === 0
            ? 'No device matches.'
            : `${offset + 1} to ${offset + found.length} of ${total}, without those on a platform `
              + 'this build does not write to'}
        </span>
        {offset > 0 && (
          <button className="btn btn-sm" onClick={() => setOffset(Math.max(0, offset - PICKER_PAGE))}>
            Previous
          </button>
        )}
        {offset + found.length < total && (
          <button className="btn btn-sm" onClick={() => setOffset(offset + PICKER_PAGE)}>Next</button>
        )}
      </div>
    </>
  )
}

/**
 * The options.
 *
 * Every default is the cautious one and every departure from it is spelled out in the
 * consequence rather than the setting. "Do not verify" is not a checkbox meaning
 * nothing; it is a change that will be recorded as a claim rather than a fact, and the
 * hint says so.
 */
function OptionsEditor({
  options, setOptions,
}: { options: PushOptions; setOptions: (o: PushOptions) => void }) {
  const set = <K extends keyof PushOptions>(k: K, v: PushOptions[K]) =>
    setOptions({ ...options, [k]: v })

  return (
    <details className="push-options">
      <summary>How it will be applied</summary>
      <div className="stack-sm">
        <label className="field-check">
          <input
            type="checkbox"
            checked={options.confirm}
            onChange={e => set('confirm', e.target.checked)}
          />
          Arm a revert timer where the platform has one
        </label>
        {options.confirm ? (
          <div className="field">
            <label htmlFor="mins">Revert after</label>
            <input
              id="mins"
              type="number"
              min={1}
              max={120}
              value={options.confirm_minutes}
              onChange={e => set('confirm_minutes', Number(e.target.value))}
            />
            <p className="field-hint">
              Minutes. The device puts its own configuration back unless the product
              reconnects{options.verify
                ? ', reads the configuration, finds what was intended, and confirms'
                : ' and confirms'}. This is what makes it safe to change an access list on
              a device you reach through that access list.
            </p>
          </div>
        ) : (
          <p className="field-hint low-confidence">
            Without a timer, a change that removes the collector's path to a device
            cannot be undone by anything here.
          </p>
        )}

        <label className="field-check">
          <input
            type="checkbox"
            checked={options.verify}
            onChange={e => set('verify', e.target.checked)}
          />
          Read the configuration back afterwards and compare it
        </label>
        {!options.verify && (
          <p className="field-hint low-confidence">
            Every device will be recorded as <em>unverified</em> rather than applied.
            Devices accept configuration and decline to apply it, and nothing but a
            read-back catches that. The product only connects to the device once more: if
            that works, the change is kept, and if not, the device counts as failed.
          </p>
        )}

        <label className="field-check">
          <input
            type="checkbox"
            checked={options.save}
            onChange={e => set('save', e.target.checked)}
          />
          {options.verify
            ? 'Save it, after it verifies'
            : 'Save it, once the device has answered a new connection'}
        </label>
        {!options.save && (
          <p className="field-hint low-confidence">
            The change is lost at the next reload.
          </p>
        )}

        <label className="field-check">
          <input
            type="checkbox"
            checked={options.stop_on_error}
            onChange={e => set('stop_on_error', e.target.checked)}
          />
          Stop at the first device that fails
        </label>

        <div className="field">
          <label htmlFor="canary">Pause after</label>
          <input
            id="canary"
            type="number"
            min={0}
            value={options.canary}
            onChange={e => set('canary', Number(e.target.value))}
          />
          <p className="field-hint">
            Devices. The change stops there and waits for somebody to look at the network
            before the rest go. A device that took only part of the change counts too.
            Zero means it does not pause.
          </p>
        </div>

        <div className="field">
          <label htmlFor="conc">Devices at a time</label>
          <input
            id="conc"
            type="number"
            min={1}
            max={16}
            value={options.concurrency}
            onChange={e => set('concurrency', Number(e.target.value))}
          />
          <p className="field-hint">
            One by default, and that is not timidity: across an estate that shares a
            path, the twentieth device is being changed through a network the first
            nineteen have just altered.
          </p>
        </div>
      </div>
    </details>
  )
}

// --- Templates --------------------------------------------------------------------

function TemplatesTab({ caps, canWrite, onChanged }: {
  caps: PushCapabilities | null
  canWrite: boolean
  onChanged: () => void
}) {
  const [list, setList] = useState<PushTemplate[] | null>(null)
  const [editing, setEditing] = useState<PushTemplate | 'new' | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await api.pushTemplates()
      setList(r.templates ?? [])
    } catch (e) {
      setError(String(e))
    }
  }, [])
  useEffect(() => { void load() }, [load])

  const remove = async (t: PushTemplate) => {
    if (!window.confirm(`Delete the template "${t.name}"? Changes that used it keep its name.`)) return
    try {
      await api.deletePushTemplate(t.id)
      await load()
      onChanged()
    } catch (e) {
      setError(String(e))
    }
  }

  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}
      <div className="card-head">
        <div>
          <h2>Templates</h2>
          <p className="field-hint">
            Reusable bodies of configuration. Stored sealed, like a device credential,
            because a template that sets a community or a key is credential material the
            moment it is saved.
          </p>
        </div>
        {canWrite && (
          <button className="btn btn-primary" onClick={() => setEditing('new')}>
            New template
          </button>
        )}
      </div>

      {editing && (
        <TemplateEditor
          template={editing === 'new' ? null : editing}
          caps={caps}
          onDone={() => { setEditing(null); void load(); onChanged() }}
          onCancel={() => setEditing(null)}
        />
      )}

      {list === null ? <Spinner /> : list.length === 0 ? (
        <Empty title="No templates yet">
          A template is a body of configuration worth sending more than once.
        </Empty>
      ) : (
        <div className="table-scroll">
          <table className="report-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Platform</th>
                <th>Risk</th>
                <th className="num">Lines</th>
                <th className="num">Credentials</th>
                <th>Placeholders</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map(t => (
                <tr key={t.id}>
                  <td>
                    {canWrite
                      ? <button className="link-btn" onClick={() => setEditing(t)}>{t.name}</button>
                      : t.name}
                    {t.notes && <div className="field-hint">{t.notes}</div>}
                    {t.withheld && (
                      <div className="field-hint">
                        Body hidden: it could not be masked under the current rules.
                      </div>
                    )}
                  </td>
                  <td>{t.platform || <span className="muted">any</span>}</td>
                  <td><RiskBadge risk={t.risk} /></td>
                  <td className="num">{t.lines}</td>
                  <td className="num">
                    {t.secrets > 0 ? t.secrets : <span className="muted">—</span>}
                  </td>
                  <td>
                    {(t.variables ?? []).length === 0
                      ? <span className="muted">none</span>
                      : (t.variables ?? []).map(v => <code key={v}>{`{{${v}}}`}</code>)}
                  </td>
                  <td>
                    {canWrite && (
                      <button className="btn btn-sm btn-danger" onClick={() => void remove(t)}>
                        Delete
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

function TemplateEditor({
  template, caps, onDone, onCancel,
}: {
  template: PushTemplate | null
  caps: PushCapabilities | null
  onDone: () => void
  onCancel: () => void
}) {
  const [name, setName] = useState(template?.name ?? '')
  const [notes, setNotes] = useState(template?.notes ?? '')
  const [platform, setPlatform] = useState(template?.platform ?? '')
  const [body, setBody] = useState(template?.body ?? '')
  const [revealed, setRevealed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  // An existing template is shown REDACTED. Editing it from the redacted copy would
  // save the masking tokens as the body, so the editor asks for the real one first and
  // says why — and that read is administrator-only and audited.
  const reveal = async () => {
    if (!template) return
    try {
      const r = await api.revealPushTemplate(template.id)
      setBody(r.body)
      setRevealed(true)
    } catch (e) {
      setError(String(e))
    }
  }

  const save = async () => {
    setBusy(true)
    setError('')
    try {
      await api.savePushTemplate({ name, notes, platform, body }, template?.id)
      onDone()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const masked = template !== null && !revealed && (template.secrets ?? 0) > 0

  return (
    <div className="card">
      <div className="card-body stack">
        {error && <Banner tone="error">{error}</Banner>}
        <div className="field">
          <label htmlFor="t-name">Name</label>
          <input id="t-name" value={name} onChange={e => setName(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="t-notes">What it is for</label>
          <input id="t-notes" value={notes} onChange={e => setNotes(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="t-plat">Platform</label>
          <select id="t-plat" value={platform} onChange={e => setPlatform(e.target.value)}>
            <option value="">any platform</option>
            {(caps?.platforms ?? []).filter(p => p.push).map(p => (
              <option key={p.platform} value={p.platform}>{p.display_name}</option>
            ))}
          </select>
          <p className="field-hint">
            Not a safety feature so much as an honest one: "no shutdown" means the same
            thing everywhere and "set system host-name" does not.
          </p>
        </div>

        {masked && (
          <Banner tone="warn">
            This template carries {template?.secrets} credential
            {template?.secrets === 1 ? '' : 's'}, and what is shown below is the masked
            copy. Saving it as it stands would store the masking tokens as the body.{' '}
            <button className="link-btn" onClick={() => void reveal()}>
              Show the real body
            </button>{' '}
            — that read is recorded in the audit trail.
          </Banner>
        )}

        <div className="field">
          <label htmlFor="t-body">Configuration lines</label>
          <textarea
            id="t-body"
            rows={10}
            className="mono"
            value={body}
            onChange={e => setBody(e.target.value)}
          />
          <p className="field-hint">
            Use <code>{'{{name}}'}</code> for a value that differs per device.{' '}
            {Object.keys(caps?.variables ?? {}).length > 0 && (
              <>
                Filled in from the device:{' '}
                {Object.keys(caps?.variables ?? {}).map(v => (
                  <code key={v}>{`{{${v}}}`}</code>
                ))}
              </>
            )}
          </p>
        </div>

        <div className="row">
          <button className="btn btn-primary" disabled={busy || !name.trim() || !body.trim()}
            onClick={() => void save()}>
            {busy ? 'Saving…' : 'Save template'}
          </button>
          <button className="btn" onClick={onCancel}>Cancel</button>
        </div>
      </div>
    </div>
  )
}

// --- What this build can do to each platform --------------------------------------

/**
 * Published rather than assumed, because the answers differ per platform in ways that
 * change what an operator should do — and a product that hid those behind one
 * "Restore" button would be lying three times over.
 */
function Capabilities({ caps }: { caps: PushCapabilities }) {
  const rows = (caps.platforms ?? [])
  return (
    <details className="card push-capabilities">
      <summary>What this build can do to each platform</summary>
      <div className="card-body">
        <div className="table-scroll">
          <table className="report-table">
            <thead>
              <tr>
                <th>Platform</th>
                <th>Write</th>
                <th>Restore</th>
                <th>Can undo itself</th>
                <th>Needs saving</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(p => (
                <tr key={p.platform}>
                  <td>{p.display_name}<div className="field-hint">{p.note}</div></td>
                  <td>{p.push ? 'yes' : <span className="muted">no</span>}</td>
                  <td>
                    {p.restore === 'replace'
                      ? 'exactly, in one operation'
                      : p.restore === 'diff'
                        ? 'derived from a diff'
                        : <span className="muted">not generated</span>}
                  </td>
                  <td>
                    {p.confirm
                      ? 'yes, with a revert timer'
                      : <span className="low-confidence">no</span>}
                  </td>
                  <td>{p.needs_save ? 'yes' : <span className="muted">no</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="field-hint">
          A <strong>replace</strong> leaves the device holding exactly the stored
          version. A <strong>derived</strong> restore leaves it holding the product's
          reading of how to get there, which is correct but is reasoning rather than a
          copy — read the plan. Where a platform cannot undo a change by itself, a change
          that removes this collector's path to the device cannot be undone from here.
        </p>
      </div>
    </details>
  )
}
