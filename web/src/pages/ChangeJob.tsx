import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import {
  api, type PushCapabilities, type PushJob, type PushOverlap, type PushTask, type User,
} from '../lib/api'
import { Banner, Card, Spinner, Stat } from '../components/Primitives'
import {
  JobStateBadge, PlanListing, PlanNotes, RiskBadge, TaskStateBadge,
  VerificationCard, planSummary, shortTime, since, strategyLabel,
} from '../components/PlanView'

/**
 * One change: what it would send, device by device, and the button that sends it.
 *
 * This page is the four-eyes check, so it is built for the person who did NOT prepare
 * the change. Everything that argues for applying it is above the fold and everything
 * that argues against it is impossible to miss:
 *
 * The APPLY BUTTON IS NOT THE FIRST THING. The plans are. A reviewer who has not
 * scrolled has not reviewed, and the commands are the only thing worth reviewing.
 *
 * REFUSALS AND BLOCKS ARE NOT WARNINGS. A device whose plan contains a refused command is
 * never sent anything, and the page names it beside the button, so that nobody approves the
 * change in the belief that it is included. Where nothing is left to send, the page says that
 * in the place of the button, because a disabled button with a tooltip is how an operator
 * concludes the product is broken.
 *
 * AFTERWARDS, THE PAGE IS EVIDENCE. The verification, the residual lines and the
 * transcript stay on it for as long as the job is kept, because "we pushed that in
 * March" is a claim and the read-back is the proof.
 */

export function ChangeJobPage({ user }: { user: User }) {
  const { id } = useParams<{ id: string }>()
  const jobID = Number(id)
  const navigate = useNavigate()
  const isAdmin = user.role === 'admin'
  const canWrite = isAdmin || user.role === 'operator'

  const [job, setJob] = useState<PushJob | null>(null)
  const [tasks, setTasks] = useState<PushTask[]>([])
  const [overlaps, setOverlaps] = useState<PushOverlap[]>([])
  // can_apply says the JOB is in a state that can be applied; caps.enabled says this
  // NODE will send anything at all. They are different refusals and a reviewer is owed
  // whichever one is true, so both are fetched.
  const [canApply, setCanApply] = useState(false)
  const [fourEyes, setFourEyes] = useState(false)
  const [pushEnabled, setPushEnabled] = useState(true)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [note, setNote] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await api.pushJob(jobID)
      setJob(r.job)
      setTasks(r.tasks ?? [])
      setOverlaps(r.overlaps ?? [])
      setCanApply(r.can_apply)
      setFourEyes(r.four_eyes)
      setError('')
    } catch (e) {
      setError(String(e))
    } finally {
      setLoading(false)
    }
  }, [jobID])

  useEffect(() => { void load() }, [load])

  useEffect(() => {
    void (async () => {
      try {
        const c: PushCapabilities = await api.pushCapabilities()
        setPushEnabled(c.enabled)
      } catch {
        // Not fatal: the page's job is to show the plan, and a capabilities call that
        // failed is no reason to hide it. The apply button is still gated by the
        // server.
      }
    })()
  }, [])

  // While a change is planning or applying, this page is the only place anybody can
  // see what the collector is doing to the network, so it refreshes itself. Four
  // seconds: a device takes a few to answer, and a slower poll makes a working push
  // look stalled.
  // One that was cancelled while it was running is still being concluded.
  const live = job
    ? ['planning', 'applying'].includes(job.state) || (job.state === 'cancelled' && !job.finished_at)
    : false
  useEffect(() => {
    if (!live) return
    const t = setInterval(() => void load(), 4000)
    return () => clearInterval(t)
  }, [live, load])

  const apply = async () => {
    if (!job) return
    // The count in the question is the number of devices that would actually be
    // written to, not the number in scope. "Apply to 40 devices?" when 37 of them
    // already match is a question that trains people to click through it.
    // The state says which those are, and not the lines of the plan: those can be missing
    // because this server may not show them, and are sent all the same.
    const n = tasks.filter(t => t.state === 'planned').length
    const ok = window.confirm(
      `Apply "${job.name}" to ${n} device${n === 1 ? '' : 's'}?\n\n`
      + 'This sends configuration to the network. '
      + (job.options.confirm
        ? `Each device that supports it will hold a ${job.options.confirm_minutes}-minute `
          + (job.options.verify
            ? 'revert timer until the change has been read back and confirmed.'
            : 'revert timer until it has answered a new connection. Nothing is read back.')
        : 'No revert timer was requested, so a change that cuts this collector off from '
          + 'a device cannot be undone from here.'),
      )
    if (!ok) return
    setBusy('apply')
    setError('')
    try {
      await api.applyPushJob(job.id)
      await load()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy('')
    }
  }

  const cancel = async () => {
    if (!job) return
    setBusy('cancel')
    try {
      const r = await api.cancelPushJob(job.id)
      setNote(r.note)
      await load()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy('')
    }
  }

  const remove = async () => {
    if (!job) return
    if (!window.confirm(
      `Delete "${job.name}"? The plans, the read-backs and the transcripts go with it. `
      + 'The audit trail and the configuration versions it captured stay.')) return
    try {
      await api.deletePushJob(job.id)
      navigate('/changes')
    } catch (e) {
      setError(String(e))
    }
  }

  if (loading) return <Spinner label="Reading the change…" />
  if (!job) {
    return (
      <div className="stack">
        {error && <Banner tone="error">{error}</Banner>}
        <p><Link to="/changes">Back to changes</Link></p>
      </div>
    )
  }

  const planned = tasks.filter(t => t.state === 'planned')
  const refused = tasks.filter(t => t.state === 'blocked' && t.plan?.risk === 'refused')
  const blocked = tasks.filter(t => t.state === 'blocked' && t.plan?.risk !== 'refused')
  const armed = tasks.filter(t => t.timer_running)
  const worst = job.risk

  return (
    <div className="stack">
      <div className="card-head">
        <div>
          <h1>{job.name}</h1>
          <p className="field-hint">
            <Link to="/changes">Changes</Link>
            {' · '}{job.kind === 'restore' ? 'restore' : 'configuration lines'}
            {job.template_name ? ` · ${job.template_name}` : ''}
            {job.source_label ? ` · from ${job.source_label}` : ''}
            {' · asked for by '}{job.requested_by || 'unknown'}
            {' '}{shortTime(job.requested_at)}
          </p>
        </div>
        <div className="row">
          <JobStateBadge state={job.state} waiting={job.waiting} />
          <RiskBadge risk={worst} />
        </div>
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {note && <Banner tone="info">{note}</Banner>}

      {armed.length > 0 && (
        <Banner tone="error">
          <strong>
            {armed.length} device{armed.length === 1 ? '' : 's'} holding an unconfirmed
            change.
          </strong>{' '}
          The revert timer is running. Unless {armed.length === 1 ? 'the device is' : 'they are'}{' '}
          reached again and told to keep the change before it runs out,{' '}
          {armed.length === 1 ? 'the device' : 'each device'} puts its own configuration
          back on its own — which is the intended behaviour, not a fault.
        </Banner>
      )}

      {job.state === 'paused' && (
        <Banner tone="warn">
          Paused after {job.devices_changed} device
          {job.devices_changed === 1 ? '' : 's'}, as asked. Look at the network, then
          apply again to send the rest, or cancel to stop here. The devices already
          changed stay changed.
        </Banner>
      )}

      {job.error && <Banner tone="error">{job.error}</Banner>}

      {overlaps.length > 0 && (
        <Banner tone="warn">
          Another change still has to do with some of the same devices:{' '}
          {overlaps.map((o, i) => (
            <span key={o.job_id}>
              {i > 0 ? ', ' : ''}
              <Link to={`/changes/${o.job_id}`}>{o.name}</Link>{' '}
              ({o.devices} device{o.devices === 1 ? '' : 's'})
            </span>
          ))}
          . Neither change waits for the other as a whole. Whichever comes to a device first
          changes it. The other then finds that the device is not what its plan was made from,
          sends nothing to it, and stops there if it is set to stop at the first failure. Only a
          device that is being changed at that moment, or whose revert timer is running, is
          waited for.
        </Banner>
      )}

      <JobStats job={job} tasks={tasks} />

      <Apply
        job={job}
        canApply={canApply}
        canWrite={canWrite}
        isAdmin={isAdmin}
        fourEyes={fourEyes}
        pushEnabled={pushEnabled}
        planned={planned.length}
        unseen={planned.filter(t => t.withheld).length}
        refused={refused.map(t => t.hostname)}
        blocked={blocked.length}
        armed={armed.length}
        busy={busy}
        onApply={apply}
        onCancel={cancel}
        onDelete={remove}
        who={user.email}
      />

      <Options job={job} />

      {job.state === 'planning' && tasks.length === 0 && (
        <Spinner label="Reading every device in scope…" />
      )}

      <div className="stack">
        {tasks.map(t => <TaskCard key={t.id} task={t} job={job} />)}
      </div>
    </div>
  )
}

function JobStats({ job, tasks }: { job: PushJob; tasks: PushTask[] }) {
  // Counted from the devices. The job's own tally puts one that was changed under changed,
  // however that went.
  const attention = tasks.filter(t =>
    ['failed', 'stale', 'blocked', 'drifted', 'reverted'].includes(t.state)
    || (t.state === 'unverified' && !t.verification?.waived)).length
  return (
    <div className="grid grid-4">
      <Stat label="In scope" value={job.devices_total} sub="devices this change covers" />
      <Stat
        label="Changed"
        value={job.devices_changed}
        tone={job.devices_changed > 0 ? 'good' : 'neutral'}
        sub="written to; how it went is on each device"
      />
      <Stat
        label="Already matched"
        value={job.devices_no_change}
        sub="nothing to send"
      />
      <Stat
        label="Needing attention"
        value={attention}
        tone={attention > 0 ? 'serious' : 'neutral'}
        sub={job.devices_blocked > 0
          ? `${job.devices_blocked} of them refused before anything was sent`
          : 'not as intended, or nobody can say'}
      />
    </div>
  )
}

/**
 * The decision.
 *
 * Deliberately a card of its own rather than a button in the header. The reasons a
 * change cannot be applied are more useful than the button, so they take the button's
 * place rather than sitting beside it greyed out.
 */
function Apply({
  job, canApply, canWrite, isAdmin, fourEyes, pushEnabled, planned, unseen, refused, blocked, armed,
  busy, onApply, onCancel, onDelete, who,
}: {
  job: PushJob
  canApply: boolean
  pushEnabled: boolean
  canWrite: boolean
  isAdmin: boolean
  fourEyes: boolean
  planned: number
  unseen: number
  refused: string[]
  blocked: number
  armed: number
  busy: string
  onApply: () => void
  onCancel: () => void
  onDelete: () => void
  who: string
}) {
  const sameHand = fourEyes && job.requested_by === who
  const stopping = ['planning', 'planned', 'applying', 'paused'].includes(job.state)
  const resting = job.state === 'applied' || job.state === 'partial'
    || job.state === 'failed' || job.state === 'cancelled'

  // Every reason this cannot go, in the order a reviewer would hit them.
  const reasons: string[] = []
  if (!isAdmin) {
    reasons.push('Applying a change needs an administrator. Anyone who can write may '
      + 'prepare one and anyone at all may read it, but sending configuration to the '
      + 'network is a separate permission on purpose.')
  }
  if (sameHand) {
    reasons.push('This node requires two people: you asked for this change, so somebody '
      + 'else has to apply it.')
  }
  const never = 'this product refuses to send — a reload, an erase, a reformat or a change of '
    + 'boot image. Those cannot be diffed, read back, or undone by a revert timer, so '
    + 'they are refused however they were typed.'
  const named = refused.slice(0, 6).join(', ')
    + (refused.length > 6 ? ` and ${refused.length - 6} more` : '')
  const nothingLeft = refused.length > 0 && planned === 0
    && ['planned', 'failed'].includes(job.state)
  if (nothingLeft) {
    reasons.push(`The plan for ${named} contains commands ${never} Nothing is left to send.`)
  }
  if (unseen > 0) {
    reasons.push(`The plans of ${unseen} of the ${planned} devices to be changed cannot be shown `
      + 'by this server, so nobody can have reviewed them. They were stored under older '
      + 'masking rules and could not be masked again; the server log says why.')
  }
  if (!pushEnabled) {
    reasons.push('No running server applies configuration changes, so this one can be read '
      + 'and cancelled but not applied. Set push.enabled on at least one.')
  }
  if (!canApply && job.state !== 'paused' && reasons.length === 0) {
    reasons.push(`This change is ${job.state} and is not waiting to be applied.`)
  }

  return (
    <Card
      title="Apply"
      note={job.state === 'planned'
        ? 'Nothing has been sent to any device yet. Read the plans below first — they are '
          + 'the exact commands, in the exact order, and the only thing worth reviewing.'
        : undefined}
    >
      <div className="stack-sm">
        {reasons.map((r, i) => (
          <Banner key={i} tone={nothingLeft && r.includes(never) ? 'error' : 'warn'}>
            {r}
          </Banner>
        ))}

        {refused.length > 0 && !nothingLeft && (
          <Banner tone="error">
            Not included: {named}. The plan for {refused.length === 1 ? 'it' : 'each of them'}{' '}
            contains commands {never} Nothing is sent to{' '}
            {refused.length === 1 ? 'that device' : 'those devices'}.
          </Banner>
        )}

        {blocked > 0 && (
          <Banner tone="warn">
            {blocked} {refused.length > 0 ? 'other ' : ''}device{blocked === 1 ? ' was' : 's were'}{' '}
            blocked at plan time and {blocked === 1 ? 'is' : 'are'} left out.
          </Banner>
        )}

        <div className="row">
          {(job.state === 'planned' || job.state === 'paused') && (
            <button
              className="btn btn-danger"
              disabled={reasons.length > 0 || busy !== ''}
              onClick={onApply}
            >
              {busy === 'apply'
                ? 'Sending…'
                : job.state === 'paused'
                  ? `Send to the remaining ${planned} device${planned === 1 ? '' : 's'}`
                  : `Send this to ${planned} device${planned === 1 ? '' : 's'}`}
            </button>
          )}

          {stopping && (
            <button className="btn" disabled={busy !== ''} onClick={onCancel}>
              {busy === 'cancel' ? 'Stopping…' : 'Cancel'}
            </button>
          )}

          {resting && isAdmin && (
            <button className="btn btn-sm btn-danger" onClick={onDelete}>Delete</button>
          )}
        </div>

        {job.state === 'applying' && job.waiting && (
          <Banner tone="warn">
            {pushEnabled
              ? 'Approved; waiting for a server that applies changes to take it up. They work '
                + 'on a few changes at a time (push.jobs).'
              : 'Approved, but no running server applies changes: set push.enabled on at '
                + 'least one.'}{' '}
            Nothing is being sent. If none takes it up in time, the change is ended and has
            to be asked for again.
          </Banner>
        )}

        {job.state === 'cancelled' && !job.finished_at && (
          <p className="field-hint">
            Cancelled. Nothing more is begun on. If a device was being changed at that moment,
            what became of it is still to be recorded.
          </p>
        )}

        {job.state === 'applying' && !job.waiting && (
          <p className="field-hint">
            In progress. {job.options.concurrency === 1
              ? 'One device at a time.'
              : `${job.options.concurrency} devices at a time.`}{' '}
            Cancelling stops the devices that have not started; it does not undo the ones
            already changed — for that, use each device's rollback, which is recorded
            below.
          </p>
        )}

        {armed > 0 && (
          <p className="field-hint">
            Cancelling now leaves a device whose timer runs to be concluded, or to revert by itself, which
            is the safe direction and is why stopping needs no administrator.
          </p>
        )}

        {job.approved_by && (
          <p className="field-hint">
            Applied by {job.approved_by} {shortTime(job.approved_at)}
            {fourEyes && job.approved_by !== job.requested_by
              ? ', who is not the person who asked for it.'
              : '.'}
          </p>
        )}

        {canWrite && !isAdmin && job.state === 'planned' && (
          <p className="field-hint">
            You can cancel this change, and you can prepare others.
          </p>
        )}
      </div>
    </Card>
  )
}

/** What was asked for, in the terms the executor will act on. */
function Options({ job }: { job: PushJob }) {
  const o = job.options
  return (
    <details className="card push-options">
      <summary>How this will be, or was, applied</summary>
      <div className="card-body">
        <dl className="kv">
          <dt>Revert timer</dt>
          <dd>
            {o.confirm
              ? `armed for ${o.confirm_minutes} minute${o.confirm_minutes === 1 ? '' : 's'} `
                + 'on every platform that has one, and confirmed only after the '
                + (o.verify
                  ? 'configuration has been read back over a fresh connection'
                  : 'device has answered a fresh connection')
              : <span className="low-confidence">
                  not armed — nothing here can undo a change that cuts the collector off
                </span>}
          </dd>
          <dt>Read back afterwards</dt>
          <dd>
            {o.verify
              ? 'yes, over a new connection, and compared with what was intended'
              : <span className="low-confidence">
                  no — every device will be recorded as unverified rather than applied
                </span>}
          </dd>
          <dt>Saved</dt>
          <dd>
            {o.save
              ? (o.verify
                ? 'yes, after it verifies — never before, because saving a wrong change '
                  + 'removes the last remedy'
                : 'yes, once the device has answered a new connection')
              : <span className="low-confidence">no — lost at the next reload</span>}
          </dd>
          <dt>On the first failure</dt>
          <dd>{o.stop_on_error ? 'stop' : 'carry on to the next device'}</dd>
          <dt>Pause after</dt>
          <dd>{o.canary > 0 ? `${o.canary} device${o.canary === 1 ? '' : 's'}` : 'no pause'}</dd>
          <dt>At a time</dt>
          <dd>{o.concurrency} device{o.concurrency === 1 ? '' : 's'}</dd>
        </dl>
      </div>
    </details>
  )
}

/**
 * One device.
 *
 * The plan is open by default and everything else is folded, because the plan is the
 * thing somebody is here to read and the transcript is the thing they will want only
 * when something has gone wrong.
 */
function TaskCard({ task, job }: { task: PushTask; job: PushJob }) {
  const [transcript, setTranscript] = useState<string | null>(task.transcript ?? null)
  const [loadingText, setLoadingText] = useState(false)

  // Transcripts are stripped from the list response — forty of them is a megabyte of
  // terminal output nobody asked for. Fetched per device, on demand.
  const fetchTranscript = async () => {
    if (transcript !== null) return
    setLoadingText(true)
    try {
      const r = await api.pushTask(task.id)
      setTranscript(r.task.transcript ?? '')
    } catch (e) {
      setTranscript(`could not be read: ${String(e)}`)
    } finally {
      setLoadingText(false)
    }
  }

  const plan = task.plan
  const hasPlan = (plan?.lines?.length ?? 0) > 0

  return (
    <section className={`card push-task push-task-${task.state}`}>
      <header className="card-head">
        <div>
          <h3>
            <Link to={`/devices/${task.device_id}`}>{task.hostname}</Link>
          </h3>
          <p className="field-hint">
            {task.platform}
            {plan?.strategy ? ` · ${strategyLabel(plan.strategy)}` : ''}
            {hasPlan ? ` · ${planSummary(plan)}` : ''}
            {task.started_at ? ` · started ${shortTime(task.started_at)}` : ''}
          </p>
        </div>
        <div className="row">
          {plan && <RiskBadge risk={plan.risk} />}
          <TaskStateBadge state={task.state} />
        </div>
      </header>

      <div className="card-body stack-sm">
        {task.withheld && (
          <Banner tone="warn">
            The plan and transcript were stored under older masking rules and could not be
            masked again, so they are not shown. The server log says why.
          </Banner>
        )}
        {task.reason && <p className="field-hint">{task.reason}</p>}
        {task.error && <Banner tone="error">{task.error}</Banner>}

        {task.timer_running ? (
          <Banner tone="warn">
            Its revert timer was started {since(task.confirm_armed_at)}. Unless the device is
            told to keep the change, it puts its own configuration back when the timer runs
            out, {shortTime(task.confirm_until)}.
          </Banner>
        ) : task.confirm_armed_at && !task.confirmed_at && (
          <p className="field-hint">
            Its revert timer was started {shortTime(task.confirm_armed_at)} and was not
            confirmed. It has run out since.
          </p>
        )}

        {task.state === 'stale' && (
          <Banner tone="warn">
            The device's configuration changed between planning this and applying it, so
            nothing was sent. The plan below was written against a configuration this
            device no longer has — plan it again rather than trusting it.
          </Banner>
        )}

        <PlanNotes notes={plan?.notes} />

        {plan?.refusals && plan.refusals.length > 0 && (
          <Banner tone="error">
            Refused: {plan.refusals.join('; ')}.
          </Banner>
        )}

        {hasPlan ? (
          <details open>
            <summary>What would be sent ({planSummary(plan)})</summary>
            <PlanListing plan={plan} />
          </details>
        ) : task.state === 'no_change' ? (
          <p className="field-hint">
            This device already matches. Nothing was sent, and nothing was saved.
          </p>
        ) : null}

        {(task.rollback?.lines?.length ?? 0) > 0 && (
          <details>
            <summary>
              How to put it back ({planSummary(task.rollback)})
              {task.rollback.notes?.includes('exact')
                ? ' — computed from before and after'
                : ''}
            </summary>
            <PlanListing plan={task.rollback} />
          </details>
        )}

        {task.verification?.checked || task.verification?.reason
          ? <VerificationCard v={task.verification} />
          : null}

        {(task.pre_version_id || task.post_version_id) && (
          <p className="field-hint">
            {task.pre_version_id && (
              <>
                Configuration before:{' '}
                <Link to={`/configuration?version=${task.pre_version_id}`}>
                  #{task.pre_version_id}
                </Link>
              </>
            )}
            {task.pre_version_id && task.post_version_id ? ' · ' : ''}
            {task.post_version_id && (
              <>
                after:{' '}
                <Link to={`/configuration?version=${task.post_version_id}`}>
                  #{task.post_version_id}
                </Link>
              </>
            )}
            . Both are stored versions like any other, so the ordinary diff shows exactly
            what this change did.
          </p>
        )}

        {['applied', 'unverified', 'drifted', 'reverted', 'failed'].includes(task.state) && (
          <details onToggle={() => void fetchTranscript()}>
            <summary>Session transcript</summary>
            {loadingText ? <Spinner /> : (
              <pre className="mono transcript">
                {transcript !== '' ? transcript
                  : task.withheld ? 'Not shown; see above.' : 'No transcript was kept.'}
              </pre>
            )}
            <p className="field-hint">
              Everything sent and everything the device replied, with credentials masked.
              This is what the product actually did, not what it meant to do.
            </p>
          </details>
        )}

        {task.confirmed_at && (
          <p className="field-hint">
            Confirmed {shortTime(task.confirmed_at)}, after {job.options.verify
              ? 'the configuration was read back and matched'
              : 'the device had answered a new connection'}. Until then the device was
            holding its own way out.
          </p>
        )}

        {(task.state === 'applied' || (task.state === 'unverified' && task.verification?.waived))
          && !job.options.save && (
          <p className="field-hint low-confidence">
            Not saved, as asked. This device loses the change at its next reload.
          </p>
        )}
      </div>
    </section>
  )
}
