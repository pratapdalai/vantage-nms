import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import {
  api, type PushCapabilities, type PushJob, type PushTask, type User,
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
 * REFUSALS AND BLOCKS ARE NOT WARNINGS. A plan containing a refused command cannot be
 * applied at all, and the page says that where the button would be rather than next to
 * it, because a disabled button with a tooltip is how an operator concludes the product
 * is broken.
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
  const live = job ? ['planning', 'applying'].includes(job.state) : false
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
    const changing = tasks.filter(
      t => t.state === 'planned' && (t.plan?.lines?.length ?? 0) > 0)
    const n = changing.length
    const ok = n === 0
      ? window.confirm(
        `Every device in "${job.name}" already matches, so this will send nothing. `
        + 'Run it anyway to record that?')
      : window.confirm(
      `Apply "${job.name}" to ${n} device${n === 1 ? '' : 's'}?\n\n`
      + 'This sends configuration to the network. '
      + (job.options.confirm
        ? `Each device that supports it will hold a ${job.options.confirm_minutes}-minute `
          + 'revert timer until the change has been read back and confirmed.'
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

  const refused = tasks.filter(t => t.plan?.risk === 'refused')
  const blocked = tasks.filter(t => t.state === 'blocked')
  const armed = tasks.filter(t => t.confirm_armed_at && !t.confirmed_at
    && ['applying', 'unverified'].includes(t.state))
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
          <JobStateBadge state={job.state} />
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
          The revert timer is running. If this collector cannot reconnect and read the
          configuration back, {armed.length === 1 ? 'the device' : 'each device'} will put
          its own configuration back on its own — which is the intended behaviour, not a
          fault.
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

      <JobStats job={job} />

      <Apply
        job={job}
        canApply={canApply}
        canWrite={canWrite}
        isAdmin={isAdmin}
        fourEyes={fourEyes}
        pushEnabled={pushEnabled}
        refused={refused.length}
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

function JobStats({ job }: { job: PushJob }) {
  return (
    <div className="grid grid-4">
      <Stat label="In scope" value={job.devices_total} sub="devices this change covers" />
      <Stat
        label="Changed"
        value={job.devices_changed}
        tone={job.devices_changed > 0 ? 'good' : 'neutral'}
        sub="applied and read back"
      />
      <Stat
        label="Already matched"
        value={job.devices_no_change}
        sub="nothing to send"
      />
      <Stat
        label="Needing attention"
        value={job.devices_failed + job.devices_blocked}
        tone={job.devices_failed + job.devices_blocked > 0 ? 'serious' : 'neutral'}
        sub={job.devices_blocked > 0
          ? `${job.devices_blocked} refused at plan time`
          : 'failed or unverified'}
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
  job, canApply, canWrite, isAdmin, fourEyes, pushEnabled, refused, blocked, armed,
  busy, onApply, onCancel, onDelete, who,
}: {
  job: PushJob
  canApply: boolean
  pushEnabled: boolean
  canWrite: boolean
  isAdmin: boolean
  fourEyes: boolean
  refused: number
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
  if (refused > 0) {
    reasons.push(`${refused} device plan${refused === 1 ? ' contains a command' : 's contain commands'} `
      + 'this product refuses to send — a reload, an erase, a reformat or a change of '
      + 'boot image. Those cannot be diffed, read back, or undone by a revert timer, so '
      + 'they are refused however they were typed.')
  }
  if (!pushEnabled) {
    reasons.push('Configuration push is switched off on this node, so this change can be '
      + 'read and cancelled but not applied. Set push.enabled to turn it on.')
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
          <Banner key={i} tone={refused > 0 && i === reasons.length - 1 ? 'error' : 'warn'}>
            {r}
          </Banner>
        ))}

        {blocked > 0 && refused === 0 && (
          <Banner tone="warn">
            {blocked} device{blocked === 1 ? ' was' : 's were'} blocked at plan time and
            will be skipped. The rest can still go.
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
                  ? 'Send to the remaining devices'
                  : `Send this to ${job.devices_total} device${job.devices_total === 1 ? '' : 's'}`}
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

        {job.state === 'applying' && (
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
            Cancelling now would leave the armed devices to revert by themselves, which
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
                + 'configuration has been read back over a fresh connection'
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
              ? 'yes, after it verifies — never before, because saving a wrong change '
                + 'removes the last remedy'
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
  const armed = Boolean(task.confirm_armed_at) && !task.confirmed_at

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

        {armed && (
          <Banner tone="warn">
            Armed {since(task.confirm_armed_at)} and not yet confirmed. The device will
            put its own configuration back when the timer expires.
          </Banner>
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
            Confirmed {shortTime(task.confirmed_at)}, after the configuration was read
            back and matched. Until then the device was holding its own way out.
          </p>
        )}

        {task.state === 'applied' && !job.options.save && (
          <p className="field-hint low-confidence">
            Not saved, as asked. This device loses the change at its next reload.
          </p>
        )}
      </div>
    </section>
  )
}
