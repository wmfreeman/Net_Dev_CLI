"""Download and install jobs: busy and disk checks, running jobs on many firewalls, and results CSVs."""

import datetime
import re
import time

import requests

from net_dev_cli import runlog
from net_dev_cli.paths import config_folder
from net_dev_cli.state import CONNECTION
from net_dev_cli.console import confirm, print_table, stage
from net_dev_cli.csvout import saved_text, write_csv
from net_dev_cli.config import SETTINGS
from net_dev_cli.paloalto.api import (
    JOB_BUSY_STATUSES, SKIPPED, PanError, connection_error_text, ident, message_text, parallel, short_date,
    version_key,
)
from net_dev_cli.paloalto.ha import ha_label
from net_dev_cli.paloalto.auth import peer_text
from net_dev_cli.paloalto.selection import skipped_rows

DONE, FAILED, STOPPED = 'DONE', 'FAILED', 'STOPPED'
# A firewall a batch stopped before starting (stop_after_failures, or not continuing after a test
# group), and a request that got no reply, so whether it started is unknown
NOT_STARTED, UNKNOWN = 'NOT STARTED', 'UNKNOWN'

# Download and install jobs: status polls in a row that can fail (the management plane can be busy
# mid-install) before the job is reported as lost
JOB_POLL_FAILURES = 3

# A firewall whose job check is older than this is checked again just before its next step; a
# firewall waiting in the queue behind a job is checked this often
BUSY_RECHECK = 60

# PAN-OS download safeguards (config.yml can change the limits; see the README). An image is
# downloaded into /opt/pancfg, then moved to /opt/panrepo while it's loaded into the software
# manager, so pancfg needs room for the largest image and panrepo for all of them. A firewall whose
# disk use would pass disk_warn_percent is only included if you say so.
PANCFG = '/opt/pancfg'
PANREPO = '/opt/panrepo'

# Size assumed for an image the release list gives none for
UNKNOWN_IMAGE_MB = 1500

# Job failures that mean something is wrong with the firewall itself, not with the request. They
# count towards stop_after_failures, and a firewall that had one isn't tried again this session
# without asking.
IMAGE_CORRUPT = re.compile(r'md5sum|checksums? did not match|authentication error|rpm internal error|'
                           r'region trailer|error reading package|corrupt', re.IGNORECASE)
MANAGEMENT_LOST = re.compile(r'actively refused|response was not xml|remote end closed|connection aborted|'
                             r'lost track of job', re.IGNORECASE)


def disk_for(path, disks):
    """(mount point, {'used', 'free'}) of the filesystem holding path - its own mount, or the
    nearest parent mount if it isn't mounted separately. (None, None) if none is listed."""
    mounts = [m for m in disks if path == m or path.startswith(m.rstrip('/') + '/')]
    if not mounts:
        return None, None
    mount = max(mounts, key=len)
    return mount, disks[mount]


def disk_needs(sizes, disks):
    """What downloading images of these sizes (MB) one after another needs on each filesystem:
    {mount: MB}. Each image lands in /opt/pancfg, then moves to /opt/panrepo before the next one
    starts - so pancfg needs room for the largest, panrepo for them all. On one shared filesystem
    that's the total. Raises LookupError if a path's filesystem isn't listed."""
    mounts = {}
    for path in (PANCFG, PANREPO):
        mounts[path], _ = disk_for(path, disks)
        if mounts[path] is None:
            raise LookupError(f"couldn't find the filesystem holding {path} in show system disk-space")
    if mounts[PANCFG] == mounts[PANREPO]:
        return {mounts[PANREPO]: sum(sizes)}
    return {mounts[PANCFG]: max(sizes, default=0), mounts[PANREPO]: sum(sizes)}


def image_mb(release):
    """An image's size in MB from its release-list entry, or UNKNOWN_IMAGE_MB if it doesn't say."""
    kb = release.get('size-kb', '')
    if kb.isdigit():
        return int(kb) / 1024
    try:
        return float(release.get('size') or UNKNOWN_IMAGE_MB)
    except ValueError:
        return UNKNOWN_IMAGE_MB


def jobs_text(jobs):
    """'job 27488 (Downld) still running' - why a firewall with jobs queued or running is skipped."""
    parts = [f"{job_id} ({job_type}, {JOB_BUSY_STATUSES[status]})" for job_id, job_type, status in jobs[:3]]
    more = f" and {len(jobs) - 3} more" if len(jobs) > 3 else ''
    return f"{'job' if len(jobs) == 1 else 'jobs'} {', '.join(parts)}{more} not finished"


def busy_check_text(fw, outcome):
    """Why fw is skipped, from its running_jobs() outcome (a job list, or the exception raised), or
    None if nothing is running on it."""
    if isinstance(outcome, requests.ReadTimeout):
        return f"not responding - no reply within {fw.timeout[1]}s to the running-jobs check"
    if isinstance(outcome, Exception):
        return f"could not check for running jobs: {connection_error_text(outcome)}"
    return jobs_text(outcome) if outcome else None


def check_busy(firewalls):
    """{fw: reason} for the firewalls that have a job queued or running, or that couldn't be checked.
    Nothing that changes a firewall is started on these."""
    if not firewalls:
        return {}
    print(f"Checking {len(firewalls)} firewall(s) for jobs already running...")
    busy = {}
    for fw, outcome in parallel(lambda fw: fw.running_jobs(), firewalls).items():
        reason = busy_check_text(fw, outcome)
        if reason:
            busy[fw] = reason
    return busy


def set_action(rows, fw, text):
    """Set the Action column of fw's row(s) in a plan table."""
    for row in rows:
        if row.get('#') == str(fw.number):
            row['Action'] = text


def queue_timeout_of(firewalls):
    """The queue timeout for a run: the shortest of its firewalls' (they all share the config)."""
    return min((fw.queue_timeout for fw in firewalls), default=0)


def exclude_busy(rows, plans):
    """Check the plan's firewalls for running jobs. One that can't be checked is left out of plans;
    one with a job queued or running waits in the queue (if queue_timeout allows - otherwise it's
    left out too). Their rows are marked. Returns (when the check was made, {fw: reason} queued),
    for run_jobs."""
    queue_timeout = queue_timeout_of(plans)
    queued = {}
    for fw, outcome in parallel(lambda fw: fw.running_jobs(), list(plans)).items():
        reason = busy_check_text(fw, outcome)
        if not reason:
            continue
        if isinstance(outcome, Exception) or not queue_timeout:
            del plans[fw]
            set_action(rows, fw, f"Skip - {reason}")
        else:
            queued[fw] = reason
            action = next((r.get('Action', '') for r in rows if r.get('#') == str(fw.number)), '')
            set_action(rows, fw, f"Queue - wait for {reason.replace(' not finished', '')} to finish, then: {action}")
    return time.monotonic(), queued


def explain_failure(reason):
    """(kind, text) for a failed step. kind is 'corrupt' when the firewall's own checks rejected
    the image it stored, 'management' when its management plane stopped answering, else None."""
    if IMAGE_CORRUPT.search(reason):
        return 'corrupt', f"image corrupted on the firewall's disk - check its storage, don't retry. Firewall said: {reason}"
    if MANAGEMENT_LOST.search(reason):
        return 'management', f"the firewall's management stopped responding - check it before retrying ({reason})"
    return None, reason


def recover_job(fw):
    """After a download or install request got no reply: the newest job queued or running on the
    firewall - most likely the one the request started, since nothing was running when it was
    sent. None if there's none, or the firewall doesn't answer."""
    try:
        jobs = fw.running_jobs()
    except (PanError, requests.RequestException):
        return None
    return jobs[0][0] if jobs and jobs[0][0] else None


def write_results(action, rows, firewalls=()):
    """Save a results table as CSV next to the run log (<log name>_<HHMMSS>_<action>.csv), with
    each firewall's hostname and HA state, for records or a support case. Without a run log (its
    folder can't be written), it goes to the download folder as <date>_<time>_<action>.csv instead -
    for Run Macro the CSV is the whole result, so it's never just dropped."""
    if not rows:
        return
    by_number = {str(fw.number): fw for fw in firewalls}
    for fw in getattr(firewalls, 'skipped', []):
        by_number[str(fw.number)] = fw
    slug = re.sub(r'[^a-z0-9]+', '-', action.lower()).strip('-')
    moment = datetime.datetime.now()
    if runlog.LOG:
        folder, prefix = runlog.LOG.path.parent, f"{runlog.LOG.path.stem}_{moment:%H%M%S}"
    else:
        folder = config_folder((CONNECTION.config or {}).get('download_folder') or SETTINGS['download_folder'].default)
        prefix = f"{moment:%Y-%m-%d_%H%M%S}"
    path = folder / f"{prefix}_{slug}.csv"
    number = 1
    while path.exists():
        number += 1
        path = folder / f"{prefix}_{slug}-{number}.csv"
    columns = ['Time', '#', 'Firewall', 'Hostname', 'HA', 'HA Peer']
    for row in rows:
        columns += [c for c in row if c not in columns]
    now = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"

    def full(row):
        fw = by_number.get(row.get('#'))
        return {'Time': now, 'Hostname': (fw.hostname or fw.expected_hostname or '') if fw else '',
                'HA': ha_label(fw) if fw else '', 'HA Peer': peer_text(fw) if fw else '', **row}
    try:
        folder.mkdir(parents=True, exist_ok=True)
        paths = write_csv(path, columns, (full(row) for row in rows))
    except OSError as e:
        print(f"Could not save the results to {path}: {e.strerror}")
        return
    print(f"Results saved to {saved_text(paths)}"
          + ('' if runlog.LOG else "\n(There's no run log - its folder can't be written - so they went to the download folder.)"))


def start_job(fw, cmd):
    """Send a download or install request. Returns its job ID, or None if the firewall finished it straight away."""
    result = fw.op(cmd)
    job = result.findtext('job') if result is not None else None
    if not job:
        match = re.search(r'jobid (\d+)', message_text(result))
        job = match[1] if match else None
    return job.strip() if job else None


def job_state(fw, job):
    """(status, result, progress, details) of one job. Status is PEND, ACT or FIN; result is OK or FAIL once finished."""
    element = fw.op(f"<show><jobs><id>{job}</id></jobs></show>").find('job')
    if element is None:
        raise PanError(f"show jobs returned nothing for job {job}")
    return (element.findtext('status') or '', element.findtext('result') or '',
            (element.findtext('progress') or '').strip(), message_text(element.find('details')))


def run_jobs(plans, limit=0, after=None, prior=None, stop_after=0, busy_checked=None, queued=None,
             queue_timeout=0):
    """Run each firewall's steps in order, firewalls side by side, and wait for every job to finish.

    plans maps a firewall to a list of (description, command). A failed step stops the rest of that
    firewall's steps. Returns {firewall: (result, detail)}. Ctrl+C stops watching; jobs already
    started keep running on the firewalls.

    - limit: at most this many firewalls working at once (0 = no limit); the rest wait their turn.
    - after: {fw: other} - fw doesn't start until other has finished (DONE), here or in prior
      (outcomes of an earlier run); if other didn't finish, fw is skipped. Used to keep an HA
      pair's units from working at the same time.
    - stop_after: once this many firewalls have failed in a way that points at the firewall (a
      corrupt image, or its management stopping - see explain_failure), no more firewalls are
      started; those already working are still watched. The rest come back as NOT_STARTED.
    - busy_checked: when the plan's firewalls were checked for running jobs. A firewall's first
      step is checked again if that was more than BUSY_RECHECK seconds ago; every later step is
      always checked again - so a job that started between two steps (e.g. after the base image)
      is caught too.
    - queued: {fw: reason} - firewalls in the plan that had a job running at that check. They wait
      in the queue instead of starting.
    - queue_timeout: seconds a firewall waits in the queue - checked every BUSY_RECHECK seconds -
      for its jobs to finish before it's skipped. 0 skips a busy firewall straight away.
    Nothing is ever sent to a firewall while it has a job queued or running, or can't be checked.
    A request that gets no reply might still have started a job: the firewall's newest running job
    is watched instead, or the firewall is reported as UNKNOWN.
    """
    pending = {fw: list(steps) for fw, steps in plans.items()}
    after, prior = after or {}, prior or {}
    running, outcomes, started = {}, {}, set()
    serious = 0
    # Firewalls waiting for their jobs to finish: {fw: {'since', 'next', 'reason'}}; and when each
    # firewall was last seen with nothing running
    waiting, idle_at = {}, {}
    for fw, reason in (queued or {}).items():
        if fw in pending:
            if queue_timeout:
                now = time.monotonic()
                waiting[fw] = {'since': now, 'next': (busy_checked or now) + BUSY_RECHECK, 'reason': reason}
                print(f"{fw}: queued - {reason}. Waiting up to {queue_timeout // 60} min for it to finish.")
            else:
                pending.pop(fw)
                outcomes[fw] = (SKIPPED, f"not started - {reason}")

    def count_serious():
        nonlocal serious
        serious += 1
        if stop_after and serious == stop_after:
            print(f"\n{serious} firewall(s) have failed with a corrupt image, stopped responding, or not "
                  f"answered - no more firewalls will be started. The ones already working are still watched.\n")

    def fail(fw, label, reason):
        kind, text = explain_failure(reason)
        pending.pop(fw, None)
        running.pop(fw, None)
        outcomes[fw] = (FAILED, f"{label}: {text}")
        print(f"{fw}: FAILED - {label}: {text}")
        if kind:
            count_serious()

    def end(fw, result, detail):
        pending.pop(fw, None)
        waiting.pop(fw, None)
        outcomes[fw] = (result, detail)
        print(f"{fw}: {result} - {detail}")

    def clear_to_send(fw):
        """Whether fw has nothing running, so its next step can be sent. A busy firewall waits in
        the queue (rechecked every BUSY_RECHECK seconds) until queue_timeout, then is skipped."""
        now = time.monotonic()
        wait = waiting.get(fw)
        if wait:
            if now < wait['next']:
                return False
        elif busy_checked is None:
            return True
        elif fw not in started and now - idle_at.get(fw, busy_checked) <= BUSY_RECHECK:
            # First step, and the pre-check was moments ago. Every later step is checked afresh: a
            # job may have started while the previous step ran.
            return True
        reason = busy_now(fw)
        if reason is None:
            if wait:
                waited = (now - wait['since']) / 60
                print(f"{fw}: nothing running now (waited {waited:.0f} min) - starting")
                del waiting[fw]
            idle_at[fw] = now
            return True
        step = pending[fw][0][0] if pending.get(fw) else 'next step'
        if not wait:
            if not queue_timeout:
                end(fw, SKIPPED, f"not started - {reason}" if fw not in started
                    else f"{step} not sent - {reason}")
                return False
            waiting[fw] = wait = {'since': now, 'reason': reason}
            print(f"{fw}: queued - {reason}. Waiting up to {queue_timeout // 60} min for it to finish.")
        elif now - wait['since'] > queue_timeout:
            end(fw, SKIPPED, f"{'not started' if fw not in started else step + ' not sent'} - still "
                             f"busy after waiting {queue_timeout // 60} min: {reason}")
            return False
        wait['next'], wait['reason'] = now + BUSY_RECHECK, reason
        return False

    def may_start(fw):
        """Whether a firewall that hasn't started yet can start now. Skips it if it can't ever."""
        if stop_after and serious >= stop_after:
            waiting.pop(fw, None)
            return False
        other = after.get(fw)
        if other is not None:
            state = outcomes.get(other) or prior.get(other)
            if state is None:
                if other in pending or other in running:
                    return False
            elif state[0] != DONE:
                end(fw, SKIPPED, f"not started - its HA peer {other} didn't finish ({state[0]})")
                return False
        working = sum(1 for f in started if f in pending or f in running)
        if limit and working >= limit:
            return False
        return True

    try:
        while pending or running:
            progressed = False
            for fw in list(pending):
                if fw in running or fw not in pending:
                    continue
                if not pending[fw]:
                    del pending[fw]
                    outcomes[fw] = (DONE, 'All steps finished')
                    progressed = True
                    continue
                if fw not in started and not may_start(fw):
                    progressed = progressed or fw not in pending
                    continue
                if not clear_to_send(fw):
                    progressed = progressed or fw not in pending
                    continue
                started.add(fw)
                progressed = True
                label, cmd = pending[fw].pop(0)
                try:
                    job = start_job(fw, cmd)
                except requests.ReadTimeout:
                    job = recover_job(fw)
                    if job is None:
                        end(fw, UNKNOWN, f"{label}: no reply within {fw.timeout[1]}s - it may be running on "
                                         f"the firewall, not watched. Check its task list before trying again")
                        count_serious()
                        continue
                    print(f"{fw}: {label} - no reply to the request, but job {job} is running on the "
                          f"firewall - watching it")
                except (PanError, requests.RequestException) as e:
                    fail(fw, label, connection_error_text(e))
                    continue
                else:
                    if job is None:
                        print(f"{fw}: {label} - done")
                        continue
                    print(f"{fw}: {label} - job {job} started")
                running[fw] = {'label': label, 'id': job, 'started': time.monotonic(),
                               'failures': 0, 'progress': ''}
            if not running:
                if waiting:
                    # Only queued firewalls left: sleep until the next one is due a check
                    time.sleep(max(1, min(w['next'] for w in waiting.values()) - time.monotonic()))
                    continue
                if pending and not progressed:
                    break   # nothing left can start: stopped after failures
                continue

            time.sleep(min(fw.poll_interval for fw in running))
            for fw, job in list(running.items()):
                try:
                    status, result, progress, details = job_state(fw, job['id'])
                except (PanError, requests.RequestException) as e:
                    if not fw.authenticated:
                        # The job carries on without the session; only the watching stops
                        fail(fw, job['label'], f"the firewall ended the session ({e}). Job {job['id']} "
                                               f"may still finish - use Retry authentication, then check")
                        continue
                    # The management plane can be briefly busy during an install; give it a few tries
                    job['failures'] += 1
                    if job['failures'] >= JOB_POLL_FAILURES:
                        fail(fw, job['label'], f"lost track of job {job['id']} ({connection_error_text(e)})")
                    continue
                job['failures'] = 0
                if status == 'FIN':
                    del running[fw]
                    if result == 'OK':
                        print(f"{fw}: {job['label']} - done")
                    else:
                        fail(fw, job['label'], details or result or 'job failed')
                elif time.monotonic() - job['started'] > fw.job_timeout:
                    fail(fw, job['label'], f"job {job['id']} still running after {fw.job_timeout}s - "
                                           f"check the firewall's task list")
                elif progress.isdigit() and progress != job['progress']:
                    job['progress'] = progress
                    print(f"{fw}: {job['label']} - {progress}%")
    except KeyboardInterrupt:
        print("\nStopped watching. Jobs already started keep running on the firewalls; "
              "steps that hadn't started were not sent.")
        for fw, job in running.items():
            outcomes[fw] = (STOPPED, f"{job['label']}: job {job['id']} still running, not watched")
        for fw in pending:
            outcomes.setdefault(fw, (STOPPED, 'Remaining steps not sent'))
        return outcomes
    for fw in pending:
        outcomes[fw] = (NOT_STARTED, f"not started - stopped after {serious} failure(s)")
    return outcomes


def run_plan(rows, plans, action, firewalls=()):
    """Show what will happen on each firewall, confirm, run the jobs and show the results.
    firewalls is the Selection the plan was made for, so skipped firewalls are listed too.

    Firewalls with a job already queued or running are left out. Returns True if anything was
    sent to a firewall.
    """
    print()
    if plans:
        print(f"Checking {len(plans)} firewall(s) for jobs already running...")
    checked, queued = exclude_busy(rows, plans)
    print_table(rows + skipped_rows(firewalls, 'Action'))
    if not plans:
        print(f"\nNothing to {action.lower()}.")
        return False
    queue_timeout = queue_timeout_of(plans)
    if queued:
        print(f"\n{len(queued)} firewall(s) have a job running: each waits up to {queue_timeout // 60} min "
              f"for it to finish before anything is sent.")
    print()
    if not confirm(f"{action} on {len(plans)} firewall(s)?"):
        print("Nothing sent.")
        return False
    stage(action)
    outcomes = run_jobs(plans, busy_checked=checked, queued=queued, queue_timeout=queue_timeout)
    print()
    results = result_rows(outcomes, rows) + skipped_rows(firewalls, 'Result')
    print_table(results)
    write_results(action, results, firewalls)
    return True


def result_rows(outcomes, rows=()):
    """The results table: one row per firewall that ran, then one per firewall the plan table
    skipped (rows with an Action starting 'Skip'), in firewall order."""
    results = {str(fw.number): {**ident(fw), 'Result': result, 'Detail': detail}
               for fw, (result, detail) in outcomes.items()}
    for row in rows:
        if row.get('Action', '').startswith('Skip') and row['#'] not in results:
            results[row['#']] = {**{k: row[k] for k in ('#', 'Firewall', 'Hostname') if k in row}, 'Result': SKIPPED,
                                 'Detail': row['Action'][len('Skip - '):] if row['Action'].startswith('Skip - ')
                                 else row['Action']}
    return sorted(results.values(), key=lambda row: int(row['#']))


def merge_releases(releases_by_fw):
    """One list of every release the firewalls listed, newest first, counting how many list,
    have downloaded and have installed each. Returns [(version, summary)]."""
    merged = {}
    for releases in releases_by_fw.values():
        for release in releases:
            summary = merged.setdefault(release['version'], {
                'release': release, 'listed': 0, 'downloaded': 0, 'installed': 0})
            summary['listed'] += 1
            summary['downloaded'] += release.get('downloaded') == 'yes'
            summary['installed'] += release.get('current') == 'yes'
    return sorted(merged.items(), key=lambda item: version_key(item[0]), reverse=True)


def release_rows(numbered, total):
    return [{
        '#': str(number),
        'Version': version,
        'Released': short_date(summary['release'].get('released-on')),
        'Size': size_text(summary['release']),
        'Listed on': f"{summary['listed']} of {total}",
        'Downloaded on': str(summary['downloaded']),
        'Installed on': str(summary['installed']),
    } for number, (version, summary) in numbered.items()]


def current_release(releases):
    return next((r for r in releases or [] if r.get('current') == 'yes'), None)


def busy_now(fw):
    """Why nothing should be started on fw right now (a job queued or running, or it can't be
    checked), or None."""
    try:
        outcome = fw.running_jobs()
    except (PanError, requests.RequestException) as e:
        outcome = e
    return busy_check_text(fw, outcome)


def size_text(release):
    kb = release.get('size-kb', '')
    if kb.isdigit():
        return f"{int(kb) / 1024:.0f} MB"
    return f"{release['size']} MB" if release.get('size') else '-'
