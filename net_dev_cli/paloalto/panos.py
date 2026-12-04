"""PAN-OS updates: checks, downloads (HA pairs one unit at a time, disk checks), and cleanup."""

import re
import shutil
import textwrap
import time

import requests

from net_dev_cli.console import ask, confirm, menu, pick, print_table, prompt, stage
from net_dev_cli.paloalto.api import (
    PANOS, PanError, connection_error_text, ident, message_text, parallel, version_key,
)
from net_dev_cli.paloalto.ha import HA_ACTIVE_STATES, find_peer
from net_dev_cli.paloalto.selection import select_firewalls, skipped_rows
from net_dev_cli.paloalto.versions import check_failure
from net_dev_cli.paloalto.jobs import (
    BUSY_RECHECK, DONE, FAILED, NOT_STARTED, PANCFG, PANREPO, STOPPED, UNKNOWN, current_release, disk_needs,
    explain_failure, image_mb, jobs_text, merge_releases, queue_timeout_of, release_rows, result_rows,
    run_jobs, set_action, write_results,
)
from net_dev_cli.paloalto.deletes import delete_downloaded, leave_out_busy, run_deletes


def check_panos_updates(firewalls):
    """Refresh each firewall's PAN-OS release list from Palo Alto, so images can be downloaded."""
    selected = select_firewalls('Check for PAN-OS updates on', firewalls)
    if not selected:
        return
    stage('Check for PAN-OS updates')
    rows = []
    for fw in selected:
        print(f"{fw}: checking with Palo Alto (up to {fw.check_timeout[1]}s)...")
        row = {**ident(fw)}
        try:
            releases = fw.check_updates(PANOS)
        except (PanError, requests.RequestException) as e:
            fw.updates.pop(PANOS, None)
            rows.append({**row, 'Installed': '-', 'Result': check_failure(fw, e)})
            continue
        current = current_release(releases)
        rows.append({**row, 'Installed': current['version'] if current else '-',
                     'Result': f"Release list updated ({len(releases)} versions)"})
    print()
    print_table(rows + skipped_rows(selected, 'Result'))


def version_matches(version, text):
    """'11.2' matches 11.2.x but not 11.20.x; '11.2.4' matches 11.2.4 and 11.2.4-h1."""
    if not version.startswith(text):
        return False
    return len(version) == len(text) or text[-1] in '.-' or version[len(text)] in '.-'


def panos_steps(version):
    return [(f"download PAN-OS {version}",
             f"<request><system><software><download><version>{version}</version></download></software></system></request>")]


def feature_of(version):
    """'11.2.10-h3' -> '11.2'."""
    return '.'.join(version.split('.')[:2])


def upgrade_path(plans, releases_by_fw, version):
    """Firewalls that would skip a feature release on the way to version: PAN-OS needs each feature
    release in between installed in turn, or its base image downloaded for a multi-version upgrade.
    Prints them, and returns {fw: [base image releases in between that aren't downloaded, oldest
    first]} for the ones that list those images."""
    target = feature_of(version)
    lines, missing_by_fw = [], {}
    for fw in plans:
        releases = releases_by_fw[fw]
        current = current_release(releases)
        if not current:
            continue
        start = feature_of(current['version'])
        between = sorted({feature_of(r['version']) for r in releases
                          if version_key(start) < version_key(feature_of(r['version'])) < version_key(target)},
                         key=version_key)
        if not between:
            continue
        by_version = {r['version']: r for r in releases}
        missing = [f"{f}.0" for f in between if by_version.get(f"{f}.0", {}).get('downloaded') != 'yes']
        unlisted = [v for v in missing if v not in by_version]
        if missing and len(unlisted) < len(missing):
            missing_by_fw[fw] = [by_version[v] for v in missing if v in by_version]
        lines.append(f"  {fw}: {start} -> {target} passes through {', '.join(between)}"
                     + (f" - base image(s) not downloaded: {', '.join(missing)}" if missing else '')
                     + (f" ({', '.join(unlisted)} not in its release list)" if unlisted else ''))
    if lines:
        print(f"\nUpgrade path: these firewalls skip feature release(s) on the way to {target}. Each feature "
              f"release in between has to be installed in turn, or its base image downloaded for a "
              f"multi-version upgrade:")
        for line in lines:
            print(line)
    return missing_by_fw


def download_panos(firewalls, config):
    """Find the release matching the version typed, and download that image to the chosen firewalls."""
    selected = select_firewalls('Download a PAN-OS image to', firewalls)
    if not selected:
        return
    stage('Download PAN-OS Image')
    releases_by_fw = {}
    for fw in selected:
        releases = fw.updates.get(PANOS)
        if releases is None:
            # Not checked in this run: use the firewall's list from its last check
            try:
                releases = fw.cached_releases(PANOS)
            except (PanError, requests.RequestException) as e:
                print(f"{fw}: could not read the release list: {connection_error_text(e)}")
                continue
        if releases:
            releases_by_fw[fw] = releases
        else:
            print(f"{fw}: no release list yet - run Check for Updates first")
    if not releases_by_fw:
        return
    merged = merge_releases(releases_by_fw)

    while True:
        text = ask("PAN-OS version, e.g. 11.2 or 11.2.4-h4 [cancel]: ").strip()
        if not text:
            return
        matches = [item for item in merged if version_matches(item[0], text)]
        if matches:
            break
        features = sorted({'.'.join(v.split('.')[:2]) for v, _ in merged}, key=version_key, reverse=True)
        print(f"  No release matches '{text}'. Feature releases listed: {', '.join(features)}")

    if len(matches) == 1:
        version = matches[0][0]
        print(f"Matched {version}.")
    else:
        numbered = dict(enumerate(matches, 1))
        print(f"\n{len(matches)} releases match '{text}':")
        print_table(release_rows(numbered, len(releases_by_fw)))
        print()
        chosen = pick('Download', numbered, single=True)
        if not chosen:
            return
        version = chosen[0][0]

    feature = '.'.join(version.split('.')[:2])
    base = f"{feature}.0"
    rows, plans, images, need_base = [], {}, {}, []
    for fw in selected:
        releases = releases_by_fw.get(fw, [])
        current = current_release(releases)
        release = next((r for r in releases if r['version'] == version), None)
        row = {**ident(fw), 'Installed': current['version'] if current else '-'}
        if not releases:
            row['Action'] = 'Skip - no release list'
        elif not release:
            row['Action'] = 'Skip - this firewall does not list that version'
        elif release.get('current') == 'yes':
            row['Action'] = 'Skip - already installed'
        elif release.get('downloaded') == 'yes':
            row['Action'] = 'Skip - already downloaded'
        else:
            # Moving to a new feature release: PAN-OS refuses to load the image until that release's
            # base image is downloaded, so the base always goes first - there's no point asking
            base_release = next((r for r in releases if r['version'] == base), None)
            needs_base = (version != base and current and not current['version'].startswith(f"{feature}.")
                          and (base_release is None or base_release.get('downloaded') != 'yes'))
            if needs_base and base_release is None:
                row['Action'] = (f"Skip - needs the {base} base image first, and this firewall doesn't list it "
                                 f"- run Check for Updates")
            else:
                images[fw] = ([base_release] if needs_base else []) + [release]
                plans[fw] = [step for r in images[fw] for step in panos_steps(r['version'])]
                if needs_base:
                    need_base.append(fw)
        rows.append(row)

    if need_base:
        print(f"\nThe {feature} base image ({base}) isn't downloaded on "
              + ', '.join(str(fw) for fw in need_base) + '.')
        print(f"PAN-OS won't load {version} without it, so it's downloaded first on those firewall(s).")
    # Feature releases skipped on the way: offer their base images too, for a multi-version upgrade
    in_between = upgrade_path(plans, releases_by_fw, version)
    if in_between and confirm("Download the missing in-between base image(s) too, before the others?"):
        for fw, extra in in_between.items():
            images[fw] = extra + images[fw]
            plans[fw] = [step for r in images[fw] for step in panos_steps(r['version'])]
    for fw in plans:
        versions = [r['version'] for r in images[fw]]
        set_action(rows, fw, f"Download {', then '.join(versions)} "
                             f"({sum(image_mb(r) for r in images[fw]):,.0f} MB)")

    # A firewall whose download already failed this session in a way that points at the firewall
    tried = [fw for fw in plans if fw.download_failure]
    if tried:
        print(f"\nA download already failed on {len(tried)} of these firewall(s) this session:")
        for fw in tried:
            print(f"  {fw}: {fw.download_failure}")
        if not confirm("Try them again?"):
            for fw in tried:
                del plans[fw]
                set_action(rows, fw, 'Skip - a download failed on it earlier this session')
    print(f"\nDownload PAN-OS {version}:")
    run_downloads(rows, plans, images, selected, config)


def check_disk(fw, sizes, disks, warn_percent):
    """(skip reason or None, warning or None, 'Disk after' text) for downloading images of these
    sizes (MB) to fw, from its show system disk-space. Skipped if any filesystem lacks the room;
    warned if any would end up over warn_percent used."""
    try:
        needs = disk_needs(sizes, disks)
    except LookupError as e:
        return str(e), None, '-'
    after, over = [], []
    for mount, need in needs.items():
        disk = disks[mount]
        total = disk['used'] + disk['free']
        percent = (disk['used'] + need) / total * 100 if total else 100
        after.append(f"{mount} {percent:.0f}%")
        if need > disk['free']:
            return (f"not enough free space on {mount} - {disk['free']:,.0f} MB free, {need:,.0f} MB needed "
                    f"for {len(sizes)} image(s)"), None, ', '.join(after)
        if percent > warn_percent:
            over.append(f"{mount} would be {percent:.0f}% used ({need:,.0f} MB of {disk['free']:,.0f} MB free)")
    return None, ('; '.join(over) or None), ', '.join(after)


def precheck_downloads(rows, plans, images, config):
    """Before a PAN-OS download, on every firewall in the plan at once: jobs queued or running, free
    space for every image it will download (check_disk), and its HA state, read again so the pair
    order is current. A firewall that doesn't answer, or lacks the space, is left out. One with a job
    running is queued (or left out if queue_timeout is 0).

    Returns (when the check was made, {fw: reason} queued, {fw: warning} for the firewalls whose
    disk use would pass disk_warn_percent)."""
    warn_percent = config['disk_warn_percent']
    print(f"Checking {len(plans)} firewall(s) before downloading: jobs already running, "
          + (f"free space in {PANCFG} and {PANREPO}, " if warn_percent else '') + "HA state...")

    def check(fw):
        jobs = fw.running_jobs()
        disks = fw.disk_space() if warn_percent else None
        try:
            fw.read_ha()
        except PanError:
            pass   # keep the state read at authentication
        return jobs, disks

    for row in rows:
        action = row.pop('Action')
        row['Disk after'] = '-'
        row['Action'] = action
    queued, warned = {}, {}
    for fw, outcome in parallel(check, list(plans)).items():
        reason = None
        if isinstance(outcome, requests.ReadTimeout):
            reason = f"not responding - no reply within {fw.timeout[1]}s to the pre-checks"
        elif isinstance(outcome, Exception):
            reason = f"pre-check failed: {connection_error_text(outcome)}"
        else:
            jobs, disks = outcome
            if warn_percent:
                reason, warning, after = check_disk(fw, [image_mb(r) for r in images[fw]], disks, warn_percent)
                for row in rows:
                    if row['#'] == str(fw.number):
                        row['Disk after'] = after
                if warning and not reason:
                    warned[fw] = warning
            if jobs and not reason:
                if fw.queue_timeout:
                    queued[fw] = jobs_text(jobs)
                    action = next(r['Action'] for r in rows if r['#'] == str(fw.number))
                    set_action(rows, fw, f"Queue - wait for {jobs_text(jobs).replace(' not finished', '')}, "
                                         f"then: {action}")
                else:
                    reason = jobs_text(jobs)
        if reason:
            del plans[fw]
            warned.pop(fw, None)
            set_action(rows, fw, f"Skip - {reason}")
    return time.monotonic(), queued, warned


def ha_order(plans):
    """The plan's firewalls in the order to start them, with each HA pair's passive unit just before
    its active one, and {active: passive}: the active unit waits until its peer has finished.
    Firewalls whose peer isn't in the plan keep their place."""
    firewalls = list(plans)
    order, after, placed = [], {}, set()
    for fw in firewalls:
        if fw in placed:
            continue
        peer = find_peer(fw, firewalls) if fw.ha and fw.ha.get('enabled') else None
        if peer is None or peer in placed:
            order.append(fw)
            placed.add(fw)
            continue
        first, second = sorted((fw, peer), key=lambda u: (u.ha['local'].get('state') in HA_ACTIVE_STATES, u.number))
        order += [first, second]
        placed.update((first, second))
        after[second] = first
    return order, after


def ask_test_group(count, default):
    """How many firewalls to download to before stopping to ask about the rest; 0 for all at once."""
    while True:
        text = prompt(f"Test group - how many firewalls to download to first, then stop and ask before "
                      f"the rest (0 = all {count} at once)", str(min(default, count))).strip()
        if text.isdigit() and int(text) <= count:
            return int(text)
        print(f"  Enter a number from 0 to {count}.")


def run_downloads(rows, plans, images, selected, config):
    """Run a PAN-OS download plan with its safeguards: pre-checks (precheck_downloads), HA pairs one
    unit at a time (passive first), at most max_parallel_downloads at once, an optional test group
    first, and a stop - with a question - after stop_after_failures serious failures."""
    print()
    checked, queued, warned = precheck_downloads(rows, plans, images, config) if plans else (None, {}, {})
    print()
    print_table(rows + skipped_rows(selected, 'Action'))
    if warned:
        print(f"\nDisk use would pass {config['disk_warn_percent']}% on {len(warned)} firewall(s):")
        for fw, warning in warned.items():
            print(f"  {fw}: {warning}")
        if not confirm("Download to these firewall(s) anyway?"):
            for fw in warned:
                del plans[fw]
                queued.pop(fw, None)
                set_action(rows, fw, f"Skip - disk use would pass {config['disk_warn_percent']}%: {warned[fw]}")
    if not plans:
        print("\nNothing to download.")
        return
    order, after = ha_order(plans)
    limit, stop_after = config['max_parallel_downloads'], config['stop_after_failures']
    queue_timeout = queue_timeout_of(plans)
    print()
    if queued:
        print(f"{len(queued)} firewall(s) have a job running: each waits up to {queue_timeout // 60} min for "
              f"it to finish, checked every {BUSY_RECHECK}s. Nothing is sent while a job runs.")
    if after:
        print(f"{len(after)} HA pair(s): the passive unit downloads first, the active unit once it has finished.")
    print(f"At most {limit} firewall(s) download at once." if limit else 'No limit on firewalls downloading at once.')
    if stop_after:
        print(f"No more are started after {stop_after} fail with a corrupt image, stop responding, or don't answer.")
    print()
    if not confirm(f"Download on {len(plans)} firewall(s)?"):
        print("Nothing sent.")
        return
    group = ask_test_group(len(order), config['download_test_group']) if len(order) > 1 else 0

    outcomes, queue = {}, order
    batch = queue[:group] if 0 < group < len(queue) else queue
    while True:
        stage(f"Download ({len(batch)} firewall(s))" if batch is not queue else 'Download')
        results = run_jobs({fw: plans[fw] for fw in batch}, limit=limit, after=after, prior=outcomes,
                           stop_after=stop_after, busy_checked=checked,
                           queued={fw: reason for fw, reason in queued.items() if fw in batch},
                           queue_timeout=queue_timeout)
        for fw, outcome in results.items():
            if outcome[0] != NOT_STARTED:
                outcomes[fw] = outcome
        queue = [fw for fw in queue if fw not in outcomes]
        if not queue or any(result == STOPPED for result, _ in results.values()):
            break
        stopped = any(result == NOT_STARTED for result, _ in results.values())
        done = sum(outcomes[fw][0] == DONE for fw in batch if fw in outcomes)
        print()
        print_table(result_rows({fw: outcomes[fw] for fw in batch if fw in outcomes}))
        reason = ("Stopped after failures" if stopped
                  else f"Test group finished: {done} of {len(batch)} downloaded")
        print()
        if not confirm(f"{reason}. Start the remaining {len(queue)} firewall(s)?"):
            for fw in queue:
                outcomes[fw] = (NOT_STARTED, 'not started - you chose not to continue')
            break
        batch = queue
    for fw in order:
        outcomes.setdefault(fw, (NOT_STARTED, 'not started'))

    for fw, (result, detail) in outcomes.items():
        if result == UNKNOWN or (result == FAILED and explain_failure(detail)[0]):
            fw.download_failure = detail
    print()
    results = result_rows(outcomes, rows) + skipped_rows(selected, 'Result')
    print_table(results)
    write_results('PAN-OS download', results, selected)


def total_size(releases):
    kb = sum(int(r['size-kb']) for r in releases if r.get('size-kb', '').isdigit())
    return f"{kb / 1024:.0f} MB" if kb else '-'


def base_version(version):
    """The base image of a PAN-OS version's feature release: 11.2.10-h8 -> 11.2.0."""
    return '.'.join(version.split('.')[:2]) + '.0'


def revertable_version(fw):
    """The version in the firewall's revertable partition - what a software revert would boot -
    from 'debug swm status'. None if the firewall doesn't answer or has no revertable partition."""
    try:
        result = fw.op('<debug><swm><status></status></swm></debug>')
    except (PanError, requests.RequestException):
        return None
    match = re.search(r'REVERTABLE\s+(\d\S*)', message_text(result))
    return match[1] if match else None


def previous_version(fw, releases, current):
    """(version, where it came from) for the previously installed PAN-OS version, or (None, None).

    The revertable partition is the real answer. Failing that, a release the firewall marks as
    previous, and failing that, the newest downloaded image older than the installed one
    (skipping base images, which are rarely the version a firewall ran).
    """
    version = revertable_version(fw)
    if version:
        return version, 'revert partition'
    flagged = next((r['version'] for r in releases if r.get('previous') == 'yes'), None)
    if flagged:
        return flagged, 'marked previous'
    older = [r['version'] for r in releases if r.get('downloaded') == 'yes'
             and version_key(r['version']) < version_key(current)]
    guess = next((v for v in older if v != base_version(v)), older[0] if older else None)
    return (guess, 'newest older image') if guess else (None, None)


def cleanup_plan(fw, keep_previous=True):
    """What one firewall keeps and deletes: the installed version, the previous version if
    keep_previous, and the base image each kept version needs; every other downloaded image is deleted.

    Returns (keep line, images to delete). Raises PanError or RequestException if the image list can't be read.
    """
    releases = fw.cached_releases(PANOS)
    downloaded = {r['version'] for r in releases if r.get('downloaded') == 'yes'}
    current = current_release(releases)
    if not current:
        return 'Installed version not listed - run Check for Updates first', []
    installed = current['version']
    previous, source = previous_version(fw, releases, installed) if keep_previous else (None, None)

    def on_disk(version):
        return version if version in downloaded or version == installed else f"{version} (not downloaded)"

    bases = list(dict.fromkeys(base_version(v) for v in (installed, previous) if v))
    keep = {installed, previous, *bases}
    parts = [f"Current: {installed}"]
    if previous:
        parts.append(f"Previous: {on_disk(previous)}" + (f" ({source})" if source == 'newest older image' else ''))
    elif keep_previous:
        parts.append('Previous: none found')
    parts.append(f"Base image{'s' if len(bases) > 1 else ''}: " + ', '.join(on_disk(b) for b in bases))
    images = [r for r in releases if r.get('downloaded') == 'yes' and r['version'] not in keep]
    return '   '.join(parts), images


def ask_keep_previous():
    """True to keep the previous version as well as the installed one, False for the installed one
    only, None to cancel. Base images the kept versions need are kept either way."""
    print("\nKeep on each firewall (the base images the kept versions need are always kept):")
    print("  1) Current and previous version (for rollback)")
    print("  2) Current version only")
    chosen = pick('Keep', {1: True, 2: False}, single=True)
    return chosen[0] if chosen else None


def cleanup_panos_images(firewalls):
    """Delete every downloaded PAN-OS image except the installed version, optionally the previous
    version (for rollback), and the base image each needs, on the chosen firewalls, after one confirmation."""
    selected = select_firewalls('Clean up PAN-OS images on', firewalls)
    if not selected:
        return
    keep_previous = ask_keep_previous()
    if keep_previous is None:
        print("Nothing deleted.")
        return
    stage('Clean Up PAN-OS Images' + ('' if keep_previous else ' (current version only)'))
    plans = {}
    width = max(len(fw.name) for fw in selected)
    columns = shutil.get_terminal_size().columns
    for fw in selected:
        heading = f"{fw.number} - {fw.name.ljust(width)}   "
        try:
            keep, images = cleanup_plan(fw, keep_previous)
        except (PanError, requests.RequestException) as e:
            print(f"\n{heading}Could not list images: {connection_error_text(e)}")
            continue
        print(f"\n{heading}{keep}")
        if not images:
            print("    Nothing to delete")
            continue
        plans[fw] = images
        # Wrapped to the terminal so a long list stays readable at any width
        label = f"To be deleted ({len(images)}, {total_size(images)}): "
        print(textwrap.fill(', '.join(r['version'] for r in images), width=max(columns - 1, 60),
                            initial_indent=f"    {label}", subsequent_indent=' ' * (4 + len(label)),
                            break_on_hyphens=False))

    print()
    busy = leave_out_busy(plans) if plans else {}
    if not plans:
        print("\nNothing to delete.")
        return
    count = sum(len(images) for images in plans.values())
    print()
    if not confirm(f"Delete {count} PAN-OS image(s) on {len(plans)} firewall(s)?"):
        print("Nothing deleted.")
        return

    run_deletes(plans, PANOS, selected, busy)


def manage_panos_updates(firewalls, config):
    while True:
        choice = menu('Manage PAN-OS Updates', ['Check for Updates', 'Download PAN-OS Image',
                                                'Clean Up PAN-OS Images', 'Delete Downloaded PAN-OS Images'])
        if choice == '1':
            check_panos_updates(firewalls)
        elif choice == '2':
            download_panos(firewalls, config)
        elif choice == '3':
            cleanup_panos_images(firewalls)
        elif choice == '4':
            delete_downloaded(firewalls, PANOS)
        else:
            return
