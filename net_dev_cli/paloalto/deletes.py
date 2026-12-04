"""Deleting downloaded images and clearing the content cache."""

import requests

from net_dev_cli.console import confirm, pick, print_table, stage
from net_dev_cli.paloalto.api import (
    EXPIRED, PANOS, SKIPPED, PanError, connection_error_text, ident, short_date,
)
from net_dev_cli.paloalto.selection import select_firewalls, skipped_rows
from net_dev_cli.paloalto.jobs import (
    DONE, FAILED, STOPPED, UNKNOWN, busy_now, check_busy, merge_releases, size_text, write_results,
)


# Delete commands, as shown by a firewall's API browser (https://<firewall>/api > Operational
# Commands > delete). {version} and {filename} are filled in from the release list.
DELETE_COMMANDS = {
    'content-cache': '<delete><content><cache><old-content></old-content></cache></content></delete>',
    PANOS: '<delete><software><version>{version}</version></software></delete>',
    'Apps & Threats': '<delete><content><update>{filename}</update></content></delete>',
}


def run_delete(fw, kind, **values):
    """Send one delete command and print the firewall's reply. Returns 'done', 'failed', or
    'timeout' when no reply came in time - the delete may still be running on the firewall."""
    try:
        result = fw.op(DELETE_COMMANDS[kind].format(**values), fw.check_timeout)
    except requests.ReadTimeout:
        print(f"{fw}: no reply within {fw.check_timeout[1]}s")
        return 'timeout'
    except (PanError, requests.RequestException) as e:
        print(f"{fw}: failed - {connection_error_text(e)}")
        return 'failed'
    message = ' '.join(''.join(result.itertext()).split()) if result is not None else ''
    print(f"{fw}: done" + (f" - {message}" if message else ''))
    return 'done'


def run_deletes(plans, kind, selected=(), busy=None):
    """Delete each firewall's images (plans: {fw: [release]}), one at a time, then show a results
    table, which also lists the firewalls the Selection skipped and busy ({fw: reason}, the ones
    left out for a running job).

    Each delete waits until the firewall has no job queued or running, checked just before it's
    sent. A firewall stops there if a job is running, its session ends, or a delete gets no reply
    and the release list can't confirm it finished. The release lists from this session's update
    checks are marked as no longer downloaded, so a later install or download fetches them again."""
    results = []
    for fw, images in plans.items():
        deleted, stopped = 0, None
        for release in images:
            if not fw.authenticated:
                stopped = fw.auth_reason
                break
            name = release['version'] if kind == PANOS else release.get('filename') or release['version']
            if kind != PANOS and not release.get('filename'):
                print(f"{fw}: skipped {name} - the firewall didn't list its file name")
                continue
            busy_reason = busy_now(fw)
            if busy_reason:
                stopped = busy_reason
                break
            print(f"{fw}: deleting {name}...")
            status = run_delete(fw, kind, version=release['version'], filename=release.get('filename', ''))
            if status == 'timeout':
                # It may still be deleting: never send the next delete on top of it
                print(f"{fw}: checking whether {name} was deleted before going on...")
                try:
                    still_there = any(r['version'] == release['version'] and r.get('downloaded') == 'yes'
                                      for r in fw.cached_releases(kind))
                except (PanError, requests.RequestException) as e:
                    stopped = f"no reply to the delete of {name}, and the release list couldn't be read ({connection_error_text(e)})"
                    break
                if still_there:
                    stopped = f"no reply to the delete of {name}, and it's still listed - it may still be deleting"
                    break
                print(f"{fw}: {name} is gone - the delete finished")
                status = 'done'
            if status == 'done':
                deleted += 1
                for listed in fw.updates.get(kind) or []:
                    if listed['version'] == release['version']:
                        listed['downloaded'] = 'no'
        if stopped:
            print(f"{fw}: stopped - {stopped}. No more deletes sent to it.")
        result = (DONE if deleted == len(images) else EXPIRED if not fw.authenticated
                  else STOPPED if stopped else FAILED)
        results.append({**ident(fw), 'Deleted': f"{deleted} of {len(images)}",
                        'Result': result, 'Detail': stopped or '-'})
    results += [{**ident(fw), 'Deleted': '-', 'Result': SKIPPED, 'Detail': reason}
                for fw, reason in (busy or {}).items()]
    results = sorted(results, key=lambda row: int(row['#'])) + skipped_rows(selected, 'Result')
    print()
    print_table(results)
    write_results(f"{kind} delete", results, selected)


def leave_out_busy(plans):
    """Take the firewalls with a job queued or running (or that can't be checked) out of plans,
    saying so. Returns {fw: reason} for them."""
    busy = check_busy(list(plans))
    for fw, reason in busy.items():
        print(f"{fw}: skipped - {reason}")
        del plans[fw]
    return busy


def clear_content_cache(firewalls):
    selected = select_firewalls('Clear old content cache on', firewalls)
    if not selected:
        return
    stage('Clear Old Content Cache')
    plans = {fw: None for fw in selected}
    busy = leave_out_busy(plans)
    if not plans:
        print("Nothing to clear.")
        return
    if not confirm(f"Clear the old content cache on {len(plans)} firewall(s)?"):
        print("Nothing cleared.")
        return
    results = []
    for fw in plans:
        reason = busy_now(fw)
        if reason:
            print(f"{fw}: skipped - {reason}")
            results.append({**ident(fw), 'Result': SKIPPED, 'Detail': reason})
            continue
        print(f"{fw}: clearing the old content cache...")
        status = run_delete(fw, 'content-cache')
        results.append({**ident(fw),
                        'Result': (DONE if status == 'done' else EXPIRED if not fw.authenticated
                                   else UNKNOWN if status == 'timeout' else FAILED),
                        'Detail': 'no reply in time - it may still be clearing' if status == 'timeout' else '-'})
    results += [{**ident(fw), 'Result': SKIPPED, 'Detail': reason}
                for fw, reason in busy.items()]
    results = sorted(results, key=lambda row: int(row['#'])) + skipped_rows(selected, 'Result')
    print()
    print_table(results)
    write_results('Clear content cache', results, selected)


def deletable_images(fw, kind, releases=None):
    """Downloaded releases that aren't installed, newest first. For PAN-OS, also leaves out
    the base image of the installed version, which the firewall won't delete. releases is
    the firewall's release list, if it's already been read."""
    releases = fw.cached_releases(kind) if releases is None else releases
    current = next((r['version'] for r in releases if r.get('current') == 'yes'), None)
    base = '.'.join(current.split('.')[:2]) + '.0' if kind == PANOS and current else None
    return [r for r in releases
            if r.get('downloaded') == 'yes' and r.get('current') != 'yes' and r['version'] != base]


def delete_downloaded(firewalls, kind):
    """List the downloaded images of one kind on the chosen firewalls, merged by version, and
    delete the ones named by number on every chosen firewall that has them."""
    selected = select_firewalls(f"Delete downloaded {kind} images on", firewalls)
    if not selected:
        return
    stage(f"Downloaded {kind} images")
    images = {}
    for fw in selected:
        try:
            images[fw] = deletable_images(fw, kind)
        except (PanError, requests.RequestException) as e:
            print(f"{fw}: could not list images: {connection_error_text(e)}")
    merged = merge_releases(images)
    if not merged:
        print("No downloaded images apart from the installed ones.")
        return

    numbered = dict(enumerate(merged, 1))
    rows = []
    for number, (version, summary) in numbered.items():
        # Marked previous: the version a revert goes back to
        previous = sum(any(r['version'] == version and r.get('previous') == 'yes' for r in releases)
                       for releases in images.values())
        rows.append({
            '#': str(number),
            'Version': version,
            'File': summary['release'].get('filename') or '-',
            'Released': short_date(summary['release'].get('released-on')),
            'Size': size_text(summary['release']),
            'Downloaded on': f"{summary['listed']} of {len(images)}",
            'Note': f"previous version on {previous}, used to revert" if previous else '-',
        })
    print_table(rows)

    print()
    chosen = {version for version, _ in pick('Delete', numbered, explicit=True)}
    if not chosen:
        print("Nothing deleted.")
        return
    plans = {fw: [r for r in releases if r['version'] in chosen] for fw, releases in images.items()}
    plans = {fw: releases for fw, releases in plans.items() if releases}
    print()
    busy = leave_out_busy(plans)
    if not plans:
        print("Nothing to delete.")
        return
    print("\nAbout to delete:")
    for fw, releases in plans.items():
        print(f"  {fw}: {', '.join(r.get('filename') or r['version'] for r in releases)}")
    count = sum(len(releases) for releases in plans.values())
    if not confirm(f"Delete {count} file(s) on {len(plans)} firewall(s)?"):
        print("Nothing deleted.")
        return
    run_deletes(plans, kind, selected, busy)
