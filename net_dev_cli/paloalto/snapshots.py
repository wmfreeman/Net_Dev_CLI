"""Config snapshots and device state backups."""

import datetime
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

import requests

from net_dev_cli.paths import config_folder
from net_dev_cli.console import confirm, print_table, stage
from net_dev_cli.paloalto.api import EXPIRED, PanError, connection_error_text, ident, message_text
from net_dev_cli.paloalto.selection import select_firewalls, skipped_rows
from net_dev_cli.paloalto.jobs import DONE, FAILED


# Config snapshots are saved on the firewall as <YYYY-MM-DD_HHMMSS>.xml - the time keeps a second
# snapshot the same day from replacing the first - and downloaded as <hostname>_<snapshot name>.
# Older versions of the tool saved <YYYY-MM-DD>.xml, which still counts as the tool's own.
SNAPSHOT_NAME = re.compile(r'^\d{4}-\d{2}-\d{2}(?:_\d{6})?\.xml$')
SNAPSHOT_DATE = re.compile(r'\d{4}-\d{2}-\d{2}')

# Characters Windows doesn't allow in a file name
UNSAFE_FILE_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def file_safe(name):
    """name with the characters Windows doesn't allow in a file name replaced by '-'."""
    return UNSAFE_FILE_CHARS.sub('-', name).strip(' .') or 'firewall'


def device_name(fw):
    """The firewall's hostname for naming downloads, or the target as entered if it has none."""
    return file_safe(fw.hostname or fw.name)


def snapshot_name(moment):
    """The name a snapshot is saved under on the firewall: '<YYYY-MM-DD_HHMMSS>.xml'."""
    return f"{moment:%Y-%m-%d_%H%M%S}.xml"


def newest_snapshot(names):
    """The most recent snapshot: the latest <YYYY-MM-DD_HHMMSS>.xml (or older <YYYY-MM-DD>.xml) saved by
    this tool if there is one - they sort by date, then time - otherwise the name with the latest date in
    it. None if no name has a date."""
    own = [name for name in names if SNAPSHOT_NAME.match(name)]
    if own:
        return max(own)
    dated = [(match[0], name) for name in names if (match := SNAPSHOT_DATE.search(name))]
    return max(dated)[1] if dated else None


def recent_snapshot(fw):
    """Name of the most recent snapshot on the firewall. If the list can't be read, falls back
    to the snapshot created this session. Raises PanError saying why there's none."""
    try:
        names = fw.saved_snapshots()
    except PanError as e:
        if fw.authenticated and fw.snapshot:
            print(f"{fw}: {e} - using {fw.snapshot}, created this session")
            return fw.snapshot
        raise
    newest = newest_snapshot(names)
    if not newest:
        raise PanError(f"no snapshot with a date in its name (found: {', '.join(names)})")
    return newest


def free_path(folder, name):
    """folder/name, or 'name (1)', 'name (2)'... if that file already exists. Never overwrites."""
    name = UNSAFE_FILE_CHARS.sub('-', Path(name).name) or 'snapshot.xml'
    path = folder / name
    number = 1
    while path.exists():
        path = folder / f"{Path(name).stem} ({number}){Path(name).suffix}"
        number += 1
    return path


def create_snapshots(firewalls):
    """Save the candidate configuration as a snapshot named after today's date on each chosen firewall."""
    selected = select_firewalls('Create a config snapshot on', firewalls)
    if not selected:
        return
    stage('Create Config Snapshot')
    name = snapshot_name(datetime.datetime.now())
    print(f"Snapshot name on each firewall: {name}")
    print("A snapshot holds the candidate configuration, including any changes that aren't committed yet.")
    if not confirm(f"Save {name} on {len(selected)} firewall(s)?"):
        print("Nothing saved.")
        return

    results = []
    for fw in selected:
        print(f"{fw}: saving {name}...")
        try:
            message = message_text(fw.op(f"<save><config><to>{escape(name)}</to></config></save>",
                                         fw.check_timeout))
        except (PanError, requests.RequestException) as e:
            print(f"{fw}: failed - {connection_error_text(e)}")
            outcome = EXPIRED if not fw.authenticated else FAILED
        else:
            print(f"{fw}: done" + (f" - {message}" if message else ''))
            fw.snapshot = name
            outcome = DONE
        results.append({**ident(fw), 'Snapshot': name, 'Result': outcome})
    print()
    print_table(results + skipped_rows(selected, 'Result'))


def download_snapshots(firewalls, config):
    """Save each chosen firewall's most recent snapshot to the download folder as <hostname>_<snapshot name>."""
    selected = select_firewalls('Download the most recent config snapshot from', firewalls)
    if not selected:
        return
    stage('Download Recent Config Snapshot')
    folder = config_folder(config['download_folder'])
    results = []
    for fw in selected:
        row = {**ident(fw), 'Snapshot': '-', 'Saved as': '-'}
        try:
            name = row['Snapshot'] = recent_snapshot(fw)
            print(f"{fw}: downloading {name}...")
            result = fw.op(f"<show><config><saved>{escape(name)}</saved></config></show>", fw.check_timeout)
            config = result.find('config') if result is not None else None
            if config is None:
                raise PanError(f"the firewall returned no configuration for {name}")
            folder.mkdir(parents=True, exist_ok=True)
            path = free_path(folder, f"{device_name(fw)}_{name}")
            path.write_bytes(b'<?xml version="1.0"?>\n' + ET.tostring(config))
        except (PanError, requests.RequestException, OSError) as e:
            print(f"{fw}: failed - {connection_error_text(e)}")
            row['Result'] = EXPIRED if not fw.authenticated else FAILED
        else:
            print(f"{fw}: saved {path}")
            row.update({'Saved as': path.name, 'Result': DONE})
        results.append(row)
    finish_downloads(results, selected, folder)


def finish_downloads(results, selected, folder):
    print()
    print_table(results + skipped_rows(selected, 'Result'))
    if any(row['Result'].startswith(DONE) for row in results):
        print(f"\nSaved in {folder}")


def download_device_state(firewalls, config):
    """Export each chosen firewall's device state (the config plus Panorama-pushed settings,
    certificates and keys) to the download folder as <hostname>_<YYYY-MM-DD>_device-state.tgz."""
    selected = select_firewalls('Download a system state backup from', firewalls)
    if not selected:
        return
    stage('Download System State Backup')
    folder = config_folder(config['download_folder'])
    today = datetime.date.today().isoformat()
    results = []
    for fw in selected:
        row = {**ident(fw), 'Saved as': '-', 'Size': '-'}
        print(f"{fw}: exporting the device state (up to {fw.check_timeout[1]}s)...")
        try:
            body = fw.export('device-state')
            folder.mkdir(parents=True, exist_ok=True)
            path = free_path(folder, f"{device_name(fw)}_{today}_device-state.tgz")
            path.write_bytes(body)
        except (PanError, requests.RequestException, OSError) as e:
            print(f"{fw}: failed - {connection_error_text(e)}")
            row['Result'] = EXPIRED if not fw.authenticated else FAILED
        else:
            # A .tgz starts with the gzip signature; anything else is saved but flagged
            note = '' if body[:2] == b'\x1f\x8b' else ' - WARNING: not a gzip file, check its contents'
            print(f"{fw}: saved {path}{note}")
            row.update({'Saved as': path.name, 'Size': f"{len(body) / 1024:.0f} KB",
                        'Result': DONE + (' (not gzip)' if note else '')})
        results.append(row)
    finish_downloads(results, selected, folder)
