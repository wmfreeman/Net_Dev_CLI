"""Installed versions, and update checks for content."""

import xml.etree.ElementTree as ET

import requests

from net_dev_cli.console import pick, print_table, stage
from net_dev_cli.paloalto.api import (
    CONTENT_TYPES, PanError, connection_error_text, ident, short_date, version_key,
)
from net_dev_cli.paloalto.selection import print_skipped, select_firewalls, skipped_rows


# <show><system><info> fields -> column headings
SYSTEM_FIELDS = {
    'hostname': 'Hostname',
    'model': 'Model',
}
# Content column heading -> (version field, release date field). URL Filtering's version is already a date.
VERSION_FIELDS = {
    'Apps & Threats': ('app-version', 'app-release-date'),
    'Antivirus': ('av-version', 'av-release-date'),
    'WildFire': ('wildfire-version', 'wildfire-release-date'),
    'URL Filtering': ('url-filtering-version', None),
    'Device-ID': ('device-dictionary-version', 'device-dictionary-release-date'),
    'GP Client': ('global-protect-client-package-version', None),
    'GP Clientless': ('global-protect-clientless-vpn-version', 'global-protect-clientless-vpn-release-date'),
    'GP Data File': ('global-protect-datafile-version', 'global-protect-datafile-release-date'),
}
# What the firewall reports for a component that isn't installed or licensed
NOT_INSTALLED = ('', '0')


def field(info, name):
    value = (info.findtext(name) or '').strip()
    return '-' if value in NOT_INSTALLED else value


def apps_and_threats(info):
    """One value for the Apps & Threats package. The two versions match unless only Apps is installed."""
    apps, threats = field(info, 'app-version'), field(info, 'threat-version')
    if apps == '-' or threats == apps:
        return apps
    if threats == '-':
        return f"{apps} (apps only)"
    return f"{apps} / {threats}"


def read_system_info(firewalls):
    """show system info from each firewall, reporting (and leaving out) any that fail."""
    infos = []
    for fw in firewalls:
        try:
            infos.append((fw, fw.system_info()))
        except (PanError, requests.RequestException) as e:
            print(f"{fw}: could not read system info: {connection_error_text(e)}")
    return infos


def show_content_versions(firewalls):
    """One row per firewall, plus a second row of release dates under the versions."""
    stage('Installed content versions')
    rows, dates = [], []
    for fw, info in read_system_info(firewalls):
        row = {**ident(fw)}
        date = {'Firewall': '  released'}
        for name, label in SYSTEM_FIELDS.items():
            row[label] = field(info, name)
        for label, (version_field, date_field) in VERSION_FIELDS.items():
            row[label] = apps_and_threats(info) if label == 'Apps & Threats' else field(info, version_field)
            if date_field and row[label] != '-':
                date[label] = short_date(info.findtext(date_field))
        rows.append(row)
        dates.append(date)
    if rows:
        print_table(rows, dates)
    else:
        print("No firewall returned its versions.")
    print_skipped(firewalls)


def show_panos_versions(firewalls):
    stage('Installed PAN-OS versions')
    rows = []
    for fw, info in read_system_info(firewalls):
        version = field(info, 'sw-version')
        try:
            released = short_date(fw.panos_release_date(version))
        except (PanError, requests.RequestException):
            released = '-'
        rows.append({
            **ident(fw),
            **{label: field(info, name) for name, label in SYSTEM_FIELDS.items()},
            'PAN-OS': version,
            'Released': released,
            'Uptime': field(info, 'uptime'),
        })
    if rows:
        print_table(rows)
        if any(row['Released'] == '-' for row in rows):
            print("\nA release date shows once a PAN-OS update check (Manage PAN-OS Updates > "
                  "Check for Updates) has been run on that firewall.")
    else:
        print("No firewall returned its versions.")
    print_skipped(firewalls)




def check_failure(fw, error):
    if isinstance(error, requests.ReadTimeout):
        return f"Check failed: no reply within {fw.check_timeout[1]}s"
    return f"Check failed: {connection_error_text(error)}"


def content_update_row(fw, releases, info_version):
    """Installed and newest release of one content type on one firewall, and how far behind it is."""
    current = next((r for r in releases if r.get('current') == 'yes'), None)
    installed = current['version'] if current else info_version
    latest = releases[0] if releases else None
    if not latest:
        status = 'No releases listed'
    elif installed == '-':
        status = 'Not installed'
    else:
        newer = sum(version_key(r['version']) > version_key(installed) for r in releases)
        status = 'Up to date' if not newer else f"Update available ({newer} newer)"
    row = {
        **ident(fw),
        'Installed': installed,
        'Latest': latest['version'] if latest else '-',
        'Downloaded': latest.get('downloaded', '-') if latest else '-',
        'Status': status,
    }
    date = {
        'Firewall': '  released',
        'Installed': short_date(current.get('released-on')) if current else '-',
        'Latest': short_date(latest.get('released-on')) if latest else '-',
    }
    return row, date


def check_content_updates(firewalls):
    """Ask which content to check and on which firewalls, then show installed vs available per content type.

    Returns (firewalls, content types) that were checked, for the install options, or None.
    """
    print()
    labels = list(CONTENT_TYPES)
    for number, label in enumerate(labels, 1):
        print(f"  {number}) {label}")
    contents = pick('Check for', dict(enumerate(labels, 1)))
    selected = select_firewalls('On firewalls', firewalls)
    if not contents or not selected:
        return None
    infos = dict(read_system_info(selected))

    for content in contents:
        stage(f"Available updates: {content}")
        rows, dates = [], []
        for fw in selected:
            info = infos.get(fw, ET.Element('system'))
            info_version = (apps_and_threats(info) if content == 'Apps & Threats'
                            else field(info, CONTENT_TYPES[content][1]))
            print(f"{fw}: checking with Palo Alto (up to {fw.check_timeout[1]}s)...")
            try:
                releases = fw.check_updates(content)
            except (PanError, requests.RequestException) as e:
                # An older release list would be out of date, so nothing gets installed from it
                fw.updates.pop(content, None)
                rows.append({**ident(fw), 'Installed': info_version,
                             'Latest': '-', 'Downloaded': '-', 'Status': check_failure(fw, e)})
                dates.append({})
                continue
            row, date = content_update_row(fw, releases, info_version)
            rows.append(row)
            dates.append(date)
        print()
        skipped = skipped_rows(selected, 'Status')
        print_table(rows + skipped, dates + [{} for _ in skipped])
    return selected, contents
