"""Search Logs."""

import datetime
import re
import time

import requests

from net_dev_cli.paths import config_folder
from net_dev_cli.runlog import log_only, screen_only
from net_dev_cli.console import CANCEL, EDIT_HINT, confirm, edit_value, menu, print_table, stage
from net_dev_cli.csvout import saved_text, write_csv
from net_dev_cli.config import Setting
from net_dev_cli.paloalto.api import PanError, connection_error_text, parallel
from net_dev_cli.paloalto.selection import print_skipped, select_firewalls
from net_dev_cli.paloalto.snapshots import free_path


# Search Logs (Palo Firewall Management option 6): menu label -> the XML API's log-type
LOG_TYPES = [
    ('Traffic', 'traffic'), ('Threat', 'threat'), ('URL Filtering', 'url'), ('WildFire', 'wildfire'),
    ('Data Filtering', 'data'), ('Config', 'config'), ('System', 'system'), ('HIP Match', 'hipmatch'),
    ('GlobalProtect', 'globalprotect'), ('User-ID', 'userid'), ('Authentication', 'auth'),
    ('Decryption', 'decryption'), ('IP-Tag', 'iptag'),
]
LOG_DEFAULT_COUNT = 20
LOG_MAX_COUNT = 5000
# Seconds between checks on a log search job (it usually finishes in a few seconds)
LOG_POLL_INTERVAL = 2
# Summary columns: heading -> log field. Columns no entry has are left out (print_table), so each log
# type shows the ones it has; every field goes in the CSV.
LOG_COLUMNS = [('Source', 'src'), ('Src Zone', 'from'), ('Src Port', 'sport'), ('Destination', 'dst'),
               ('Dst Zone', 'to'), ('Dst Port', 'dport'), ('App', 'app'), ('Action', 'action'), ('Rule', 'rule')]
LOG_EXTRA_COLUMNS = {
    'threat': [('Threat', 'threatid'), ('Severity', 'severity')],
    'url': [('URL', 'misc'), ('Category', 'category')],
    'wildfire': [('File', 'misc'), ('Verdict', 'category')],
    'data': [('File', 'misc')],
    'system': [('Severity', 'severity'), ('Event', 'eventid'), ('Description', 'opaque')],
    'config': [('Admin', 'admin'), ('Command', 'cmd'), ('Path', 'path'), ('Result', 'result')],
    'globalprotect': [('User', 'srcuser'), ('Event', 'eventid'), ('Status', 'status')],
    'userid': [('User', 'user'), ('IP', 'ip'), ('Source Type', 'datasourcetype')],
    'auth': [('User', 'user'), ('Event', 'event'), ('Auth Profile', 'authpolicy')],
    'hipmatch': [('User', 'srcuser'), ('Machine', 'machinename'), ('HIP', 'matchname')],
    'iptag': [('Tag', 'tag_name'), ('IP', 'ip'), ('Event', 'event_id')],
}
LOG_CELL_WIDTH = 60
# Shown above the Query prompt: the web UI filter syntax for that log type
LOG_QUERY_EXAMPLES = {
    'traffic': ["( addr.src in 10.1.1.5 ) and ( port.dst eq 443 ) and ( action eq deny )"],
    'threat': ["( severity geq high ) and ( subtype eq vulnerability )"],
    'url': ["( url contains 'example.com' ) and ( action eq block-url )"],
    'wildfire': ["( category eq malicious )"],
    'data': ["( addr.src in 10.1.1.5 ) and ( action eq deny )"],
    'config': ["( admin eq jsmith ) and ( cmd eq set )", "( path contains 'rulebase' )"],
    'system': ["( severity geq high )", "( subtype eq ha )", "( description contains 'commit' )"],
    'hipmatch': ["( machinename eq LAPTOP01 )", "( matchname eq 'Corp-Compliant' )"],
    'globalprotect': ["( eventid eq 'portal-auth' ) and ( status eq 'failure' )", "( eventid eq gateway-auth )"],
    'userid': ["( user eq 'corp\\jdoe' )", "( ip eq 10.1.1.5 )"],
    'auth': ["( user eq 'corp\\jdoe' )", "( authpolicy eq 'MFA-Policy' )"],
    'decryption': ["( sni contains 'example.com' )", "( addr.dst in 10.1.1.5 )"],
    'iptag': ["( tag_name eq quarantine )", "( ip eq 10.1.1.5 )"],
}
LOG_TIME_EXAMPLE = "( receive_time geq '2026/11/14 08:00:00' )"
# The last query per log type this run, offered as the default next time
LAST_LOG_QUERY = {}


def log_time(entry):
    """When the firewall logged it ('2026/11/15 09:12:44'), which sorts as text."""
    return entry.get('time_generated') or entry.get('receive_time') or ''


def fetch_logs(fw, log_type, query, count, timeout):
    """Run a log search job on fw and return its entries (dicts of field -> text), newest first. The
    job is stopped (action=finish) if it doesn't finish within timeout seconds or anything fails."""
    data = {'type': 'log', 'log-type': log_type, 'nlogs': str(count), 'dir': 'backward'}
    if query:
        data['query'] = query
    job = fw.post(data).findtext('result/job')
    if not job:
        raise PanError("the firewall didn't return a log search job")
    deadline = time.monotonic() + timeout
    try:
        while True:
            result = fw.post({'type': 'log', 'action': 'get', 'job-id': job}).find('result')
            if result is not None and result.findtext('job/status') == 'FIN':
                job = None
                logs = result.find('log/logs')
                return [] if logs is None else [
                    {child.tag: ' '.join(''.join(child.itertext()).split()) for child in entry}
                    for entry in logs.findall('entry')]
            if time.monotonic() > deadline:
                raise PanError(f"the search didn't finish within check_timeout ({timeout}s)")
            time.sleep(LOG_POLL_INTERVAL)
    finally:
        if job:
            try:
                fw.post({'type': 'log', 'action': 'finish', 'job-id': job})
            except Exception:
                pass


def log_failure_text(error):
    text = connection_error_text(error) if isinstance(error, requests.RequestException) else str(error)
    if isinstance(error, PanError) and (error.status_code == 403 or re.search(r'privilege|permission|unauthori',
                                                                               text, re.IGNORECASE)):
        text += " - the admin role needs XML API > Log permission"
    return text


def log_rows(entries, log_type):
    """Summary table rows: time, device, then LOG_COLUMNS and the log type's own columns."""
    columns = LOG_COLUMNS + LOG_EXTRA_COLUMNS.get(log_type, [])

    def cell(value):
        value = value or '-'
        return value if len(value) <= LOG_CELL_WIDTH else value[:LOG_CELL_WIDTH - 3] + '...'
    return [{'Time': log_time(e) or '-', 'Device': e['_device'],
             **{heading: cell(e.get(name)) for heading, name in columns}} for e in entries]


def save_log_csv(entries, log_type, config):
    """Every field of every entry to <download_folder>\\<date>_<time>_<log type>_logs.csv (write_csv)."""
    folder = config_folder(config['download_folder'])
    fields = ['device', 'device_address']
    for entry in entries:
        fields += [k for k in entry if not k.startswith('_') and k not in fields]
    try:
        folder.mkdir(parents=True, exist_ok=True)
        path = free_path(folder, f"{datetime.datetime.now():%Y-%m-%d_%H%M%S}_{log_type}_logs.csv")
        paths = write_csv(path, fields, ({**entry, 'device': entry['_device'], 'device_address': entry['_address']}
                                         for entry in entries))
    except OSError as e:
        print(f"Could not save the CSV in {folder}: {e.strerror}")
        return
    print(f"Saved {len(entries)} entries to {saved_text(paths)}")
    log_only(f"Log search results saved to {', '.join(str(p) for p in paths)}")


def search_logs(firewalls, config):
    """Palo Firewall Management option 6: search one log type on the chosen firewalls with a query in the web
    UI's filter syntax (sent as it is, in the POST body). The entries from every firewall are merged
    newest first by their own timestamps, shown as a summary table and offered as a CSV with every
    field. Only a one-line summary goes in the run log."""
    while True:
        choice = menu('Search Logs', [label for label, _ in LOG_TYPES])
        if choice == '0':
            return
        label, log_type = LOG_TYPES[int(choice) - 1]
        selected = select_firewalls(f"Search {label} logs on", firewalls)
        if not selected:
            continue
        stage(f"Search {label} Logs")
        print(f"Query: the web UI's {label} log filter syntax, e.g.")
        for example in LOG_QUERY_EXAMPLES.get(log_type, []) + [LOG_TIME_EXAMPLE]:
            print(f"         {example}")
        print("       Blank searches everything.")
        print(EDIT_HINT)
        query = edit_value('Query', LAST_LOG_QUERY.get(log_type, ''), '')
        if query is CANCEL:
            print("Cancelled.")
            continue
        count = edit_value('Entries per firewall', LOG_DEFAULT_COUNT, LOG_DEFAULT_COUNT,
                           Setting('nlogs', 'number', LOG_DEFAULT_COUNT, '', 1, LOG_MAX_COUNT).parse)
        if count is CANCEL:
            print("Cancelled.")
            continue
        LAST_LOG_QUERY[log_type] = query
        print(f"\nSearching {label} logs on {len(selected)} firewall(s)...")
        results = parallel(lambda fw: fetch_logs(fw, log_type, query, count, config['check_timeout']), selected)
        entries, failed = [], []
        for fw, result in results.items():
            if isinstance(result, Exception):
                failed.append((fw, log_failure_text(result)))
                continue
            for entry in result:
                entry['_device'], entry['_address'] = fw.hostname or fw.name, fw.name
            entries += result
        # Newest first across every firewall; Python's sort keeps each firewall's own order for ties
        entries.sort(key=log_time, reverse=True)
        print_skipped(selected)
        for fw, reason in failed:
            print(f"  {fw}: FAILED - {reason}")
        summary = (f"{label} log search on {len(selected)} firewall(s), query {query or '(none)'!r}, "
                   f"{count} per firewall: {len(entries)} entries" + (f", {len(failed)} failed" if failed else ''))
        log_only(summary)
        if not entries:
            print(f"\nNo {label} log entries found.")
            continue
        print()
        with screen_only():
            print_table(log_rows(entries, log_type))
        print(f"\n{len(entries)} entries, newest first, merged by each firewall's own clock"
              + (" - firewalls whose clocks differ will interleave out of step." if len(selected) > 1 else '.'))
        if confirm(f"Save all {len(entries)} entries, with every field, to a CSV in {config['download_folder']}?"):
            save_log_csv(entries, log_type, config)
