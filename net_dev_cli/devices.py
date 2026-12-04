"""The local data file: one row per firewall, keyed by serial number - Load, Write and View Devices."""

import datetime
import os
import shutil

from net_dev_cli.paths import config_folder
from net_dev_cli.console import confirm, print_table, prompt, stage
from net_dev_cli.hosts import DEFAULT_PORT, parse_field, same_hostname


# First-column values that mark a header row in a target file (e.g. a NetBox CSV export)
HEADER_WORDS = {'host', 'hostname', 'name', 'device', 'fqdn', 'ip', 'address', 'target', 'firewall'}

# Local data file: one row per firewall, keyed by serial number. Every value the tool can learn
# about a firewall has a column; a row needs only an IP or a hostname to connect. 'notes' is yours:
# the tool never changes it. Columns the tool doesn't know are kept as they are.
DATA_FILE = r'data\devices.csv'
DATA_FIELDS = [
    'serial', 'hostname', 'ip', 'port', 'mgmt_ip', 'model', 'family', 'vm_license',
    'sw_version', 'app_version', 'threat_version', 'av_version', 'wildfire_version', 'url_version',
    'ha_enabled', 'ha_mode', 'ha_state', 'ha_priority', 'ha_running_sync',
    'ha_peer_serial', 'ha_peer_hostname', 'ha_peer_mgmt_ip', 'ha_peer_state', 'ha_peer_model',
    'ha_peer_sw_version', 'ha_peer_conn_status',
    'last_seen', 'notes',
]
# Column names another file might use for the same values (case doesn't matter)
DATA_ALIASES = {
    'serial number': 'serial', 'serial-num': 'serial', 'sn': 'serial',
    'ip address': 'ip', 'address': 'ip', 'ip-address': 'ip', 'management ip': 'mgmt_ip',
    'name': 'hostname', 'host name': 'hostname', 'fqdn': 'hostname', 'device': 'hostname',
    'pan-os': 'sw_version', 'panos': 'sw_version', 'sw-version': 'sw_version',
}
# Columns that can hold either an IP or a hostname (sorted by the value)
DATA_EITHER = {'host', 'target', 'firewall'}


def data_column(name):
    """A data file column name in the tool's spelling ('Serial Number' -> 'serial'), or None for a
    column the tool doesn't know."""
    key = ' '.join(str(name or '').strip().lower().replace('_', ' ').split())
    for column in DATA_FIELDS:
        if key == column.replace('_', ' '):
            return column
    return DATA_ALIASES.get(key) or (key if key in DATA_EITHER else None)


def same_address(a, b):
    """Whether two IP values (with or without :port) are the same address."""
    return bool(a) and bool(b) and a.split(':')[0] == b.split(':')[0]


class DeviceDB:
    """Every firewall the tool knows about in this run, keyed by serial number - serial numbers are
    unique, unlike hostnames or addresses. Each device is a dict of data file columns (DATA_FIELDS,
    plus any other columns its data file row had). Rows that have no serial number yet (from a data
    file, for a firewall not connected to so far) wait in .unkeyed until a connection learns it.

    Held in memory only: Write Local Data File saves it. It never holds credentials or API keys.
    .source is the data file last loaded or written (the default for both next time), and .changed
    says connections have added to it since."""

    def __init__(self):
        self.devices = {}
        self.unkeyed = []
        self.source = None
        self.changed = False

    def __len__(self):
        return len(self.devices) + len(self.unkeyed)

    def clear(self):
        self.devices.clear()
        self.unkeyed.clear()
        self.changed = False

    def rows(self):
        return list(self.devices.values()) + list(self.unkeyed)

    def match(self, serial=None, ip=None, hostname=None):
        """The known row for a firewall: by serial number if given, else by IP, else by hostname."""
        if serial and serial in self.devices:
            return self.devices[serial]
        rows = self.rows()
        if ip:
            found = next((r for r in rows if same_address(r.get('ip'), ip) or same_address(r.get('mgmt_ip'), ip)), None)
            if found:
                return found
        if hostname:
            return next((r for r in rows if same_hostname(r.get('hostname'), hostname)), None)
        return None

    def add_row(self, row):
        """Add a data file row (columns already in the tool's spelling). A serial number already
        known is merged (blank values don't overwrite). Returns the row it ended up in."""
        row = {k: v for k, v in row.items() if v not in (None, '')}
        serial = row.get('serial')
        if serial:
            device = self.devices.setdefault(serial, {})
            for key, value in row.items():
                device.setdefault(key, value)
            return device
        existing = self.match(ip=row.get('ip'), hostname=row.get('hostname'))
        if existing is not None and not existing.get('serial'):
            for key, value in row.items():
                existing.setdefault(key, value)
            return existing
        self.unkeyed.append(row)
        return row

    def record(self, fw):
        """Store what fw reported (it must be authenticated, with its serial number known), merged
        into what was known: the firewall's values replace the tool's columns; 'notes' and columns
        the tool doesn't know are kept. A row known only by fw's IP or hostname is absorbed."""
        if not fw.serial:
            return None
        self.changed = True
        device = self.devices.get(fw.serial)
        if device is None:
            device = {}
            loose = self.match(ip=fw.ip, hostname=fw.hostname)
            if loose is not None and not loose.get('serial') and loose in self.unkeyed:
                self.unkeyed.remove(loose)
                device.update(loose)
            self.devices[fw.serial] = device
        # The target list's own row for it (notes, your columns) - unless it names another serial
        if fw.known.get('serial') in (None, '', fw.serial):
            for key, value in fw.known.items():
                device.setdefault(key, value)
        values = device_values(fw)
        if device.get('ha_peer_serial') != values.get('ha_peer_serial', device.get('ha_peer_serial')):
            device.pop('ha_peer_hostname', None)   # a different peer now
        device.update(values)
        # The peer's hostname, if the peer is known by its serial number
        peer = self.devices.get(device.get('ha_peer_serial'))
        if peer and peer.get('hostname'):
            device['ha_peer_hostname'] = peer['hostname']
        for other in self.devices.values():
            if other.get('ha_peer_serial') == fw.serial and fw.hostname:
                other['ha_peer_hostname'] = fw.hostname
        return device


DEVICES = DeviceDB()


def device_values(fw):
    """A connected firewall's values as data file columns: its address, show system info, HA."""
    values = {'serial': fw.serial, 'ip': fw.ip, 'port': '' if fw.port == DEFAULT_PORT else str(fw.port),
              **fw.system, 'last_seen': f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}"}
    if fw.ha is not None:
        values['ha_enabled'] = 'yes' if fw.ha['enabled'] else 'no'
        if fw.ha['enabled']:
            local, peer = fw.ha['local'], fw.ha['peer']
            values.update({
                'ha_mode': fw.ha.get('mode', ''), 'ha_state': local.get('state', ''),
                'ha_priority': local.get('priority', ''), 'ha_running_sync': fw.ha.get('running_sync', ''),
                'ha_peer_serial': peer.get('serial', ''), 'ha_peer_mgmt_ip': peer.get('mgmt_ip', ''),
                'ha_peer_state': peer.get('state', ''), 'ha_peer_model': peer.get('model', ''),
                'ha_peer_sw_version': peer.get('PAN-OS', ''), 'ha_peer_conn_status': peer.get('conn', ''),
            })
            if fw.peer is not None and fw.peer.hostname:
                values['ha_peer_hostname'] = fw.peer.hostname
        else:
            for column in DATA_FIELDS:
                if column.startswith('ha_') and column != 'ha_enabled':
                    values[column] = ''
    return {k: v for k, v in values.items() if v is not None}


def data_path(config):
    """The data file Load and Write offer: the one last loaded or written this run, else data_file
    (None if neither)."""
    return DEVICES.source or (config_folder(config['data_file']) if config.get('data_file') else None)


def read_data_rows(path):
    """The rows of a data file with a header row, as dicts in the tool's column spelling. Columns
    the tool doesn't know keep their own name. Returns (rows, header)."""
    import csv
    with open(path, newline='', encoding='utf-8-sig') as f:
        # Parsed as CSV first, so a quoted cell can hold several lines (Alt+Enter in Excel) - blank ones
        # and ones starting with # included. Only then are blank rows and # comment rows left out.
        records = [values for values in csv.reader(f)
                   if any(value.strip() for value in values) and not values[0].lstrip().startswith('#')]
    header = records[0] if records else []
    names = [data_column(h) or h.strip() for h in header]
    rows = []
    for values in records[1:]:
        row = {}
        for name, value in zip(names, values):
            value = value.strip()
            if not name or not value:
                continue
            if name in DATA_EITHER:
                # An IP or a hostname, sorted by what it looks like
                kind = parse_field(value).get('kind')
                name = 'ip' if kind == 'ip' else 'hostname'
                if name in row:
                    continue
            row[name] = value
        if row:
            rows.append(row)
    return rows, [n for n in names if n]


def has_data_header(line):
    """Whether a target file's first line is a header row naming at least one known column."""
    import csv
    fields = next(csv.reader([line]), [])
    return any(data_column(f) or f.strip().lower() in HEADER_WORDS for f in fields)


def state_text(state):
    """'active-primary' -> 'Active-Primary'."""
    return '-'.join(part.capitalize() for part in state.split('-')) if state else 'Unknown'


def device_list():
    """The device database in View Devices order (by hostname, else IP). Its numbers, from 1, are the
    index numbers the Target prompt takes."""
    return sorted(DEVICES.rows(), key=lambda r: (r.get('hostname') or r.get('ip') or '').lower())


def device_table(rows):
    """Devices (in device_list order) as a table: one row per firewall, numbered from 1."""
    def peer(row):
        name = row.get('ha_peer_hostname') or row.get('ha_peer_mgmt_ip') or row.get('ha_peer_serial')
        return name or '-'
    return [{
        '#': str(number),
        'Serial': row.get('serial') or '(not connected)',
        'Hostname': row.get('hostname') or '-',
        'IP': row.get('ip') or '-',
        'Model': row.get('model') or '-',
        'PAN-OS': row.get('sw_version') or '-',
        'HA': (state_text(row.get('ha_state')) if row.get('ha_enabled') == 'yes'
               else 'Standalone' if row.get('ha_enabled') == 'no' else '-'),
        'HA Peer': peer(row),
        'Last seen': row.get('last_seen') or '-',
    } for number, row in enumerate(rows, 1)]


def ask_data_path(config, action):
    """Ask which data file to load or write, offering the current one (data_path). None if no
    file is named."""
    text = prompt(f"Data file to {action}", str(data_path(config) or '')).strip().strip('"')
    return config_folder(text) if text else None


def load_data_file(config, path, missing_note=True):
    """Read a data file into the device database, replacing what it held, and say so in one line.
    The file becomes this run's data file (DEVICES.source). Returns the number of firewalls read;
    the device database is left as it was if the file can't be read."""
    if not path.exists():
        if missing_note:
            print(f"No data file at {path} yet. Write Local Data File creates it - empty, as a template, "
                  f"or with the firewalls you've connected to.")
        return 0
    try:
        rows, _ = read_data_rows(path)
    except (OSError, UnicodeDecodeError) as e:
        print(f"Could not read {path}: {getattr(e, 'strerror', None) or e}")
        return 0
    usable = [r for r in rows if r.get('ip') or r.get('hostname')]
    unusable = len(rows) - len(usable)
    DEVICES.clear()
    for row in usable:
        DEVICES.add_row(row)
    DEVICES.source = path
    print(f"Loaded {len(usable)} firewall(s) from {path}"
          + (f" ({unusable} line(s) left out - no IP or hostname)" if unusable else '')
          + f". Known devices: {len(DEVICES)}.")
    return len(usable)


def load_data_menu(config):
    """Main Menu option 4: ask for the data file (the current one by default) and load it in place of
    the device database. Asks first if connections have added devices that aren't written yet."""
    stage('Load Local Data File')
    path = ask_data_path(config, 'load')
    if path is None:
        return
    if not path.exists():
        print(f"No data file at {path}. Nothing loaded.")
        return
    if DEVICES.changed and len(DEVICES):
        print(f"The device database holds {len(DEVICES)} device(s), with changes from connections this run "
              f"that haven't been written to a data file. Loading replaces them.")
        if not confirm(f"Load {path.name} anyway?"):
            print("Nothing loaded.")
            return
    load_data_file(config, path)


def view_devices():
    """Main Menu option 6 (shown once the device database holds devices): the known devices, numbered.
    The Target prompt takes one of these numbers."""
    stage('View Devices')
    devices = device_list()
    if not devices:
        print("No known devices yet - Load Local Data File, or connect to some firewalls.")
        return
    print_table(device_table(devices))
    if DEVICES.unkeyed:
        print(f"\n{len(DEVICES.unkeyed)} device(s) have no serial number yet - it's added once the tool connects to them.")
    print(f"\nConnect to Device(s) takes one of these numbers (1-{len(devices)}) as its target, or "
          f"Enter for all of them.")


def merge_for_write(existing, devices):
    """The rows to write: the data file's rows (existing, a DeviceDB), updated with the device
    database. Returns (rows, {'added', 'updated', 'unchanged'} counts). Matched by serial number, or
    for a file row with none yet, by IP or hostname. 'notes' and columns the tool doesn't know keep
    the file's values."""
    counts = {'added': 0, 'updated': 0, 'unchanged': 0}
    merged = DeviceDB()
    merged.devices = {serial: dict(row) for serial, row in existing.devices.items()}
    merged.unkeyed = [dict(row) for row in existing.unkeyed]
    touched = set()
    for row in devices.rows():
        serial = row.get('serial')
        target = merged.devices.get(serial) if serial else None
        if target is None:
            loose = merged.match(ip=row.get('ip'), hostname=row.get('hostname'))
            if loose is not None and (not loose.get('serial') or loose.get('serial') == serial):
                target = loose
                if serial and loose in merged.unkeyed:
                    merged.unkeyed.remove(loose)
                    merged.devices[serial] = loose
        if target is None:
            new = dict(row)
            if serial:
                merged.devices[serial] = new
            else:
                merged.unkeyed.append(new)
            counts['added'] += 1
            touched.add(id(new))
            continue
        if id(target) in touched:
            continue
        touched.add(id(target))
        before = dict(target)
        for key, value in row.items():
            if key == 'notes' and target.get('notes'):
                continue
            if value not in (None, ''):
                target[key] = value
        counts['updated' if target != before else 'unchanged'] += 1
    return merged.rows(), counts


def write_data_file(config):
    """Main Menu option 5: ask for the data file (the current one by default), then create it, or
    update it with the device database. Rows already in the file are kept; a backup of the old file
    is saved as <name>.bak first. The file becomes this run's data file."""
    import csv
    stage('Write Local Data File')
    path = ask_data_path(config, 'write')
    if path is None:
        return
    existing, header = DeviceDB(), []
    if path.exists():
        try:
            rows, header = read_data_rows(path)
        except (OSError, UnicodeDecodeError) as e:
            print(f"Could not read {path}: {getattr(e, 'strerror', None) or e} - nothing written.")
            return
        for row in rows:
            existing.add_row(row)
    rows, counts = merge_for_write(existing, DEVICES)
    extra = [c for c in header if c not in DATA_FIELDS]
    for row in rows:
        extra += [c for c in row if c not in DATA_FIELDS and c not in extra]
    if not path.exists():
        print(f"Creating {path} with {len(rows)} firewall(s)" + (' - an empty template with every column.'
                                                                  if not rows else '.'))
    else:
        print(f"Updating {path}: {counts['added']} added, {counts['updated']} updated, {counts['unchanged']} "
              f"unchanged, {len(existing) - counts['updated'] - counts['unchanged']} kept as they were.")
        if not counts['added'] and not counts['updated']:
            print("Nothing new to write.")
            DEVICES.source, DEVICES.changed = path, False
            return
        if not confirm(f"Update {path.name}? The current file is kept as {path.name}.bak"):
            print("Nothing written.")
            return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            shutil.copyfile(path, path.with_name(path.name + '.bak'))
        temp = path.with_name(path.name + '.tmp')
        with open(temp, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, DATA_FIELDS + extra, restval='', extrasaction='ignore')
            writer.writeheader()
            for row in sorted(rows, key=lambda r: (r.get('hostname') or r.get('ip') or '').lower()):
                writer.writerow(row)
        os.replace(temp, path)
    except OSError as e:
        print(f"Could not write {path}: {e.strerror}")
        return
    DEVICES.source, DEVICES.changed = path, False
    print(f"Saved {path}.")
