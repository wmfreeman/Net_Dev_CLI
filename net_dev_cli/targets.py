"""The Target prompt: one firewall, a list, a file, or the devices from the local data file."""

import re
import socket
from pathlib import Path

from net_dev_cli.console import pick, print_table, prompt, stage
from net_dev_cli.hosts import DEFAULT_PORT, parse_field
from net_dev_cli.devices import (
    DEVICES, HEADER_WORDS, data_path, device_list, has_data_header, load_data_file, read_data_rows,
)


# Target input. Checked in this order, because a file path can contain spaces or commas.
# A path has a folder separator, a drive letter or a list-file extension
FILE_PATTERN = re.compile(r'[\\/]|^[A-Za-z]:|\.(?:txt|csv|lst|list)$', re.IGNORECASE)
# Anything with a comma, semicolon or space in it is a list
LIST_SEPARATORS = re.compile(r'[,;\s]+')

# Target prompt: the default when devices are known (all of them), and a View Devices number
KNOWN_TARGET = 'known'
INDEX_PATTERN = re.compile(r'^\d+$')


def read_target_input(text):
    """Work out whether the input is a file, a list or one firewall. Returns (description, rows):
    each row is a list of one or two fields (see read_target_file)."""
    text = text.strip().strip('"\'')
    if FILE_PATTERN.search(text):
        path = Path(text).expanduser()
        rows = read_target_file(path)
        return f"File {path} ({len(rows)} entries)", rows
    rows = [[e] for e in LIST_SEPARATORS.split(text) if e]
    if len(rows) > 1:
        return f"List of {len(rows)} firewalls", rows
    return "Single firewall", rows


def read_target_file(path):
    """One firewall per line: its IP address, its hostname, or both separated by a comma (either
    order). Returns one list of fields per line.

    Blank lines and # comments are skipped. A line with more than two fields (a CSV export) is read
    as its first field, plus the second when that's the other kind of value.

    A file whose first line names known columns (a data file, see DATA_FIELDS) is read by those
    columns instead: each row is a dict, with at least an IP or a hostname to connect to, and any
    other values it has are checked against what the firewall reports.
    """
    text = path.read_text(encoding='utf-8-sig')
    first = next((line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')), '')
    if first and has_data_header(first):
        data_rows, _ = read_data_rows(path)
        return data_rows
    rows = []
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        fields = [f.strip().strip('"\'') for f in LIST_SEPARATORS.split(line)]
        fields = [f for f in fields if f]
        if not fields:
            continue
        if not rows and fields[0].lower() in HEADER_WORDS:
            continue
        rows.append(fields)
    return rows


def resolve_target(fields):
    """Check one target row - an IPv4 address, a hostname, or one of each - and look a hostname up in
    DNS when there's no IP. A row with both connects to the IP; its hostname is what the firewall's
    own hostname is checked against once connected.

    Returns {'entry', 'ip', 'name', 'host' (what to connect to, with :port if one was given), 'port',
    'address' (the IP, given or looked up), 'type', 'error', 'known'}. A data file row (a dict) is
    read by its ip, hostname and port columns, and kept whole as 'known'.
    """
    known = None
    if isinstance(fields, dict):
        known = fields
        port = known.get('port', '')
        fields = [v for v in (known.get('ip'), known.get('hostname')) if v]
        if fields and port and ':' not in fields[0]:
            fields[0] = f"{fields[0]}:{port}"
        if not fields:
            return {'entry': ', '.join(f"{k}={v}" for k, v in list(known.items())[:3]), 'ip': None, 'name': None,
                    'host': '', 'port': DEFAULT_PORT, 'type': '-', 'address': '-', 'known': known,
                    'error': 'No IP or hostname on this line - one is needed to connect'}
        target = resolve_target(fields)
        target['known'] = known
        return target
    if isinstance(fields, str):
        fields = [fields]
    target = {'entry': ', '.join(fields), 'ip': None, 'name': None, 'host': fields[0] if fields else '',
              'port': DEFAULT_PORT, 'type': '-', 'address': '-', 'error': None}
    parsed = [parse_field(f) for f in fields[:2]]
    if not parsed:
        target['error'] = 'Empty line'
        return target
    if 'error' in parsed[0]:
        target['error'] = parsed[0]['error']
        return target
    if len(parsed) == 2:
        first, second = parsed
        if 'error' in second or second['kind'] == first['kind']:
            if len(fields) > 2:
                # A CSV export's other columns: only the first field is the firewall
                parsed = [first]
            elif 'error' in second:
                target['error'] = second['error']
                return target
            else:
                kind = 'IP addresses' if first['kind'] == 'ip' else 'hostnames'
                target['error'] = f"Two {kind} ({target['entry']}) - a line holds an IP, a hostname, or one of each"
                return target

    values = {p['kind']: p for p in parsed}
    ports = {p['port'] for p in parsed if p['port'] is not None}
    if len(ports) > 1:
        target['error'] = f"The IP and the hostname give different ports ({target['entry']})"
        return target
    ip, name = values.get('ip'), values.get('name')
    target['ip'] = ip['value'] if ip else None
    target['name'] = name['value'] if name else None
    connect = target['ip'] or target['name']
    if ports:
        target['port'] = ports.pop()
        target['host'] = f"{connect}:{target['port']}"
    else:
        target['host'] = connect

    if ip:
        target['address'] = ip['value']
        target['type'] = 'IP + hostname' if name else 'IP'
        return target
    target['type'] = 'Hostname'
    try:
        infos = socket.getaddrinfo(target['name'], target['port'], type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        # Windows reports every lookup failure as 'getaddrinfo failed', so say which it was
        reason = {socket.EAI_NONAME: 'name not found', socket.EAI_AGAIN: 'DNS server did not answer'}
        target['error'] = f"DNS lookup failed: {reason.get(e.errno, e.strerror)}"
        return target
    addresses = [info[4][0] for info in infos]
    target['address'] = next((a for a in addresses if ':' not in a), addresses[0])
    target['type'] = 'Hostname (DNS)'
    return target


def check_targets(rows):
    """Number and resolve every row, flagging ones that point at a firewall already in the list - the
    same address and port, or the same hostname."""
    targets, seen, names = [], {}, {}
    for number, fields in enumerate(rows, 1):
        target = resolve_target(fields)
        target['number'] = number
        if not target['error']:
            key = (target['address'], target['port'])
            name = (target['name'] or '').lower()
            if key in seen:
                target['error'] = f"Same firewall as #{seen[key]}"
            elif name and name in names:
                target['error'] = f"Same hostname as #{names[name]}"
            else:
                seen[key] = number
                if name:
                    names[name] = number
        targets.append(target)
    return targets


def target_rows(targets):
    """The Targets table: what each row gave, and what will be read from the firewall."""
    rows = []
    for t in targets:
        if t['error']:
            ip, name = t['ip'] or '-', t['name'] or '-'
        else:
            port = f":{t['port']}" if t['port'] != DEFAULT_PORT else ''
            ip = t['ip'] + port if t['ip'] else f"{t['address']}{port} (DNS)"
            name = t['name'] or '(read on connect)'
        rows.append({'#': str(t['number']), 'IP': ip, 'Hostname': name, 'Status': t['error'] or 'OK'})
    return rows


def choose_targets(config):
    """Stage 1: ask for the firewalls, work out what kind of input it is, and check each one.

    When the device database is empty, the local data file is loaded into it first; otherwise what's
    in memory (a file you loaded, plus devices connected to this run) is used as it is. When devices
    are known, they're the default (KNOWN_TARGET), and a single number picks one by its View Devices
    number. Firewalls connected to from a list or file are added to the device database
    (record_devices), so Write Local Data File can save them.
    """
    stage('Targets')
    if not len(DEVICES) and data_path(config):
        load_data_file(config, data_path(config), missing_note=False)
    devices = device_list()
    if devices:
        print(f"Enter a device number from View Devices (1-{len(devices)}), one firewall, a comma separated "
              f"list, or the path to a file with one per line (IP, hostname, or IP,hostname).\n"
              f"Enter connects to the {len(devices)} known device(s).")
        default = KNOWN_TARGET
    else:
        print("Enter one firewall, a comma separated list, or the path to a file with one per line "
              "(IP, hostname, or IP,hostname).")
        default = config['default_target']
    while True:
        text = prompt('Target', default).strip()
        default = ''
        if not text:
            return []
        if devices and text.lower() == KNOWN_TARGET:
            description, entries = f"Known devices ({len(devices)})", list(devices)
        elif INDEX_PATTERN.match(text):
            index = int(text)
            if not devices:
                print("There are no known devices to pick by number - Load Local Data File first, or enter "
                      "an IP or hostname.")
                continue
            if not 1 <= index <= len(devices):
                print(f"There's no device #{index} - View Devices lists 1-{len(devices)}.")
                continue
            description, entries = f"Device #{index} from View Devices", [devices[index - 1]]
        else:
            try:
                description, entries = read_target_input(text)
            except OSError as e:
                print(f"Could not read {e.filename}: {e.strerror}")
                continue
            except UnicodeDecodeError:
                print("Could not read the file - it isn't a text file.")
                continue
        if not entries:
            print("No firewalls found in that input.")
            continue

        print(f"\n{description}:")
        targets = check_targets(entries)
        print_table(target_rows(targets))
        if any(not t['error'] and not t['name'] for t in targets):
            print("Hostnames not in the list are read from each firewall when it connects.")

        usable = {t['number']: t for t in targets if not t['error']}
        if not usable:
            print("\nNone of those targets can be used. Try again, or press Enter to quit.")
            continue
        if len(usable) == 1:
            return list(usable.values())
        blocked = {t['number']: t['error'] for t in targets if t['error']}
        print()
        selected = pick('Select firewalls', usable, blocked)
        print(f"Selected {len(selected)} of {len(targets)}: "
              + ', '.join(f"#{t['number']}" for t in selected))
        return selected
