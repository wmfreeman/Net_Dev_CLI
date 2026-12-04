"""config.yml: the settings with their defaults and limits, loading the file, and writing a change back
with its comments kept."""

import os
import re
import shutil
import textwrap

import urllib3
import yaml

from net_dev_cli.paths import CONFIG_PATH, SKELETON_PATH, config_folder
from net_dev_cli.console import CANCEL, EDIT_HINT, edit_value, stage
from net_dev_cli.csvout import CSV_MAX_ROWS, EXCEL_MAX_ROWS
from net_dev_cli.devices import DATA_FILE


# Default keepalive_interval: seconds between keep-alive polls (KeepAlive)
KEEPALIVE_INTERVAL = 60

# Default app_idle_timeout: minutes with no activity before the tool disconnects
APP_IDLE_TIMEOUT = 30

# Download and install jobs: default seconds between status polls (job_poll_interval in
# config.yml)
JOB_POLL_INTERVAL = 10

# Seconds a download or install waits in the queue for a firewall's running jobs to finish before
# it's skipped (queue_timeout in config.yml; 0 skips busy firewalls straight away)
QUEUE_TIMEOUT = 1800

# PAN-OS download safeguards (paloalto/jobs.py): defaults for disk_warn_percent - the disk use a
# download may bring a firewall up to before you're asked about it - max_parallel_downloads and
# stop_after_failures
DISK_WARN_PERCENT = 90
MAX_PARALLEL_DOWNLOADS = 10
STOP_AFTER_FAILURES = 3


def config_number(config, key, default, low=0, high=None, zero_means_default=False, filename='config.yml'):
    """config[key] as a number between low and high, or default if it's missing or not a number
    (or 0, when zero_means_default). A value out of range is clamped, with a warning."""
    value = config.get(key)
    if value is None or value == '' or (zero_means_default and value == 0):
        return default
    if isinstance(value, bool):
        value = 'yes' if value else 'no'
    try:
        number = float(value)
    except (TypeError, ValueError):
        print(f"WARNING: {key} in {filename} isn't a number ({value!r}) - using {default}.")
        return default
    clamped = max(low, number if high is None else min(number, high))
    if clamped != number:
        print(f"WARNING: {key} {number:g} in {filename} is out of range - using {clamped:g}.")
    return int(clamped) if clamped == int(clamped) else clamped


ON_WORDS = {'on', 'yes', 'true', 'y', '1'}
OFF_WORDS = {'off', 'no', 'false', 'n', '0'}
# A 'severity' setting: what a health check reports when it finds that condition
SEVERITIES = ('warn', 'fail', 'off')
LIST_SEPARATOR = re.compile(r'\s*,\s*')


class Setting:
    """One config.yml (or health_checks.yaml) value: how it's read and how Settings edits it.

    kind: 'number' (a whole number from low to high; 0 means the default when zero_means_default),
    'text', 'path' (a file or folder; environment variables and relative paths allowed), 'ssl'
    (true, false or a CA bundle file), 'onoff', 'severity' (warn, fail or off) or 'list' (a comma
    separated list, saved as a YAML list). restart: only read when the tool starts.
    """

    def __init__(self, key, kind, default, help, low=0, high=None, zero_means_default=False, restart=False):
        self.key, self.kind, self.default, self.help = key, kind, default, help
        self.low, self.high, self.zero_means_default, self.restart = low, high, zero_means_default, restart

    def show(self, value):
        """The value as Settings shows it, inside [ ]."""
        if self.kind == 'onoff':
            return 'On' if value else 'Off'
        if self.kind == 'severity':
            return str(value).upper()
        if self.kind == 'list':
            return ', '.join(str(v) for v in value or [])
        if isinstance(value, bool):
            return 'true' if value else 'false'
        return '' if value is None else str(value)

    def limits(self):
        """'10 or more', '0 to 99' - for a number setting, else ''."""
        if self.kind != 'number':
            return ''
        span = f"{self.low} to {self.high}" if self.high is not None else f"{self.low} or more"
        return span + (' (0 = the default)' if self.zero_means_default else '')

    def parse(self, text):
        """The value typed for this setting, or ValueError saying what's wrong with it."""
        text = text.strip()
        if self.kind == 'number':
            if not re.fullmatch(r'\d+', text):
                raise ValueError(f"Enter a whole number, {self.limits()}.")
            number = int(text)
            if number == 0 and self.zero_means_default:
                return self.default
            if number < self.low or (self.high is not None and number > self.high):
                raise ValueError(f"{number} is out of range - enter {self.limits()}.")
            return number
        if self.kind == 'onoff':
            if text.lower() in ON_WORDS | OFF_WORDS:
                return text.lower() in ON_WORDS
            raise ValueError("Enter On or Off.")
        if self.kind == 'severity':
            if text.lower() in SEVERITIES:
                return text.lower()
            raise ValueError("Enter WARN, FAIL or OFF.")
        if self.kind == 'list':
            # Del gives the default; '-' empties the list
            return [] if text == '-' else [v.strip('"\'') for v in LIST_SEPARATOR.split(text) if v.strip('"\'')]
        if self.kind == 'ssl':
            if text.lower() in ('true', 'yes', 'on'):
                return True
            if text.lower() in ('false', 'no', 'off'):
                return False
            path = config_folder(text.strip('"'))
            if not path.is_file():
                raise ValueError(f"Enter true, false, or the path to a CA bundle - there's no file at {path}.")
            return text.strip('"')
        return text.strip('"') if self.kind == 'path' else text

    def read(self, raw, filename):
        """This setting's value from a loaded YAML file (raw), checked; the default, with a warning,
        if it's missing or not valid. For number, severity, onoff and list settings."""
        value = raw.get(self.key)
        if self.kind == 'number':
            return config_number(raw, self.key, self.default, self.low, self.high, self.zero_means_default,
                                 filename)
        if value is None or value == '':
            return self.default if self.kind != 'list' or value is None else []
        if self.kind == 'onoff':
            if str(value).lower() in ON_WORDS | OFF_WORDS:
                return str(value).lower() in ON_WORDS
        elif self.kind == 'severity':
            if str(value).lower() in SEVERITIES:
                return str(value).lower()
        elif self.kind == 'list':
            values = value if isinstance(value, list) else LIST_SEPARATOR.split(str(value))
            return [str(v).strip() for v in values if v is not None and str(v).strip()]
        else:
            return value
        print(f"WARNING: {self.key} in {filename} isn't valid ({value!r}) - using {self.show(self.default)}.")
        return self.default


# Settings > Application Settings categories (Main Menu option 7), in menu order. JumpHosts (5) has its own menu.
SETTING_CATEGORIES = {
    'Targets & Data': [
        Setting('default_target', 'text', '',
                "Offered at the Target prompt when no devices are known: one firewall, a comma separated list, "
                "or the path to a file with one per line."),
        Setting('data_file', 'path', DATA_FILE,
                "The local data file Load and Write offer, and Connect to Device(s) loads when no devices are "
                "known. A relative path is relative to the tool's (or the EXE's) folder."),
    ],
    'Connection': [
        Setting('verify_ssl', 'ssl', False,
                "false: no CA check (self-signed management certificates) - each firewall's certificate is "
                "trusted the first time it connects and has to match every time after (known_certs.txt); "
                "true checks it against the public CAs Python's requests library trusts (certifi) - not the "
                "Windows certificate store; or the path to a CA bundle (.pem), e.g. your internal CA's, relative "
                "to the tool's folder. Applies as set even if REQUESTS_CA_BUNDLE or CURL_CA_BUNDLE is set."),
        Setting('keygen_timeout', 'number', 90,
                "Seconds to wait for keygen to answer - the time you have to approve the MFA push.",
                10, zero_means_default=True),
        Setting('request_timeout', 'number', 30,
                "Seconds to wait for any other API call. Also how long ssh waits to connect to a JumpHost.",
                5, zero_means_default=True),
        Setting('check_timeout', 'number', 120,
                "Seconds to wait for an update check or a log search, and for a JumpHost test to finish.",
                5, zero_means_default=True),
        Setting('keepalive_interval', 'number', KEEPALIVE_INTERVAL,
                "Seconds between keep-alive polls to each authenticated firewall. Keep it well below the "
                "firewall's admin Idle Timeout. 0 turns polling off.", 0, 3600),
        Setting('app_idle_timeout', 'number', APP_IDLE_TIMEOUT,
                "Minutes with no activity before the tool logs out, clears the API keys and returns to the Main Menu. "
                "0 never disconnects.", 0),
        Setting('logout_on_disconnect', 'onoff', True,
                "On: Disconnect (also Exit, Ctrl+C, the idle timeout, an error, closing the window) logs out of each "
                "firewall with delete admin-sessions, which ends every CLI and API session that admin has on it - "
                "your other SSH sessions too, and anyone else's on the same account. Off: the keys and the password "
                "are only cleared from memory, and each session ends at the firewall's own idle timeout."),
    ],
    'Jobs & Downloads': [
        Setting('job_timeout', 'number', 1800,
                "Seconds to wait for each download or install job to finish.", 60, zero_means_default=True),
        Setting('job_poll_interval', 'number', JOB_POLL_INTERVAL,
                "Seconds between status checks while a download or install job runs.",
                1, 300, zero_means_default=True),
        Setting('max_parallel_downloads', 'number', MAX_PARALLEL_DOWNLOADS,
                "Most firewalls downloading a PAN-OS image at once. 0 = no limit.", 0),
        Setting('disk_warn_percent', 'number', DISK_WARN_PERCENT,
                "Disk use (%) a PAN-OS download may bring /opt/pancfg or /opt/panrepo up to before you're asked "
                "whether to include the firewall. 0 skips the disk check.", 0, 99),
        Setting('queue_timeout', 'number', QUEUE_TIMEOUT,
                "Seconds a download or install waits for a job already running on a firewall. 0 skips a busy "
                "firewall instead.", 0, 86400),
        Setting('stop_after_failures', 'number', STOP_AFTER_FAILURES,
                "After this many firewalls fail in a way that points at the firewall, no more downloads start "
                "until you say so. 0 never stops.", 0),
        Setting('download_test_group', 'number', 0,
                "Default answer to 'how many firewalls to download to first'. 0 = all at once.", 0),
    ],
    'Files & Logs': [
        Setting('download_folder', 'path', r'%USERPROFILE%\Downloads',
                "Where config snapshots, system state backups and log search CSVs are saved."),
        Setting('log_folder', 'path', 'logs',
                "Where each run's log is written. A relative path is relative to the tool's folder.", restart=True),
        Setting('log_retention_days', 'number', 30,
                "Logs older than this many days are deleted at start-up. 0 keeps them all.", 0, restart=True),
        Setting('csv_max_rows', 'number', CSV_MAX_ROWS,
                "Rows in each CSV the tool saves (results, macros, health checks, log searches) before it carries "
                "on in a new file: <name>-part2.csv, -part3..., each with the header row. Excel opens up to "
                "1,048,575 rows plus the header. A value too long for one cell carries on in the rows below it.",
                1000, EXCEL_MAX_ROWS - 1),
        Setting('macro_folder', 'path', 'macros',
                "Where macros are kept (Palo Firewall Management > Macros). A relative path is relative to the "
                "tool's folder. A macro file someone gives you can be dropped in here; it can't run until "
                "you've validated it (Validate Macro)."),
    ],
}
# Shown in the JumpHosts menu
JUMP_CHAINING = Setting('jump_host_chaining', 'onoff', True,
                        "On: a JumpHost's ProxyJump (another JumpHost) is used, so a connection can pass through "
                        "several. Off: every JumpHost is connected to directly and ProxyJump is ignored.")
SETTINGS = {s.key: s for group in SETTING_CATEGORIES.values() for s in group}
SETTINGS[JUMP_CHAINING.key] = JUMP_CHAINING


class ConfigLoadError(Exception):
    """config.yml can't be created or read, so the tool can't start. Says why, and what to do."""


def load_config():
    """config.yml, every value checked (created from the skeleton the first time). Raises
    ConfigLoadError if the file can't be created or read, or isn't YAML key: value settings."""
    fix = (f"Fix it and start the tool again ({CONFIG_PATH.name}.bak, if there is one, is the copy before the "
           f"last Settings change).")
    try:
        if not CONFIG_PATH.exists():
            print(f"Config file not found - creating {CONFIG_PATH} from the skeleton.")
            CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SKELETON_PATH, CONFIG_PATH)
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise ConfigLoadError(f"{CONFIG_PATH} isn't valid YAML. {fix}\n{e}") from None
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigLoadError(f"can't read {CONFIG_PATH}: {getattr(e, 'strerror', None) or e}") from None
    if not isinstance(config, dict):
        raise ConfigLoadError(f"{CONFIG_PATH} isn't a list of key: value settings. {fix}")

    # Older configs listed the firewalls under 'firewalls'
    old_list = [str(h).strip() for h in config.pop('firewalls', None) or [] if str(h).strip()]
    config['default_target'] = str(config.get('default_target') or ', '.join(old_list)).strip()
    # Management interfaces use self-signed certificates unless verify_ssl says otherwise
    if config.get('verify_ssl') is None:
        config['verify_ssl'] = False
    config.pop('download_space_factor', None)   # replaced by disk_warn_percent
    for setting in SETTINGS.values():
        if setting.kind == 'number':
            config[setting.key] = config_number(config, setting.key, setting.default, setting.low,
                                                setting.high, setting.zero_means_default)
        elif setting.kind == 'path':
            config[setting.key] = str(config.get(setting.key) or setting.default)
        elif setting.kind == 'onoff' and setting is not JUMP_CHAINING:
            config[setting.key] = setting.read(config, CONFIG_PATH.name)
    chaining = config.get(JUMP_CHAINING.key)
    config[JUMP_CHAINING.key] = (JUMP_CHAINING.default if chaining is None
                                 else str(chaining).lower() in ON_WORDS)
    config['jump_hosts'] = read_jump_hosts(config.get('jump_hosts'))
    return config


# config.yml is written by Settings a value at a time. Only the changed keys' lines are replaced,
# so every comment stays; the file as it was before each change is kept as config.yml.bak.
CONFIG_BACKUP = CONFIG_PATH.with_name(CONFIG_PATH.name + '.bak')
TOP_KEY = re.compile(r'^([A-Za-z_][\w-]*)\s*:')
LIST_ITEM = re.compile(r'^-(\s|$)')


def backup_of(path):
    """Where Settings keeps the copy of path before each change: config.yml.bak, health_checks.yaml.bak."""
    return CONFIG_BACKUP if path == CONFIG_PATH else path.with_name(path.name + '.bak')


class ConfigWriteError(Exception):
    pass


def config_blocks(lines):
    """Where each top-level key's block is in config.yml's lines: ({key: (first, end)}, keys that
    appear more than once). A block is the key's line plus the indented lines under it."""
    blocks, repeated = {}, set()
    i = 0
    while i < len(lines):
        match = TOP_KEY.match(lines[i])
        if not match:
            i += 1
            continue
        start = last = i
        i += 1
        # The key's own lines: indented, blank, or a block-style list item ('- x' at column 0)
        while i < len(lines) and (not lines[i].strip() or lines[i][0] in ' \t' or LIST_ITEM.match(lines[i])):
            if lines[i].strip():
                last = i
            i += 1
        if match[1] in blocks:
            repeated.add(match[1])
        blocks[match[1]] = (start, last + 1)
        i = last + 1
    return blocks, repeated


def config_yaml(key, value):
    """key: value as YAML lines. A list is written on one line, [a, b]."""
    flow = isinstance(value, list) and not any(isinstance(item, (dict, list)) for item in value)
    return yaml.safe_dump({key: value}, sort_keys=False, default_flow_style=None if flow else False,
                          allow_unicode=True, width=1000)


def write_config_values(updates, path=None):
    """Write {key: value} to config.yml (or path): each key's own lines are replaced (a key the file
    doesn't have is added at the end), so comments and the other values are left exactly as they were.
    The result is read back and checked before it replaces the file, and the old file is kept as
    config.yml.bak (backup_of). Raises ConfigWriteError (nothing written) if that can't be done safely."""
    path = path or CONFIG_PATH
    try:
        # Read as bytes so a CRLF file is seen as CRLF (read_text would turn it into LF)
        text = path.read_bytes().decode('utf-8')
        before = yaml.safe_load(text) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise ConfigWriteError(f"can't read {path}: {getattr(e, 'strerror', None) or e}")
    newline = '\r\n' if '\r\n' in text else '\n'
    lines = text.splitlines(keepends=True)
    blocks, repeated = config_blocks(lines)
    if repeated & updates.keys():
        raise ConfigWriteError(f"{', '.join(sorted(repeated & updates.keys()))} appears more than once in "
                               f"{path.name} - fix the file by hand first")
    added = []
    # Bottom of the file first, so the line numbers of blocks still to replace don't move
    for key in sorted((k for k in updates if k in blocks), key=lambda k: blocks[k][0], reverse=True):
        start, end = blocks[key]
        lines[start:end] = config_yaml(key, updates[key]).replace('\n', newline).splitlines(keepends=True)
    for key in updates:
        if key not in blocks:
            added.append(config_yaml(key, updates[key]).replace('\n', newline))
    new_text = ''.join(lines)
    if added:
        if new_text and not new_text.endswith(('\n', '\r\n')):
            new_text += newline
        new_text += newline + ''.join(added)
    try:
        after = yaml.safe_load(new_text) or {}
    except yaml.YAMLError as e:
        raise ConfigWriteError(f"the changed file wouldn't read back ({e}) - nothing written")
    if after != {**before, **updates}:
        raise ConfigWriteError("the changed file didn't read back as expected - nothing written")
    try:
        shutil.copyfile(path, backup_of(path))
        temp = path.with_name(path.name + '.tmp')
        temp.write_text(new_text, encoding='utf-8', newline='')
        os.replace(temp, path)
    except OSError as e:
        raise ConfigWriteError(f"can't write {path}: {e.strerror}")


def save_settings(config, updates, path=None):
    """Write the changed values to config.yml (or path) and use them for the rest of this run.
    Returns True if they were written."""
    try:
        write_config_values(updates, path)
    except ConfigWriteError as e:
        print(f"Not saved: {e}.")
        return False
    config.update(updates)
    if updates.get('verify_ssl') is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return True


def edit_setting(config, setting, path=None):
    """Open one setting: show it, then save what's typed straight to config.yml, or path (save_settings)."""
    stage(setting.key)
    print(textwrap.fill(setting.help, 100))
    limits = setting.limits()
    print(f"Default: [{setting.show(setting.default)}]" + (f"   Range: {limits}" if limits else '')
          + ('   Takes effect the next time the tool starts.' if setting.restart else ''))
    print(EDIT_HINT + (" A list is comma separated; - alone empties it." if setting.kind == 'list' else ''))
    current = config.get(setting.key)
    value = edit_value(setting.key, current, setting.default, setting.parse, setting.show)
    if value is CANCEL:
        print("Cancelled - nothing changed.")
        return
    if value == current and type(value) is type(current):
        print(f"No change - {setting.key} stays [{setting.show(current)}].")
        return
    if save_settings(config, {setting.key: value}, path):
        print(f"Saved: {setting.key} = [{setting.show(value)}]"
              + (' - takes effect the next time the tool starts.' if setting.restart else '.'))


# A JumpHost in config.yml (jump_hosts, keyed by its fixed number): (key, ssh keyword, help, default)
JUMP_FIELDS = [
    ('host', 'Host', "A name for this JumpHost - letters, digits, '.', '_' or '-'. ProxyJump refers to it.", ''),
    ('hostname', 'HostName', "The JumpHost's address: an IP or DNS name.", ''),
    ('user', 'User', "Your username on the JumpHost.", ''),
    ('port', 'Port', "Its SSH port (1-65535).", 22),
    ('identity_file', 'IdentityFile', "Your private key for it, e.g. ~/.ssh/id_ed25519_bastion. Blank: ssh's usual "
                                      "keys, or a password you type.", ''),
    ('identities_only', 'IdentitiesOnly', "yes: offer ssh only the IdentityFile key (used only with an IdentityFile).",
     True),
    ('proxy_jump', 'ProxyJump', "Another JumpHost (its Host or number) this one is reached through; blank connects to it "
                                "directly. Used only while Chained JumpHosts is On", ''),
]
JUMP_REQUIRED = ('host', 'hostname', 'user')


def read_jump_hosts(raw, quiet=False):
    """jump_hosts from config.yml as {number: JumpHost dict with every JUMP_FIELDS key}. Entries that
    can't be used are left out, with a warning."""
    def warn(text):
        if not quiet:
            print(f"WARNING: jump_hosts in config.yml: {text} - left out.")
    hosts = {}
    if not raw:
        return hosts
    if not isinstance(raw, dict):
        warn("isn't a list of numbered JumpHosts")
        return hosts
    for number, entry in raw.items():
        if not (isinstance(number, int) or str(number).isdigit()) or int(number) < 1 or not isinstance(entry, dict):
            warn(f"entry {number!r} isn't a numbered JumpHost")
            continue
        jh = {}
        for key, _, _, default in JUMP_FIELDS:
            value = entry.get(key, default)
            if key == 'port':
                value = int(value) if str(value).isdigit() and 1 <= int(value) <= 65535 else 22
            elif key == 'identities_only':
                value = value if isinstance(value, bool) else str(value).lower() in ON_WORDS
            else:
                value = '' if value is None else str(value).strip()
            jh[key] = value
        if not all(jh[key] for key in JUMP_REQUIRED):
            warn(f"#{number} needs a host, hostname and user")
            continue
        hosts[int(number)] = jh
    return dict(sorted(hosts.items()))
