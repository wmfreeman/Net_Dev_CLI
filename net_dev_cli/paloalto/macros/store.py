"""Macro files and their validation stamps, the tool's checks, and listing and choosing macros."""

import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
from pathlib import Path

import yaml

from net_dev_cli import runlog
from net_dev_cli.paths import config_folder
from net_dev_cli.runlog import log_only
from net_dev_cli.console import pick, print_table
from net_dev_cli.config import SETTINGS
from net_dev_cli.paloalto.macros.parse import MACRO_OK
from net_dev_cli.paloalto.macros.gate import check_macro_command

MACRO_HEADER = ("# Net_Dev_CLI macro - change it under Palo Firewall Management > Macros > Edit Macro. A copy changed\n"
                "# anywhere else, or validated on another PC, can't run until it's validated again here.\n")
# This Windows user's key for macro validation stamps, on this PC. A macro is stamped with it when a
# person has run every command in it on a live firewall (a recording, or Validate Macro); a file whose
# stamp doesn't match - changed by hand, or stamped by another copy of the tool - doesn't run until it
# has been validated again here. The key is kept outside the tool's folder so a copy of the folder
# doesn't carry it.
MACRO_KEY_PATH = Path(os.environ.get('LOCALAPPDATA') or Path.home()) / 'Net_Dev_CLI' / 'macro_stamp.key'
MACRO_FIELDS = ('name', 'description', 'recorded', 'modified', 'validated', 'commands', 'stamp')

MACRO_NAME = re.compile(r'^[\w][\w .()+-]{0,59}$')


class Macro:
    """One macro file: its name, description, when it was recorded, changed and validated (when, on
    what model and PAN-OS version), and its commands ({'cli', 'xml'}). stamped: it's validated - its
    stamp matches this user's key, so this tool stamped it as it is now, after a person ran every
    command in it on a live firewall (a recording, or Validate Macro)."""

    def __init__(self, path, data, stamped=False):
        self.path, self.stamped = path, stamped
        self.name = ' '.join(str(data.get('name') or path.stem).split())
        self.description = str(data.get('description') or '')
        self.recorded = str(data.get('recorded') or '')
        self.modified = str(data.get('modified') or '')
        self.validated = str(data.get('validated') or '')
        self.commands = [{'cli': str(c.get('cli') or ''), 'xml': str(c.get('xml') or '')}
                         for c in data.get('commands') or [] if isinstance(c, dict)]

    def data(self):
        data = {'name': self.name, 'description': self.description, 'recorded': self.recorded,
                'modified': self.modified}
        if self.validated:
            data['validated'] = self.validated
        data['commands'] = [{'cli': c['cli'], 'xml': c['xml']} for c in self.commands]
        return data


class MacroKeyError(OSError):
    """The stamp key can't be read or made, so no macro can be stamped or trusted."""


def macro_folder(config):
    """Where macros are kept: macro_folder in config.yml (macros next to the tool by default)."""
    return config_folder(config.get('macro_folder') or SETTINGS['macro_folder'].default)


def macro_key():
    """This Windows user's stamp key, made on first use. MacroKeyError if it can't be read or made; a
    key file that's there but unreadable is never replaced, as that would quietly re-trust every file."""
    for _ in range(2):
        try:
            key = bytes.fromhex(MACRO_KEY_PATH.read_text(encoding='ascii').strip())
        except FileNotFoundError:
            try:
                MACRO_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
                with open(MACRO_KEY_PATH, 'x', encoding='ascii') as f:
                    f.write(secrets.token_hex(32))
            except FileExistsError:
                pass
            except OSError as e:
                raise MacroKeyError(f"the macro stamp key {MACRO_KEY_PATH} can't be made: {e.strerror or e}")
            continue
        except (OSError, ValueError) as e:
            raise MacroKeyError(f"the macro stamp key {MACRO_KEY_PATH} can't be read ({getattr(e, 'strerror', None) or e})"
                                f" - fix or delete it; deleting it means every macro has to be validated again")
        if len(key) < 32:
            raise MacroKeyError(f"the macro stamp key {MACRO_KEY_PATH} is too short - delete it to make a new one; "
                                f"every macro then has to be validated again")
        return key
    raise MacroKeyError(f"the macro stamp key {MACRO_KEY_PATH} can't be read")


def macro_stamp(macro, key):
    """The stamp for a macro as it is: an HMAC of everything in the file but the stamp."""
    body = json.dumps(macro.data(), sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return hmac.new(key, body.encode('utf-8'), hashlib.sha256).hexdigest()


def macro_file_problem(data):
    """Why a loaded file isn't a macro the tool would write, or None. Checked before anything in it
    is used, so a file changed by hand can't slip in a field or a command of another shape."""
    if not isinstance(data, dict):
        return "it isn't a macro"
    extra = [str(field) for field in data if field not in MACRO_FIELDS]
    if extra:
        return f"it has fields a macro doesn't ({', '.join(extra)})"
    if not isinstance(data.get('name'), str) or not MACRO_NAME.match(' '.join(data['name'].split())):
        return "its name is missing, or isn't one a macro can have"
    for field in ('description', 'recorded', 'modified', 'validated', 'stamp'):
        if data.get(field) is not None and not isinstance(data[field], str):
            return f"its {field} isn't text"
    commands = data.get('commands')
    if not isinstance(commands, list) or not commands:
        return "it has no list of commands"
    for number, command in enumerate(commands, 1):
        if (not isinstance(command, dict) or set(command) != {'cli', 'xml'}
                or not all(isinstance(command[k], str) for k in ('cli', 'xml'))):
            return f"command {number} isn't just a cli and an xml"
    return None


def load_macros(config, quiet=False):
    """Every macro in the macro folder, by name, each marked validated (stamped) or not. A file that
    isn't a macro is reported and left out. quiet: no warnings."""
    folder = macro_folder(config)
    say = (lambda text: None) if quiet else print
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        say(f"WARNING: can't create the macro folder {folder}: {e.strerror or e}")
    try:
        key = macro_key()
    except MacroKeyError as e:
        say(f"WARNING: {e}. No macro can run until it's sorted out.")
        key = None
    try:
        paths = sorted(folder.glob('*.yaml'))
    except OSError:
        paths = []
    macros = []
    for path in paths:
        try:
            data = yaml.safe_load(path.read_text(encoding='utf-8'))
            problem = macro_file_problem(data)
            if problem:
                raise ValueError(problem)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError) as e:
            why = ' '.join(str(getattr(e, 'strerror', None) or e).split())
            say(f"WARNING: macro file {path} left out - {why}")
            continue
        macro = Macro(path, data)
        stamp = data.get('stamp')
        macro.stamped = bool(key and stamp and hmac.compare_digest(stamp.encode('utf-8'),
                                                                   macro_stamp(macro, key).encode('utf-8')))
        macros.append(macro)
    macros.sort(key=lambda m: (m.name.lower(), m.path.name))
    seen = {}
    for macro in macros:
        other = seen.setdefault(macro.name.lower(), macro)
        if other is not macro:
            say(f"WARNING: {other.path.name} and {macro.path.name} are both named {macro.name} - rename one in Edit Macro.")
    return macros


def macro_file_name(name):
    slug = re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')
    return f"{slug or 'macro'}.yaml"


def macro_name_problem(name, macros, folder, keep=None):
    """Why name can't be a macro's name, or None. Names are unique, and so are their file names (keep
    is the macro being renamed)."""
    if not MACRO_NAME.match(name):
        return "use up to 60 letters, numbers, spaces and . ( ) + - _, starting with a letter or number"
    for macro in macros:
        if macro is keep:
            continue
        if macro.name.lower() == name.lower():
            return f"there's already a macro named {macro.name} ({macro.path.name})"
        if macro.path.name == macro_file_name(name):
            return f"its file name would be the same as {macro.name}'s ({macro.path.name})"
    target = folder / macro_file_name(name)
    if target.exists() and (keep is None or target != keep.path):
        return f"{target} already exists"
    return None


def write_macro(macro, path, validated=None):
    """Write a macro to path through a .tmp file, so a failed write leaves the old one; a file it
    replaces is kept as <name>.yaml.bak. A file that already holds exactly this is left alone.

    validated: None writes it not validated (no stamp - it can't run until Validate Macro); text (when,
    and on what model and PAN-OS) writes it validated, stamped with this user's key. Only a person
    running every command on a live firewall - a recording, or Validate Macro - may pass that text, or
    keep a validated macro validated when nothing new goes into it (Edit: remove, move, rename).
    Sets macro.validated and macro.stamped. OSError (MacroKeyError: no key to stamp with) if it isn't
    written."""
    macro.validated = validated or ''
    data = macro.data()
    if validated:
        data['stamp'] = macro_stamp(macro, macro_key())
    text = MACRO_HEADER + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000,
                                         default_flow_style=False)
    try:
        same = path.read_text(encoding='utf-8') == text
    except (OSError, UnicodeDecodeError):
        same = False
    if not same:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(path.name + '.tmp')
        temp.write_text(text, encoding='utf-8', newline='')
        if path.exists():
            shutil.copyfile(path, path.with_name(path.name + '.bak'))
        os.replace(temp, path)
    macro.stamped = bool(validated)


def validated_text(fw):
    """What a validated macro records about its validation: when, and the model and PAN-OS version it
    ran on (no hostname or serial number goes in a macro file)."""
    return f"{now_text()} on {fw.model or 'a firewall'} (PAN-OS {fw.sw_version or 'unknown'})"


def now_text():
    return f"{datetime.datetime.now():%Y-%m-%d %H:%M}"




# The tool only checks syntax: the file's shape (load_macros), the fixed rules (only read-only show
# and test commands, the CLI line and the XML in step, the plain XML form, allowed value characters)
# and the allow list. Validation is done by a person: every command run, one at a time, on a live
# firewall - a recording, or Validate Macro - and only then is a macro stamped.

def macro_problems(macro, allow):
    """What fails the tool's checks in a macro, as [(command number, its CLI line, why)]: a command that
    breaks a fixed rule, or isn't on the allow list. A macro with any can't be validated or run."""
    problems = []
    for number, command in enumerate(macro.commands, 1):
        status, reason = check_macro_command(command, allow)
        if status != MACRO_OK:
            problems.append((number, command['cli'], reason))
    return problems


def log_validation(label, problems):
    """Each problem on its own line in the run log - where Validate and Run send you for the detail."""
    for number, cli, why in problems:
        log_only(f"Macro validation FAILED - {label}: " + (f"command {number} ({cli}): " if number else '') + why)


def log_pointer():
    return f"the run log, {runlog.LOG.path}" if runlog.LOG else "the messages above (no run log is being written)"


def macro_rows(macros, allow):
    rows = []
    for number, macro in enumerate(macros, 1):
        failing = len(macro_problems(macro, allow))
        rows.append({'#': str(number), 'Macro': macro.name, 'Validated': macro.validated if macro.stamped else 'NO',
                     'Commands': str(len(macro.commands)), 'Fail checks': str(failing) if failing else '-',
                     'Recorded': macro.recorded or '-', 'Changed': macro.modified or '-',
                     'Description': macro.description or '-'})
    return rows


def choose_macros(macros, label, allow, single=False, explicit=False):
    """List every macro and pick one, or several."""
    if not macros:
        print("No macros yet - record one with Record Macro (SSH), or import a raw session log.")
        return []
    print_table(macro_rows(macros, allow))
    print()
    return pick(label, dict(enumerate(macros, 1)), single=single, explicit=explicit, blank_means_all=False)
