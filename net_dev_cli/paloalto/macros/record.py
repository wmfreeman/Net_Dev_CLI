"""Record Macro and Import Session Log: recording an SSH session, replaying one, the console modes
they need, and reviewing what was recorded."""

import codecs
import contextlib
import os
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import requests

from net_dev_cli.state import ACTIVITY
from net_dev_cli.runlog import _Tee, log_only, screen_only
from net_dev_cli.console import CANCEL, confirm, edit_value, print_table, stage
from net_dev_cli.tempfiles import temp_capture
from net_dev_cli.ssh import SshLaunchError, ssh_host, ssh_launch, ssh_target
from net_dev_cli.paloalto.api import PanError, connection_error_text
from net_dev_cli.paloalto.macros.parse import (
    ANSI_ESCAPE, MACRO_BLOCKED, MACRO_OK, MACRO_REFUSED, RECORDED_REQUEST, clean_element, command_cli,
    command_xml, element_shape, looks_wrapped, recorded_commands, reply_rows, source_text, trace_xml,
)
from net_dev_cli.paloalto.macros.gate import check_macro_command, hard_rule_problem, load_allowlist
from net_dev_cli.paloalto.macros.store import (
    Macro, MacroKeyError, load_macros, macro_file_name, macro_folder, macro_name_problem, now_text,
    validated_text, write_macro,
)


# Sent by the tool when a recording starts (in this order), and before it ends. All three are settings
# of this CLI session only, not configuration.
RECORD_SETUP = ('set cli pager off', 'set cli terminal width 500', 'debug cli on')
RECORD_END = 'debug cli off'
SESSION_PROMPT = re.compile(r'(\S+@\S+?)([>#]) ?$')
# Windows console special keys (after '\x00' or '\xe0') -> what a terminal sends
KEY_SEQUENCES = {'H': '\x1b[A', 'P': '\x1b[B', 'M': '\x1b[C', 'K': '\x1b[D', 'G': '\x1b[H', 'O': '\x1b[F',
                 'S': '\x1b[3~'}


class SessionRecorder:
    """Runs one SSH session (ssh -tt) with the tool between ssh and the console. Every byte from the
    firewall goes, unchanged, to the capture file (the source the parser reads afterwards) and to the
    screen (for the engineer). Keys typed go to ssh. Once the firewall's prompt shows, the tool runs
    RECORD_SETUP and says the recording has begun; typing exit at an operational prompt runs
    RECORD_END first."""

    def __init__(self, command, env, capture, wait, keys=None, screen=None):
        self.command, self.env, self.capture, self.wait = command, env, capture, wait
        self.keys = keys or console_key
        self.screen = screen or (sys.stdout.stream if isinstance(sys.stdout, _Tee) else sys.stdout)
        self.lock = threading.Lock()
        self.prompt = threading.Event()
        self.output = threading.Event()
        self.tail = ''
        self.mode = None
        self.written = 0
        # Line ends received so far: a prompt only counts as the next one once output has moved on
        self.newlines = 0
        # Where in the capture the recording began and ended (None: the end of the session), whether it
        # began, and why not
        self.start = 0
        self.end = None
        self.began = False
        self.problem = ''

    def pump(self, proc, out):
        decoder = codecs.getincrementaldecoder('utf-8')('replace')
        while True:
            try:
                chunk = proc.stdout.read(4096)
            except OSError:
                break
            if not chunk:
                break
            out.write(chunk)
            out.flush()
            text = decoder.decode(chunk)
            with contextlib.suppress(Exception):
                self.screen.write(text)
                self.screen.flush()
            self.output.set()
            with self.lock:
                self.written += len(chunk)
                self.newlines += text.count('\n')
                self.tail = (self.tail + ANSI_ESCAPE.sub('', text))[-500:]
                last = self.tail.replace('\r', '\n').rsplit('\n', 1)[-1]
                match = SESSION_PROMPT.search(last)
                if match:
                    self.mode = match[2]
                    self.prompt.set()

    def wait_prompt(self, proc, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.prompt.wait(0.1):
                return True
            if proc.poll() is not None:
                return False
        return False

    def send(self, proc, text):
        try:
            proc.stdin.write(text.encode('utf-8'))
            proc.stdin.flush()
            return True
        except (OSError, ValueError):
            return False

    def send_line(self, proc, line, timeout=10):
        self.prompt.clear()
        return self.send(proc, line + '\r') and self.wait_prompt(proc, timeout)

    def say(self, text):
        with contextlib.suppress(Exception):
            self.screen.write(text)
            self.screen.flush()

    BANNER = "Macro recording has begun - run the commands, then type exit."

    def setup(self, proc):
        """At the firewall's first prompt: RECORD_SETUP, then the recording begins. False if it failed."""
        for line in RECORD_SETUP:
            if not self.send_line(proc, line):
                self.problem = f"the firewall didn't answer '{line}'"
                return False
        with self.lock:
            self.start = self.written
        self.began = True
        self.say(f"\n\n*** {self.BANNER} ***\n")
        self.prompt.clear()
        self.send(proc, '\r')
        return True

    def relay(self, proc):
        """Pass keys to ssh until it ends; the recording is set up when the firewall's prompt first
        shows (keys typed before then - a forced password change - go to ssh as usual). The line being
        typed is followed while that's possible (it isn't after arrows, Tab or ?), so exit at an
        operational prompt can turn debug cli off first - after the recording's end is marked, so the
        tool's own command isn't read as part of it."""
        line = ''
        while proc.poll() is None:
            if not self.began and self.prompt.is_set() and not self.setup(proc):
                return
            key = self.keys()
            if key is None:
                time.sleep(0.02)
                continue
            if not key:
                continue
            if key == '\r':
                if (self.began and line is not None and line.strip().lower() in ('exit', 'quit')
                        and self.mode == '>'):
                    with self.lock:
                        self.end = self.written
                    self.send(proc, '\x7f' * len(line))
                    self.send_line(proc, RECORD_END, timeout=5)
                    self.send(proc, 'exit\r')
                else:
                    self.send(proc, '\r')
                line = ''
                continue
            if key in ('\x08', '\x7f'):
                key = '\x7f'
                if line:
                    line = line[:-1]
            elif len(key) == 1 and key.isprintable() and key != '?':
                if line is not None:
                    line += key
            else:
                line = None
            if not self.send(proc, key):
                break

    def session(self, proc):
        """Wait for the session to open (the firewall's first output) - logging in, approving MFA - then
        hand the keyboard over until ssh ends. Ctrl+C while waiting cancels; once the session is open,
        Ctrl+C is a key for the firewall."""
        deadline = time.monotonic() + self.wait
        try:
            while not self.output.wait(0.1):
                if proc.poll() is not None:
                    return
                if time.monotonic() > deadline:
                    self.problem = f"the session didn't open within {self.wait}s"
                    return
        except KeyboardInterrupt:
            self.problem = "cancelled with Ctrl+C"
            return
        console_recording_modes()
        self.relay(proc)
        if not self.began and not self.problem:
            self.problem = "the firewall's prompt never showed"

    def run(self):
        """Run the session and return ssh's exit code. began, start and problem say what was recorded."""
        flags = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
        # The console as it is now is what comes back afterwards: ssh -tt switches it to raw mode itself
        with console_guard(), open(self.capture, 'wb') as out:
            proc = subprocess.Popen(self.command, env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    bufsize=0, creationflags=flags)
            pump = threading.Thread(target=self.pump, args=(proc, out), name='ssh capture', daemon=True)
            pump.start()
            try:
                self.session(proc)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(10)
                pump.join(10)
        return proc.returncode


# A question on the firewall's CLI (a command asking to confirm) - the replay never answers one
CLI_QUESTION = re.compile(r'\(y(?:es)? or n(?:o)?\)|\[y/n\]|\(y/n\)|continue\?\s*$', re.IGNORECASE)


class ReplaySession(SessionRecorder):
    """Validate Macro's SSH session: the macro's commands replayed, one at a time, by you. Keys pass to
    ssh only until the firewall's prompt first shows (a host key question, a forced password change).
    From then on the tool types each command on the CLI line - without pressing Enter - and the only
    keys that count are Enter (run it) and Esc or Ctrl+C (cancel the validation); nothing else you
    type reaches the firewall, so the session can't be used for anything but the macro. The replay
    stops at the first surprise: a prompt that isn't operational (>), a question asked, or the prompt
    not coming back. The capture is read afterwards, as a recording's is."""

    BANNER = "Macro validation has begun - each command is typed for you: Enter runs it, Esc cancels."

    def __init__(self, command, env, capture, wait, lines, reply_wait, keys=None, screen=None):
        super().__init__(command, env, capture, wait, keys, screen)
        self.lines, self.reply_wait = lines, reply_wait
        # How many commands were run; cancelled with Esc; why the replay stopped early; and whether every
        # command ran and the session was closed by the tool
        self.submitted = 0
        self.cancelled = False
        self.stopped = ''
        self.finished = False

    def next_prompt(self, proc, newlines, timeout):
        """Wait for the firewall's prompt once output has moved past newlines line ends. True if it
        came; otherwise stopped says why (a question asked, no prompt in time, ssh ended)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                moved = self.newlines > newlines
                last = self.tail.replace('\r', '\n').rsplit('\n', 1)[-1]
            if moved and self.prompt.is_set():
                return True
            if CLI_QUESTION.search(last):
                self.stopped = f"the firewall asked a question ({last.strip()[-60:]}) - it isn't answered"
                return False
            if proc.poll() is not None:
                self.stopped = "the SSH session ended"
                return False
            time.sleep(0.05)
        self.stopped = f"the firewall's prompt didn't come back within {timeout}s"
        return False

    def choice(self, proc):
        """Enter or Esc (Ctrl+C counts as Esc), or None if ssh ended; other keys are ignored."""
        while proc.poll() is None:
            key = self.keys()
            if key is None:
                time.sleep(0.02)
            elif key in ('\r', '\n'):
                return '\r'
            elif key in ('\x1b', '\x03'):
                return '\x1b'
        return None

    def relay(self, proc):
        while proc.poll() is None and not self.prompt.is_set():
            key = self.keys()
            if key is None:
                time.sleep(0.02)
            elif key and not self.send(proc, key):
                return
        with self.lock:
            newlines = self.newlines
        if proc.poll() is not None or not self.setup(proc):
            return
        for line in self.lines:
            if not self.next_prompt(proc, newlines, 10 if self.submitted == 0 else self.reply_wait):
                return
            if self.mode != '>':
                self.stopped = "the firewall isn't at an operational (>) prompt"
                return
            # Keys pressed while the last reply arrived don't count: each command is run only after
            # it's been typed and you've seen it
            while self.keys() is not None:
                pass
            if not self.send(proc, line):
                self.stopped = "the SSH session ended"
                return
            key = self.choice(proc)
            if key is None:
                self.stopped = "the SSH session ended"
                return
            if key == '\x1b':
                self.cancelled = True
                self.send(proc, '\x7f' * len(line))
                return
            with self.lock:
                newlines = self.newlines
            self.prompt.clear()
            if not self.send(proc, '\r'):
                self.stopped = "the SSH session ended"
                return
            self.submitted += 1
        if not self.next_prompt(proc, newlines, self.reply_wait):
            return
        with self.lock:
            self.end = self.written
        self.finished = True
        self.send_line(proc, RECORD_END, timeout=5)
        self.send(proc, 'exit\r')
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(10)


def console_key():
    """The next key typed on the console, as a terminal would send it; None if none is waiting, ''
    for a special key with no terminal equivalent."""
    import msvcrt
    if not msvcrt.kbhit():
        return None
    key = msvcrt.getwch()
    if key in ('\x00', '\xe0'):
        return KEY_SEQUENCES.get(msvcrt.getwch(), '')
    return key


# The console's input and output modes from before a recording's ssh started, as (which, handle, mode):
# put back when the recording ends (console_guard), and by the console handler if the window closes or
# Ctrl+Break ends the tool in the middle of one
CONSOLE_MODES = []
CONSOLE_INPUT, CONSOLE_OUTPUT = 'input', 'output'


def console_api():
    """kernel32 with the console functions declared for 64-bit handles."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.windll.kernel32
    kernel32.GetStdHandle.restype = wintypes.HANDLE
    kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    return kernel32


@contextlib.contextmanager
def console_guard():
    """Note the console's modes before ssh starts and put them back when the block ends, whatever ssh or
    the recording changed meanwhile - ssh -tt switches the console to raw mode (no line input, no echo),
    and leaving it so would stop the tool's own prompts working. Nothing happens without a console."""
    if os.name != 'nt' or not sys.stdin.isatty():
        yield
        return
    from ctypes import byref, wintypes
    kernel32 = console_api()
    for which, number in ((CONSOLE_INPUT, -10), (CONSOLE_OUTPUT, -11)):
        handle = kernel32.GetStdHandle(number)
        mode = wintypes.DWORD()
        if handle and kernel32.GetConsoleMode(handle, byref(mode)):
            CONSOLE_MODES.append((which, handle, mode.value))
    try:
        yield
    finally:
        restore_console_modes()


def console_recording_modes():
    """Once the session is open: Ctrl+C is a key for the firewall (not a signal), and the console shows
    the firewall's terminal sequences. console_guard puts the modes back afterwards."""
    if not CONSOLE_MODES:
        return
    from ctypes import byref, wintypes
    kernel32 = console_api()
    for which, handle, _ in CONSOLE_MODES:
        mode = wintypes.DWORD()
        if kernel32.GetConsoleMode(handle, byref(mode)):
            if which == CONSOLE_INPUT:
                kernel32.SetConsoleMode(handle, mode.value & ~0x0001)    # ENABLE_PROCESSED_INPUT off
            else:
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)     # ENABLE_VIRTUAL_TERMINAL_PROCESSING


def restore_console_modes():
    if not CONSOLE_MODES:
        return
    kernel32 = console_api()
    while CONSOLE_MODES:
        _, handle, mode = CONSOLE_MODES.pop()
        kernel32.SetConsoleMode(handle, mode)


def evaluate_recorded(record, allow):
    """(status, reason, command {'cli', 'xml'} or None) for one recorded command. Refused: anything
    but a single operational command, a pipe, config mode, no parser line, a parser line that doesn't
    match the XML, or a fixed rule broken. Otherwise checked against the allow list."""
    request = record['request']
    if looks_wrapped(request):
        return MACRO_REFUSED, "its XML is broken across lines or padded (not raw data)", None
    try:
        element = ET.fromstring(request)
    except ET.ParseError:
        return MACRO_REFUSED, "its XML can't be read", None
    kind = element.get('cmd')
    if kind != 'op':
        return MACRO_REFUSED, f"it's a configuration command (cmd=\"{kind}\") - only operational commands", None
    if record['typed'] is None:
        return MACRO_REFUSED, ("not a typed command - no prompt line and CLI parser line just before it "
                               "(text in a command's output?)"), None
    if record.get('owner') != record.get('session'):
        return MACRO_REFUSED, (f"typed at {record.get('owner')}'s prompt, not this session's ({record.get('session')}) "
                               f"- text in a command's output?"), None
    operations = element.find('operations')
    commands = list(operations) if operations is not None else []
    if len(commands) != 1:
        return MACRO_REFUSED, "it isn't a single operational command", None
    if record['mode'] == '#':
        return MACRO_REFUSED, "it was typed in configuration mode", None
    if record['typed'] and '|' in record['typed']:
        return MACRO_REFUSED, ("it uses a pipe (| match ...) - the API can't apply one, so the result "
                               "wouldn't be what you saw"), None
    problem = hard_rule_problem(commands[0])
    if problem:
        return MACRO_REFUSED, problem, None
    if not record['trace']:
        return MACRO_REFUSED, "no CLI parser line was recorded for it (is debug cli on?)", None
    try:
        parsed = trace_xml(commands[0].tag, record['trace'])
    except ValueError as e:
        return MACRO_REFUSED, f"its CLI parser line can't be read ({e})", None
    if element_shape(parsed) != element_shape(commands[0]):
        return MACRO_REFUSED, "the CLI parser line and the XML don't match", None
    clean = clean_element(commands[0])
    command = {'cli': command_cli(clean), 'xml': command_xml(clean)}
    status, reason = check_macro_command(command, allow)
    return status, reason, command


def reference_lines(response, count=3):
    """The first lines of a recorded reply, as the firewall printed it - shown for reference."""
    if not response:
        return []
    try:
        result = ET.fromstring(response).find('result')
    except ET.ParseError:
        return [' '.join(response.split())[:100]]
    rows = reply_rows(result)
    lines = [f"{key}: {value}" if key else (value or status) for status, key, value in rows]
    lines = [line.split('\n')[0] for line in lines]
    return [line[:100] for line in lines[:count]] + ([f"... ({len(lines) - count} more)"] if len(lines) > count else [])


def review_recording(text, allow, fw):
    """Check each command in a capture or raw log, and show the result with the reply as the firewall
    printed it (the reference, read from the capture, not the screen). Only commands that pass the
    fixed rules and are on the allow list are kept. With fw (a recording), each is also run once on it
    over the API, and kept only if that works; without (an imported log), nothing is sent. Returns the
    commands to save ([{'cli', 'xml'}])."""
    found, refused = recorded_commands(text)
    stage('Recorded Commands')
    if not found and not refused:
        print("No commands were recorded. Only commands typed after 'Macro recording has begun' count, and "
              "the log has to be recorded with debug cli on.")
        return []
    rows, keep, references = [], [], []
    for number, record in enumerate(found, 1):
        status, reason, command = evaluate_recorded(record, allow)
        if status == MACRO_OK and fw is None:
            result = 'Saved'
            keep.append(command)
        elif status == MACRO_OK:
            try:
                fw.op(command['xml'], fw.check_timeout)
                result = 'Saved - checked over the API'
                keep.append(command)
            except (PanError, requests.RequestException) as e:
                result = f"Not saved - failed over the API: {connection_error_text(e)}"
        elif status == MACRO_BLOCKED:
            result = f"Not saved - {reason} (add it there first, then record it again)"
        else:
            result = f"Not saved - {reason}"
        rows.append({'#': str(number), 'Command': command['cli'] if command else (record['typed'] or '?'),
                     'Result': result})
        if command and command in keep:
            references.append((number, reference_lines(record['response'])))
    rows += [{'#': '-', 'Command': typed, 'Result': f"Not saved - the CLI refused it ({message})"}
             for typed, message in refused]
    print_table(rows)
    if references:
        print("\nRecorded replies, as the firewall printed them:")
        # Reply values: on the screen, not in the run log (as Search Logs)
        with screen_only():
            for number, lines in references:
                for i, line in enumerate(lines or ['(no reply recorded)']):
                    print(f"  {number if i == 0 else '':>3}  {line}")
    return keep


def record_session(firewalls, config, label='Record on'):
    """An SSH session to one firewall, recorded: the capture goes to a temporary file in TEMP, which
    is read once the session ends and deleted. Returns (firewall, the reviewed commands to save), or
    (None, []) if nothing was started."""
    target = ssh_target(firewalls, config, label, key_reason="the recording is checked over the API")
    if not target:
        return None, []
    fw, username, jump, fill = target
    allow = load_allowlist()
    print(f"\nRecording on {fw} as {username}. The tool turns the CLI pager off and debug cli on for this "
          f"session, then says the recording has begun.")
    print("Run the commands you want in the macro, then type exit. Only operational show commands on the allow "
          "list will run from the macro; anything else you type still runs now, on this firewall.")
    print("If ssh asks you to confirm a host key, check the fingerprint before answering yes.\n")
    with temp_capture() as capture:
        recorder = None
        with ACTIVITY.hold():
            try:
                with ssh_launch(fw, username, fill, config, jump, extra=('-tt',)) as (command, env):
                    recorder = SessionRecorder(command, env, capture,
                                               wait=config['keygen_timeout'] + config['request_timeout'])
                    log_only(f"Macro recording on {fw} ({ssh_host(fw)}) as {username} started")
                    sys.stdout.flush()
                    # Ctrl+C cancels while the session opens (SessionRecorder.session); once it's open,
                    # Ctrl+C is a key for the firewall and never reaches this tool
                    try:
                        code = recorder.run()
                    except KeyboardInterrupt:
                        code, recorder.problem = None, "cancelled with Ctrl+C"
            except SshLaunchError as e:
                print(e)
                return None, []
            except OSError as e:
                print(f"Could not start ssh: {e.strerror or e}")
                return None, []
        log_only(f"Macro recording on {fw} ended (ssh exit code {code})")
        print(f"\nSSH session to {fw} ended.")
        if not recorder.began:
            print(f"Recording didn't start{': ' + recorder.problem if recorder.problem else ''}. Nothing was recorded.")
            return fw, []
        raw = capture.read_bytes()[recorder.start:recorder.end]
        return fw, review_recording(source_text(raw), allow, fw)


def ask_new_macro(commands, config, recorded, validated=None):
    """Name, describe and save newly recorded commands as a macro - validated (validated: when and on
    what) for a recording, not validated for an import. Returns the Macro, or None."""
    folder = macro_folder(config)
    print(f"\nSave the {len(commands)} command(s) as a macro in {folder} - Esc at the name discards them.")
    while True:
        macros = load_macros(config, quiet=True)

        def parse_name(text):
            name = ' '.join(text.split())
            problem = macro_name_problem(name, macros, folder)
            if problem:
                raise ValueError(f"Not that name: {problem}.")
            return name
        name = edit_value('Macro name', '', '', parse_name, required=True)
        if name is CANCEL:
            if confirm("Discard the recorded commands?"):
                print("Discarded - nothing saved.")
                return None
            continue
        description = edit_value('Description', '', '')
        macro = Macro(folder / macro_file_name(name),
                      {'name': name, 'description': '' if description is CANCEL else description,
                       'recorded': recorded, 'modified': now_text(), 'commands': commands})
        try:
            write_macro(macro, macro.path, validated)
        except OSError as e:
            print(f"Not saved: {e.strerror or e}.")
            if isinstance(e, MacroKeyError) and not confirm("Try again?"):
                print("Discarded - nothing saved.")
                return None
            continue
        if validated:
            print(f"Saved {name} to {macro.path} - validated, as you ran each command live.")
        else:
            print(f"Saved {name} to {macro.path} - not validated: it can't run until you validate it "
                  f"(Macros > Validate Macro).")
        log_only(f"Macro {name} saved with {len(commands)} command(s), " + ('validated' if validated else 'not validated'))
        return macro


def record_macro(firewalls, config):
    """Macros option 4: record a new macro over SSH. It's saved validated: you ran each command live."""
    stage('Record Macro (SSH)')
    fw, commands = record_session(firewalls, config)
    if commands:
        ask_new_macro(commands, config, f"{now_text()} from {fw.model or 'a firewall'} "
                                        f"(PAN-OS {fw.sw_version or 'unknown'})", validated_text(fw))


def import_session_log(firewalls, config):
    """Macros option 5: a macro from a raw session log recorded with debug cli on. A screen-style log
    (lines wrapped and padded to the window) is refused. The commands get the tool's checks (fixed
    rules, allow list) and nothing is sent anywhere; the macro is saved not validated."""
    stage('Import Session Log')
    print("A raw session log - the bytes as the firewall sent them (SecureCRT: Raw log), recorded with debug "
          "cli on. A log of the screen, wrapped and padded to the window, is refused.")
    value = edit_value('Log file', '', '', required=True)
    if value is CANCEL:
        return
    path = Path(os.path.expandvars(value.strip('"')))
    try:
        raw = path.read_bytes()
    except OSError as e:
        print(f"Can't read {path}: {e.strerror or e}.")
        return
    text = source_text(raw)
    found = RECORDED_REQUEST.findall(text)
    if not found:
        print("No commands found in it - it has to be recorded with debug cli on.")
        return
    if any(looks_wrapped(request) for request in found):
        print("Not imported: this isn't a raw log - the XML lines are broken, as a log of the screen's wrapped "
              "lines is. Log raw data, or record the macro with Record Macro (SSH).")
        return
    commands = review_recording(text, load_allowlist(), None)
    if commands:
        ask_new_macro(commands, config, f"{now_text()} imported from {path.name}")
